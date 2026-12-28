package localdns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestLocalDNSRejectsNonLoopback(t *testing.T) {
	srv := NewServer(Options{})
	if err := srv.Start("0.0.0.0:0"); err == nil {
		srv.Stop()
		t.Fatal("expected non-loopback bind to be rejected")
	}
}

func TestLocalDNSLocalLookupAndTCPUDP(t *testing.T) {
	srv := NewServer(Options{
		Lookup: func(domain string) ([]netip.Addr, bool) {
			if domain == "sub.example.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, true
			}
			return nil, false
		},
		Resolver: func() *resolver.Cascade { return nil },
	})
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	st := srv.Status(v1.DNSServerConfig{Enabled: true, Listen: "127.0.0.1:0"})
	if !st.Running || st.Listen == "" {
		t.Fatalf("expected running status, got %+v", st)
	}

	// UDP A query -> 127.0.0.1
	qA, err := wire.BuildQuery(0x1111, "sub.example.test", wire.TypeA)
	if err != nil {
		t.Fatalf("BuildQuery A: %v", err)
	}
	uc, err := net.DialTimeout("udp", st.Listen, time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write(qA); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	respA, err := wire.ParseResponse(buf[:n], 0x1111)
	if err != nil || respA.RCode != wire.RCodeNoError || len(respA.Answers) != 1 || respA.Answers[0].Addr.String() != "127.0.0.1" {
		t.Fatalf("unexpected UDP A response: %+v err=%v", respA, err)
	}

	// UDP AAAA query for IPv4-only matched domain -> NOERROR / NODATA (0 answers)
	qAAAA, _ := wire.BuildQuery(0x2222, "sub.example.test", wire.TypeAAAA)
	if _, err := uc.Write(qAAAA); err != nil {
		t.Fatalf("write udp AAAA: %v", err)
	}
	n, err = uc.Read(buf)
	if err != nil {
		t.Fatalf("read udp AAAA: %v", err)
	}
	respAAAA, err := wire.ParseResponse(buf[:n], 0x2222)
	if err != nil || respAAAA.RCode != wire.RCodeNoError || len(respAAAA.Answers) != 0 {
		t.Fatalf("expected NOERROR/NODATA for unmatched AAAA, got %+v err=%v", respAAAA, err)
	}

	// TCP unmatched domain with nil resolver -> SERVFAIL
	qMiss, _ := wire.BuildQuery(0x3333, "miss.example.test", wire.TypeA)
	tc, err := net.DialTimeout("tcp", st.Listen, time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	framed := make([]byte, 2+len(qMiss))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(qMiss)))
	copy(framed[2:], qMiss)
	if _, err := tc.Write(framed); err != nil {
		t.Fatalf("write tcp: %v", err)
	}
	var lb [2]byte
	if _, err := io.ReadFull(tc, lb[:]); err != nil {
		t.Fatalf("read tcp len: %v", err)
	}
	raw := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(tc, raw); err != nil {
		t.Fatalf("read tcp body: %v", err)
	}
	respMiss, err := wire.ParseResponse(raw, 0x3333)
	if err != nil || respMiss.RCode != wire.RCodeServFail {
		t.Fatalf("expected SERVFAIL for unmatched domain, got %+v err=%v", respMiss, err)
	}

	stAfter := srv.Status(v1.DNSServerConfig{Enabled: true})
	if stAfter.Queries != 3 || stAfter.RuleHits != 2 {
		t.Fatalf("unexpected counters: %+v", stAfter)
	}

	// Reconfigure disable stops cleanly.
	if err := srv.Reconfigure(v1.DNSServerConfig{Enabled: false}); err != nil {
		t.Fatalf("Reconfigure disable: %v", err)
	}
	if srv.Status(v1.DNSServerConfig{}).Running {
		t.Fatal("expected server stopped after Reconfigure(false)")
	}
	_ = context.Background()
}

func TestLocalDNSPairedPortRetryAndCleanup(t *testing.T) {
	occupied := errors.New("UDP port unavailable")
	var attempted []string
	bind := func(network, address string) (net.PacketConn, error) {
		attempted = append(attempted, address)
		if len(attempted) == 1 {
			return nil, occupied
		}
		return net.ListenPacket(network, address)
	}
	tcp, udp, err := listenDNSPair("127.0.0.1:0", true, bind)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempted) < 2 || tcp.Addr().String() != udp.LocalAddr().String() {
		t.Errorf("expected one shared port after retry, attempts=%v tcp=%s udp=%s", attempted, tcp.Addr(), udp.LocalAddr())
	}
	_ = tcp.Close()
	_ = udp.Close()

	// Reusing the first TCP port would fail if the unsuccessful pair leaked it.
	first := attempted[0]
	attempted = nil
	tcp, udp, err = listenDNSPair(first, false, bind)
	if !errors.Is(err, occupied) || tcp != nil || udp != nil || len(attempted) != 1 || attempted[0] != first {
		t.Fatalf("fixed port changed or retried: attempts=%v err=%v", attempted, err)
	}

	count := 0
	_, _, err = listenDNSPair("127.0.0.1:0", true, func(string, string) (net.PacketConn, error) {
		count++
		return nil, occupied
	})
	if !errors.Is(err, occupied) || count < 1 || count > 17 {
		t.Fatalf("retries not bounded: count=%d err=%v", count, err)
	}
}
