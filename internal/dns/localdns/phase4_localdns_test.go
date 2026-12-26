package localdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestLocalDNSTCPConnectionReuseMultiQuery(t *testing.T) {
	srv := NewServer(Options{
		Lookup: func(domain string) ([]netip.Addr, bool) {
			if domain == "reuse.example.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, true
			}
			return nil, false
		},
	})
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()
	addr := srv.Status(v1.DNSServerConfig{Enabled: true}).Listen

	// Open a SINGLE TCP connection and execute 10 sequential RFC 7766 framed queries on it.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial TCP %s: %v", addr, err)
	}
	defer conn.Close()

	for i := 0; i < 10; i++ {
		txID := uint16(0x7000 + i)
		qPkt, err := wire.BuildQuery(txID, "reuse.example.test", wire.TypeA)
		if err != nil {
			t.Fatalf("BuildQuery %d: %v", i, err)
		}
		framed := make([]byte, 2+len(qPkt))
		binary.BigEndian.PutUint16(framed[0:2], uint16(len(qPkt)))
		copy(framed[2:], qPkt)
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(framed); err != nil {
			t.Fatalf("write query %d over reused TCP conn: %v", i, err)
		}
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			t.Fatalf("read len %d over reused TCP conn: %v", i, err)
		}
		respLen := int(binary.BigEndian.Uint16(lb[:]))
		respBuf := make([]byte, respLen)
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			t.Fatalf("read resp %d over reused TCP conn: %v", i, err)
		}
		parsed, err := wire.ParseResponse(respBuf, txID)
		if err != nil || len(parsed.Answers) != 1 || parsed.Answers[0].Addr != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("query %d unexpected response: %+v err=%v", i, parsed, err)
		}
	}

	st := srv.Status(v1.DNSServerConfig{Enabled: true})
	if st.Queries < 10 || st.RuleHits < 10 {
		t.Fatalf("expected >=10 queries and ruleHits, got %+v", st)
	}
}

func TestLocalDNSPrivateDomainPassthroughAndAntiLoopGuard(t *testing.T) {
	// 1. Verify FilterPrivateUpstreams strips loopback, localhost, unspecified, multicast, and selfListen.
	filtered := FilterPrivateUpstreams([]string{
		"127.0.0.1",
		"127.0.0.1:53",
		"127.0.0.53:53",
		"::1",
		"[::1]:53",
		"localhost:53",
		"0.0.0.0:53",
		"192.168.1.1",
		"10.0.0.1:5353",
		"192.168.1.1:53", // duplicate
	}, "127.0.0.1:53")
	if len(filtered) != 2 || filtered[0] != "192.168.1.1:53" || filtered[1] != "10.0.0.1:5353" {
		t.Fatalf("FilterPrivateUpstreams unexpected result: %+v", filtered)
	}

	// 2. Start a mock LAN/private DNS upstream answering RFC 1918 IPv4 and ULA IPv6 records.
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock LAN DNS: %v", err)
	}
	defer lanPC.Close()
	lanAddr := lanPC.LocalAddr().String()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, rerr := lanPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			q, perr := wire.ParseQuery(req)
			if perr != nil {
				continue
			}
			var addrs []netip.Addr
			switch q.QuestionName {
			case "nas.lan":
				addrs = []netip.Addr{netip.MustParseAddr("192.168.1.50")}
			case "printer.local":
				addrs = []netip.Addr{netip.MustParseAddr("10.10.0.25")}
			case "router":
				addrs = []netip.Addr{netip.MustParseAddr("192.168.0.1")}
			case "ipv6host.internal":
				addrs = []netip.Addr{netip.MustParseAddr("fd00::42")}
			}
			resp := wire.BuildResponse(req, q, wire.RCodeNoError, addrs, 120)
			_, _ = lanPC.WriteTo(resp, peer)
		}
	}()

	// 3. Start a mock public upstream that returns a split-horizon RFC 1918 IP for corp.example.com.
	pubPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock public DNS: %v", err)
	}
	defer pubPC.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, rerr := pubPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			q, perr := wire.ParseQuery(req)
			if perr != nil {
				continue
			}
			var addrs []netip.Addr
			if q.QuestionName == "split.example.com" {
				addrs = []netip.Addr{netip.MustParseAddr("10.20.30.40")}
			} else {
				addrs = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
			}
			resp := wire.BuildResponse(req, q, wire.RCodeNoError, addrs, 180)
			_, _ = pubPC.WriteTo(resp, peer)
		}
	}()

	cas := resolver.NewCascade(resolver.Options{
		Resolvers:     []v1.ResolverConfig{{Name: "mock-udp", Type: "udp", Address: pubPC.LocalAddr().String()}},
		PreferFamily:  "ipv4_only",
		AllowLoopback: true,
		NodeTimeout:   2 * time.Second,
	})
	defer cas.Close()

	// Confirm core resolver STILL rejects private IPs (netguard.IsRoutablePublicIP is untouched!).
	if res, rerr := cas.Resolve(context.Background(), "split.example.com"); rerr == nil || len(res.IPs) > 0 {
		t.Fatalf("Cascade.Resolve must NEVER return RFC 1918 IPs, got %+v err=%v", res, rerr)
	}

	var dialedLoopback atomic.Bool
	srv := NewServer(Options{
		Resolver: func() *resolver.Cascade { return cas },
		PrivateUpstreams: func(_ context.Context) ([]string, bool) {
			// Intentionally mix loopback entries with a LAN DNS IP to prove anti-loop strips loopback!
			return []string{"127.0.0.1:53", "::1", "192.168.1.1:53"}, true
		},
		AllowPrivateForward: true,
		PrivateDomains:      []string{"local", "lan", "internal", "home.arpa"},
	})
	srv.privateDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, _, _ := net.SplitHostPort(addr)
		if ip, perr := netip.ParseAddr(h); perr == nil && ip.IsLoopback() {
			dialedLoopback.Store(true)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, lanAddr)
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()
	listen := srv.Status(v1.DNSServerConfig{Enabled: true}).Listen

	cases := []struct {
		domain string
		qtype  uint16
		wantIP string
	}{
		{"nas.lan", wire.TypeA, "192.168.1.50"},
		{"printer.local", wire.TypeA, "10.10.0.25"},
		{"router", wire.TypeA, "192.168.0.1"},
		{"ipv6host.internal", wire.TypeAAAA, "fd00::42"},
		{"split.example.com", wire.TypeA, "10.20.30.40"},
	}
	for i, tc := range cases {
		txID := uint16(0x8100 + i)
		qPkt, err := wire.BuildQuery(txID, tc.domain, tc.qtype)
		if err != nil {
			t.Fatalf("BuildQuery %s: %v", tc.domain, err)
		}
		raw := udpExchange(t, listen, qPkt)
		parsed, err := wire.ParseResponse(raw, txID)
		if err != nil || len(parsed.Answers) != 1 {
			t.Fatalf("%s: expected 1 answer, got %+v err=%v", tc.domain, parsed, err)
		}
		if parsed.Answers[0].Addr.String() != tc.wantIP {
			t.Fatalf("%s: got IP %s, want %s", tc.domain, parsed.Answers[0].Addr, tc.wantIP)
		}
	}
	if dialedLoopback.Load() {
		t.Fatal("anti-loop guard failed: private forwarder dialed a loopback address")
	}
	st := srv.Status(v1.DNSServerConfig{Enabled: true, AllowPrivateForward: true})
	if st.PrivateForwarded < int64(len(cases)) {
		t.Fatalf("expected PrivateForwarded >= %d, got %d", len(cases), st.PrivateForwarded)
	}

	// 4. Anti-loop guard when systemDNSActive == true and NO non-loopback servers exist:
	// MUST NOT call systemLookupNetIP (would recurse into 127.0.0.1:53).
	var calledSystemLookup atomic.Bool
	loopGuardSrv := NewServer(Options{
		PrivateUpstreams: func(_ context.Context) ([]string, bool) {
			return []string{"127.0.0.1:53"}, true
		},
		AllowPrivateForward: true,
		PrivateDomains:      []string{"lan"},
	})
	loopGuardSrv.systemLookupNetIP = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		calledSystemLookup.Store(true)
		return []netip.Addr{netip.MustParseAddr("192.168.1.99")}, nil
	}
	if err := loopGuardSrv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start loopGuardSrv: %v", err)
	}
	defer loopGuardSrv.Stop()
	qPkt, _ := wire.BuildQuery(0x9001, "box.lan", wire.TypeA)
	raw := udpExchange(t, loopGuardSrv.Status(v1.DNSServerConfig{Enabled: true}).Listen, qPkt)
	parsed, err := wire.ParseResponse(raw, 0x9001)
	if err != nil || parsed.RCode != wire.RCodeServFail {
		t.Fatalf("expected SERVFAIL when systemDNSActive and only loopback upstreams exist, got %+v err=%v", parsed, err)
	}
	if calledSystemLookup.Load() {
		t.Fatal("anti-loop violation: net.DefaultResolver called while systemDNSActive==true")
	}
}
