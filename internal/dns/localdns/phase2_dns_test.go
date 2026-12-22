package localdns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func buildMockRawRRResponse(req []byte, q wire.Query, rrType uint16, ttl uint32, rdata []byte) []byte {
	qEnd := q.QuestionEndOff
	buf := make([]byte, 12, qEnd+12+len(rdata))
	binary.BigEndian.PutUint16(buf[0:2], q.TxID)
	binary.BigEndian.PutUint16(buf[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(buf[6:8], 1)      // ANCOUNT=1
	buf = append(buf, req[12:qEnd]...)
	buf = append(buf, 0xC0, 0x0C) // pointer to question name
	buf = binary.BigEndian.AppendUint16(buf, rrType)
	buf = binary.BigEndian.AppendUint16(buf, wire.ClassIN)
	buf = binary.BigEndian.AppendUint32(buf, ttl)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
	buf = append(buf, rdata...)
	return buf
}

func udpExchange(t *testing.T, addr string, req []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return buf[:n]
}

func TestLocalDNSQUICSuppressionRRForwardingAndTTLClamping(t *testing.T) {
	// Start mock upstream UDP DNS server serving TXT, SRV, CNAME, HTTPS, and A (with varying TTLs).
	upPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream udp: %v", err)
	}
	defer upPC.Close()

	var upstreamHTTPSHitsForRule atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, rerr := upPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			q, perr := wire.ParseQuery(req)
			if perr != nil {
				continue
			}
			var resp []byte
			switch q.QuestionType {
			case wire.TypeHTTPS, wire.TypeSVCB:
				if q.QuestionName == "app.rule.test" {
					upstreamHTTPSHitsForRule.Add(1)
				}
				// Fake HTTPS RR payload carrying "h3".
				resp = buildMockRawRRResponse(req, q, q.QuestionType, 300, []byte{0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x03, 0x02, 'h', '3'})
			case wire.TypeTXT:
				txt := "v=spf1 include:example.test"
				rdata := append([]byte{byte(len(txt))}, []byte(txt)...)
				resp = buildMockRawRRResponse(req, q, wire.TypeTXT, 600, rdata)
			case wire.TypeSRV:
				// priority=10 weight=20 port=443 target=svc.example.test.
				rdata := []byte{0, 10, 0, 20, 0x01, 0xBB, 3, 's', 'v', 'c', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0}
				resp = buildMockRawRRResponse(req, q, wire.TypeSRV, 120, rdata)
			case wire.TypeCNAME:
				rdata := []byte{6, 't', 'a', 'r', 'g', 'e', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0}
				resp = buildMockRawRRResponse(req, q, wire.TypeCNAME, 300, rdata)
			case wire.TypeA:
				ttl := uint32(1800)
				if q.QuestionName == "short-ttl.example.test" {
					ttl = 5 // should clamp up to 15s
				} else if q.QuestionName == "huge-ttl.example.test" {
					ttl = 86400 // should clamp down to 3600s
				}
				resp = wire.BuildResponse(req, q, wire.RCodeNoError, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, ttl)
			default:
				resp = wire.BuildResponse(req, q, wire.RCodeNoError, nil, 60)
			}
			_, _ = upPC.WriteTo(resp, peer)
		}
	}()

	cas := resolver.NewCascade(resolver.Options{
		Resolvers: []v1.ResolverConfig{
			{Name: "mock-udp", Type: "udp", Address: upPC.LocalAddr().String()},
		},
		PreferFamily:  "ipv4_only",
		AllowLoopback: true,
		NodeTimeout:   2 * time.Second,
	})
	defer cas.Close()

	srv := NewServer(Options{
		Lookup: func(domain string) ([]netip.Addr, bool) {
			if domain == "app.rule.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, true
			}
			return nil, false
		},
		Resolver: func() *resolver.Cascade { return cas },
	})
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()
	listen := srv.Status(v1.DNSServerConfig{Enabled: true}).Listen

	// 1. HTTPS (65) & SVCB (64) on matched rule domain -> NOERROR / NODATA (0 answers) & never hits upstream.
	for _, qt := range []uint16{wire.TypeHTTPS, wire.TypeSVCB} {
		qPkt, _ := wire.BuildQuery(0x4100+qt, "app.rule.test", qt)
		raw := udpExchange(t, listen, qPkt)
		if gotTx := binary.BigEndian.Uint16(raw[0:2]); gotTx != 0x4100+qt {
			t.Fatalf("type %d: TxID mismatch got 0x%x", qt, gotTx)
		}
		rcode := raw[3] & 0x0F
		anCount := binary.BigEndian.Uint16(raw[6:8])
		if rcode != wire.RCodeNoError || anCount != 0 {
			t.Fatalf("type %d on rule domain: expected NOERROR/NODATA (rcode=0, an=0), got rcode=%d an=%d", qt, rcode, anCount)
		}
	}
	if hits := upstreamHTTPSHitsForRule.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream HTTPS/SVCB hits for suppressed rule domain, got %d", hits)
	}

	// 2. Non-rule HTTPS (65), TXT (16), SRV (33), and CNAME (5) forward raw wire upstream cleanly.
	for i, tc := range []struct {
		name  string
		qtype uint16
	}{
		{"other.example.test", wire.TypeHTTPS},
		{"txt.example.test", wire.TypeTXT},
		{"_https._tcp.example.test", wire.TypeSRV},
		{"alias.example.test", wire.TypeCNAME},
	} {
		txID := uint16(0x5200 + i)
		qPkt, err := wire.BuildQuery(txID, tc.name, tc.qtype)
		if err != nil {
			t.Fatalf("BuildQuery %s: %v", tc.name, err)
		}
		raw := udpExchange(t, listen, qPkt)
		if len(raw) < 12 {
			t.Fatalf("short response for %s type %d", tc.name, tc.qtype)
		}
		if gotTx := binary.BigEndian.Uint16(raw[0:2]); gotTx != txID {
			t.Fatalf("%s: expected restored client TxID 0x%x, got 0x%x", tc.name, txID, gotTx)
		}
		rcode := raw[3] & 0x0F
		anCount := binary.BigEndian.Uint16(raw[6:8])
		if rcode != wire.RCodeNoError || anCount != 1 {
			t.Fatalf("%s (type %d): expected forwarded NOERROR with 1 answer, got rcode=%d an=%d", tc.name, tc.qtype, rcode, anCount)
		}
	}

	// 3. Upstream TTL preservation & safe clamping [15s, 3600s].
	ttlCases := []struct {
		domain  string
		wantMin uint32
		wantMax uint32
	}{
		{"normal-ttl.example.test", 1795, 1800},
		{"short-ttl.example.test", 15, 15},
		{"huge-ttl.example.test", 3600, 3600},
	}
	for i, tc := range ttlCases {
		txID := uint16(0x6300 + i)
		qPkt, _ := wire.BuildQuery(txID, tc.domain, wire.TypeA)
		raw := udpExchange(t, listen, qPkt)
		resp, err := wire.ParseResponse(raw, txID)
		if err != nil || len(resp.Answers) != 1 {
			t.Fatalf("%s: ParseResponse failed: %+v err=%v", tc.domain, resp, err)
		}
		ttl := resp.Answers[0].TTL
		if ttl < tc.wantMin || ttl > tc.wantMax {
			t.Fatalf("%s: got TTL=%d, want [%d, %d]", tc.domain, ttl, tc.wantMin, tc.wantMax)
		}
	}
}
