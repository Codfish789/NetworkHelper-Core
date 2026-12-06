package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSafeDialContextMixedFakeIPAndULA(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	defer setDirectDNSServersForTesting(nil)()

	// 1. Paired 198.18.0.0/15 + fc00::/18 triggers fallback and succeeds when permitted IP is returned.
	var fbCalls atomic.Int32
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("fc00::15")}, nil
	})()
	defer SetFallbackResolver(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		fbCalls.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})()

	conn, err := (Policy{AllowLoopback: true}).SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("cdn.example.com", port))
	if err != nil {
		t.Fatalf("expected paired Fake-IPv4 + fc00::/18 fallback to succeed: %v", err)
	}
	_ = conn.Close()
	if fbCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback call for paired Fake-IPv4 + fc00::/18, got %d", fbCalls.Load())
	}

	// 2. Mixed Fake-IPv4 + real public IPv6 triggers fallback.
	fbCalls.Store(0)
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("2606:4700::1")}, nil
	})()
	conn, err = (Policy{AllowLoopback: true}).SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("cdn.example.com", port))
	if err != nil {
		t.Fatalf("expected mixed Fake-IPv4 + public IPv6 fallback to succeed: %v", err)
	}
	_ = conn.Close()
	if fbCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback call for mixed Fake-IPv4 + public IPv6, got %d", fbCalls.Load())
	}

	// 3. Standalone fc00::/18 (without 198.18.0.0/15) MUST NEVER invoke fallback and MUST stay blocked.
	for _, tc := range [][]string{
		{"fc00::15"},
		{"fc00::15", "2606:4700::1"},
		{"198.18.0.21", "10.0.0.1"},
		{"198.18.0.21", "fe80::1"},
	} {
		fbCalls.Store(0)
		addrs := make([]netip.Addr, len(tc))
		for i, s := range tc {
			addrs[i] = netip.MustParseAddr(s)
		}
		restoreSys := setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return addrs, nil
		})
		_, derr := DefaultPolicy.SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("private.example.com", port))
		restoreSys()
		if !errors.Is(derr, ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress for %v, got %v", tc, derr)
		}
		if fbCalls.Load() != 0 {
			t.Fatalf("fallback resolver must NOT run for %v, got %d calls", tc, fbCalls.Load())
		}
	}

	// 4. When Fake-IP fallback fails with a sentinel error, ErrBlockedAddress wraps ferr.
	sentinel := errors.New("upstream DoT unreachable")
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.44")}, nil
	})()
	defer SetFallbackResolver(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return nil, sentinel
	})()
	_, err = DefaultPolicy.SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("broken.example.com", port))
	if !errors.Is(err, ErrBlockedAddress) || !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "198.18.0.44") {
		t.Fatalf("expected error wrapping ErrBlockedAddress and sentinel citing 198.18.0.44, got %v", err)
	}
}

func buildMockDNSResponse(query []byte, truncated bool, answerIP [4]byte) []byte {
	// Parse question end from minimal DNS query (12-byte header + QNAME + QTYPE + QCLASS).
	idx := 12
	for idx < len(query) && query[idx] != 0 {
		idx += int(query[idx]) + 1
	}
	idx += 5 // null terminator + qtype(2) + qclass(2)
	if idx > len(query) {
		return nil
	}
	resp := make([]byte, 0, idx+16)
	resp = append(resp, query[:idx]...)
	// Flags: QR=1, RD=1, RA=1, optionally TC=1
	flags := uint16(0x8180)
	if truncated {
		flags |= 0x0200
	}
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	if truncated {
		binary.BigEndian.PutUint16(resp[6:8], 0) // ANCOUNT=0
		binary.BigEndian.PutUint16(resp[8:10], 0)
		binary.BigEndian.PutUint16(resp[10:12], 0)
		return resp
	}
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	// Answer: compression pointer to 0x0c, TYPE A (1), CLASS IN (1), TTL 60, RDLENGTH 4, IPv4
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
	resp = append(resp, answerIP[:]...)
	return resp
}

func TestResolveBypassingFakeIPConcurrentAndTCPRetry(t *testing.T) {
	// Start a mock DNS server on the same loopback port for both UDP (returns TC=1) and TCP (returns real A record).
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	addr := tcpLn.Addr().String()

	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("listen udp %s: %v", addr, err)
	}
	defer udpConn.Close()

	// Also start a silent blackhole UDP socket that never replies to verify concurrent racing beats slow servers.
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	defer blackhole.Close()

	var tcpHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, raddr, rerr := udpConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			// Respond with TC=1 so Go's net.Resolver MUST retry via TCP.
			if resp := buildMockDNSResponse(buf[:n], true, [4]byte{}); len(resp) > 0 {
				_, _ = udpConn.WriteTo(resp, raddr)
			}
		}
	}()
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
				q := make([]byte, qlen)
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				tcpHits.Add(1)
				resp := buildMockDNSResponse(q, false, [4]byte{93, 184, 216, 34})
				if len(resp) > 0 {
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
					_, _ = conn.Write(outLen[:])
					_, _ = conn.Write(resp)
				}
			}(c)
		}
	}()

	defer SetFallbackResolver(nil)()
	defer setDirectDNSServersForTesting([]string{blackhole.LocalAddr().String(), addr})()

	start := time.Now()
	ips, err := resolveBypassingFakeIP(context.Background(), "ip4", "example.com")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("resolveBypassingFakeIP failed: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected resolved IPs: %v", ips)
	}
	if tcpHits.Load() < 1 {
		t.Fatalf("expected TC=1 retry over TCP to hit mock TCP DNS server")
	}
	if elapsed > 1800*time.Millisecond {
		t.Fatalf("expected concurrent DNS fallback to bypass silent server quickly, took %v", elapsed)
	}
}

func TestValidateOutboundURLRejectsLegacyNumericIPv4(t *testing.T) {
	badURLs := []string{
		"https://127.1/feed.yaml",
		"https://2130706433/feed.yaml",
		"https://0x7f000001/feed.yaml",
		"https://0177.0.0.1/feed.yaml",
		"https://127.0x1/feed.yaml",
		"https://singlelabel/feed.yaml",
		"https://bad_host.example.com/feed.yaml",
	}
	for _, raw := range badURLs {
		if _, err := DefaultPolicy.ValidateOutboundURL(raw, false); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected ValidateOutboundURL(%q) to fail with ErrBlockedAddress, got %v", raw, err)
		}
	}

	if _, err := DefaultPolicy.ValidateOutboundURL("https://example.com/feed.yaml", false); err != nil {
		t.Fatalf("expected valid public HTTPS URL to pass, got %v", err)
	}
	if _, err := DefaultPolicy.ValidateOutboundURL("http://localhost:8080/x", true); err == nil {
		t.Fatalf("expected localhost to be rejected under DefaultPolicy")
	}
	if _, err := (Policy{AllowLoopback: true}).ValidateOutboundURL("http://localhost:8080/x", false); err != nil {
		t.Fatalf("expected localhost HTTP allowed under AllowLoopback policy, got %v", err)
	}
}

func TestIsRoutablePublicPrefix(t *testing.T) {
	blocked := []string{
		"192.0.0.0/8",
		"198.0.0.0/8",
		"172.0.0.0/11",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"198.18.0.0/15",
		"2001::/16",
		"2001:db8::/32",
		"2001:2::/48",
		"fc00::/7",
		"fe80::/10",
	}
	for _, cidr := range blocked {
		p := netip.MustParsePrefix(cidr)
		if IsRoutablePublicPrefix(p) {
			t.Fatalf("expected non-public/overlapping prefix %s to be rejected", cidr)
		}
	}

	allowed := []string{
		"104.16.0.0/13",
		"151.101.0.0/16",
		"198.51.101.0/24",
		"2606:4700::/32",
		"2a04:4e40::/32",
	}
	for _, cidr := range allowed {
		p := netip.MustParsePrefix(cidr)
		if !IsRoutablePublicPrefix(p) {
			t.Fatalf("expected public prefix %s to be accepted", cidr)
		}
	}
}
