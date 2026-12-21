package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestInspectLinuxAnchorAndBundleDetectsOrphanedBundleCert(t *testing.T) {
	dir := t.TempDir()
	pair1, err := InitCA(filepath.Join(dir, "ca1"))
	if err != nil {
		t.Fatalf("InitCA ca1: %v", err)
	}
	pair2, err := InitCA(filepath.Join(dir, "ca2"))
	if err != nil {
		t.Fatalf("InitCA ca2: %v", err)
	}

	missingAnchor := filepath.Join(dir, "missing-anchor.crt")
	bundlePath := filepath.Join(dir, "ca-certificates.crt")
	if err := os.WriteFile(bundlePath, pair1.CertPEM, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	// 1. Anchor missing on disk, but cert is STILL compiled into the system bundle -> trusted=true.
	trusted, untrusted, detail := inspectLinuxAnchorAndBundle(missingAnchor, []string{bundlePath}, pair1)
	if !trusted || untrusted {
		t.Fatalf("expected orphaned bundle cert to report trusted=true, got trusted=%v untrusted=%v detail=%q", trusted, untrusted, detail)
	}

	// 2. Anchor holds a DIFFERENT cert, but pair1 is still compiled in the bundle -> trusted=true.
	mismatchAnchor := filepath.Join(dir, "other-anchor.crt")
	if err := os.WriteFile(mismatchAnchor, pair2.CertPEM, 0o644); err != nil {
		t.Fatalf("write mismatch anchor: %v", err)
	}
	trusted, untrusted, detail = inspectLinuxAnchorAndBundle(mismatchAnchor, []string{bundlePath}, pair1)
	if !trusted || untrusted {
		t.Fatalf("expected bundle-active cert with mismatched anchor to report trusted=true, got trusted=%v untrusted=%v detail=%q", trusted, untrusted, detail)
	}

	// 3. Bundle refreshed to contain only pair2 while anchor missing -> pair1 is no longer trusted.
	if err := os.WriteFile(bundlePath, pair2.CertPEM, 0o644); err != nil {
		t.Fatalf("update bundle: %v", err)
	}
	trusted, _, _ = inspectLinuxAnchorAndBundle(missingAnchor, []string{bundlePath}, pair1)
	if trusted {
		t.Fatal("expected pair1 to report trusted=false once absent from both anchor and bundle")
	}
}

func TestDarwinDumpHasDistrustedCertExactCNMatch(t *testing.T) {
	// Prefix/suffix/substring collisions MUST NOT match when falling back to CN matching.
	dumpSubstring := `Cert 0: NetworkHelper Local Root CA Old
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
Cert 1: Fake NetworkHelper Local Root CA
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
`
	if darwinDumpHasDistrustedCert(dumpSubstring, "NetworkHelper Local Root CA", "", "") {
		t.Fatal("darwinDumpHasDistrustedCert must require exact CN match after 'Cert <N>:'")
	}

	// Non-stanza lines like "Cert info: ..." must not hijack stanza parsing.
	dumpExact := `Cert 0: Some Other Root
   Cert info: NetworkHelper Local Root CA
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
Cert 1: NetworkHelper Local Root CA
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultTrustRoot
`
	if darwinDumpHasDistrustedCert(dumpExact, "NetworkHelper Local Root CA", "", "") {
		t.Fatal("non-header 'Cert info:' line must not falsely match target CN")
	}

	dumpExactDeny := `Cert 2:   NetworkHelper Local Root CA  
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
`
	if !darwinDumpHasDistrustedCert(dumpExactDeny, "NetworkHelper Local Root CA", "", "") {
		t.Fatal("expected exact CN match with whitespace trimming to detect distrust")
	}
}

func TestDialUpstreamTLSNoBurnOnSNIRejectionAndPromotesReal(t *testing.T) {
	ca, err := InitCA(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	leafCache := NewLeafCertCache(ca, 16)
	realLeaf, err := leafCache.CertificateFor("checkout.example.test")
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()
	port := rawLn.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var seenSNIs []string
	go func() {
		for {
			c, aerr := rawLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := tls.Server(conn, &tls.Config{
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						mu.Lock()
						seenSNIs = append(seenSNIs, hello.ServerName)
						mu.Unlock()
						if hello.ServerName != "checkout.example.test" {
							return nil, errors.New("unrecognized name")
						}
						return &tls.Config{
							Certificates: []tls.Certificate{*realLeaf},
							NextProtos:   []string{"http/1.1"},
						}, nil
					},
				})
				_ = tc.Handshake()
				time.Sleep(50 * time.Millisecond)
			}(c)
		}
	}()

	// Provide a single healthy IP plus a dead/unreachable second IP: if SNI rejection burned
	// 127.0.0.1 into failedIPs, failover would attempt the unreachable IP and fail!
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1"}},
	})
	srv.allowLoopbackUpstream = true
	gen := &proxyGeneration{
		sniMode:     "auto",
		sniStrategy: NewSNIStrategy("auto", false, roots),
	}

	conn, upIP, usedMode, err := srv.dialUpstreamTLSInfo(gen, context.Background(), "checkout.example.test", port, []string{"http/1.1"})
	if err != nil {
		t.Fatalf("expected dialUpstreamTLSInfo to recover on same IP with real SNI: %v", err)
	}
	_ = conn.Close()
	if upIP != "127.0.0.1" || (usedMode != "fragment" && usedMode != "real") {
		t.Fatalf("expected upIP=127.0.0.1 mode=fragment|real, got upIP=%s mode=%s", upIP, usedMode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenSNIs) != 2 || seenSNIs[1] != "checkout.example.test" {
		t.Fatalf("expected decoy SNI -> promoted real SNI (skipping empty), got %v", seenSNIs)
	}
	if gen.isIPUnhealthy("127.0.0.1") {
		t.Fatal("strict-SNI rejection must not mark healthy upstream IP unhealthy")
	}
}

func TestEvictTransportMarksCooldownAndDemotesUnhealthyIP(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1: %v", err)
	}
	defer ln1.Close()
	_, portStr, _ := net.SplitHostPort(ln1.Addr().String())
	port, _ := strconv.Atoi(portStr)

	ln2, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", portStr))
	if err != nil {
		t.Skipf("secondary loopback 127.0.0.2 unavailable: %v", err)
	}
	defer ln2.Close()

	go func() {
		for {
			c, err := ln1.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1", "127.0.0.2"}},
	})
	srv.allowLoopbackUpstream = true
	gen := &proxyGeneration{
		sniMode:      "real",
		sniStrategy:  NewSNIStrategy("real", false, nil),
		lastHostIP:   make(map[string]string),
		unhealthyIPs: make(map[string]time.Time),
	}
	srv.gen = gen

	// Populate transport cache for host.
	tr1 := srv.transportForHost(gen, "edge.example.test", "https")
	if tr1 == nil {
		t.Fatal("expected non-nil transport")
	}
	// Evict transport after upstream error on 127.0.0.1.
	srv.evictTransport(gen, "edge.example.test", "https", "127.0.0.1")

	gen.transportMu.Lock()
	_, stillCached := gen.transports["https|edge.example.test"]
	gen.transportMu.Unlock()
	if stillCached {
		t.Fatal("expected evictTransport to remove cached host transport")
	}
	if !gen.isIPUnhealthy("127.0.0.1") {
		t.Fatal("expected evictTransport to put failed IP 127.0.0.1 into cooldown")
	}

	// Next dial must demote 127.0.0.1 and pick healthy backup 127.0.0.2 first.
	conn, upIP, err := srv.dialUpstreamTCPWithGen(gen, context.Background(), "edge.example.test", port, nil)
	if err != nil {
		t.Fatalf("dialUpstreamTCPWithGen: %v", err)
	}
	_ = conn.Close()
	if upIP != "127.0.0.2" {
		t.Fatalf("expected healthy backup 127.0.0.2 to be dialed ahead of cooled-down 127.0.0.1, got %s", upIP)
	}

	// CloseIdleUpstreams clears cached transports and stale cooldowns.
	_ = srv.transportForHost(gen, "edge.example.test", "https")
	srv.CloseIdleUpstreams()
	gen.transportMu.Lock()
	remTransports := len(gen.transports)
	gen.transportMu.Unlock()
	if remTransports != 0 || gen.isIPUnhealthy("127.0.0.1") {
		t.Fatalf("expected CloseIdleUpstreams to clear transports (%d) and cooldowns", remTransports)
	}
}

func TestBoundedLastHostIPAndUnhealthyIPsMaps(t *testing.T) {
	gen := &proxyGeneration{}
	for i := 0; i < maxLastHostIPEntries+50; i++ {
		gen.setLastHostIP(fmt.Sprintf("h%d.example.test", i), "198.51.100.1")
	}
	gen.lastHostIPMu.RLock()
	lastLen := len(gen.lastHostIP)
	gen.lastHostIPMu.RUnlock()
	if lastLen > maxLastHostIPEntries {
		t.Fatalf("lastHostIP exceeded bound: %d > %d", lastLen, maxLastHostIPEntries)
	}

	for i := 0; i < maxUnhealthyIPEntries+50; i++ {
		gen.markIPUnhealthy(fmt.Sprintf("198.51.%d.%d", i/250, i%250), time.Minute)
	}
	gen.unhealthyMu.Lock()
	unhealthyLen := len(gen.unhealthyIPs)
	gen.unhealthyMu.Unlock()
	if unhealthyLen > maxUnhealthyIPEntries {
		t.Fatalf("unhealthyIPs exceeded bound: %d > %d", unhealthyLen, maxUnhealthyIPEntries)
	}
}

func TestLeafCertOmitsCommonNameOver64Bytes(t *testing.T) {
	ca, err := InitCA(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	cache := NewLeafCertCache(ca, 16)

	longHost := "a1234567890123456789012345678901234567890.sub12345678901234567890.example.com"
	if len(longHost) <= 64 {
		t.Fatalf("test setup error: longHost len=%d <= 64", len(longHost))
	}
	longCert, err := cache.CertificateFor(longHost)
	if err != nil {
		t.Fatalf("CertificateFor(longHost): %v", err)
	}
	if longCert.Leaf.Subject.CommonName != "" {
		t.Fatalf("expected CommonName omitted for >64-byte hostname, got %q", longCert.Leaf.Subject.CommonName)
	}
	if err := longCert.Leaf.VerifyHostname(longHost); err != nil {
		t.Fatalf("expected SAN DNSNames to verify >64-byte hostname: %v", err)
	}

	shortHost := "short.example.com"
	shortCert, err := cache.CertificateFor(shortHost)
	if err != nil {
		t.Fatalf("CertificateFor(shortHost): %v", err)
	}
	if shortCert.Leaf.Subject.CommonName != shortHost {
		t.Fatalf("expected CommonName=%q for <=64-byte host, got %q", shortHost, shortCert.Leaf.Subject.CommonName)
	}
}

func buildFragmentedClientHelloRecords(t *testing.T, sni string, paddingBytes, recordChunkSize int) []byte {
	t.Helper()
	// Build minimal TLS ClientHello handshake body with a padding extension (0x0015) and SNI (0x0000).
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // TLS 1.2 legacy version
	body.Write(make([]byte, 32))               // random
	body.WriteByte(0)                          // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher suites
	body.Write([]byte{0x01, 0x00})             // compression methods

	var exts bytes.Buffer
	// Padding extension 0x0015
	if paddingBytes > 0 {
		exts.Write([]byte{0x00, 0x15})
		exts.Write([]byte{byte(paddingBytes >> 8), byte(paddingBytes)})
		exts.Write(make([]byte, paddingBytes))
	}
	// SNI extension 0x0000
	nameBytes := []byte(sni)
	listLen := 3 + len(nameBytes)
	extLen := 2 + listLen
	exts.Write([]byte{0x00, 0x00})
	exts.Write([]byte{byte(extLen >> 8), byte(extLen)})
	exts.Write([]byte{byte(listLen >> 8), byte(listLen)})
	exts.WriteByte(0x00)
	exts.Write([]byte{byte(len(nameBytes) >> 8), byte(len(nameBytes))})
	exts.Write(nameBytes)

	extRaw := exts.Bytes()
	body.Write([]byte{byte(len(extRaw) >> 8), byte(len(extRaw))})
	body.Write(extRaw)

	hsLen := body.Len()
	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hs.WriteByte(byte(hsLen >> 16))
	hs.WriteByte(byte(hsLen >> 8))
	hs.WriteByte(byte(hsLen))
	hs.Write(body.Bytes())

	hsRaw := hs.Bytes()
	var out bytes.Buffer
	for off := 0; off < len(hsRaw); off += recordChunkSize {
		end := off + recordChunkSize
		if end > len(hsRaw) {
			end = len(hsRaw)
		}
		chunk := hsRaw[off:end]
		out.Write([]byte{22, 0x03, 0x01, byte(len(chunk) >> 8), byte(len(chunk))})
		out.Write(chunk)
	}
	return out.Bytes()
}

func TestPeekClientHelloSNI32KiBAndPerRecordCap(t *testing.T) {
	// 1. Multi-record ClientHello >16 KiB (~20 KiB total across two 10 KiB fragments) succeeds.
	wire20K := buildFragmentedClientHelloRecords(t, "pq.example.test", 20000, 10240)
	if len(wire20K) <= 16*1024 || len(wire20K) > 32*1024 {
		t.Fatalf("test setup error: expected 16KiB < len <= 32KiB, got %d", len(wire20K))
	}
	sni, replay, err := PeekClientHelloSNI(bytes.NewReader(wire20K))
	if err != nil || sni != "pq.example.test" || !bytes.Equal(replay, wire20K) {
		t.Fatalf("expected 20KiB fragmented ClientHello to parse SNI cleanly: sni=%q err=%v replayMatch=%v", sni, err, bytes.Equal(replay, wire20K))
	}

	// 2. Single TLS record claiming recLen = 16385 (> RFC 8446 16384 limit) is rejected.
	var badRec [5]byte
	badRec[0] = 22
	badRec[1] = 0x03
	badRec[2] = 0x01
	binary.BigEndian.PutUint16(badRec[3:5], maxTLSRecordPayloadBytes+1)
	sniBad, _, err := PeekClientHelloSNI(bytes.NewReader(badRec[:]))
	if err != nil || sniBad != "" {
		t.Fatalf("expected oversized single TLS record (>16384) to return empty SNI, got sni=%q err=%v", sniBad, err)
	}
}

func TestHTTP10ResponseStripsChunkedAndCloses(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		conn, aerr := upLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
	}()

	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamHTTPPort: upLn.Addr().(*net.TCPAddr).Port,
	})
	srv.allowLoopbackUpstream = true
	if err := srv.Start(v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "127.0.0.1:0",
		SNIMode:        "real",
		IdleTimeoutSec: 5,
		MaxConnections: 8,
	}, caDir, []string{"legacy10.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: legacy10.example.test\r\n\r\n")

	rawResp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read HTTP/1.0 response: %v", err)
	}
	respStr := string(rawResp)
	if !strings.HasPrefix(respStr, "HTTP/1.0 200 OK\r\n") {
		t.Fatalf("expected HTTP/1.0 status line, got:\n%s", respStr)
	}
	if strings.Contains(strings.ToLower(respStr), "transfer-encoding: chunked") {
		t.Fatalf("HTTP/1.0 response must not include Transfer-Encoding: chunked:\n%s", respStr)
	}
	if !strings.HasSuffix(respStr, "\r\n\r\nhello world") {
		t.Fatalf("expected unchunked body 'hello world', got:\n%q", respStr)
	}
}

func TestWebSocketUpgradeValidationBoundedResponseAndHeaders(t *testing.T) {
	// 1. ReadBoundedHTTPResponse preserves trailing WebSocket bytes after 101 and enforces header budget.
	wsWire := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: abc\r\n\r\nFRAME_BYTES"
	br := bufio.NewReader(strings.NewReader(wsWire))
	req, _ := http.NewRequest(http.MethodGet, "http://ws.example.test/", nil)
	resp, err := ReadBoundedHTTPResponse(br, req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ReadBoundedHTTPResponse 101 failed: resp=%+v err=%v", resp, err)
	}
	rem, _ := io.ReadAll(br)
	if string(rem) != "FRAME_BYTES" {
		t.Fatalf("ReadBoundedHTTPResponse consumed trailing WS bytes: got %q", string(rem))
	}

	var hugeResp strings.Builder
	hugeResp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	for i := 0; i < MaxHeaderLines+5; i++ {
		fmt.Fprintf(&hugeResp, "X-Pad-%d: value\r\n", i)
	}
	hugeResp.WriteString("\r\n")
	if _, err := ReadBoundedHTTPResponse(bufio.NewReader(strings.NewReader(hugeResp.String())), req); !errors.Is(err, ErrHeaderBudgetExceeded) {
		t.Fatalf("expected ErrHeaderBudgetExceeded for >MaxHeaderLines response, got %v", err)
	}

	// 2. stripUpgradeHopByHopHeaders strips proxy/custom hop headers while keeping WebSocket upgrade headers.
	h := make(http.Header)
	h.Set("Connection", "Upgrade, Keep-Alive, X-Secret-Hop")
	h.Set("Upgrade", "websocket")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("Proxy-Authorization", "Basic secret")
	h.Set("Expect", "100-continue")
	h.Set("X-Secret-Hop", "drop-me")
	h.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	stripUpgradeHopByHopHeaders(h)
	for _, gone := range []string{"Keep-Alive", "Proxy-Authorization", "Expect", "X-Secret-Hop"} {
		if h.Get(gone) != "" {
			t.Fatalf("expected %s stripped from upgrade request", gone)
		}
	}
	if h.Get("Connection") != "Upgrade" || h.Get("Upgrade") != "websocket" || h.Get("Sec-WebSocket-Key") != "dGhlIHNhbXBsZSBub25jZQ==" {
		t.Fatalf("unexpected preserved WebSocket headers: %+v", h)
	}

	// 3. End-to-end: non-GET / HTTP/1.0 / body-bearing WS upgrades return 400 and never dial upstream;
	// upstream returning fake 101 without Upgrade: websocket returns 502.
	var upHits atomic.Int32
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aerr := upLn.Accept()
			if aerr != nil {
				return
			}
			upHits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = http.ReadRequest(bufio.NewReader(conn))
				// Malicious/invalid 101 missing Upgrade: websocket.
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n")
			}(c)
		}
	}()

	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamHTTPPort: upLn.Addr().(*net.TCPAddr).Port,
	})
	srv.allowLoopbackUpstream = true
	if err := srv.Start(v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "127.0.0.1:0",
		SNIMode:        "real",
		IdleTimeoutSec: 5,
		MaxConnections: 8,
	}, caDir, []string{"ws.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	badUpgrades := []string{
		"POST /ws HTTP/1.1\r\nHost: ws.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"GET /ws HTTP/1.0\r\nHost: ws.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"GET /ws HTTP/1.1\r\nHost: ws.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 4\r\n\r\nbody",
	}
	for _, rawReq := range badUpgrades {
		c, derr := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
		if derr != nil {
			t.Fatalf("dial proxy: %v", derr)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, rawReq)
		line, _ := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if !strings.Contains(line, "400") {
			t.Fatalf("expected 400 Bad Request for invalid WS upgrade %q, got %q", rawReq, line)
		}
	}
	if upHits.Load() != 0 {
		t.Fatalf("invalid WS upgrade requests must not reach upstream, got %d hits", upHits.Load())
	}

	// Valid GET HTTP/1.1 WS upgrade against upstream returning 101 without Upgrade: websocket -> 502.
	c, derr := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if derr != nil {
		t.Fatalf("dial proxy: %v", derr)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: ws.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	_ = c.Close()
	if !strings.Contains(line, "502") {
		t.Fatalf("expected 502 Bad Gateway when upstream 101 lacks Upgrade: websocket, got %q", line)
	}
}
