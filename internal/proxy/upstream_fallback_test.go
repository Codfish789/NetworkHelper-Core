package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestDialUpstreamTLSSingleIPSoftReusesForRemainingSNIStrategies verifies that when a single-IP
// origin (e.g. Anycast github.com) resets/EOFs an earlier SNI mode (such as empty/random SNI),
// dialUpstreamTLSInfo soft-reuses that IP for subsequent SNI strategies (such as fragment/real)
// instead of failing early with "all upstream candidates ... are excluded".
func TestDialUpstreamTLSSingleIPSoftReusesForRemainingSNIStrategies(t *testing.T) {
	const host = "singleip.example.test"

	ca, err := InitCA(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	leafCache := NewLeafCertCache(ca, 16)
	leafCert, err := leafCache.CertificateFor(host)
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer rawLn.Close()
	_, portStr, _ := net.SplitHostPort(rawLn.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Simulate an origin/DPI that immediately closes with TCP EOF whenever the client sends
	// empty or decoy SNI, and only completes TLS when the real SNI is presented.
	var totalConns atomic.Int32
	go func() {
		for {
			c, aerr := rawLn.Accept()
			if aerr != nil {
				return
			}
			totalConns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				sni, replay, perr := PeekClientHelloSNI(conn)
				if perr != nil || !strings.EqualFold(sni, host) {
					// Hard EOF (not a TLS alert), matching real-world Anycast/DPI resets.
					return
				}
				tlsSrv := tls.Server(&prefixConn{Conn: conn, prefix: replay}, &tls.Config{
					Certificates: []tls.Certificate{*leafCert},
					NextProtos:   []string{"http/1.1"},
				})
				if herr := tlsSrv.Handshake(); herr != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}(c)
		}
	}()

	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1"}},
	})
	srv.allowLoopbackUpstream = true
	strat := NewSNIStrategy("auto", false, roots)
	// Seed cached strategy to "empty" so attempt 0 triggers hard EOF on the only IP.
	strat.RecordSuccessForMode(host, "auto", "empty")
	gen := &proxyGeneration{
		sniMode:      "auto",
		sniStrategy:  strat,
		lastHostIP:   make(map[string]string),
		unhealthyIPs: make(map[string]time.Time),
	}

	conn, upIP, usedMode, err := srv.dialUpstreamTLSInfo(gen, context.Background(), host, port, []string{"http/1.1"})
	if err != nil {
		t.Fatalf("expected single-IP soft-reuse to recover via real/fragment SNI, got err: %v", err)
	}
	_ = conn.Close()
	if upIP != "127.0.0.1" {
		t.Fatalf("expected upstream IP 127.0.0.1, got %q", upIP)
	}
	if usedMode != "fragment" && usedMode != "real" {
		t.Fatalf("expected recovery mode fragment or real, got %q", usedMode)
	}
	if gen.isIPUnhealthy("127.0.0.1") {
		t.Fatal("expected unhealthy cooldown to be cleared after TLS recovery succeeded")
	}
	if totalConns.Load() < 2 {
		t.Fatalf("expected at least 2 handshake attempts (EOF on empty, then success), got %d", totalConns.Load())
	}
}

func TestEvictTransportIgnoresStaleTransportPointer(t *testing.T) {
	srv := NewServer(ServerOptions{})
	gen := &proxyGeneration{
		lastHostIP:   make(map[string]string),
		unhealthyIPs: make(map[string]time.Time),
	}
	tr1 := srv.transportForHost(gen, "avatars.example.test", "https")
	srv.evictTransport(gen, "avatars.example.test", "https", "198.51.100.1", tr1)

	tr2 := srv.transportForHost(gen, "avatars.example.test", "https")
	if tr2 == tr1 {
		t.Fatal("expected fresh transport after evicting tr1")
	}
	// A concurrent goroutine waking up from tr1 must NOT evict the new tr2.
	srv.evictTransport(gen, "avatars.example.test", "https", "198.51.100.1", tr1)

	trCheck := srv.transportForHost(gen, "avatars.example.test", "https")
	if trCheck != tr2 {
		t.Fatal("stale tr1 eviction must not remove replacement tr2")
	}
}

func TestCanRetrySafeRequestPolicy(t *testing.T) {
	h2Lost := errors.New("http2: client connection lost")
	reqGet, _ := http.NewRequest(http.MethodGet, "https://avatars.example.test/u/1", nil)
	if !canRetrySafeRequest(reqGet, nil, h2Lost) {
		t.Fatal("expected bodyless GET with http2 client connection lost to be retryable")
	}
	reqHead, _ := http.NewRequest(http.MethodHead, "https://avatars.example.test/u/1", nil)
	if !canRetrySafeRequest(reqHead, nil, io.EOF) {
		t.Fatal("expected bodyless HEAD with EOF to be retryable")
	}
	reqPost, _ := http.NewRequest(http.MethodPost, "https://avatars.example.test/u/1", strings.NewReader("payload"))
	if canRetrySafeRequest(reqPost, nil, h2Lost) {
		t.Fatal("POST must never be automatically retried")
	}
	if canRetrySafeRequest(reqGet, nil, context.Canceled) {
		t.Fatal("canceled request must not be retried")
	}
	if canRetrySafeRequest(reqGet, nil, context.DeadlineExceeded) {
		t.Fatal("timed-out request must not be retried")
	}
}
