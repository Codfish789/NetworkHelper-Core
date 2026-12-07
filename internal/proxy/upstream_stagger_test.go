package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

type staticUpstreamResolver struct {
	ips []string
}

func (r staticUpstreamResolver) CandidatesForDomain(_ context.Context, _ string) ([]string, error) {
	return append([]string(nil), r.ips...), nil
}

func TestDialUpstreamTCPStaggerPrioritizesPrimaryIP(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen primary: %v", err)
	}
	defer ln1.Close()
	_, portStr, _ := net.SplitHostPort(ln1.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Run primary on 127.0.0.1:<port> and attempt to listen secondary on 127.0.0.2:<port>.
	ln2, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", portStr))
	if err != nil {
		t.Skipf("secondary loopback 127.0.0.2 unavailable on this host: %v", err)
	}
	defer ln2.Close()

	var primaryHits, secondaryHits atomic.Int32
	go func() {
		for {
			c, err := ln1.Accept()
			if err != nil {
				return
			}
			primaryHits.Add(1)
			_ = c.Close()
		}
	}()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			secondaryHits.Add(1)
			_ = c.Close()
		}
	}()

	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1", "127.0.0.2"}},
	})
	srv.allowLoopbackUpstream = true

	for i := 0; i < 5; i++ {
		conn, upIP, derr := srv.dialUpstreamTCP(context.Background(), "edge.example.com", port)
		if derr != nil {
			t.Fatalf("dialUpstreamTCP iter %d: %v", i, derr)
		}
		_ = conn.Close()
		if upIP != "127.0.0.1" {
			t.Fatalf("expected primary IP 127.0.0.1 to win under stagger, got %s", upIP)
		}
	}
	if secondaryHits.Load() != 0 {
		t.Fatalf("expected secondary IP not to be dialed when primary connects within head-start, got %d hits", secondaryHits.Load())
	}
}

func TestDialUpstreamTLSExcludesPreviouslyFailedIP(t *testing.T) {
	// Set up a valid TLS certificate for upstream.example.test using InitCA + LeafCertCache.
	ca, err := InitCA(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	leafCache := NewLeafCertCache(ca, 16)
	leafCert, err := leafCache.CertificateFor("upstream.example.test")
	if err != nil {
		t.Fatalf("CertificateFor: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	// Primary listener accepts TCP (simulating synthetic TUN SYN-ACK) and immediately closes without TLS.
	badLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen bad primary: %v", err)
	}
	defer badLn.Close()
	_, portStr, _ := net.SplitHostPort(badLn.Addr().String())
	port, _ := strconv.Atoi(portStr)

	goodRawLn, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", portStr))
	if err != nil {
		t.Skipf("secondary loopback 127.0.0.2 unavailable on this host: %v", err)
	}
	defer goodRawLn.Close()
	goodTLSLn := tls.NewListener(goodRawLn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})

	var badHits atomic.Int32
	go func() {
		for {
			c, err := badLn.Accept()
			if err != nil {
				return
			}
			badHits.Add(1)
			_ = c.Close()
		}
	}()
	go func() {
		for {
			c, err := goodTLSLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
				time.Sleep(100 * time.Millisecond)
			}(c)
		}
	}()

	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1", "127.0.0.2"}},
	})
	srv.allowLoopbackUpstream = true
	gen := &proxyGeneration{
		sniMode:     "auto",
		sniStrategy: NewSNIStrategy("auto", false, roots),
	}

	conn, upIP, _, err := srv.dialUpstreamTLSInfo(gen, context.Background(), "upstream.example.test", port, []string{"http/1.1"})
	if err != nil {
		t.Fatalf("expected dialUpstreamTLSInfo to recover on healthy secondary IP after excluding TLS-failing primary: %v", err)
	}
	_ = conn.Close()
	if upIP != "127.0.0.2" {
		t.Fatalf("expected healthy secondary IP 127.0.0.2, got %s", upIP)
	}
	if badHits.Load() != 1 {
		t.Fatalf("expected TLS-failing primary IP to be tried once and excluded thereafter, got %d hits", badHits.Load())
	}
}
