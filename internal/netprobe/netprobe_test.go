package netprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestTCPAndTLSProbing(t *testing.T) {
	// Start local TLS server with cert valid only for "valid.example.test".
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "valid.example.test"},
		DNSNames:     []string{"valid.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen tls: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	lim := NewLimiter(4)

	tcpRes := MeasureTCP(context.Background(), lim, "127.0.0.1", port, 2, 2, time.Second)
	if !tcpRes.Reachable || tcpRes.Successes != 4 {
		t.Fatalf("unexpected TCP result: %+v", tcpRes)
	}

	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)

	okTLS := VerifyTLS(context.Background(), lim, "127.0.0.1", port, "valid.example.test", time.Second, pool)
	if !okTLS.OK {
		t.Fatalf("expected valid TLS handshake, got %+v", okTLS)
	}

	badTLS := VerifyTLS(context.Background(), lim, "127.0.0.1", port, "wrong.example.test", time.Second, pool)
	if badTLS.OK || badTLS.Kind != TLSKindCert {
		t.Fatalf("expected TLSKindCert mismatch, got %+v", badTLS)
	}
}

func TestSNIBlockingAndScorer(t *testing.T) {
	blocked := []v1.CandidateMetric{
		{IP: "1.1.1.1", TLSChecked: true, TLSValid: false, TLSErrorKind: "reset"},
		{IP: "1.1.1.2", TLSChecked: true, TLSValid: false, TLSErrorKind: "reset"},
		{IP: "1.1.1.3", TLSChecked: true, TLSValid: false, TLSErrorKind: "timeout"},
	}
	if !DetectSNIBlocking(blocked) {
		t.Fatalf("expected SNI blocking detection to trigger")
	}

	certErrors := []v1.CandidateMetric{
		{IP: "1.1.1.1", TLSChecked: true, TLSValid: false, TLSErrorKind: "cert"},
		{IP: "1.1.1.2", TLSChecked: true, TLSValid: false, TLSErrorKind: "cert"},
		{IP: "1.1.1.3", TLSChecked: true, TLSValid: false, TLSErrorKind: "cert"},
	}
	if DetectSNIBlocking(certErrors) {
		t.Fatalf("cert errors must NOT be classified as SNI blocking")
	}

	cands := []v1.CandidateMetric{
		{IP: "104.16.1.1", TCPReachable: true, TCPLatencyMs: 45, TLSValid: true, DomainTLSValid: map[string]bool{"a.test": true}},
		{IP: "104.16.1.2", TCPReachable: true, TCPLatencyMs: 18, TLSValid: true, DomainTLSValid: map[string]bool{"a.test": true}},
		{IP: "2606:4700::1", TCPReachable: true, TCPLatencyMs: 22, TLSValid: true, DomainTLSValid: map[string]bool{"a.test": true}},
	}
	for i := range cands {
		cands[i].Score = ScoreCandidate(cands[i], v1.ScoreConfig{LatencyWeight: 0.7, SpeedWeight: 0.3}, false)
	}
	sel := SelectBestForDomain("a.test", cands, "dual", true)
	if sel.IPv4 != "104.16.1.2" || sel.IPv6 != "2606:4700::1" {
		t.Fatalf("unexpected dual-stack selection: %+v", sel)
	}
}

func TestCloudflareAndPingParsing(t *testing.T) {
	if !IsCloudflareIP("104.16.132.229") || IsCloudflareIP("8.8.8.8") {
		t.Fatalf("unexpected Cloudflare CIDR check")
	}
	pool := NewCloudflarePool(filepath.Join(t.TempDir(), "cf.txt"))
	cands := pool.Candidates(context.Background(), v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareCustomIPs: []string{"1.2.3.4:443", "[2606:4700::1]:443", "not-an-ip"},
	}, false)
	if len(cands) < 5 || cands[0] != "1.2.3.4" || cands[1] != "2606:4700::1" {
		t.Fatalf("custom CF IPs should take priority: %v", cands[:4])
	}

	for _, sample := range []string{
		"Reply from 1.1.1.1: bytes=32 time=14ms TTL=56",
		"来自 1.1.1.1 的回复: 字节=32 时间=23ms TTL=56",
		"64 bytes from 1.1.1.1: icmp_seq=1 ttl=56 time=8.42 ms",
	} {
		ms, ok := ParsePingOutput(sample)
		if !ok || ms <= 0 {
			t.Fatalf("failed to parse ping output %q", sample)
		}
	}
}
