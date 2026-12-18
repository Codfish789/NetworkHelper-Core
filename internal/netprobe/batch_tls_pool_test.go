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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func generateTestSANCert(t *testing.T, dnsNames []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, pool
}

func startCountingTLSServer(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (int, *atomic.Int32) {
	t.Helper()
	var handshakes atomic.Int32
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			handshakes.Add(1)
			return getCert(chi)
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &handshakes
}

func TestVerifyTLSBatchWithSNIEvasionReusesSingleHandshakeForSANCert(t *testing.T) {
	domains := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test"}
	cert, roots := generateTestSANCert(t, domains)
	port, handshakes := startCountingTLSServer(t, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	})

	res := VerifyTLSBatchWithSNIEvasion(context.Background(), NewLimiter(8), "127.0.0.1", port, domains, "auto", 2*time.Second, roots)
	if len(res) != len(domains) {
		t.Fatalf("got %d results, want %d", len(res), len(domains))
	}
	for i, r := range res {
		if !r.OK {
			t.Fatalf("domain %s failed batch verification: %+v", domains[i], r)
		}
	}
	if got := handshakes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 shared TLS handshake for 4 SAN domains, got %d", got)
	}

	// Fixed "empty" mode with an unlisted domain and an empty domain must strictly reject both.
	handshakes.Store(0)
	mixed := []string{"a.example.test", "unlisted.example.test", ""}
	res2 := VerifyTLSBatchWithSNIEvasion(context.Background(), NewLimiter(8), "127.0.0.1", port, mixed, "empty", 2*time.Second, roots)
	if !res2[0].OK || res2[1].OK || res2[2].OK {
		t.Fatalf("unexpected mixed verification results: %+v", res2)
	}
	if handshakes.Load() != 1 {
		t.Fatalf("expected 1 handshake in fixed empty mode, got %d", handshakes.Load())
	}
}

func TestVerifyTLSBatchWithSNIEvasionFallsBackPerDomainForSNIVirtualHost(t *testing.T) {
	certA, rootsA := generateTestSANCert(t, []string{"a.example.test"})
	certB, _ := generateTestSANCert(t, []string{"b.example.test"})
	// Combine both test roots into one pool so each cert validates strictly for its own DNSName.
	roots := rootsA.Clone()
	parsedB, err := x509.ParseCertificate(certB.Certificate[1])
	if err != nil {
		t.Fatalf("parse certB root: %v", err)
	}
	roots.AddCert(parsedB)

	port, _ := startCountingTLSServer(t, func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if strings.EqualFold(chi.ServerName, "b.example.test") {
			return &certB, nil
		}
		return &certA, nil
	})

	domains := []string{"a.example.test", "b.example.test"}
	res := VerifyTLSBatchWithSNIEvasion(context.Background(), NewLimiter(8), "127.0.0.1", port, domains, "auto", 3*time.Second, roots)
	if len(res) != 2 || !res[0].OK || !res[1].OK {
		t.Fatalf("expected both virtual-host domains to pass via fallback, got %+v", res)
	}
}

func TestCloudflarePoolContentDigestStableAcrossRestartAndPrivateCachePerms(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf":
			_, _ = w.Write([]byte("104.16.10.0/24\n104.17.20.0/24\n"))
		case "/fastly":
			_, _ = w.Write([]byte(`{"addresses":["151.101.55.0/24"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfCache := filepath.Join(dir, "cloudflare-ip.txt")
	fastlyCache := filepath.Join(dir, "cdn-pool-fastly.cache")
	cfg := v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareSource:    srv.URL + "/cf",
		CloudflareCacheDays: 7,
		CDNSources: map[string]string{
			CDNProviderFastly: srv.URL + "/fastly",
		},
	}

	pool1 := NewCloudflarePool(cfCache)
	dBuiltin := pool1.ContentDigest()
	if dBuiltin == "" {
		t.Fatal("expected non-empty builtin ContentDigest")
	}
	pool1.RefreshProvider(context.Background(), CDNProviderCloudflare, cfg)
	pool1.RefreshProvider(context.Background(), CDNProviderFastly, cfg)
	dLoaded := pool1.ContentDigest()
	if dLoaded == dBuiltin {
		t.Fatalf("expected ContentDigest to change after refreshing Cloudflare and Fastly pools (%q)", dLoaded)
	}

	// Reconstructing the pool on the same cache directory must immediately yield the identical digest.
	pool2 := NewCloudflarePool(cfCache)
	if got := pool2.ContentDigest(); got != dLoaded {
		t.Fatalf("expected ContentDigest stable across restart: pool1=%q pool2=%q", dLoaded, got)
	}

	pool2.SetSubscriptionIPs("sub-1", []string{"104.18.10.99"})
	if got := pool2.ContentDigest(); got == dLoaded {
		t.Fatalf("expected ContentDigest to change after SetSubscriptionIPs (%q)", got)
	}
	pool2.SetSubscriptionIPs("sub-1", nil)
	if got := pool2.ContentDigest(); got != dLoaded {
		t.Fatalf("expected ContentDigest to return to %q after clearing subscription IPs, got %q", dLoaded, got)
	}

	pool2.InvalidateProviders(CDNProviderCloudflare, CDNProviderFastly)
	if got := pool2.ContentDigest(); got != dBuiltin {
		t.Fatalf("expected ContentDigest to return to builtin %q after invalidation, got %q", dBuiltin, got)
	}

	if runtime.GOOS != "windows" {
		pool1.RefreshProvider(context.Background(), CDNProviderCloudflare, cfg)
		pool1.RefreshProvider(context.Background(), CDNProviderFastly, cfg)
		for _, p := range []string{cfCache, fastlyCache} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			if perm := info.Mode().Perm(); perm&0o077 != 0 {
				t.Fatalf("expected private 0600 permissions for %s, got %04o", p, perm)
			}
		}
	}
}

func TestSampleCIDRListSkipsDotZeroAndDotOne(t *testing.T) {
	sampled := sampleCIDRList("103.31.4.0/22\n188.114.96.0/20\n104.16.1.0/28\n104.16.2.0/30\n", 64)
	if len(sampled) == 0 {
		t.Fatal("expected non-empty sampled CIDR IPs")
	}
	for _, ip := range sampled {
		if strings.HasSuffix(ip, ".0") || strings.HasSuffix(ip, ".1") {
			t.Fatalf("sampleCIDRList emitted .0/.1 host address %q (all=%v)", ip, sampled)
		}
	}

	// Explicit single-host /32 and bare .1 IP addresses must still be preserved.
	explicit := sampleCIDRList("104.16.1.1/32\n104.16.2.1\n", 16)
	want := map[string]bool{"104.16.1.1": false, "104.16.2.1": false}
	for _, ip := range explicit {
		if _, ok := want[ip]; ok {
			want[ip] = true
		}
	}
	for ip, seen := range want {
		if !seen {
			t.Fatalf("expected explicit IP %q preserved, got %v", ip, explicit)
		}
	}
}
