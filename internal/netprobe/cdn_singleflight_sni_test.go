package netprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestGcoreCIDRsAndNoProviderOverlap(t *testing.T) {
	// Misattributed Google/iTel and overly broad prefixes must not match Gcore.
	for _, nonGcore := range []string{"199.247.32.1", "199.247.48.1", "5.188.10.1", "5.188.62.1"} {
		if got := DetectCDNProvider(nonGcore); got != "" {
			t.Fatalf("DetectCDNProvider(%q) = %q, want empty", nonGcore, got)
		}
	}
	// Verified AS199524 Gcore CDN prefixes must match Gcore.
	for _, gcoreIP := range []string{"92.223.64.1", "92.38.128.1", "95.85.92.1", "2a03:90c0::1"} {
		if got := DetectCDNProvider(gcoreIP); got != CDNProviderGcore {
			t.Fatalf("DetectCDNProvider(%q) = %q, want %q", gcoreIP, got, CDNProviderGcore)
		}
	}

	// Every built-in sample IP must fall inside its own provider's CIDR prefixes.
	for _, spec := range cdnProviders {
		for _, ip := range spec.builtinIPs {
			if got := DetectCDNProvider(ip); got != spec.id {
				t.Fatalf("builtin IP %q of provider %q detected as %q", ip, spec.id, got)
			}
		}
	}

	// No two distinct CDN providers may have overlapping CIDR prefixes.
	for i := 0; i < len(cdnProviders); i++ {
		for j := i + 1; j < len(cdnProviders); j++ {
			a, b := cdnProviders[i], cdnProviders[j]
			for _, pa := range a.prefixes {
				for _, pb := range b.prefixes {
					if pa.Overlaps(pb) {
						t.Fatalf("CDN prefix overlap between %s (%s) and %s (%s)", a.id, pa, b.id, pb)
					}
				}
			}
		}
	}

	// IsCloudflareIP delegates consistently to DetectCDNProvider.
	if !IsCloudflareIP("104.16.132.229") || IsCloudflareIP("151.101.1.69") || IsCloudflareIP("92.223.64.1") {
		t.Fatal("IsCloudflareIP inconsistent with DetectCDNProvider")
	}
}

func TestSanitizeCDNCustomIPsDeterministicAndCapped(t *testing.T) {
	// Two case-variant keys each supplying 350 distinct public IPs (>512 combined) must merge
	// in deterministic key order and cap cleanly at MaxCDNCustomIPsPerProvider (512).
	listA := make([]string, 350)
	listB := make([]string, 350)
	for i := 0; i < 350; i++ {
		listA[i] = fmt.Sprintf("151.101.%d.%d", (i/250)+1, (i%250)+1)
		listB[i] = fmt.Sprintf("199.232.%d.%d", (i/250)+1, (i%250)+1)
	}
	raw := map[string][]string{
		"fastly": listB,
		"Fastly": listA,
	}

	first := SanitizeCDNCustomIPs(raw)["fastly"]
	if len(first) != MaxCDNCustomIPsPerProvider {
		t.Fatalf("expected sanitized fastly list capped at %d, got %d", MaxCDNCustomIPsPerProvider, len(first))
	}
	// Sorted key order puts "Fastly" before "fastly", so listA[0] must come first deterministically.
	if first[0] != listA[0] {
		t.Fatalf("expected deterministic sorted-key merge with %q first, got %q", listA[0], first[0])
	}
	for run := 0; run < 20; run++ {
		got := SanitizeCDNCustomIPs(raw)["fastly"]
		if !slices.Equal(first, got) {
			t.Fatalf("SanitizeCDNCustomIPs produced non-deterministic order on run %d", run)
		}
	}
}

func TestCloudflarePoolSingleflightAndAtomicStatus(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	var fetchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		time.Sleep(50 * time.Millisecond)
		_, _ = w.Write([]byte("104.16.0.0/24\n104.17.0.0/24\n"))
	}))
	defer srv.Close()

	pool := NewCloudflarePool(filepath.Join(t.TempDir(), "cloudflare-ip.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareSource:    srv.URL + "/ips-v4",
		CloudflareCacheDays: 7,
		CDNCustomIPs: map[string][]string{
			CDNProviderCloudflare: {"104.18.10.20"},
		},
	}

	const workers = 12
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cands := pool.Candidates(context.Background(), cfg, false)
			if len(cands) == 0 {
				t.Errorf("expected non-empty Cloudflare candidates")
			}
		}()
	}
	wg.Wait()

	if hits := fetchCount.Load(); hits != 1 {
		t.Fatalf("expected singleflight remote fetch count == 1 across %d concurrent callers, got %d", workers, hits)
	}

	st := pool.Status(cfg)
	if len(st.Providers) == 0 || st.Providers[0].ID != CDNProviderCloudflare {
		t.Fatalf("expected Cloudflare provider first in Status.Providers, got %+v", st.Providers)
	}
	if st.PoolSize != st.Providers[0].PoolSize || !slices.Equal(st.SampleIPs, st.Providers[0].SampleIPs) {
		t.Fatalf("Status top-level (%d/%v) diverged from Providers[0] (%d/%v)", st.PoolSize, st.SampleIPs, st.Providers[0].PoolSize, st.Providers[0].SampleIPs)
	}
}

func TestMeasureThroughputWithSNIRejectsHTTPAndNon2xx3xx(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	// 1. Plain http:// probe URL must be rejected even under loopback test override.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", 4096)))
	}))
	defer httpSrv.Close()
	httpPort := httpSrv.Listener.Addr().(*net.TCPAddr).Port
	if speed := MeasureThroughputWithSNI(
		context.Background(), nil, "127.0.0.1", httpPort, "speed.example.test",
		"http://{domain}/payload", time.Second, 65536, false, "real", nil,
	); speed != 0 {
		t.Fatalf("expected plain http:// probeURL to be rejected (speed=0), got %v", speed)
	}

	// 2. HTTPS server returning HTTP 500 with body must be discarded (speed=0), while 200 succeeds.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(902),
		Subject:      pkix.Name{CommonName: "status.example.test"},
		DNSNames:     []string{"status.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	var statusCode atomic.Int32
	statusCode.Store(http.StatusInternalServerError)
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(statusCode.Load()))
		_, _ = w.Write([]byte(strings.Repeat("B", 8192)))
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	httpsPort := httpsSrv.Listener.Addr().(*net.TCPAddr).Port
	if speed := MeasureThroughputWithSNI(
		context.Background(), nil, "127.0.0.1", httpsPort, "status.example.test",
		"https://{domain}/payload", time.Second, 65536, false, "real", roots,
	); speed != 0 {
		t.Fatalf("expected HTTP 500 response to yield speed=0, got %v", speed)
	}

	statusCode.Store(http.StatusOK)
	if speed := MeasureThroughputWithSNI(
		context.Background(), nil, "127.0.0.1", httpsPort, "status.example.test",
		"https://{domain}/payload", time.Second, 65536, false, "real", roots,
	); speed <= 0 {
		t.Fatalf("expected HTTP 200 response to measure positive throughput, got %v", speed)
	}
}

func isRandomDecoySNI(s string) bool {
	return strings.HasPrefix(s, "edge-") && strings.HasSuffix(s, ".invalid")
}

func TestVerifyTLSWithSNIEvasionPartitionsBudget(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(903),
		Subject:      pkix.Name{CommonName: "evade.example.test"},
		DNSNames:     []string{"evade.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := tls.Server(conn, &tls.Config{
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						if isRandomDecoySNI(hello.ServerName) {
							time.Sleep(3 * time.Second)
						}
						return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
					},
				})
				_ = tlsConn.Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	start := time.Now()
	res := VerifyTLSWithSNIEvasion(context.Background(), nil, "127.0.0.1", port, "evade.example.test", "auto", 1200*time.Millisecond, roots)
	elapsed := time.Since(start)
	if !res.OK {
		t.Fatalf("expected VerifyTLSWithSNIEvasion to fall back from stalled decoy SNI to empty SNI, got %+v", res)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected partitioned budget to finish well within timeout, took %v", elapsed)
	}
}

func TestVerifyTLSWithSNIEvasionPromotesRealOnDefaultCert(t *testing.T) {
	mkCert := func(cn string, serial int64) (tls.Certificate, *x509.Certificate) {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		parsed, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, parsed
	}
	fallbackCert, fallbackParsed := mkCert("a248.e.akamai.net", 904)
	realCert, realParsed := mkCert("community.cloudflare.steamstatic.com", 905)
	roots := x509.NewCertPool()
	roots.AddCert(fallbackParsed)
	roots.AddCert(realParsed)

	var seenSNIs []string
	var mu sync.Mutex
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := tls.Server(conn, &tls.Config{
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						mu.Lock()
						seenSNIs = append(seenSNIs, hello.ServerName)
						mu.Unlock()
						// Simulate high-RTT (~350ms) Akamai virtual-host edge that returns
						// a default fallback cert on unknown/empty SNI and real cert on real SNI.
						time.Sleep(350 * time.Millisecond)
						if hello.ServerName == "community.cloudflare.steamstatic.com" {
							return &tls.Config{Certificates: []tls.Certificate{realCert}}, nil
						}
						return &tls.Config{Certificates: []tls.Certificate{fallbackCert}}, nil
					},
				})
				_ = tlsConn.Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	res := VerifyTLSWithSNIEvasion(context.Background(), nil, "127.0.0.1", port, "community.cloudflare.steamstatic.com", "auto", 1200*time.Millisecond, roots)
	if !res.OK {
		t.Fatalf("expected VerifyTLSWithSNIEvasion to promote real SNI after default fallback cert mismatch, got %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenSNIs) != 2 || !isRandomDecoySNI(seenSNIs[0]) || seenSNIs[1] != "community.cloudflare.steamstatic.com" {
		t.Fatalf("expected attempt order [edge-*.invalid, realDomain] (skipping redundant empty SNI), got %v", seenSNIs)
	}
}
