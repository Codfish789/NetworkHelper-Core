package netprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestScoreCandidatePacketLossICMPAndSpeedNormalization(t *testing.T) {
	w := v1.ScoreConfig{LatencyWeight: 0.7, SpeedWeight: 0.3}

	// 1. Flaky 1/6 IP at 20ms MUST lose to stable 6/6 IP at 100ms.
	flaky := v1.CandidateMetric{
		IP:           "1.1.1.1",
		TCPReachable: true,
		TCPLatencyMs: 20,
		TCPSuccesses: 1,
		TCPAttempts:  6,
		PacketLoss:   5.0 / 6.0,
	}
	stable := v1.CandidateMetric{
		IP:           "1.0.0.1",
		TCPReachable: true,
		TCPLatencyMs: 100,
		TCPSuccesses: 6,
		TCPAttempts:  6,
		PacketLoss:   0,
	}
	sFlaky := ScoreCandidate(flaky, w, false)
	sStable := ScoreCandidate(stable, w, false)
	if !(sStable < sFlaky) {
		t.Fatalf("expected stable 6/6 IP (score=%.2f) to beat flaky 1/6 IP (score=%.2f)", sStable, sFlaky)
	}

	// 2. Real ICMP latency breaks close TCP latency ties gently.
	lowICMP := v1.CandidateMetric{
		IP:            "104.16.1.1",
		TCPReachable:  true,
		TCPLatencyMs:  50,
		ICMPLatencyMs: 45,
	}
	highICMP := v1.CandidateMetric{
		IP:            "104.16.1.2",
		TCPReachable:  true,
		TCPLatencyMs:  50,
		ICMPLatencyMs: 180,
	}
	if !(ScoreCandidate(lowICMP, w, false) < ScoreCandidate(highICMP, w, false)) {
		t.Fatalf("expected lower ICMP latency candidate to score better")
	}

	// 3. Higher throughput breaks close latency ties cleanly when speed is enabled.
	slowFastRTT := v1.CandidateMetric{
		IP:            "104.16.2.1",
		TCPReachable:  true,
		TCPLatencyMs:  60,
		SpeedBytesSec: 120 * 1024, // 120 KB/s
	}
	fastCloseRTT := v1.CandidateMetric{
		IP:            "104.16.2.2",
		TCPReachable:  true,
		TCPLatencyMs:  72,
		SpeedBytesSec: 8 * 1024 * 1024, // 8 MB/s
	}
	sSlow := ScoreCandidate(slowFastRTT, w, true)
	sFast := ScoreCandidate(fastCloseRTT, w, true)
	if !(sFast < sSlow) {
		t.Fatalf("expected much faster throughput IP (%.2f) to beat slow close-latency IP (%.2f)", sFast, sSlow)
	}
}

func makeProbeTestCert(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestMeasureThroughputRedirectsAndFaviconFallback(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	const host = "speed.example.test"
	cert, pool := makeProbeTestCert(t, host)

	payload := bytes.Repeat([]byte("X"), 32*1024)
	var hitRoot atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			http.NotFound(w, r)
		case "/":
			hitRoot.Add(1)
			http.Redirect(w, r, "/step1", http.StatusFound)
		case "/step1":
			http.Redirect(w, r, "/step2", http.StatusMovedPermanently)
		case "/step2":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/cross-host":
			http.Redirect(w, r, "https://evil.example.net/payload", http.StatusFound)
		case "/custom-404":
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	lim := NewLimiter(8)
	ctx := context.Background()

	// 1. Default probe (/favicon.ico -> 404) falls back to "/" and follows 2 same-host redirects to 32KB payload.
	bps := MeasureThroughputWithSNI(ctx, lim, "127.0.0.1", port, host, "", 3*time.Second, 64*1024, false, "real", pool)
	if bps <= 0 {
		t.Fatalf("expected positive throughput after favicon->root fallback and 2 same-host redirects, got %.2f", bps)
	}
	if hitRoot.Load() == 0 {
		t.Fatal("expected fallback request to '/' after /favicon.ico returned 404")
	}

	// 2. Cross-host redirect must be blocked (returns 0).
	crossURL := fmt.Sprintf("https://%s:%d/cross-host", host, port)
	if crossBps := MeasureThroughputWithSNI(ctx, lim, "127.0.0.1", port, host, crossURL, 2*time.Second, 64*1024, false, "real", pool); crossBps != 0 {
		t.Fatalf("expected cross-host redirect to be blocked (bps=0), got %.2f", crossBps)
	}

	// 3. Explicit custom probeURL returning 404 is honored verbatim (no fallback to '/').
	beforeRoot := hitRoot.Load()
	custom404 := fmt.Sprintf("https://%s:%d/custom-404", host, port)
	_ = MeasureThroughputWithSNI(ctx, lim, "127.0.0.1", port, host, custom404, 2*time.Second, 64*1024, false, "real", pool)
	if hitRoot.Load() != beforeRoot {
		t.Fatal("explicit custom probeURL should not fall back to '/'")
	}
}

func TestTLSProbeHTTPVhostSanityCheck(t *testing.T) {
	const host = "vhost.example.test"
	cert, pool := makeProbeTestCert(t, host)
	lim := NewLimiter(8)
	ctx := context.Background()

	cases := []struct {
		status   int
		wantOK   bool
		wantKind TLSErrorKind
	}{
		{http.StatusOK, true, TLSKindNone},
		{http.StatusForbidden, true, TLSKindNone},
		{http.StatusNotFound, true, TLSKindNone},
		{http.StatusMisdirectedRequest, false, TLSKindHTTP}, // 421
		{522, false, TLSKindHTTP},
		{525, false, TLSKindHTTP},
		{530, false, TLSKindHTTP},
	}

	for _, tc := range cases {
		t.Run(fmt.Sprintf("HTTP_%d", tc.status), func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "resp")
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			defer srv.Close()

			port := srv.Listener.Addr().(*net.TCPAddr).Port
			res := VerifyTLS(ctx, lim, "127.0.0.1", port, host, 3*time.Second, pool)
			if res.OK != tc.wantOK {
				t.Fatalf("HTTP %d: got OK=%v (kind=%s err=%q), want OK=%v", tc.status, res.OK, res.Kind, res.Error, tc.wantOK)
			}
			if !tc.wantOK && res.Kind != tc.wantKind {
				t.Fatalf("HTTP %d: got Kind=%q, want %q", tc.status, res.Kind, tc.wantKind)
			}
			if res.HTTPStatus != tc.status {
				t.Fatalf("HTTP %d: got HTTPStatus=%d, want %d", tc.status, res.HTTPStatus, tc.status)
			}
		})
	}
}

func TestProbeSingleStrategyPassthroughAndFragment(t *testing.T) {
	const host = "fragprobe.example.test"
	cert, pool := makeProbeTestCert(t, host)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	lim := NewLimiter(8)
	ctx := context.Background()

	for _, strat := range []string{"real", "random", "empty", "fragment", "passthrough"} {
		res := ProbeSingleStrategy(ctx, lim, "127.0.0.1", port, host, strat, "", 3*time.Second, pool)
		if !res.OK {
			t.Fatalf("ProbeSingleStrategy(%q) failed: kind=%s err=%s", strat, res.Kind, res.Error)
		}
		if res.HTTPStatus != http.StatusOK {
			t.Fatalf("ProbeSingleStrategy(%q) HTTPStatus=%d, want 200", strat, res.HTTPStatus)
		}
	}

	// Verify SplitTLSClientHelloAtSNI exported wrapper exists in netprobe and rejects garbage cleanly.
	if frags := SplitTLSClientHelloAtSNI([]byte("short")); frags != nil {
		t.Fatalf("expected nil for invalid input, got %d", len(frags))
	}
	_ = strings.TrimSpace
}
