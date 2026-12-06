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
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestCloudflarePoolSetSubscriptionFeedsValidatesCapsAndClearsStaleIPs(t *testing.T) {
	pool := NewCloudflarePool(filepath.Join(t.TempDir(), "cf.txt"))

	// Without loopback testing override, SSRF URLs must be rejected and valid URLs capped at 16.
	raw := []string{
		"http://127.0.0.1/ssrf",
		"http://169.254.169.254/latest/meta-data",
		"file:///etc/passwd",
	}
	for i := 0; i < 20; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/feed-%d.txt", i))
	}
	pool.SetSubscriptionFeeds("sub-cap", raw)
	got := pool.AllSubscriptionFeeds()
	if len(got) != maxSubscriptionFeeds {
		t.Fatalf("expected %d validated feeds, got %d: %v", maxSubscriptionFeeds, len(got), got)
	}

	// Verify changing feed URLs immediately clears cached subFeedIPs[subID].
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("104.19.88.11\n"))
	}))
	defer feedSrv.Close()

	cnt, warns := pool.RefreshSubscriptionFeeds(context.Background(), "sub-swap", []string{feedSrv.URL + "/v1.txt"})
	if cnt != 1 || len(warns) != 0 {
		t.Fatalf("expected 1 IP from v1 feed, got cnt=%d warns=%v", cnt, warns)
	}
	if !containsString(pool.Candidates(context.Background(), v1.ProbeConfig{}, false), "104.19.88.11") {
		t.Fatal("expected 104.19.88.11 in pool candidates")
	}

	// Point subscription to a different URL -> old IP 104.19.88.11 must be cleared immediately!
	pool.SetSubscriptionFeeds("sub-swap", []string{feedSrv.URL + "/v2.txt"})
	if containsString(pool.Candidates(context.Background(), v1.ProbeConfig{}, false), "104.19.88.11") {
		t.Fatal("expected stale subFeedIPs[sub-swap] to be cleared when feed URLs changed")
	}
}

func TestMeasureThroughputWithSNIRejectsNonPublicIP(t *testing.T) {
	// Without loopback override, private/loopback/link-local IPs must return 0 immediately.
	for _, badIP := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "not-an-ip"} {
		speed := MeasureThroughputWithSNI(
			context.Background(), nil, badIP, 443, "example.com",
			"https://{domain}/favicon.ico", 200*time.Millisecond, 1024, false, "real", nil,
		)
		if speed != 0 {
			t.Fatalf("expected MeasureThroughputWithSNI to reject non-public IP %q, got speed=%v", badIP, speed)
		}
	}
}

func TestMeasureThroughputWithSNIPartitionsBudgetAcrossModes(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(901),
		Subject:      pkix.Name{CommonName: "speed.example.test"},
		DNSNames:     []string{"speed.example.test"},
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

	// Stall forever when wire SNI is decoy ("edge-probe.invalid"), succeed immediately on empty SNI!
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && r.TLS.ServerName == "edge-probe.invalid" {
			time.Sleep(5 * time.Second)
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("X", 4096)))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	speed := MeasureThroughputWithSNI(
		context.Background(), nil, "127.0.0.1", port, "speed.example.test",
		"https://{domain}/payload", 1200*time.Millisecond, 65536, true, "auto", roots,
	)
	if speed <= 0 {
		t.Fatalf("expected partitioned budget to fall back from stalled random SNI to empty SNI and measure positive throughput, got %v", speed)
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
