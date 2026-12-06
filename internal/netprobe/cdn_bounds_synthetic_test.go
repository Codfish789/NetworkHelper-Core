package netprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSyntheticLocalTCPRefinedBounds(t *testing.T) {
	// 15ms direct link with 76ms TLS must NOT trigger SyntheticLocalTCP (prevents inversion vs 25ms/80ms).
	direct15 := v1.CandidateMetric{
		IP:           "104.16.1.1",
		TCPReachable: true,
		TCPLatencyMs: 15.0,
		TLSLatencyMs: 76.0,
		TLSValid:     true,
	}
	if SyntheticLocalTCP(direct15) {
		t.Fatalf("expected 15ms TCP / 76ms TLS NOT to trigger SyntheticLocalTCP")
	}
	if got := EffectiveLatencyMs(direct15); got != 15.0 {
		t.Fatalf("expected EffectiveLatencyMs=15.0 for direct link, got %v", got)
	}

	// Super-close TUN edge PoP (0.8ms synthetic TCP / 10ms TLS) MUST trigger SyntheticLocalTCP.
	closeTUN := v1.CandidateMetric{
		IP:           "104.16.1.2",
		TCPReachable: true,
		TCPLatencyMs: 0.8,
		TLSLatencyMs: 10.0,
		TLSValid:     true,
	}
	if !SyntheticLocalTCP(closeTUN) || EffectiveLatencyMs(closeTUN) != 10.0 {
		t.Fatalf("expected close TUN PoP (0.8ms TCP / 10ms TLS) to trigger SyntheticLocalTCP, got %v", EffectiveLatencyMs(closeTUN))
	}

	// Queued local TUN (< 15ms TCP, >= 60ms TLS, >= 5x) MUST still trigger.
	queuedTUN := v1.CandidateMetric{
		IP:           "104.16.1.3",
		TCPReachable: true,
		TCPLatencyMs: 14.5,
		TLSLatencyMs: 90.0,
		TLSValid:     true,
	}
	if !SyntheticLocalTCP(queuedTUN) || EffectiveLatencyMs(queuedTUN) != 90.0 {
		t.Fatalf("expected queued TUN (14.5ms TCP / 90ms TLS) to trigger SyntheticLocalTCP, got %v", EffectiveLatencyMs(queuedTUN))
	}
}

func TestCDNParsingBoundsCapAndScanner(t *testing.T) {
	// /8 and /11 IPv4 and /16 IPv6 overlapping/overbroad CIDRs must be rejected.
	for _, bad := range []string{
		"192.0.0.0/8",
		"198.0.0.0/8",
		"104.0.0.0/11",
		"172.0.0.0/11",
		"2001::/16",
		"2606::/20",
	} {
		if _, ok := parseSafePrefix(bad); ok {
			t.Fatalf("expected overbroad/overlapping prefix %s to be rejected", bad)
		}
	}
	for _, good := range []string{"104.16.0.0/13", "151.101.0.0/16", "2606:4700::/32", "2600:1400::/24"} {
		if _, ok := parseSafePrefix(good); !ok {
			t.Fatalf("expected valid public prefix %s to be accepted", good)
		}
	}

	// Case-insensitive HTTP(S) URL detection.
	if !isHTTPURL("HTTPS://WWW.CLOUDFLARE.COM/ips-v4") || !isHTTPURL("  Http://127.0.0.1/ips ") {
		t.Fatalf("expected case-insensitive isHTTPURL check to pass")
	}
	if isHTTPURL("builtin") || isHTTPURL("") {
		t.Fatalf("expected non-HTTP source to return false")
	}

	// Prefix list cap at maxLivePrefixesPerProvider (4096).
	var entries []string
	for i := 0; i < 4500; i++ {
		entries = append(entries, fmt.Sprintf("104.16.%d.%d/32", (i/250)+1, (i%250)+1))
	}
	ips, prefs := parsePrefixStrings(entries, 32)
	if len(ips) == 0 {
		t.Fatalf("expected sampled IPs from large prefix list")
	}
	if len(prefs) != maxLivePrefixesPerProvider {
		t.Fatalf("expected livePrefixes capped at %d, got %d", maxLivePrefixesPerProvider, len(prefs))
	}

	// >64 KiB long comment line in text list must be scanned cleanly (1 MiB scanner buffer).
	longText := "# " + strings.Repeat("x", 90*1024) + "\n104.16.10.0/24\n"
	ipsLong, prefsLong := parseTextPublicList(longText, 16)
	if len(ipsLong) == 0 || len(prefsLong) != 1 {
		t.Fatalf("expected >64 KiB comment line scanned cleanly, got ips=%v prefs=%v", ipsLong, prefsLong)
	}
}

func TestPoolInvalidationGenerationAndContextAwareLock(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"addresses":["45.134.20.0/24"]}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	pool := NewCloudflarePool(filepath.Join(dir, "cloudflare-ip.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareSource:    "builtin",
		CloudflareCacheDays: 7,
		CDNSources: map[string]string{
			CDNProviderFastly: srv.URL + "/fastly",
		},
	}

	gen0 := pool.Generation()
	pool.RefreshProvider(context.Background(), CDNProviderFastly, cfg)
	gen1 := pool.Generation()
	if gen1 <= gen0 {
		t.Fatalf("expected Generation() to increment on refresh (gen0=%d gen1=%d)", gen0, gen1)
	}
	if got := pool.DetectCDNProvider("45.134.20.5"); got != CDNProviderFastly {
		t.Fatalf("expected live Fastly prefix detected, got %q", got)
	}
	cacheFile := filepath.Join(dir, "cdn-pool-fastly.cache")
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("expected fastly cache file created: %v", err)
	}

	// InvalidateProviders clears livePrefixes, deletes disk cache, and bumps Generation().
	pool.InvalidateProviders(CDNProviderFastly)
	gen2 := pool.Generation()
	if gen2 <= gen1 {
		t.Fatalf("expected Generation() to increment on invalidation (gen1=%d gen2=%d)", gen1, gen2)
	}
	if got := pool.DetectCDNProvider("45.134.20.5"); got != "" {
		t.Fatalf("expected live Fastly prefix cleared after invalidation, got %q", got)
	}
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatalf("expected fastly disk cache file deleted on invalidation, err=%v", err)
	}

	// Context-aware refresh lock: canceled caller must return immediately while another goroutine holds refreshMu.
	var mu ctxMutex
	if err := mu.Lock(context.Background()); err != nil {
		t.Fatalf("lock: %v", err)
	}
	defer mu.Unlock()

	cancelCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := mu.Lock(cancelCtx)
	if err == nil {
		t.Fatalf("expected ctxMutex.Lock to fail on canceled context")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("expected canceled ctxMutex.Lock to return promptly, took %v", time.Since(start))
	}
}
