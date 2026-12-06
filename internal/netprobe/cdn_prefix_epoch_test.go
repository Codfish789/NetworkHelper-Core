package netprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestParseSafePrefixAndSampleCIDRListUnmap4In6(t *testing.T) {
	// 4-in-6 prefixes wider than IPv4 /12 or private must be rejected.
	for _, bad := range []string{
		"::ffff:104.0.0.0/104", // IPv4 /8 (< /12)
		"::ffff:104.0.0.0/107", // IPv4 /11 (< /12)
		"::ffff:10.0.0.0/108",  // private RFC1918
		"::ffff:0.0.0.0/96",    // IPv4 /0
		"::ffff:127.0.0.0/104", // loopback
	} {
		if pref, ok := parseSafePrefix(bad); ok {
			t.Fatalf("expected 4-in-6 prefix %s to be rejected, got %s", bad, pref)
		}
	}

	// Valid public 4-in-6 prefix (>= /108, i.e. IPv4 >= /12) must unmap cleanly to IPv4.
	pref, ok := parseSafePrefix("::ffff:104.16.0.0/112")
	if !ok {
		t.Fatal("expected valid public 4-in-6 prefix ::ffff:104.16.0.0/112 to be accepted")
	}
	if !pref.Addr().Is4() || pref.String() != "104.16.0.0/16" {
		t.Fatalf("expected unmapped IPv4 prefix 104.16.0.0/16, got %s (is4=%v)", pref, pref.Addr().Is4())
	}

	// sampleCIDRList must unmap 4-in-6 CIDRs/IPs and never emit ::ffff:... strings.
	sampled := sampleCIDRList("::ffff:104.16.1.0/120\n::ffff:104.16.2.5/128\n::ffff:10.0.0.0/120\n", 16)
	if len(sampled) == 0 {
		t.Fatal("expected sampled IPv4 addresses from valid public 4-in-6 CIDRs")
	}
	for _, ip := range sampled {
		if strings.Contains(ip, ":") {
			t.Fatalf("sampleCIDRList emitted non-unmapped 4-in-6 address %q", ip)
		}
		if strings.HasPrefix(ip, "10.") {
			t.Fatalf("sampleCIDRList emitted private IPv4 address %q", ip)
		}
	}
}

func TestInvalidateProvidersEpochFencing(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	// 1. Non-Cloudflare provider (Fastly): in-flight HTTP refresh fenced by InvalidateProviders.
	fastlyStarted := make(chan struct{})
	fastlyRelease := make(chan struct{})
	fastlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(fastlyStarted)
		<-fastlyRelease
		_, _ = w.Write([]byte(`{"addresses":["45.134.99.0/24"]}`))
	}))
	defer fastlySrv.Close()

	dir := t.TempDir()
	pool := NewCloudflarePool(filepath.Join(dir, "cloudflare-ip.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareSource:    "builtin",
		CloudflareCacheDays: 7,
		CDNSources: map[string]string{
			CDNProviderFastly: fastlySrv.URL + "/fastly",
		},
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pool.RefreshProvider(context.Background(), CDNProviderFastly, cfg)
	}()

	<-fastlyStarted
	pool.InvalidateProviders(CDNProviderFastly)
	close(fastlyRelease)
	wg.Wait()

	if got := pool.DetectCDNProvider("45.134.99.5"); got != "" {
		t.Fatalf("stale in-flight Fastly fetch bypassed epoch fence and installed live prefix: %q", got)
	}
	fastlyCache := filepath.Join(dir, "cdn-pool-fastly.cache")
	if _, err := os.Stat(fastlyCache); !os.IsNotExist(err) {
		t.Fatalf("stale in-flight Fastly fetch bypassed epoch fence and wrote disk cache: err=%v", err)
	}
	for _, ps := range pool.ProviderStatuses(cfg) {
		if ps.ID == CDNProviderFastly && ps.Origin != "builtin" {
			t.Fatalf("expected Fastly origin to remain builtin after fenced refresh, got %q", ps.Origin)
		}
	}

	// 2. Cloudflare primary pool (resolveBasePool): in-flight HTTP refresh fenced by InvalidateProviders.
	cfStarted := make(chan struct{})
	cfRelease := make(chan struct{})
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(cfStarted)
		<-cfRelease
		_, _ = w.Write([]byte("45.134.88.0/24\n"))
	}))
	defer cfSrv.Close()

	cfCfg := v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareSource:    cfSrv.URL + "/cf",
		CloudflareCacheDays: 7,
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		pool.RefreshProvider(context.Background(), CDNProviderCloudflare, cfCfg)
	}()

	<-cfStarted
	pool.InvalidateProviders(CDNProviderCloudflare)
	close(cfRelease)
	wg.Wait()

	if got := pool.DetectCDNProvider("45.134.88.5"); got != "" {
		t.Fatalf("stale in-flight Cloudflare fetch bypassed epoch fence and installed live prefix: %q", got)
	}
	cfCache := filepath.Join(dir, "cloudflare-ip.txt")
	if _, err := os.Stat(cfCache); !os.IsNotExist(err) {
		t.Fatalf("stale in-flight Cloudflare fetch bypassed epoch fence and wrote disk cache: err=%v", err)
	}
	if st := pool.Status(cfCfg); st.Origin != "builtin" {
		t.Fatalf("expected Cloudflare origin to remain builtin after fenced refresh, got %q", st.Origin)
	}
}
