package netprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestParseProviderPublicListAllFormats(t *testing.T) {
	// 1. Cloudflare plain-text CIDRs
	cfRaw := "# Cloudflare IPv4\n104.16.0.0/24\n172.64.10.0/24\n127.0.0.0/8\n"
	cfIPs, cfPrefs := parseProviderPublicList(CDNProviderCloudflare, cfRaw)
	if len(cfIPs) == 0 || len(cfPrefs) != 2 {
		t.Fatalf("cloudflare parse unexpected: ips=%v prefs=%v", cfIPs, cfPrefs)
	}

	// 2. Fastly JSON {"addresses":[...], "ipv6_addresses":[...]}
	fastlyRaw := `{"addresses":["151.101.20.0/24","199.232.40.0/24","10.0.0.0/8"],"ipv6_addresses":["2a04:4e40::/32"]}`
	fastlyIPs, fastlyPrefs := parseProviderPublicList(CDNProviderFastly, fastlyRaw)
	if len(fastlyIPs) == 0 || len(fastlyPrefs) != 3 {
		t.Fatalf("fastly parse unexpected: ips=%v prefs=%v", fastlyIPs, fastlyPrefs)
	}

	// 3a. AWS CloudFront global/regional JSON
	cfntRaw := `{"CLOUDFRONT_GLOBAL_IP_LIST":["13.32.10.0/24"],"CLOUDFRONT_REGIONAL_EDGE_IP_LIST":["54.192.20.0/24"]}`
	cfntIPs, cfntPrefs := parseProviderPublicList(CDNProviderCloudFront, cfntRaw)
	if len(cfntIPs) == 0 || len(cfntPrefs) != 2 {
		t.Fatalf("cloudfront global/regional parse unexpected: ips=%v prefs=%v", cfntIPs, cfntPrefs)
	}

	// 3b. AWS ip-ranges.json format filtered by service == CLOUDFRONT
	awsRangesRaw := `{
		"prefixes": [
			{"ip_prefix": "99.84.10.0/24", "service": "CLOUDFRONT"},
			{"ip_prefix": "52.95.110.0/24", "service": "S3"}
		],
		"ipv6_prefixes": [
			{"ipv6_prefix": "2600:9000:1000::/48", "service": "CLOUDFRONT"},
			{"ipv6_prefix": "2600:1f18::/32", "service": "EC2"}
		]
	}`
	awsIPs, awsPrefs := parseProviderPublicList(CDNProviderCloudFront, awsRangesRaw)
	if len(awsIPs) == 0 || len(awsPrefs) != 2 {
		t.Fatalf("cloudfront aws ip-ranges parse unexpected: ips=%v prefs=%v", awsIPs, awsPrefs)
	}
	for _, ip := range awsIPs {
		if strings.HasPrefix(ip, "52.95.") || strings.HasPrefix(ip, "2600:1f18:") {
			t.Fatalf("non-CLOUDFRONT AWS service IP leaked into CloudFront pool: %q", ip)
		}
	}

	// 4. Gcore JSON {"addresses":[...], "addresses_v6":[...]}
	gcoreRaw := `{"addresses":["92.223.70.0/24","95.85.92.0/24"],"addresses_v6":["2a03:90c0:100::/48"]}`
	gcoreIPs, gcorePrefs := parseProviderPublicList(CDNProviderGcore, gcoreRaw)
	if len(gcoreIPs) == 0 || len(gcorePrefs) != 3 {
		t.Fatalf("gcore parse unexpected: ips=%v prefs=%v", gcoreIPs, gcorePrefs)
	}

	// 5. Bunny CDN JSON array of public edge IPs
	bunnyRaw := `["185.152.64.10","185.172.148.20","2400:52e0::10","127.0.0.1","192.168.1.1","not-an-ip"]`
	bunnyIPs, bunnyPrefs := parseProviderPublicList(CDNProviderBunny, bunnyRaw)
	if len(bunnyIPs) != 3 || len(bunnyPrefs) != 3 {
		t.Fatalf("bunny JSON parse unexpected: ips=%v prefs=%v", bunnyIPs, bunnyPrefs)
	}
	for _, want := range []string{"185.152.64.10", "185.172.148.20", "2400:52e0::10"} {
		if !slices.Contains(bunnyIPs, want) {
			t.Fatalf("expected bunny IP %q in %v", want, bunnyIPs)
		}
	}

	// 6. Generic plain-text fallback for custom lists (e.g. Akamai custom URL)
	akamaiRaw := "# custom akamai\n23.32.10.0/24\n184.25.10.1\n"
	akIPs, akPrefs := parseProviderPublicList(CDNProviderAkamai, akamaiRaw)
	if len(akIPs) == 0 || len(akPrefs) != 2 {
		t.Fatalf("akamai text fallback parse unexpected: ips=%v prefs=%v", akIPs, akPrefs)
	}
}

func TestBunnyBuiltinsNonOverlapping(t *testing.T) {
	bunnySpec := cdnProviderByID[CDNProviderBunny]
	if bunnySpec == nil || len(bunnySpec.prefixes) == 0 || len(bunnySpec.builtinIPs) == 0 {
		t.Fatal("missing built-in Bunny CDN spec")
	}
	for _, ip := range bunnySpec.builtinIPs {
		if _, ok := netguard.ParseRoutablePublicIP(ip); !ok {
			t.Fatalf("bunny builtin IP %q is not publicly routable", ip)
		}
		if got := DetectCDNProvider(ip); got != CDNProviderBunny {
			t.Fatalf("DetectCDNProvider(%q) = %q, want %q", ip, got, CDNProviderBunny)
		}
	}
	for _, other := range cdnProviders {
		if other.id == CDNProviderBunny {
			continue
		}
		for _, bp := range bunnySpec.prefixes {
			for _, op := range other.prefixes {
				if bp.Overlaps(op) {
					t.Fatalf("Bunny prefix %s overlaps %s prefix %s", bp, other.id, op)
				}
			}
		}
	}
}

func TestMultiProviderRefreshCacheFallbackAndLivePrefixes(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	var bunnyAccept atomic.Value
	var fastlyFail atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf":
			_, _ = w.Write([]byte("104.16.10.0/24\n"))
		case "/fastly":
			if fastlyFail.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"addresses":["198.51.101.0/24","151.101.55.0/24"]}`))
		case "/cloudfront":
			_, _ = w.Write([]byte(`{"prefixes":[{"ip_prefix":"99.84.55.0/24","service":"CLOUDFRONT"}]}`))
		case "/gcore":
			_, _ = w.Write([]byte(`{"addresses":["92.223.99.0/24"]}`))
		case "/bunny":
			bunnyAccept.Store(r.Header.Get("Accept"))
			// Include a dynamic new public IP outside built-in prefixes to verify livePrefixes matching.
			_, _ = w.Write([]byte(`["185.152.64.88","45.134.10.22"]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	pool := NewCloudflarePool(filepath.Join(dir, "cloudflare-ip.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize:  true,
		CloudflareSource:    srv.URL + "/cf",
		CloudflareCacheDays: 7,
		CDNSources: map[string]string{
			CDNProviderFastly:     srv.URL + "/fastly",
			CDNProviderCloudFront: srv.URL + "/cloudfront",
			CDNProviderGcore:      srv.URL + "/gcore",
			CDNProviderBunny:      srv.URL + "/bunny",
		},
	}

	st := pool.RefreshAllProviders(context.Background(), cfg)
	if len(st.Providers) != 8 {
		t.Fatalf("expected 8 provider statuses, got %d", len(st.Providers))
	}
	if gotAccept, _ := bunnyAccept.Load().(string); gotAccept != "application/json" {
		t.Fatalf("expected Bunny request Accept: application/json, got %q", gotAccept)
	}

	byID := map[string]v1.CDNProviderStatus{}
	for _, ps := range st.Providers {
		byID[ps.ID] = ps
	}
	for _, pid := range []string{CDNProviderCloudflare, CDNProviderFastly, CDNProviderCloudFront, CDNProviderGcore, CDNProviderBunny} {
		ps := byID[pid]
		if ps.Origin != "remote" {
			t.Fatalf("provider %s origin = %q, want remote (err=%q)", pid, ps.Origin, ps.LastError)
		}
		if ps.UpdatedAt.IsZero() {
			t.Fatalf("provider %s updatedAt is zero", pid)
		}
		if ps.PoolSize == 0 {
			t.Fatalf("provider %s has empty pool", pid)
		}
	}
	if byID[CDNProviderAkamai].Origin != "builtin" || byID[CDNProviderAkamai].Source != "" {
		t.Fatalf("expected Akamai builtin with empty source by default, got %+v", byID[CDNProviderAkamai])
	}

	// Verify dynamic livePrefixes matching via pool.DetectCDNProvider without losing built-in detection.
	if got := pool.DetectCDNProvider("45.134.10.22"); got != CDNProviderBunny {
		t.Fatalf("expected live Bunny IP 45.134.10.22 detected as bunny, got %q", got)
	}
	if got := pool.DetectCDNProvider("104.16.132.229"); got != CDNProviderCloudflare {
		t.Fatalf("expected built-in Cloudflare detection preserved, got %q", got)
	}

	// Verify disk cache files were written for non-Cloudflare providers.
	fastlyCache := filepath.Join(dir, "cdn-pool-fastly.cache")
	if _, err := os.Stat(fastlyCache); err != nil {
		t.Fatalf("expected fastly disk cache file %s: %v", fastlyCache, err)
	}

	// Simulate Fastly outage -> RefreshProvider must gracefully fall back to disk cache with LastError recorded.
	fastlyFail.Store(true)
	stFallback := pool.RefreshProvider(context.Background(), CDNProviderFastly, cfg)
	var fastlySt v1.CDNProviderStatus
	for _, ps := range stFallback.Providers {
		if ps.ID == CDNProviderFastly {
			fastlySt = ps
		}
	}
	if fastlySt.Origin != "cache" || fastlySt.LastError == "" {
		t.Fatalf("expected Fastly fallback to disk cache with LastError, got %+v", fastlySt)
	}

	// New pool instance cold-starting from fresh disk cache must load from cache without hitting network.
	pool2 := NewCloudflarePool(filepath.Join(dir, "cloudflare-ip.txt"))
	cands := pool2.CandidatesForProvider(context.Background(), CDNProviderFastly, cfg, false)
	if !slices.Contains(cands, "151.101.55.2") {
		t.Fatalf("expected fresh disk cache IP 151.101.55.2 loaded on cold start, got %v", cands)
	}
	if slices.Contains(cands, "151.101.55.1") {
		t.Fatalf("expected CIDR sampler to skip .1 host address 151.101.55.1, got %v", cands)
	}
	st2 := pool2.Status(cfg)
	for _, ps := range st2.Providers {
		if ps.ID == CDNProviderFastly && ps.Origin != "cache" {
			t.Fatalf("expected cold-start Fastly origin=cache, got %+v", ps)
		}
	}

	// Non-forced RefreshAllProvidersWithOptions(forceRefresh=false) must respect fresh disk cache
	// without hitting remote HTTP endpoints (e.g. Fastly staying in cache even while endpoint is down).
	stCached := pool2.RefreshAllProvidersWithOptions(context.Background(), cfg, false)
	for _, ps := range stCached.Providers {
		if ps.ID == CDNProviderFastly && (ps.Origin != "cache" || ps.LastError != "") {
			t.Fatalf("expected non-forced refresh to reuse fresh Fastly cache cleanly, got %+v", ps)
		}
	}
}

func TestCDNSourcesSSRFBlockedWithoutTestOverride(t *testing.T) {
	// Ensure loopback test override is OFF so SSRF protections are actively enforced.
	restore := netguard.SetAllowLoopbackForTesting(false)
	defer restore()

	pool := NewCloudflarePool(filepath.Join(t.TempDir(), "cloudflare-ip.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize: true,
		CloudflareSource:   "builtin",
		CDNSources: map[string]string{
			CDNProviderFastly: "http://127.0.0.1:8080/ssrf",
			CDNProviderBunny:  "https://169.254.169.254/latest/meta-data",
		},
	}

	st := pool.RefreshAllProviders(context.Background(), cfg)
	for _, ps := range st.Providers {
		if ps.ID == CDNProviderFastly || ps.ID == CDNProviderBunny {
			if ps.Origin != "builtin" {
				t.Fatalf("expected SSRF-blocked provider %s to fall back to builtin, got %q", ps.ID, ps.Origin)
			}
			if ps.LastError == "" {
				t.Fatalf("expected SSRF error recorded in LastError for provider %s", ps.ID)
			}
		}
	}
	// Suppress unused time import if needed.
	_ = time.Second
}
