package netprobe

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestDetectCDNProvider(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{ip: "104.16.132.229", want: CDNProviderCloudflare},
		{ip: "2606:4700::1111", want: CDNProviderCloudflare},
		{ip: "151.101.1.69", want: CDNProviderFastly},
		{ip: "2a04:4e42::1", want: CDNProviderFastly},
		{ip: "13.32.121.1", want: CDNProviderCloudFront},
		{ip: "2600:9000::1", want: CDNProviderCloudFront},
		{ip: "23.32.240.1", want: CDNProviderAkamai},
		{ip: "92.223.64.1", want: CDNProviderGcore},
		{ip: "185.152.64.1", want: CDNProviderBunny},
		{ip: "2400:52e0::1", want: CDNProviderBunny},
		{ip: "8.8.8.8", want: ""},
		{ip: "not-an-ip", want: ""},
	}
	for _, tc := range cases {
		if got := DetectCDNProvider(tc.ip); got != tc.want {
			t.Errorf("DetectCDNProvider(%q) = %q, want %q", tc.ip, got, tc.want)
		}
	}
}

func TestCloudflarePoolMultiProviderStatusAndCandidates(t *testing.T) {
	pool := NewCloudflarePool(filepath.Join(t.TempDir(), "cf-cache.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize: true,
		CloudflareSource:   "builtin",
		CDNCustomIPs: map[string][]string{
			CDNProviderCloudflare: {"104.16.0.10", "127.0.0.1"},
			CDNProviderFastly:     {"151.101.1.77", "10.0.0.1"},
			CDNProviderAkamai:     {"23.32.1.5"},
			CDNProviderBunny:      {"185.152.64.99"},
		},
	}

	st := pool.Status(cfg)
	if len(st.Providers) != 8 {
		t.Fatalf("expected 8 CDN providers, got %d", len(st.Providers))
	}
	wantOrder := []string{
		CDNProviderCloudflare,
		CDNProviderFastly,
		CDNProviderCloudFront,
		CDNProviderAkamai,
		CDNProviderGcore,
		CDNProviderBunny,
		CDNProviderGoogleGFE,
		CDNProviderAzureFrontDoor,
	}
	for i, wantID := range wantOrder {
		if st.Providers[i].ID != wantID {
			t.Fatalf("provider[%d] = %q, want %q", i, st.Providers[i].ID, wantID)
		}
		if st.Providers[i].PoolSize == 0 {
			t.Fatalf("provider %q has empty pool", wantID)
		}
	}

	fastlyCands := pool.CandidatesForProvider(context.Background(), CDNProviderFastly, cfg, false)
	if len(fastlyCands) == 0 || fastlyCands[0] != "151.101.1.77" {
		t.Fatalf("expected custom Fastly IP first, got %v", fastlyCands)
	}
	if slices.Contains(fastlyCands, "10.0.0.1") {
		t.Fatalf("private IP leaked into Fastly candidates: %v", fastlyCands)
	}

	akamaiCands := pool.CandidatesForProvider(context.Background(), CDNProviderAkamai, cfg, false)
	if len(akamaiCands) == 0 || akamaiCands[0] != "23.32.1.5" {
		t.Fatalf("expected custom Akamai IP first, got %v", akamaiCands)
	}

	if unknown := pool.CandidatesForProvider(context.Background(), "unknown", cfg, false); len(unknown) != 0 {
		t.Fatalf("expected empty candidates for unknown provider, got %v", unknown)
	}

	// Fastly candidates must prioritize known shared anycast edges (e.g. .52/.69) ahead of CIDR .2 samples.
	if !slices.Contains(fastlyCands, "151.101.1.52") || !slices.Contains(fastlyCands, "151.101.1.69") {
		t.Fatalf("expected Fastly known shared anycast edges in candidates, got %v", fastlyCands)
	}
}

func TestCloudflarePoolSubscriptionCDNCustomIPsAllProvidersAndDigests(t *testing.T) {
	pool := NewCloudflarePool(filepath.Join(t.TempDir(), "cf-cache.txt"))
	cfg := v1.ProbeConfig{
		CloudflareOptimize: true,
		CloudflareSource:   "builtin",
		CDNCustomIPs: map[string][]string{
			CDNProviderFastly: {"151.101.1.70"},
		},
	}

	baseCombined := pool.ContentDigest()
	baseFastly := pool.ProviderDigest(CDNProviderFastly)
	baseAkamai := pool.ProviderDigest(CDNProviderAkamai)

	subIPs := map[string][]string{
		CDNProviderCloudflare: {"104.16.201.10", "127.0.0.1"},
		CDNProviderFastly:     {"151.101.1.77", "10.0.0.1"},
		CDNProviderCloudFront: {"13.32.121.77"},
		CDNProviderAkamai:     {"23.32.240.77"},
		CDNProviderGcore:      {"92.223.64.77"},
		CDNProviderBunny:      {"185.152.64.77"},
		"unsupported":         {"1.1.1.1"},
	}
	pool.SetSubscriptionCDNIPs("sub-multi", subIPs)

	// Config custom IPs remain highest priority, followed immediately by subscription CDN IPs.
	fastlyCands := pool.CandidatesForProvider(context.Background(), CDNProviderFastly, cfg, false)
	if len(fastlyCands) < 2 || fastlyCands[0] != "151.101.1.70" || fastlyCands[1] != "151.101.1.77" {
		t.Fatalf("unexpected Fastly candidate priority: %v", fastlyCands)
	}
	if slices.Contains(fastlyCands, "10.0.0.1") {
		t.Fatalf("private IP leaked into Fastly candidates: %v", fastlyCands)
	}

	wantFirst := map[string]string{
		CDNProviderCloudflare: "104.16.201.10",
		CDNProviderCloudFront: "13.32.121.77",
		CDNProviderAkamai:     "23.32.240.77",
		CDNProviderGcore:      "92.223.64.77",
		CDNProviderBunny:      "185.152.64.77",
	}
	for pid, wantIP := range wantFirst {
		cands := pool.CandidatesForProvider(context.Background(), pid, cfg, false)
		if len(cands) == 0 || cands[0] != wantIP {
			t.Fatalf("CandidatesForProvider(%q) = %v, want %s first", pid, cands, wantIP)
		}
	}

	// Status/ProviderStatuses reflect subscription CDN IPs in SampleIPs without polluting config CustomIPs.
	st := pool.Status(cfg)
	byID := map[string]v1.CDNProviderStatus{}
	for _, ps := range st.Providers {
		byID[ps.ID] = ps
	}
	if !slices.Contains(byID[CDNProviderAkamai].SampleIPs, "23.32.240.77") {
		t.Fatalf("expected Akamai status SampleIPs to include subscription IP, got %v", byID[CDNProviderAkamai].SampleIPs)
	}
	if len(byID[CDNProviderAkamai].CustomIPs) != 0 {
		t.Fatalf("subscription IP must not pollute config CustomIPs: %v", byID[CDNProviderAkamai].CustomIPs)
	}

	// Digests must change on set and return identically to baseline on clear.
	if pool.ContentDigest() == baseCombined {
		t.Fatal("expected ContentDigest to change after SetSubscriptionCDNIPs")
	}
	if pool.ProviderDigest(CDNProviderFastly) == baseFastly {
		t.Fatal("expected Fastly ProviderDigest to change after SetSubscriptionCDNIPs")
	}
	if pool.ProviderDigest(CDNProviderAkamai) == baseAkamai {
		t.Fatal("expected Akamai ProviderDigest to change after SetSubscriptionCDNIPs")
	}

	pool.SetSubscriptionCDNIPs("sub-multi", nil)
	if pool.ContentDigest() != baseCombined || pool.ProviderDigest(CDNProviderFastly) != baseFastly || pool.ProviderDigest(CDNProviderAkamai) != baseAkamai {
		t.Fatal("expected digests to return to baseline after clearing subscription CDN IPs")
	}
	for pid, removedIP := range wantFirst {
		if slices.Contains(pool.CandidatesForProvider(context.Background(), pid, cfg, false), removedIP) {
			t.Fatalf("expected cleared subscription IP %s removed from %s candidates", removedIP, pid)
		}
	}
	if slices.Contains(pool.CandidatesForProvider(context.Background(), CDNProviderFastly, cfg, false), "151.101.1.77") {
		t.Fatal("expected cleared Fastly subscription IP removed")
	}
}
