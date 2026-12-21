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
	if len(st.Providers) != 6 {
		t.Fatalf("expected 6 CDN providers, got %d", len(st.Providers))
	}
	wantOrder := []string{
		CDNProviderCloudflare,
		CDNProviderFastly,
		CDNProviderCloudFront,
		CDNProviderAkamai,
		CDNProviderGcore,
		CDNProviderBunny,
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
