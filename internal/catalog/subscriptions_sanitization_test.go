package catalog

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSubscriptionStoreUpsertStripsForgedMetadataAndSanitizesFeeds(t *testing.T) {
	store, err := OpenSubscriptionStore(filepath.Join(t.TempDir(), "subscriptions.yaml"))
	if err != nil {
		t.Fatalf("OpenSubscriptionStore: %v", err)
	}
	ctx := context.Background()

	// 1. Insert with forged server-managed metadata and SSRF/excess IP feeds -> must all be zeroed!
	forgedTime := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	subs, _, err := store.Upsert(ctx, v1.Subscription{
		ID:                "sub-1",
		Name:              "Sub 1",
		URL:               "https://example.com/pack.yaml",
		Enabled:           true,
		UpdateIntervalSec: 0,
		LastSyncAt:        forgedTime,
		LastSuccessAt:     forgedTime,
		LastAppliedAt:     forgedTime,
		NextSyncAt:        forgedTime,
		LastETag:          `"forged-etag"`,
		LastHash:          "deadbeef",
		RuleCount:         999,
		CachedCustomIPs:   []string{"1.1.1.1", "127.0.0.1"},
		CachedIPFeeds:     []string{"http://127.0.0.1/ssrf", "http://169.254.169.254/latest", "https://example.com/feed.txt"},
		LastError:         "forged-error",
	})
	if err != nil {
		t.Fatalf("Upsert new: %v", err)
	}
	if len(subs) != 1 {
		t.Fatalf("expected 1 subscription, got %d", len(subs))
	}
	got := subs[0]
	if !got.LastSyncAt.IsZero() || !got.LastSuccessAt.IsZero() || !got.LastAppliedAt.IsZero() || !got.NextSyncAt.IsZero() ||
		got.LastETag != "" || got.LastHash != "" || got.RuleCount != 0 ||
		len(got.CachedCustomIPs) != 0 || len(got.CachedIPFeeds) != 0 || got.LastError != "" {
		t.Fatalf("Upsert failed to strip caller-forged metadata: %+v", got)
	}

	// 2. Record server-side sync metadata (including 20 feeds + invalid SSRF URLs -> normalized to <=16 valid HTTPS feeds).
	feeds := make([]string, 0, 22)
	feeds = append(feeds, "http://127.0.0.1/bad", "http://169.254.169.254/meta", "file:///etc/passwd")
	for i := 0; i < 20; i++ {
		feeds = append(feeds, fmt.Sprintf("https://example.com/feed-%d.txt", i))
	}
	synced, _, err := store.RecordSync(ctx, "sub-1", func(s *v1.Subscription) {
		s.LastSyncAt = time.Now().UTC()
		s.LastETag = `"real-etag"`
		s.LastHash = "abcd1234"
		s.RuleCount = 5
		s.CachedCustomIPs = []string{"1.1.1.1", "127.0.0.1", "10.0.0.1"}
		s.CachedIPFeeds = feeds
	})
	if err != nil {
		t.Fatalf("RecordSync: %v", err)
	}
	if len(synced.CachedIPFeeds) != maxSubscriptionIPFeeds {
		t.Fatalf("expected CachedIPFeeds capped at %d valid URLs, got %d: %v", maxSubscriptionIPFeeds, len(synced.CachedIPFeeds), synced.CachedIPFeeds)
	}
	if len(synced.CachedCustomIPs) != 1 || synced.CachedCustomIPs[0] != "1.1.1.1" {
		t.Fatalf("expected CachedCustomIPs sanitized to public IP only, got %v", synced.CachedCustomIPs)
	}

	// 3. Updating with identical URL/pins/prefix preserves server metadata (ignoring caller-forged values)
	// AND returned slices must be deep-cloned from store internals.
	subs2, _, err := store.Upsert(ctx, v1.Subscription{
		ID:            "sub-1",
		Name:          "Sub 1 Renamed",
		URL:           "https://example.com/pack.yaml",
		Enabled:       true,
		LastETag:      `"attacker-etag"`,
		CachedIPFeeds: []string{"https://evil.example/injected.txt"},
	})
	if err != nil {
		t.Fatalf("Upsert same URL: %v", err)
	}
	if subs2[0].LastETag != `"real-etag"` || len(subs2[0].CachedIPFeeds) != maxSubscriptionIPFeeds {
		t.Fatalf("expected preserved server metadata on unchanged URL, got %+v", subs2[0])
	}
	// Mutate returned slice and verify store state is unaffected (transact deep-clone).
	subs2[0].CachedCustomIPs[0] = "9.9.9.9"
	subs2[0].CachedIPFeeds[0] = "https://mutated.example/x"
	fromStore, _ := store.Get("sub-1")
	if fromStore.CachedCustomIPs[0] != "1.1.1.1" || fromStore.CachedIPFeeds[0] != "https://example.com/feed-0.txt" {
		t.Fatalf("SubscriptionStore.transact returned shallow slice aliases: %+v", fromStore)
	}

	// 4. Updating with changed URL must zero all server metadata & caches (ignoring caller-supplied values).
	subs3, _, err := store.Upsert(ctx, v1.Subscription{
		ID:            "sub-1",
		Name:          "Sub 1 New URL",
		URL:           "https://example.com/pack-v2.yaml",
		Enabled:       true,
		LastETag:      `"forged-v2"`,
		CachedIPFeeds: []string{"https://evil.example/v2.txt"},
	})
	if err != nil {
		t.Fatalf("Upsert changed URL: %v", err)
	}
	if subs3[0].LastETag != "" || subs3[0].LastHash != "" || subs3[0].RuleCount != 0 ||
		len(subs3[0].CachedIPFeeds) != 0 || len(subs3[0].CachedCustomIPs) != 0 {
		t.Fatalf("expected metadata cleared on URL change, got %+v", subs3[0])
	}
}

func TestSubscriptionStoreCachedCDNCustomIPsSanitizationCloneAndClear(t *testing.T) {
	store, err := OpenSubscriptionStore(filepath.Join(t.TempDir(), "subscriptions.yaml"))
	if err != nil {
		t.Fatalf("OpenSubscriptionStore: %v", err)
	}
	ctx := context.Background()

	// 1. Upsert must strip forged CachedCDNCustomIPs.
	subs, _, err := store.Upsert(ctx, v1.Subscription{
		ID:      "sub-cdn",
		Name:    "CDN Sub",
		URL:     "https://example.com/cdn-pack.yaml",
		Enabled: true,
		CachedCDNCustomIPs: map[string][]string{
			"fastly": {"151.101.1.77"},
			"evil":   {"127.0.0.1"},
		},
	})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if len(subs[0].CachedCDNCustomIPs) != 0 {
		t.Fatalf("expected forged CachedCDNCustomIPs stripped on Upsert, got %+v", subs[0].CachedCDNCustomIPs)
	}

	// 2. RecordSync validates all 6 supported providers and discards unsupported providers & non-public IPs.
	synced, _, err := store.RecordSync(ctx, "sub-cdn", func(s *v1.Subscription) {
		s.LastETag = `"cdn-v1"`
		s.CachedCDNCustomIPs = map[string][]string{
			"Cloudflare": {"104.16.201.1", "127.0.0.1"},
			"FASTLY":     {"151.101.1.77", "10.0.0.1"},
			"cloudfront": {"13.32.121.77"},
			"akamai":     {"23.32.240.77"},
			"gcore":      {"92.223.64.77"},
			"bunny":      {"185.152.64.77"},
			"unknowncdn": {"1.1.1.1"},
		}
	})
	if err != nil {
		t.Fatalf("RecordSync: %v", err)
	}
	wantProviders := map[string]string{
		"cloudflare": "104.16.201.1",
		"fastly":     "151.101.1.77",
		"cloudfront": "13.32.121.77",
		"akamai":     "23.32.240.77",
		"gcore":      "92.223.64.77",
		"bunny":      "185.152.64.77",
	}
	if len(synced.CachedCDNCustomIPs) != len(wantProviders) {
		t.Fatalf("expected %d supported providers, got %+v", len(wantProviders), synced.CachedCDNCustomIPs)
	}
	for pid, wantIP := range wantProviders {
		got := synced.CachedCDNCustomIPs[pid]
		if len(got) != 1 || got[0] != wantIP {
			t.Fatalf("CachedCDNCustomIPs[%q] = %v, want [%s]", pid, got, wantIP)
		}
	}

	// 3. Preserved on unchanged URL and deep-cloned (caller mutations cannot leak into store).
	subs2, _, err := store.Upsert(ctx, v1.Subscription{
		ID:      "sub-cdn",
		Name:    "CDN Sub Renamed",
		URL:     "https://example.com/cdn-pack.yaml",
		Enabled: true,
		CachedCDNCustomIPs: map[string][]string{
			"fastly": {"8.8.8.8"},
		},
	})
	if err != nil {
		t.Fatalf("Upsert same URL: %v", err)
	}
	if len(subs2[0].CachedCDNCustomIPs) != 6 || subs2[0].CachedCDNCustomIPs["fastly"][0] != "151.101.1.77" {
		t.Fatalf("expected CachedCDNCustomIPs preserved on unchanged URL, got %+v", subs2[0].CachedCDNCustomIPs)
	}
	subs2[0].CachedCDNCustomIPs["fastly"][0] = "9.9.9.9"
	subs2[0].CachedCDNCustomIPs["akamai"] = []string{"8.8.4.4"}
	fromStore, _ := store.Get("sub-cdn")
	if fromStore.CachedCDNCustomIPs["fastly"][0] != "151.101.1.77" || fromStore.CachedCDNCustomIPs["akamai"][0] != "23.32.240.77" {
		t.Fatalf("CachedCDNCustomIPs shallow alias mutation leaked into store: %+v", fromStore.CachedCDNCustomIPs)
	}

	// 4. Patch with changed URL must clear CachedCDNCustomIPs.
	newURL := "https://example.com/cdn-pack-v2.yaml"
	patched, _, err := store.Patch(ctx, "sub-cdn", v1.SubscriptionPatch{URL: &newURL})
	if err != nil {
		t.Fatalf("Patch changed URL: %v", err)
	}
	if len(patched[0].CachedCDNCustomIPs) != 0 {
		t.Fatalf("expected CachedCDNCustomIPs cleared on URL patch, got %+v", patched[0].CachedCDNCustomIPs)
	}
}
