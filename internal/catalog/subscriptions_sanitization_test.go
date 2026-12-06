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
