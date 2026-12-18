package catalog

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestBuiltinCatalogIntegrity(t *testing.T) {
	rules := Builtins()
	if len(rules) < 30 {
		t.Fatalf("expected comprehensive built-in catalog, got %d rules", len(rules))
	}
	seenID := map[string]bool{}
	seenEnabledDomains := map[string]string{}
	for _, r := range rules {
		if seenID[r.ID] {
			t.Fatalf("duplicate built-in rule ID: %s", r.ID)
		}
		seenID[r.ID] = true
		if err := ValidateRule(r); err != nil {
			t.Fatalf("invalid built-in rule %s: %v", r.ID, err)
		}
		if r.Enabled {
			for _, d := range r.Domains {
				if prev, dup := seenEnabledDomains[d]; dup {
					t.Fatalf("duplicate enabled domain %q across %s and %s", d, prev, r.ID)
				}
				seenEnabledDomains[d] = r.ID
			}
		}
	}
	if !seenID["bangumi"] {
		t.Fatal("expected built-in catalog to include bangumi rule")
	}
	forbidden := map[string]bool{
		"appcenter.ms":                 true,
		"in.appcenter.ms":              true,
		"maxcdn.bootstrapcdn.com":      true,
		"pubsub-edge.twitch.tv":        true,
		"translate.google.cn":          true,
		"themes.googleusercontent.com": true,
		"origin.com":                   true,
		"www.origin.com":               true,
		"launcher.dm.origin.com":       true,
		"sleazyfork.org":               true,
	}
	seenAllDomains := map[string]string{}
	enabledCount := 0
	for _, r := range rules {
		if r.Enabled {
			enabledCount++
		}
		for _, d := range r.Domains {
			if forbidden[d] {
				t.Fatalf("retired or disallowed domain %q found in rule %s", d, r.ID)
			}
			if prev, dup := seenAllDomains[d]; dup {
				t.Fatalf("duplicate domain %q across built-in rules %s and %s", d, prev, r.ID)
			}
			seenAllDomains[d] = r.ID
		}
	}
	if enabledCount == 0 || enabledCount > 15 {
		t.Fatalf("expected trimmed core default-enabled built-in set (1..15), got %d", enabledCount)
	}
}

func TestStorePatchDeleteGroupToggle(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "rules.yaml"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	ctx := context.Background()

	// Upsert custom rule
	_, _, v2, err := store.Upsert(ctx, v1.Rule{
		ID:        "custom-site",
		Name:      "Custom Site",
		Group:     "Custom",
		Enabled:   true,
		Domains:   []string{"Example.COM."},
		StaticIPs: []string{"1.2.3.4"},
		Port:      8443,
	})
	if err != nil || v2 != 2 {
		t.Fatalf("upsert failed: v=%d err=%v", v2, err)
	}

	// Patch clearing staticIPs and port=0
	emptyIPs := []string{}
	zeroPort := 0
	rules, _, _, err := store.Patch(ctx, "custom-site", v1.RulePatch{
		StaticIPs: &emptyIPs,
		Port:      &zeroPort,
	})
	if err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	var found *v1.Rule
	for i := range rules {
		if rules[i].ID == "custom-site" {
			found = &rules[i]
		}
	}
	if found == nil || len(found.StaticIPs) != 0 || found.Port != 0 || found.Domains[0] != "example.com" {
		t.Fatalf("unexpected patched rule: %+v", found)
	}

	// Tombstone built-in rule
	rules, _, _, err = store.Delete(ctx, "steam-store")
	if err != nil {
		t.Fatalf("delete builtin failed: %v", err)
	}
	for _, r := range rules {
		if r.ID == "steam-store" {
			t.Fatalf("expected tombstoned built-in rule to be hidden")
		}
	}

	// Group toggle
	changed, total, _, err := store.ToggleGroup(ctx, "Steam", false)
	if err != nil || total == 0 || changed == 0 {
		t.Fatalf("group toggle failed: changed=%d total=%d err=%v", changed, total, err)
	}
}

func TestParsePackLimits(t *testing.T) {
	// Reject YAML alias bomb
	bomb := "a: &a [1,1,1,1,1]\nb: &b [*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f]\nh: &h [*g,*g,*g,*g,*g]\n"
	if _, err := ParsePack([]byte(bomb)); err == nil {
		t.Fatalf("expected alias bomb to be rejected")
	}

	// Reject multi-doc YAML
	multi := "- id: r1\n  domains: [a.example.com]\n---\n- id: r2\n  domains: [b.example.com]\n"
	if _, err := ParsePack([]byte(multi)); err == nil {
		t.Fatalf("expected multi-document YAML to be rejected")
	}

	// Valid wrapped pack
	valid := `rules:
  - id: my-app
    name: My App
    domains: [app.example.com]
    enabled: true
`
	rs, err := ParsePack([]byte(valid))
	if err != nil || len(rs) != 1 || rs[0].ID != "my-app" {
		t.Fatalf("valid pack failed: rs=%+v err=%v", rs, err)
	}
	if !strings.HasPrefix(Signature(rs[0]), Signature(rs[0])) {
		t.Fatalf("signature non-deterministic")
	}
}

func TestSubscriptionRuleHijackProtectionAndETagInvalidation(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(dir, "rules.yaml"))
	if err != nil {
		t.Fatalf("open rule store: %v", err)
	}

	// Attempting to overwrite built-in rule ID via a subscription must fail.
	if _, _, _, err := store.ReplaceSubscriptionRules(ctx, "sub-evil", []v1.Rule{
		{ID: "steam-store", Name: "Hijack", Group: "Sub", Enabled: true, Domains: []string{"hijack.example.com"}},
	}); err == nil {
		t.Fatal("expected subscription colliding with built-in rule ID to fail")
	}

	// Custom user rule must not be hijacked by a subscription either.
	if _, _, _, err := store.Upsert(ctx, v1.Rule{
		ID: "user-owned", Name: "User Rule", Group: "Custom", Enabled: true, Domains: []string{"user.example.com"},
	}); err != nil {
		t.Fatalf("upsert user rule: %v", err)
	}
	if _, _, _, err := store.ReplaceSubscriptionRules(ctx, "sub-evil", []v1.Rule{
		{ID: "user-owned", Name: "Hijack", Group: "Sub", Enabled: true, Domains: []string{"hijack.example.com"}},
	}); err == nil {
		t.Fatal("expected subscription colliding with user rule ID to fail")
	}

	// Patching ExpectedSHA256 must invalidate cached LastETag and LastHash.
	subStore, err := OpenSubscriptionStore(filepath.Join(dir, "subscriptions.yaml"))
	if err != nil {
		t.Fatalf("open sub store: %v", err)
	}
	if _, _, err := subStore.Upsert(ctx, v1.Subscription{
		ID: "s1", Name: "Feed", URL: "https://example.com/feed.yaml", Enabled: true, UpdateIntervalSec: 3600,
	}); err != nil {
		t.Fatalf("upsert sub: %v", err)
	}
	if _, _, err := subStore.RecordSync(ctx, "s1", func(s *v1.Subscription) {
		s.LastETag = `"v1"`
		s.LastHash = strings.Repeat("a", 64)
	}); err != nil {
		t.Fatalf("record sync: %v", err)
	}
	newPin := strings.Repeat("b", 64)
	if _, _, err := subStore.Patch(ctx, "s1", v1.SubscriptionPatch{ExpectedSHA256: &newPin}); err != nil {
		t.Fatalf("patch sub: %v", err)
	}
	sub, ok := subStore.Get("s1")
	if !ok || sub.LastETag != "" || sub.LastHash != "" {
		t.Fatalf("expected LastETag/LastHash cleared after SHA256 pin change, got %+v", sub)
	}
}

func TestToggleAllRulesAtomic(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(dir, "rules.yaml"))
	if err != nil {
		t.Fatalf("open rule store: %v", err)
	}

	// Enable all rules across every group in one atomic transaction.
	changedOn, totalOn, _, err := store.ToggleGroup(ctx, "*", true)
	if err != nil {
		t.Fatalf("ToggleGroup(*, true) failed: %v", err)
	}
	rules, _, _ := store.Snapshot()
	if totalOn != len(rules) || changedOn == 0 {
		t.Fatalf("expected all %d rules toggled on, got changed=%d total=%d", len(rules), changedOn, totalOn)
	}
	for _, r := range rules {
		if !r.Enabled {
			t.Fatalf("rule %s still disabled after ToggleGroup(*, true)", r.ID)
		}
	}

	// Disable all rules in one atomic transaction.
	changedOff, totalOff, _, err := store.ToggleGroup(ctx, "*", false)
	if err != nil {
		t.Fatalf("ToggleGroup(*, false) failed: %v", err)
	}
	rules, _, _ = store.Snapshot()
	if totalOff != len(rules) || changedOff != len(rules) {
		t.Fatalf("expected all %d rules disabled, got changed=%d total=%d", len(rules), changedOff, totalOff)
	}
	for _, r := range rules {
		if r.Enabled {
			t.Fatalf("rule %s still enabled after ToggleGroup(*, false)", r.ID)
		}
	}
}
