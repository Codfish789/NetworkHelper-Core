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
