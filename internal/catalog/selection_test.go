package catalog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSelectionIsAtomicAndVersioned(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []v1.Rule{
		{ID: "case-1", Name: "one", Enabled: true, Group: "Review", Domains: []string{"one.audit.test"}},
		{ID: "case-2", Name: "two", Enabled: true, Group: "review", Domains: []string{"two.audit.test"}},
	} {
		if _, _, _, err = s.Upsert(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err = s.Upsert(ctx, v1.Rule{ID: "bad-star", Group: " * ", Domains: []string{"star.audit.test"}}); err == nil {
		t.Fatal("reserved group accepted")
	}
	changed, total, version, err := s.ToggleGroup(ctx, "Review", false)
	if err != nil || changed != 1 || total != 1 {
		t.Fatalf("changed=%d total=%d err=%v", changed, total, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]string{nil, {"case-1", "missing"}, {"case-2", "case-2"}} {
		if _, _, _, err = s.ApplySelection(ctx, v1.RuleSelectionRequest{ExpectedVersion: version, EnabledRuleIDs: ids}); err == nil {
			t.Fatalf("invalid selection accepted %v", ids)
		}
		if now, err := os.ReadFile(path); err != nil || string(now) != string(before) || s.Version() != version {
			t.Fatal("invalid preset wrote data")
		}
	}
	sel := v1.RuleSelectionRequest{ExpectedVersion: version, EnabledRuleIDs: []string{"case-1"}}
	rules, _, next, err := s.ApplySelection(ctx, sel)
	if err != nil || next != version+1 {
		t.Fatalf("v=%d err=%v", next, err)
	}
	for _, rule := range rules {
		if rule.Enabled != (rule.ID == "case-1") {
			t.Fatalf("unexpected rule %s enabled=%v", rule.ID, rule.Enabled)
		}
	}
	if _, _, _, err = s.ApplySelection(ctx, sel); !errors.Is(err, ErrRulesVersionConflict) {
		t.Fatalf("stale selection: %v", err)
	}
	sel.ExpectedVersion = next
	if _, _, v, err := s.ApplySelection(ctx, sel); err != nil || v != next {
		t.Fatalf("no-op version=%d err=%v", v, err)
	}
	other, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	name := "other-client"
	if _, _, _, err = other.Patch(ctx, "case-1", v1.RulePatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	off := false
	if _, _, _, err = s.Patch(ctx, "case-1", v1.RulePatch{Enabled: &off, ExpectedVersion: &next}); !errors.Is(err, ErrRulesVersionConflict) {
		t.Fatalf("external edit not detected: %v", err)
	}
	refreshed, _, _ := s.Snapshot()
	for _, r := range refreshed {
		if r.ID == "case-1" && (!r.Enabled || r.Name != name) {
			t.Fatal("concurrent edit was overwritten")
		}
	}
}

func TestLegacyStarGroupMigrationDoesNotBroadenToggle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	raw := "- id: old-star\n  group: '*'\n  enabled: true\n  domains: [old.audit.test]\n- id: already-named\n  group: 'Legacy (*)'\n  enabled: true\n  domains: [existing.audit.test]\n"
	if err := atomic.WritePrivateFile(path, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	list, _, _ := s.Snapshot()
	name := ""
	for _, r := range list {
		if r.ID == "old-star" {
			name = r.Group
		}
	}
	if name == "" || name == "*" || name == "Legacy (*)" {
		t.Fatalf("ambiguous migrated name %q", name)
	}
	if b, _ := os.ReadFile(path); string(b) != raw {
		t.Fatal("reading a legacy overlay wrote data")
	}
	if n, total, _, err := s.ToggleGroup(context.Background(), name, false); err != nil || n != 1 || total != 1 {
		t.Fatalf("migrated group changed %d/%d: %v", n, total, err)
	}
}

func TestImportPreservesPatternAndSignatureTracksTargetOrder(t *testing.T) {
	for _, pattern := range []string{`re:^cdn-\D+\.audit\.test$`, `re:^(?i:cdn)-[a-z]{1,3}\.audit\.test$`, `re:^cdn-[^#]+\.audit\.test$`} {
		p, _, err := ParseRuleImport([]byte(pattern + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Rules[0].Domains[0]; got != pattern || !netguard.MatchRuleDomain(got, "cdn-abc.audit.test") {
			t.Fatalf("pattern %q imported as %q", pattern, got)
		}
	}
	a := v1.Rule{Domains: []string{"cdn-*.audit.test", "x.audit.test"}, ResolveDomains: []string{"cdn-a.audit.test", "cdn-b.audit.test"}}
	b := a
	b.ResolveDomains = []string{a.ResolveDomains[1], a.ResolveDomains[0]}
	if Signature(a) == Signature(b) {
		t.Fatal("resolution order missing in signature")
	}
	b = a
	b.Domains = []string{a.Domains[1], a.Domains[0]}
	if Signature(a) == Signature(b) {
		t.Fatal("domain order missing in signature")
	}
}
