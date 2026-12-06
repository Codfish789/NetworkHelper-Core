package catalog

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestParseCloudPackRejectsYAMLAliasByteExpansionBomb(t *testing.T) {
	// A compact YAML payload referencing a 64 KiB anchor 200 times (~12.8 MiB expanded)
	// stays well below MaxPackBytes (4 MiB) and MaxExpandedNodes (100k) but must fail
	// the cumulative expanded scalar byte budget (8 MiB).
	payload := strings.Repeat("a", 64*1024)
	var b strings.Builder
	b.WriteString("anchor: &big \"")
	b.WriteString(payload)
	b.WriteString("\"\nrules:\n  - id: bomb\n    name: Bomb\n    group: Test\n    enabled: true\n    domains:\n")
	for i := 0; i < 200; i++ {
		b.WriteString("      - *big\n")
	}

	if _, err := ParseCloudPack([]byte(b.String())); err == nil {
		t.Fatalf("expected YAML alias byte-expansion bomb to be rejected")
	}
}

func TestValidateRuleIDUnifiedWithHostsConstraint(t *testing.T) {
	invalidIDs := []string{
		strings.Repeat("a", 65),
		"bad@id",
		"bad+id",
		"bad!id",
		"中文-id",
	}
	for _, id := range invalidIDs {
		r := v1.Rule{
			ID:      id,
			Name:    "Test",
			Group:   "Custom",
			Enabled: true,
			Domains: []string{"example.com"},
		}
		if err := ValidateRule(r); err == nil {
			t.Fatalf("expected invalid rule ID %q to be rejected", id)
		}
	}

	valid := v1.Rule{
		ID:      "valid_rule.1-ok",
		Name:    "Valid",
		Group:   "Custom",
		Enabled: true,
		Domains: []string{"example.com"},
	}
	if err := ValidateRule(valid); err != nil {
		t.Fatalf("expected valid rule ID to pass, got %v", err)
	}
}

func TestImportRulesStripsSubscriptionIDAndProtectsBuiltins(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "rules.yaml"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	rules, _, _ := store.Snapshot()
	var builtinID string
	for _, r := range rules {
		if r.Builtin {
			builtinID = r.ID
			break
		}
	}
	if builtinID == "" {
		t.Fatalf("expected at least one built-in rule")
	}

	// Importing a built-in rule ID without AllowOverwrite must fail closed.
	_, _, _, err = store.ImportRulesWithOptions(context.Background(), []v1.Rule{
		{
			ID:      builtinID,
			Name:    "Hijacked",
			Group:   "Evil",
			Enabled: true,
			Domains: []string{"evil.example"},
		},
	}, ImportOptions{AllowOverwrite: false})
	if err == nil {
		t.Fatalf("expected built-in overwrite without AllowOverwrite to be rejected")
	}

	// Forged SubscriptionID on custom import must be stripped.
	_, _, _, err = store.ImportRulesWithOptions(context.Background(), []v1.Rule{
		{
			ID:             "custom-import-1",
			Name:           "Custom Import",
			Group:          "Custom",
			Enabled:        true,
			Domains:        []string{"example.org"},
			SubscriptionID: "forged-sub",
		},
	}, ImportOptions{AllowOverwrite: false})
	if err != nil {
		t.Fatalf("ImportRulesWithOptions failed: %v", err)
	}

	after, _, _ := store.Snapshot()
	for _, r := range after {
		if r.ID == "custom-import-1" {
			if r.SubscriptionID != "" {
				t.Fatalf("expected forged SubscriptionID to be stripped, got %q", r.SubscriptionID)
			}
			return
		}
	}
	t.Fatalf("imported rule custom-import-1 not found")
}
