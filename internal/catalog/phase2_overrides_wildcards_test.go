package catalog

import (
	"context"
	"path/filepath"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestWildcardDomainValidationAndMatching(t *testing.T) {
	valid := []string{
		"example.com",
		"*.githubusercontent.com",
		"*.fastly.steamstatic.com",
		"*.sub.example.org",
		"a.*.example.com",
		"cdn-*.example.com",
		"s*.steamstatic.com",
		"img-*-v2.cdn.example.net",
		`re:^cdn-[0-9]+\.example\.com$`,
	}
	for _, d := range valid {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("ValidateDomain(%q) unexpectedly failed: %v", d, err)
		}
	}

	invalid := []string{
		"*",
		"*.",
		"*.com",
		"cdn-*.com",
		"a.*.com",
		"**.example.com",
		"*.localhost",
		"*.local",
		"*.1.2.3.4",
		"127.0.0.1",
		"re:.*",
		"re:.+",
	}
	for _, d := range invalid {
		if err := ValidateDomain(d); err == nil {
			t.Errorf("ValidateDomain(%q) expected error, got nil", d)
		}
	}

	// ValidateExactDomain must reject wildcards.
	if err := ValidateExactDomain("*.githubusercontent.com"); err == nil {
		t.Fatal("ValidateExactDomain should reject wildcard patterns")
	}

	rule := v1.Rule{
		ID:             "gh-wild",
		Name:           "GitHub Wildcard",
		Group:          "Dev",
		Enabled:        true,
		Domains:        []string{"*.githubusercontent.com", "github.com"},
		ExcludeDomains: []string{"raw.githubusercontent.com", "*.internal.githubusercontent.com"},
	}
	if err := ValidateRule(rule); err != nil {
		t.Fatalf("ValidateRule failed: %v", err)
	}

	cases := []struct {
		host string
		want bool
	}{
		{"github.com", true},
		{"objects.githubusercontent.com", true},
		{"a.b.githubusercontent.com", true},
		{"githubusercontent.com", false},
		{"raw.githubusercontent.com", false},
		{"db.internal.githubusercontent.com", false},
		{"other.example.com", false},
	}
	for _, tc := range cases {
		if got := RuleMatchesDomain(rule, tc.host); got != tc.want {
			t.Errorf("RuleMatchesDomain(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestPerRuleOverridesValidationAndPersistence(t *testing.T) {
	tlsOff := false
	base := v1.Rule{
		ID:             "custom-override",
		Name:           "Override Test",
		Group:          "Custom",
		Enabled:        true,
		Domains:        []string{"*.cdn.example.com"},
		ResolveDomains: []string{"edge.cdn.example.com"},
		SNIMode:        "passthrough",
		Mode:           "combined",
		PreferFamily:   "ipv4",
		TLSCheck:       &tlsOff,
		CDNProvider:    "fastly",
		CustomSNI:      "decoy.example.net",
		ExcludeDomains: []string{"skip.cdn.example.com"},
	}
	if err := ValidateRule(base); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}

	// Reject invalid per-rule override values.
	badCases := []struct {
		name string
		mut  func(*v1.Rule)
	}{
		{"bad sniMode", func(r *v1.Rule) { r.SNIMode = "bogus" }},
		{"bad mode", func(r *v1.Rule) { r.Mode = "disabled" }},
		{"bad preferFamily", func(r *v1.Rule) { r.PreferFamily = "ipv9" }},
		{"bad cdnProvider", func(r *v1.Rule) { r.CDNProvider = "bad_provider!" }},
		{"bad customSNI wildcard", func(r *v1.Rule) { r.CustomSNI = "*.example.net" }},
		{"bad excludeDomain", func(r *v1.Rule) { r.ExcludeDomains = []string{"*.com"} }},
		{"wildcard in resolveDomains", func(r *v1.Rule) { r.ResolveDomains = []string{"*.cdn.example.com"} }},
	}
	for _, tc := range badCases {
		r := cloneRule(base)
		tc.mut(&r)
		if err := ValidateRule(r); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	// Persistence round-trip + sparse Patch test.
	rulesPath := filepath.Join(t.TempDir(), "rules.yaml")
	st, err := OpenStore(rulesPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if _, _, _, err := st.Upsert(context.Background(), base); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	newSNI := "fragment"
	newCDN := "cloudflare"
	tlsOn := true
	if _, _, _, err := st.Patch(context.Background(), base.ID, v1.RulePatch{
		SNIMode:     &newSNI,
		CDNProvider: &newCDN,
		TLSCheck:    &tlsOn,
	}); err != nil {
		t.Fatalf("Patch: %v", err)
	}

	// Reload from disk and assert every override field survived intact.
	st2, err := OpenStore(rulesPath)
	if err != nil {
		t.Fatalf("reopen OpenStore: %v", err)
	}
	rules, _, _ := st2.Snapshot()
	var found *v1.Rule
	for i := range rules {
		if rules[i].ID == base.ID {
			found = &rules[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("rule %s missing after reload", base.ID)
	}
	if found.SNIMode != "fragment" || found.Mode != "combined" || found.PreferFamily != "ipv4" ||
		found.CDNProvider != "cloudflare" || found.CustomSNI != "decoy.example.net" ||
		found.TLSCheck == nil || !*found.TLSCheck || len(found.ExcludeDomains) != 1 || found.ExcludeDomains[0] != "skip.cdn.example.com" {
		t.Fatalf("unexpected reloaded rule overrides: %+v", *found)
	}
}
