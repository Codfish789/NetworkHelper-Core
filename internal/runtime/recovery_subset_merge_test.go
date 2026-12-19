package runtime

import (
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestMergeRecoverySubsetEntriesPreservesRuleWideNoCandidateInMultiRuleBatch(t *testing.T) {
	existing := []v1.HostsEntry{
		{Domain: "bgm.tv", IP: "127.0.0.1", RuleID: "bangumi"},
		{Domain: "www.bgm.tv", IP: "127.0.0.1", RuleID: "bangumi"},
		{Domain: "store.fastly.steamstatic.com", IP: "127.0.0.1", RuleID: "steam-fastly-static"},
		{Domain: "dead.fastly.steamstatic.com", IP: "127.0.0.1", RuleID: "steam-fastly-static"},
		{Domain: "healthy.fastly.steamstatic.com", IP: "127.0.0.1", RuleID: "steam-fastly-static"},
		{Domain: "github.com", IP: "127.0.0.1", RuleID: "github"},
		// Unmapped legacy entry (RuleID == "") belonging to a no_candidate rule.
		{Domain: "bangumi.tv", IP: "127.0.0.1", RuleID: ""},
	}
	selected := []v1.Rule{
		{ID: "bangumi", Domains: []string{"bgm.tv", "www.bgm.tv", "bangumi.tv"}},
		{ID: "steam-fastly-static", Domains: []string{"store.fastly.steamstatic.com", "dead.fastly.steamstatic.com", "healthy.fastly.steamstatic.com"}},
	}
	// Multi-rule recovery outcome: steam-fastly-static recovered store.fastly.steamstatic.com,
	// dead.fastly.steamstatic.com stayed missing, healthy.fastly.steamstatic.com transiently missed fresh,
	// while bangumi suffered rule-wide no_candidate (0 fresh entries).
	fresh := []v1.HostsEntry{
		{Domain: "store.fastly.steamstatic.com", IP: "127.0.0.2", RuleID: "steam-fastly-static"},
	}
	unhealthy := map[string]bool{
		"bgm.tv":                       true,
		"www.bgm.tv":                   true,
		"bangumi.tv":                   true,
		"store.fastly.steamstatic.com": true,
		"dead.fastly.steamstatic.com":  true,
	}

	got := mergeRecoverySubsetEntries(existing, selected, fresh, unhealthy)
	byDomain := make(map[string]v1.HostsEntry, len(got))
	for _, e := range got {
		byDomain[e.Domain] = e
	}

	// 1. All entries of rule-wide no_candidate rule ("bangumi") MUST be preserved (including unmapped bangumi.tv).
	for _, dom := range []string{"bgm.tv", "www.bgm.tv", "bangumi.tv"} {
		if _, ok := byDomain[dom]; !ok {
			t.Fatalf("expected rule-wide no_candidate domain %s to be preserved, got %+v", dom, got)
		}
	}
	// 2. Recovered domain in steam-fastly-static MUST be updated with the fresh entry.
	if e, ok := byDomain["store.fastly.steamstatic.com"]; !ok || e.IP != "127.0.0.2" {
		t.Fatalf("expected store.fastly.steamstatic.com updated to 127.0.0.2, got %+v", byDomain["store.fastly.steamstatic.com"])
	}
	// 3. Explicitly unhealthy dead subdomain of a recovering rule MUST be pruned.
	if _, ok := byDomain["dead.fastly.steamstatic.com"]; ok {
		t.Fatalf("expected dead unhealthy subdomain of recovering rule to be pruned, got %+v", got)
	}
	// 4. Healthy sibling subdomain (not in unhealthyDomains) MUST be preserved even if transiently absent from fresh.
	if _, ok := byDomain["healthy.fastly.steamstatic.com"]; !ok {
		t.Fatalf("expected healthy sibling domain to be preserved, got %+v", got)
	}
	// 5. Unselected rule ("github") MUST remain untouched.
	if _, ok := byDomain["github.com"]; !ok {
		t.Fatalf("expected unselected rule domain github.com to be preserved, got %+v", got)
	}
}
