package runtime

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestOptimizedUpstreamsRetainsUpToFourVerifiedCandidates(t *testing.T) {
	results := []v1.RuleProbeResult{
		{
			RuleID: "steam-store",
			Status: "ok",
			Selections: []v1.DomainSelection{
				{
					Domain: "checkout.steampowered.com",
					IPv4:   "23.1.1.1",
				},
			},
			Candidates: []v1.CandidateMetric{
				{IP: "23.1.1.1", TCPReachable: true, TCPLatencyMs: 20, TLSChecked: true, TLSValid: true, Score: 20, DomainTLSValid: map[string]bool{"checkout.steampowered.com": true}},
				{IP: "23.1.1.2", TCPReachable: true, TCPLatencyMs: 45, TLSChecked: true, TLSValid: true, Score: 45, DomainTLSValid: map[string]bool{"checkout.steampowered.com": true}},
				{IP: "23.1.1.3", TCPReachable: true, TCPLatencyMs: 25, TLSChecked: true, TLSValid: true, Score: 25, DomainTLSValid: map[string]bool{"checkout.steampowered.com": true}},
				{IP: "23.1.1.4", TCPReachable: true, TCPLatencyMs: 35, TLSChecked: true, TLSValid: true, Score: 35, DomainTLSValid: map[string]bool{"checkout.steampowered.com": true}},
				{IP: "23.1.1.5", TCPReachable: true, TCPLatencyMs: 55, TLSChecked: true, TLSValid: true, Score: 55, DomainTLSValid: map[string]bool{"checkout.steampowered.com": true}},
				// Invalid for this domain or unreachable must be excluded.
				{IP: "23.1.1.6", TCPReachable: true, TCPLatencyMs: 10, TLSChecked: true, TLSValid: true, Score: 10, DomainTLSValid: map[string]bool{"checkout.steampowered.com": false, "store.steampowered.com": true}},
				{IP: "23.1.1.7", TCPReachable: false, TCPLatencyMs: 5, TLSChecked: false, TLSValid: false, Score: 5},
			},
		},
	}

	got := optimizedUpstreamsFromResults(results, true, nil)["checkout.steampowered.com"]
	want := []string{"23.1.1.1", "23.1.1.3", "23.1.1.4", "23.1.1.2"}
	if !slices.Equal(got, want) {
		t.Fatalf("optimizedUpstreamsFromResults = %v, want %v", got, want)
	}
}

func TestSelectTLSProbeIndicesAndPartitionReserveSecondaryDomains(t *testing.T) {
	domains := []string{"store.steampowered.com", "checkout.steampowered.com", "help.steampowered.com"}

	// 1. partitionSeedsByDomainCoverage keeps 2 DNS seeds per secondary domain even when seeds > maxCands.
	var seeds []candSeed
	for i := 0; i < 6; i++ {
		seeds = append(seeds, candSeed{ip: "104.16.1." + string(rune('1'+i)), source: "dns", domains: []string{"store.steampowered.com"}})
	}
	seeds = append(seeds,
		candSeed{ip: "23.20.1.1", source: "dns", domains: []string{"checkout.steampowered.com"}},
		candSeed{ip: "23.20.1.2", source: "dns", domains: []string{"checkout.steampowered.com"}},
		candSeed{ip: "23.20.1.3", source: "dns", domains: []string{"checkout.steampowered.com"}},
		candSeed{ip: "23.30.1.1", source: "dns", domains: []string{"help.steampowered.com"}},
		candSeed{ip: "23.30.1.2", source: "dns", domains: []string{"help.steampowered.com"}},
	)
	initial, reserve := partitionSeedsByDomainCoverage(seeds, domains, 4)
	if len(reserve) == 0 {
		t.Fatal("expected surplus seeds moved to reserve")
	}
	hasCheckout, hasHelp := 0, 0
	for _, s := range initial {
		if slices.Contains(s.domains, "checkout.steampowered.com") {
			hasCheckout++
		}
		if slices.Contains(s.domains, "help.steampowered.com") {
			hasHelp++
		}
	}
	if hasCheckout < 2 || hasHelp < 2 {
		t.Fatalf("expected >=2 reserved initial seeds per secondary domain, got checkout=%d help=%d", hasCheckout, hasHelp)
	}

	// 2. selectTLSProbeIndices reserves 2 TCP-reachable candidates for secondary domains past maxProbes.
	ipDomains := map[string][]string{
		"104.16.1.1": {"store.steampowered.com"},
		"104.16.1.2": {"store.steampowered.com"},
		"104.16.1.3": {"store.steampowered.com"},
		"104.16.1.4": {"store.steampowered.com"},
		"23.20.1.1":  {"checkout.steampowered.com"},
		"23.20.1.2":  {"checkout.steampowered.com"},
		"23.30.1.1":  {"help.steampowered.com"},
		"23.30.1.2":  {"help.steampowered.com"},
	}
	metrics := []v1.CandidateMetric{
		{IP: "104.16.1.1", Source: "dns", TCPReachable: true, TCPLatencyMs: 10},
		{IP: "104.16.1.2", Source: "dns", TCPReachable: true, TCPLatencyMs: 11},
		{IP: "104.16.1.3", Source: "dns", TCPReachable: true, TCPLatencyMs: 12},
		{IP: "104.16.1.4", Source: "dns", TCPReachable: true, TCPLatencyMs: 13},
		{IP: "23.20.1.1", Source: "dns", TCPReachable: true, TCPLatencyMs: 80},
		{IP: "23.20.1.2", Source: "dns", TCPReachable: true, TCPLatencyMs: 85},
		{IP: "23.30.1.1", Source: "dns", TCPReachable: true, TCPLatencyMs: 90},
		{IP: "23.30.1.2", Source: "dns", TCPReachable: true, TCPLatencyMs: 95},
	}
	idxs := selectTLSProbeIndices(metrics, domains, ipDomains, 4)
	for _, wantIdx := range []int{4, 5, 6, 7} {
		if !slices.Contains(idxs, wantIdx) {
			t.Fatalf("expected secondary-domain candidate index %d reserved in %v", wantIdx, idxs)
		}
	}
}

func TestUpdateConfigSelectiveRebuildPreservesDNSAndLimiter(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	})

	origDNS := d.currentResolver()
	origDirect := d.currentDirectIPResolver()
	origLim := d.currentLimiter()

	// Patching an unrelated field (Language) MUST NOT rebuild DNS cascades or probe limiter.
	lang := "en-US"
	if _, err := d.UpdateConfig(context.Background(), v1.ConfigPatchRequest{Language: &lang}); err != nil {
		t.Fatalf("UpdateConfig language: %v", err)
	}
	if d.currentResolver() != origDNS || d.currentDirectIPResolver() != origDirect || d.currentLimiter() != origLim {
		t.Fatal("unrelated UpdateConfig must not tear down or rebuild DNS cascades or limiter")
	}

	// Reconciling a probe concurrency change rebuilds only limiter while keeping DNS intact.
	before, _ := d.cfgStore.Snapshot()
	after := before
	after.Probe.Concurrency = before.Probe.Concurrency - 1
	d.reconcileRuntimeSnapshot(before, after)
	if d.currentResolver() != origDNS || d.currentDirectIPResolver() != origDirect {
		t.Fatal("concurrency-only change must preserve DNS cascades")
	}
	if d.currentLimiter() == origLim {
		t.Fatal("expected concurrency change to rebuild probe limiter")
	}

	// Reconciling a resolver config change rebuilds DNS cascades without aborting callers.
	afterDNS := after
	afterDNS.FallbackToSystem = !after.FallbackToSystem
	d.reconcileRuntimeSnapshot(after, afterDNS)
	if d.currentResolver() == origDNS {
		t.Fatal("expected DNS config change to rebuild DNS cascade")
	}
}

func TestMergeLastResultsBackgroundOutageProtectionSpeedAndPruning(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	})

	rules, _, _ := d.RuleStore().Snapshot()
	if len(rules) == 0 {
		t.Fatal("expected built-in rules")
	}
	ruleID := rules[0].ID
	dom := rules[0].Domains[0]

	// Seed a healthy speed-tested result plus a stale deleted rule ID.
	d.snapMu.Lock()
	d.lastResults = []v1.RuleProbeResult{
		{
			RuleID:     ruleID,
			Status:     "ok",
			SelectedIP: "104.16.10.10",
			SpeedKBps:  5432.1,
			Selections: []v1.DomainSelection{{Domain: dom, IPv4: "104.16.10.10", SpeedKBps: 5432.1}},
		},
		{
			RuleID:     "deleted-stale-rule",
			Status:     "ok",
			SelectedIP: "104.16.10.99",
		},
	}
	d.snapMu.Unlock()

	// 1. Background failure (IPUpdater outage) must preserve previous healthy result AND prune deleted rule.
	d.mergeLastResults([]v1.RuleProbeResult{
		{RuleID: ruleID, Status: "no_candidate", Reason: "offline"},
	}, false, true)
	byID := d.cachedResultsByRuleID()
	if _, hasDeleted := byID["deleted-stale-rule"]; hasDeleted {
		t.Fatal("expected deleted rule ID to be pruned from lastResults")
	}
	if byID[ruleID].Status != "ok" || byID[ruleID].SelectedIP != "104.16.10.10" || byID[ruleID].SpeedKBps != 5432.1 {
		t.Fatalf("expected background failure to preserve healthy cached result, got %+v", byID[ruleID])
	}

	// 2. Non-speed probe returning "ok" with the SAME IP must preserve previous SpeedKBps.
	d.mergeLastResults([]v1.RuleProbeResult{
		{
			RuleID:     ruleID,
			Status:     "ok",
			SelectedIP: "104.16.10.10",
			SpeedKBps:  0,
			Selections: []v1.DomainSelection{{Domain: dom, IPv4: "104.16.10.10", SpeedKBps: 0}},
		},
	}, false, true)
	byID = d.cachedResultsByRuleID()
	if byID[ruleID].SpeedKBps != 5432.1 || byID[ruleID].Selections[0].SpeedKBps != 5432.1 {
		t.Fatalf("expected non-speed probe with same IP to preserve SpeedKBps, got %+v", byID[ruleID])
	}

	// 3. Non-speed probe returning "ok" with a DIFFERENT IP resets SpeedKBps to 0.
	d.mergeLastResults([]v1.RuleProbeResult{
		{
			RuleID:     ruleID,
			Status:     "ok",
			SelectedIP: "104.16.20.20",
			SpeedKBps:  0,
		},
	}, false, false)
	byID = d.cachedResultsByRuleID()
	if byID[ruleID].SelectedIP != "104.16.20.20" || byID[ruleID].SpeedKBps != 0 {
		t.Fatalf("expected changed IP to clear previous SpeedKBps, got %+v", byID[ruleID])
	}

	// 4. Foreground (non-background) failure updates state honestly.
	d.mergeLastResults([]v1.RuleProbeResult{
		{RuleID: ruleID, Status: "no_candidate", Reason: "manual check failed"},
	}, false, false)
	byID = d.cachedResultsByRuleID()
	if byID[ruleID].Status != "no_candidate" {
		t.Fatalf("expected foreground failure to update status to no_candidate, got %+v", byID[ruleID])
	}
}

func TestDomainAffinityBlocksCrossDomainWildcardVIPHijacking(t *testing.T) {
	affinity := &domainAffinity{
		restrictByDomain: true,
		ipDomains: map[string][]string{
			"20.205.243.166":  {"github.com", "www.github.com"},
			"57.155.223.241":  {"api.github.com"},
			"185.199.108.133": {"raw.githubusercontent.com"},
		},
		domainHasOwnDNS: map[string]bool{
			"github.com":                true,
			"www.github.com":            true,
			"api.github.com":            true,
			"raw.githubusercontent.com": true,
			"poisoned.github.com":       false,
		},
		domainCDNs: map[string]map[string]bool{
			"raw.githubusercontent.com": {"fastly": true},
		},
	}

	metrics := []v1.CandidateMetric{
		{IP: "57.155.223.241", Source: "dns", TCPReachable: true, TCPLatencyMs: 10, TLSChecked: true, TLSValid: true, Score: 10},
		{IP: "20.205.243.166", Source: "dns", TCPReachable: true, TCPLatencyMs: 25, TLSChecked: true, TLSValid: true, Score: 25},
		{IP: "151.101.1.133", Source: "fastly", TCPReachable: true, TCPLatencyMs: 8, TLSChecked: true, TLSValid: true, Score: 8},
		{IP: "1.2.3.4", Source: "static", TCPReachable: true, TCPLatencyMs: 40, TLSChecked: true, TLSValid: true, Score: 40},
	}

	// github.com MUST NOT accept api.github.com's faster DNS VIP or raw.githubusercontent.com's Fastly pool IP.
	ghCands := filterMetricsForDomain(metrics, "github.com", affinity)
	var ghIPs []string
	for _, c := range ghCands {
		ghIPs = append(ghIPs, c.IP)
	}
	if slices.Contains(ghIPs, "57.155.223.241") {
		t.Fatalf("github.com must not inherit sibling api.github.com DNS IP: %v", ghIPs)
	}
	if slices.Contains(ghIPs, "151.101.1.133") {
		t.Fatalf("github.com must not inherit unrelated Fastly CDN pool IP: %v", ghIPs)
	}
	if !slices.Contains(ghIPs, "20.205.243.166") || !slices.Contains(ghIPs, "1.2.3.4") {
		t.Fatalf("github.com must keep its own DNS IP and rule static IP: %v", ghIPs)
	}

	// raw.githubusercontent.com (detected as Fastly) DOES accept Fastly pool candidates.
	rawCands := filterMetricsForDomain(metrics, "raw.githubusercontent.com", affinity)
	var rawIPs []string
	for _, c := range rawCands {
		rawIPs = append(rawIPs, c.IP)
	}
	if !slices.Contains(rawIPs, "151.101.1.133") {
		t.Fatalf("raw.githubusercontent.com should keep Fastly pool IP: %v", rawIPs)
	}

	// A domain with zero own DNS results MUST NOT borrow sibling DNS VIPs (which can
	// share a wildcard cert yet return HTTP 400 for a different Host), while still
	// remaining eligible for non-DNS CDN/static pool fallback candidates.
	poisonedCands := filterMetricsForDomain(metrics, "poisoned.github.com", affinity)
	var poisonedIPs []string
	for _, c := range poisonedCands {
		poisonedIPs = append(poisonedIPs, c.IP)
	}
	if slices.Contains(poisonedIPs, "20.205.243.166") || slices.Contains(poisonedIPs, "57.155.223.241") {
		t.Fatalf("poisoned.github.com must not borrow sibling DNS VIPs: %v", poisonedIPs)
	}
	if !slices.Contains(poisonedIPs, "151.101.1.133") {
		t.Fatalf("expected non-DNS CDN pool fallback when domain has no own DNS IPs, got %v", poisonedIPs)
	}

	// When explicit resolveDomains are configured (restrictByDomain=false), all seeds stay shared.
	shared := &domainAffinity{restrictByDomain: false}
	if len(filterMetricsForDomain(metrics, "steamcommunity.com", shared)) != len(metrics) {
		t.Fatal("explicit resolveDomains rules must retain cross-domain seed sharing")
	}
}
