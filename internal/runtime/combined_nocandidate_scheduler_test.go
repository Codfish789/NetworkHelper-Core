package runtime

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestCombinedLoopbackEntriesFromResultsSkipsNoCandidateAndUnselectedDomains(t *testing.T) {
	results := []v1.RuleProbeResult{
		{
			RuleID: "ok-rule",
			Status: "ok",
			Selections: []v1.DomainSelection{
				{Domain: "a.example.test", IPv4: "104.16.1.1"},
				{Domain: "b.example.test"}, // neither IPv4 nor IPv6
				{Domain: "c.example.test", IPv6: "2606:4700::1"},
				{Domain: "A.EXAMPLE.TEST", IPv4: "104.16.1.2"}, // case-insensitive duplicate
			},
		},
		{
			RuleID: "dead-rule",
			Status: "no_candidate",
			Reason: "no candidate passed reachability and TLS certificate verification",
		},
		{
			RuleID:     "blocked-rule",
			Status:     "sni_blocked",
			SNIBlocked: true,
			Selections: []v1.DomainSelection{{Domain: "blocked.example.test", IPv4: "104.16.1.9"}},
		},
		{
			RuleID: "legacy-empty-status",
			Selections: []v1.DomainSelection{
				{Domain: "d.example.test", IPv4: "104.16.1.3"},
			},
		},
	}

	entries := loopbackEntriesFromResults(results, "127.0.0.1")
	gotDomains := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IP != "127.0.0.1" {
			t.Fatalf("expected loopback IP 127.0.0.1 for %s, got %s", e.Domain, e.IP)
		}
		gotDomains = append(gotDomains, e.Domain)
	}
	wantDomains := []string{"a.example.test", "c.example.test", "d.example.test"}
	if !slices.Equal(gotDomains, wantDomains) {
		t.Fatalf("loopbackEntriesFromResults domains = %v, want %v", gotDomains, wantDomains)
	}

	skipped := skippedCandidateRulesFromResults("combined", results)
	wantSkipped := []string{"blocked-rule", "dead-rule"}
	if !slices.Equal(skipped, wantSkipped) {
		t.Fatalf("skippedCandidateRulesFromResults(combined) = %v, want %v", skipped, wantSkipped)
	}
	if got := skippedCandidateRulesFromResults("sni_guard", results); len(got) != 0 {
		t.Fatalf("expected no skipped rules in sni_guard mode, got %v", got)
	}
}

func TestCombinedCommitEvaluatedResultsSkipsNoCandidateAndPreservesOnZeroCandidates(t *testing.T) {
	d, hostsFile := newRuntimeTestDaemon(t)
	ctx := context.Background()

	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(true),
		SNIGuard:        boolPtr(true),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: strPtr(config.ProxyHTTPOff),
	}); err != nil {
		t.Fatalf("enable combined mode: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		c.Hosts.Backup = false
		c.Hosts.LoopbackIP = "127.0.0.1"
		return nil
	}); err != nil {
		t.Fatalf("disable flushDns: %v", err)
	}

	// Disable all builtins and seed two custom rules: one healthy, one unreachable.
	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("disable builtins: %v", err)
	}
	for _, r := range []v1.Rule{
		{ID: "ok-rule", Name: "OK", Group: "Custom", Enabled: true, Domains: []string{"good.example.test", "partial-miss.example.test"}},
		{ID: "dead-rule", Name: "Dead", Group: "Custom", Enabled: true, Domains: []string{"dead.example.test"}},
	} {
		if _, _, _, err := d.RuleStore().Upsert(ctx, r); err != nil {
			t.Fatalf("upsert %s: %v", r.ID, err)
		}
	}

	// Pre-seed a stale dead-rule loopback entry to confirm it is pruned when ok-rule succeeds.
	cfg, _ := d.ConfigStore().Snapshot()
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{Domain: "dead.example.test", IP: "127.0.0.1", RuleID: "dead-rule"},
		{Domain: "good.example.test", IP: "127.0.0.1", RuleID: "ok-rule"},
	}, "", false); err != nil {
		t.Fatalf("seed stale hosts: %v", err)
	}

	_, _, rulesVer := d.RuleStore().Snapshot()
	mixed := []v1.RuleProbeResult{
		{
			RuleID: "ok-rule",
			Status: "ok",
			Selections: []v1.DomainSelection{
				{Domain: "good.example.test", IPv4: "104.16.132.229"},
			},
		},
		{
			RuleID: "dead-rule",
			Status: "no_candidate",
			Reason: "no candidate passed reachability and TLS certificate verification",
		},
	}

	out, err := d.commitEvaluatedResults(ctx, mixed, "test", "combined", rulesVer, "127.0.0.1")
	if err != nil {
		t.Fatalf("commitEvaluatedResults mixed: %v", err)
	}
	if !out.Success || !out.HostsCommitted || out.EntryCount != 1 {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if out.SkippedNoCandidate != 1 || !slices.Equal(out.SkippedRules, []string{"dead-rule"}) {
		t.Fatalf("expected skipped dead-rule, got count=%d rules=%v", out.SkippedNoCandidate, out.SkippedRules)
	}

	raw, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	content := string(raw)
	if !strings.Contains(content, "good.example.test") {
		t.Fatalf("expected good.example.test written:\n%s", content)
	}
	if strings.Contains(content, "dead.example.test") {
		t.Fatalf("expected stale dead.example.test pruned:\n%s", content)
	}
	if strings.Contains(content, "partial-miss.example.test") {
		t.Fatalf("expected unselected partial-miss.example.test skipped:\n%s", content)
	}

	// Verify dead-rule remains enabled in the catalog for future scheduled re-probes.
	allRules, _, _ := d.RuleStore().Snapshot()
	foundDeadEnabled := false
	for _, r := range allRules {
		if r.ID == "dead-rule" && r.Enabled {
			foundDeadEnabled = true
		}
	}
	if !foundDeadEnabled {
		t.Fatal("expected dead-rule to remain enabled in ruleStore")
	}

	// When a subsequent combined commit yields zero verified candidates across all rules,
	// existing hosts entries must be preserved rather than wiped.
	allDead := []v1.RuleProbeResult{
		{RuleID: "ok-rule", Status: "no_candidate"},
		{RuleID: "dead-rule", Status: "no_candidate"},
	}
	_, err = d.commitEvaluatedResults(ctx, allDead, "test", "combined", rulesVer, "127.0.0.1")
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeInternalError || !strings.Contains(apiErr.Message, "preserving existing hosts entries") {
		t.Fatalf("expected zeroCandidatesPreserveError in combined mode, got %v", err)
	}
	rawAfter, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts after zero-candidate: %v", err)
	}
	if !strings.Contains(string(rawAfter), "good.example.test") {
		t.Fatalf("expected existing good.example.test preserved:\n%s", string(rawAfter))
	}
}

func TestSchedulerTargetedRecoveryAndExponentialBackoff(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("disable builtins: %v", err)
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:      "rule-c",
		Name:    "Rule C",
		Group:   "Custom",
		Enabled: true,
		Domains: []string{"c.example.test"},
	}); err != nil {
		t.Fatalf("upsert rule-c: %v", err)
	}

	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	s := NewScheduler(d)
	s.nowFn = func() time.Time { return now }
	s.recoveryBaseCooldown = 5 * time.Minute
	s.recoveryMaxCooldown = 20 * time.Minute
	s.healthFailureThreshold = 1

	initialNext := now.Add(24 * time.Hour)
	s.mu.Lock()
	s.nextRefreshAt = initialNext
	s.mu.Unlock()

	type call struct {
		reason  string
		ruleIDs []string
	}
	var calls []call
	s.refreshRulesFn = func(_ context.Context, reason string, ruleIDs []string) (v1.ApplyOutcome, error) {
		calls = append(calls, call{reason: reason, ruleIDs: ruleIDs})
		return v1.ApplyOutcome{Action: "apply", Success: true, HostsCommitted: true, EntryCount: 1, Flush: v1.FlushResult{Status: "ok"}}, nil
	}

	var curReport v1.HealthReport
	s.healthFn = func(_ context.Context) (v1.HealthReport, error) {
		return curReport, nil
	}

	// Simulate an active running flag without launching background goroutines.
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()

	// 1. rule-a unhealthy (via RuleID), rule-b healthy -> targeted recovery for rule-a only.
	curReport = v1.HealthReport{
		Total: 2, Healthy: 1, Unhealthy: 1,
		Items: []v1.HealthCheckItem{
			{Domain: "a.example.test", RuleID: "rule-a", IP: "127.0.0.1", Healthy: false, Error: "timeout"},
			{Domain: "b.example.test", RuleID: "rule-b", IP: "127.0.0.1", Healthy: true},
		},
	}
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 1 || !slices.Equal(calls[0].ruleIDs, []string{"rule-a"}) {
		t.Fatalf("expected targeted recovery for [rule-a], got %+v", calls)
	}
	s.mu.Lock()
	if !s.nextRefreshAt.Equal(initialNext) {
		t.Fatalf("targeted recovery must not reset nextRefreshAt: got %v want %v", s.nextRefreshAt, initialNext)
	}
	s.mu.Unlock()

	// 2. 2m later: rule-a still unhealthy -> suppressed by 5m cooldown; repeated skips do not flood events.
	now = now.Add(2 * time.Minute)
	s.executeHealth(ctx, 24*time.Hour, ticker)
	eventsAfterFirstSkip := len(s.events)
	now = now.Add(30 * time.Second)
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 1 {
		t.Fatalf("expected rule-a suppressed during cooldown, got %+v", calls)
	}
	if len(s.events) != eventsAfterFirstSkip {
		t.Fatalf("expected duplicate cooldown skip event deduplicated: %d vs %d", len(s.events), eventsAfterFirstSkip)
	}

	// 3. 3m total: rule-c fails (without RuleID, resolved via domainRuleMap) -> recovers rule-c only.
	now = now.Add(30 * time.Second)
	curReport = v1.HealthReport{
		Total: 2, Healthy: 0, Unhealthy: 2,
		Items: []v1.HealthCheckItem{
			{Domain: "a.example.test", RuleID: "rule-a", IP: "127.0.0.1", Healthy: false, Error: "timeout"},
			{Domain: "c.example.test", IP: "127.0.0.1", Healthy: false, Error: "reset"},
		},
	}
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 2 || !slices.Equal(calls[1].ruleIDs, []string{"rule-c"}) {
		t.Fatalf("expected targeted recovery for [rule-c] only, got %+v", calls)
	}

	// 4. 5m total: rule-a cooldown expires -> 2nd recovery (next cooldown doubles to 10m -> due at t=15m).
	now = now.Add(2 * time.Minute)
	curReport = v1.HealthReport{
		Total: 1, Healthy: 0, Unhealthy: 1,
		Items: []v1.HealthCheckItem{
			{Domain: "a.example.test", RuleID: "rule-a", IP: "127.0.0.1", Healthy: false, Error: "timeout"},
		},
	}
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 3 || !slices.Equal(calls[2].ruleIDs, []string{"rule-a"}) {
		t.Fatalf("expected 2nd recovery for [rule-a] at t=5m, got %+v", calls)
	}

	// 5. 14m total: still inside 10m cooldown -> skipped.
	now = now.Add(9 * time.Minute)
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 3 {
		t.Fatalf("expected rule-a skipped at t=14m (10m cooldown), got %+v", calls)
	}

	// 6. 15m total: 3rd recovery (next cooldown doubles to 20m cap -> due at t=35m).
	now = now.Add(1 * time.Minute)
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 4 || !slices.Equal(calls[3].ruleIDs, []string{"rule-a"}) {
		t.Fatalf("expected 3rd recovery for [rule-a] at t=15m, got %+v", calls)
	}

	// Verify cap is 20m (not 40m).
	s.mu.Lock()
	if got := s.computeRecoveryCooldownLocked(10); got != 20*time.Minute {
		t.Fatalf("expected cooldown capped at 20m, got %v", got)
	}
	s.mu.Unlock()

	// 7. rule-a must stay healthy across 3 consecutive checks to clear its backoff
	// (preventing flapping rules from resetting cooldown after a single lucky check).
	curReport = v1.HealthReport{
		Total: 1, Healthy: 1, Unhealthy: 0,
		Items: []v1.HealthCheckItem{
			{Domain: "a.example.test", RuleID: "rule-a", IP: "127.0.0.1", Healthy: true},
		},
	}
	for i := 0; i < defaultRecoveryHealthyReset; i++ {
		now = now.Add(1 * time.Minute)
		s.executeHealth(ctx, 24*time.Hour, ticker)
	}
	now = now.Add(1 * time.Minute)
	curReport = v1.HealthReport{
		Total: 1, Healthy: 0, Unhealthy: 1,
		Items: []v1.HealthCheckItem{
			{Domain: "a.example.test", RuleID: "rule-a", IP: "127.0.0.1", Healthy: false, Error: "timeout"},
		},
	}
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 5 || !slices.Equal(calls[4].ruleIDs, []string{"rule-a"}) {
		t.Fatalf("expected backoff cleared after %d consecutive healthy checks, got %+v", defaultRecoveryHealthyReset, calls)
	}

	// 8. Unmapped domain falls back to full recovery (ruleIDs == nil) and is backed off on repeat.
	curReport = v1.HealthReport{
		Total: 1, Healthy: 0, Unhealthy: 1,
		Items: []v1.HealthCheckItem{
			{Domain: "unknown.invalid", IP: "104.16.1.1", Healthy: false, Error: "timeout"},
		},
	}
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 6 || calls[5].ruleIDs != nil {
		t.Fatalf("expected full recovery (nil ruleIDs) for unmapped domain, got %+v", calls)
	}
	s.executeHealth(ctx, 24*time.Hour, ticker)
	if len(calls) != 6 {
		t.Fatalf("expected unmapped domain backed off on immediate repeat, got %+v", calls)
	}

	// 9. Successful full scheduled refresh clears backoff.
	s.executeRefresh(ctx, "scheduled refresh", nil)
	if len(calls) != 7 {
		t.Fatalf("expected scheduled refresh call, got %+v", calls)
	}
	s.mu.Lock()
	if len(s.recoveryBackoff) != 0 {
		t.Fatalf("expected recoveryBackoff cleared after successful full refresh, got %+v", s.recoveryBackoff)
	}
	s.mu.Unlock()
}
