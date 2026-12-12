package runtime

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func setupHostsOptimizeTestDaemon(t *testing.T, initialHosts string, rules []v1.Rule) (*Daemon, string) {
	t.Helper()
	d, hostsFile := newRuntimeTestDaemon(t)
	ctx := context.Background()

	if err := os.WriteFile(hostsFile, []byte(initialHosts), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	existingRules, _, _ := d.RuleStore().Snapshot()
	for _, r := range existingRules {
		if r.Enabled {
			f := false
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: &f})
		}
	}
	for _, r := range rules {
		if _, _, _, err := d.RuleStore().Upsert(ctx, r); err != nil {
			t.Fatalf("upsert rule %s: %v", r.ID, err)
		}
	}

	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = true
		c.Modes.SNIGuard = false
		c.Hosts.FlushDNS = false
		c.Hosts.Backup = false
		c.Probe.TimeoutMs = 40
		c.Probe.ResolveTimeoutMs = 40
		c.Probe.Samples = 1
		c.Probe.Rounds = 1
		c.Probe.ICMP = false
		c.Probe.TLSCheck = true
		c.Probe.CloudflareOptimize = false
		c.Probe.ReuseWithinMinutes = 30
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Type: "system", Address: "system"}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()
	return d, hostsFile
}

func assertPreserveHostsError(t *testing.T, err error, wantPreserved int) {
	t.Helper()
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *v1.APIError preserving hosts, got %T: %v", err, err)
	}
	if apiErr.Code != v1.ErrCodeInternalError || !apiErr.Retryable {
		t.Fatalf("expected retryable INTERNAL_ERROR, got code=%s retryable=%v msg=%q", apiErr.Code, apiErr.Retryable, apiErr.Message)
	}
	if !strings.Contains(apiErr.Message, "preserving existing hosts entries") {
		t.Fatalf("unexpected error message: %q", apiErr.Message)
	}
	if got, ok := apiErr.Details["preservedEntries"].(int); !ok || got != wantPreserved {
		t.Fatalf("expected preservedEntries=%d, got details=%+v", wantPreserved, apiErr.Details)
	}
}

func TestHostsOptimizeAllRulesZeroCandidatesPreservesExistingMappings(t *testing.T) {
	seededHosts := "127.0.0.1 localhost\n#networkhelper-start\n104.16.132.229 alpha.invalid # rule:rule-alpha\n#networkhelper-end\n"
	ruleAlpha := v1.Rule{
		ID:        "rule-alpha",
		Name:      "Alpha Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"alpha.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}
	d, hostsFile := setupHostsOptimizeTestDaemon(t, seededHosts, []v1.Rule{ruleAlpha})
	ctx := context.Background()

	// 1. DirectApply must reject and preserve existing hosts mappings.
	_, err := d.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "test"}, nil)
	assertPreserveHostsError(t, err, 1)

	raw, _ := os.ReadFile(hostsFile)
	if !strings.Contains(string(raw), "104.16.132.229 alpha.invalid") {
		t.Fatalf("DirectApply removed existing mapping:\n%s", string(raw))
	}

	// 2. BuildApplyPreview must reject identically before storing a plan.
	_, err = d.BuildApplyPreview(ctx, v1.ProbeJobRequest{Fresh: true, Source: "test"}, nil)
	assertPreserveHostsError(t, err, 1)

	raw, _ = os.ReadFile(hostsFile)
	if !strings.Contains(string(raw), "104.16.132.229 alpha.invalid") {
		t.Fatalf("BuildApplyPreview modified hosts:\n%s", string(raw))
	}

	// 3. CommitPreviewPlan must also refuse a zero-candidate hosts_optimize plan at commit time.
	cfg, cfgVer := d.ConfigStore().Snapshot()
	_, _, rulesVer := d.RuleStore().Snapshot()
	liveHosts := d.hostsMgr.Inspect(cfg.Hosts)

	stored := d.Planner().Store(v1.ApplyPlan{
		Mode:          cfg.Hosts.Mode,
		Modes:         config.ModeStatus(cfg.Modes),
		ConfigVersion: cfgVer,
		RulesVersion:  rulesVer,
		HostsDigest:   liveHosts.Digest,
		Entries:       nil,
		Results: []v1.RuleProbeResult{
			{RuleID: "rule-alpha", Status: "no_candidate", Reason: "offline"},
		},
	})
	_, err = d.CommitPreviewPlan(ctx, stored.PlanID)
	assertPreserveHostsError(t, err, 1)

	raw, _ = os.ReadFile(hostsFile)
	if !strings.Contains(string(raw), "104.16.132.229 alpha.invalid") {
		t.Fatalf("CommitPreviewPlan wiped existing mapping:\n%s", string(raw))
	}

	// 4. Stale HostsDigest still produces PLAN_CONFLICT at commit time.
	stale := d.Planner().Store(v1.ApplyPlan{
		Mode:          cfg.Hosts.Mode,
		Modes:         config.ModeStatus(cfg.Modes),
		ConfigVersion: cfgVer,
		RulesVersion:  rulesVer,
		HostsDigest:   "stale-digest",
		Entries:       nil,
		Results: []v1.RuleProbeResult{
			{RuleID: "rule-alpha", Status: "no_candidate", Reason: "offline"},
		},
	})
	_, err = d.CommitPreviewPlan(ctx, stale.PlanID)
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict {
		t.Fatalf("expected PLAN_CONFLICT for stale hosts digest, got %v", err)
	}
}

func TestHostsOptimizeSubsetZeroCandidatesPreservesBothSelectedAndUnselectedMappings(t *testing.T) {
	seededHosts := strings.Join([]string{
		"127.0.0.1 localhost",
		"#networkhelper-start",
		"104.16.132.10 alpha.invalid # rule:rule-alpha",
		"104.16.132.20 beta.invalid # rule:rule-beta",
		"#networkhelper-end",
		"",
	}, "\n")
	ruleAlpha := v1.Rule{
		ID:        "rule-alpha",
		Name:      "Alpha Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"alpha.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}
	ruleBeta := v1.Rule{
		ID:        "rule-beta",
		Name:      "Beta Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"beta.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}
	d, hostsFile := setupHostsOptimizeTestDaemon(t, seededHosts, []v1.Rule{ruleAlpha, ruleBeta})
	ctx := context.Background()

	// Selecting only rule-alpha when rule-beta already has a mapping must NOT let the merged
	// non-empty list hide rule-alpha's zero-candidate failure.
	_, err := d.DirectApply(ctx, v1.ProbeJobRequest{RuleIDs: []string{"rule-alpha"}, Fresh: true, Source: "test"}, nil)
	assertPreserveHostsError(t, err, 1)

	_, err = d.BuildApplyPreview(ctx, v1.ProbeJobRequest{RuleIDs: []string{"rule-alpha"}, Fresh: true, Source: "test"}, nil)
	assertPreserveHostsError(t, err, 1)

	// Even a synthetic subset plan carrying only the unselected rule's entry must be rejected at commit time.
	cfg, cfgVer := d.ConfigStore().Snapshot()
	_, _, rulesVer := d.RuleStore().Snapshot()
	liveHosts := d.hostsMgr.Inspect(cfg.Hosts)
	stored := d.Planner().Store(v1.ApplyPlan{
		Mode:          cfg.Hosts.Mode,
		Modes:         config.ModeStatus(cfg.Modes),
		ConfigVersion: cfgVer,
		RulesVersion:  rulesVer,
		HostsDigest:   liveHosts.Digest,
		Entries:       []v1.HostsEntry{{Domain: "beta.invalid", IP: "104.16.132.20", RuleID: "rule-beta"}},
		Results: []v1.RuleProbeResult{
			{RuleID: "rule-alpha", Status: "no_candidate", Reason: "offline"},
		},
	})
	_, err = d.CommitPreviewPlan(ctx, stored.PlanID)
	assertPreserveHostsError(t, err, 1)

	raw, _ := os.ReadFile(hostsFile)
	got := string(raw)
	if !strings.Contains(got, "104.16.132.10 alpha.invalid") || !strings.Contains(got, "104.16.132.20 beta.invalid") {
		t.Fatalf("expected both selected and unselected hosts mappings preserved:\n%s", got)
	}
}

func TestHostsOptimizePartialSuccessAndExplicitRestore(t *testing.T) {
	seededHosts := strings.Join([]string{
		"127.0.0.1 localhost",
		"#networkhelper-start",
		"104.16.132.10 alpha.invalid # rule:rule-alpha",
		"104.16.132.20 gamma.invalid # rule:rule-gamma",
		"#networkhelper-end",
		"",
	}, "\n")
	ruleAlpha := v1.Rule{
		ID:        "rule-alpha",
		Name:      "Alpha Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"alpha.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}
	ruleGamma := v1.Rule{
		ID:        "rule-gamma",
		Name:      "Gamma Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"gamma.invalid"},
		StaticIPs: []string{"104.16.200.10"},
		Port:      443,
	}
	d, hostsFile := setupHostsOptimizeTestDaemon(t, seededHosts, []v1.Rule{ruleAlpha, ruleGamma})
	ctx := context.Background()

	// Seed a fresh reusable probe result for rule-gamma so partial success (1 of 2 rules succeeds)
	// runs deterministically offline while rule-alpha yields zero usable candidates.
	cfg, _ := d.ConfigStore().Snapshot()
	d.snapMu.Lock()
	d.lastResults = []v1.RuleProbeResult{
		{
			RuleID:     ruleGamma.ID,
			RuleName:   ruleGamma.Name,
			Group:      ruleGamma.Group,
			Signature:  d.ruleProbeSignature(ruleGamma, cfg),
			Status:     "ok",
			SelectedIP: "104.16.200.10",
			MeasuredAt: time.Now().UTC(),
			Selections: []v1.DomainSelection{
				{Domain: "gamma.invalid", IPv4: "104.16.200.10", LatencyMs: 12, TLSVerified: true},
			},
		},
	}
	d.snapMu.Unlock()

	// 1. Preview + Commit succeeds cleanly when 1 of 2 rules succeeds.
	plan, err := d.BuildApplyPreview(ctx, v1.ProbeJobRequest{Fresh: false, Source: "test"}, nil)
	if err != nil {
		t.Fatalf("BuildApplyPreview partial success failed: %v", err)
	}
	if len(plan.Entries) != 1 || plan.Entries[0].Domain != "gamma.invalid" || plan.Entries[0].IP != "104.16.200.10" {
		t.Fatalf("unexpected partial-success plan entries: %+v", plan.Entries)
	}
	outcome, err := d.CommitPreviewPlan(ctx, plan.PlanID)
	if err != nil {
		t.Fatalf("CommitPreviewPlan partial success failed: %v", err)
	}
	if !outcome.HostsCommitted || outcome.EntryCount != 1 {
		t.Fatalf("unexpected commit outcome: %+v", outcome)
	}
	inspected := d.hostsMgr.Inspect(cfg.Hosts)
	if len(inspected.Entries) != 1 || inspected.Entries[0].Domain != "gamma.invalid" || inspected.Entries[0].IP != "104.16.200.10" {
		t.Fatalf("expected gamma.invalid -> 104.16.200.10 after commit, got %+v", inspected.Entries)
	}

	// 2. DirectApply also succeeds cleanly for partial success.
	d.snapMu.Lock()
	d.lastResults = []v1.RuleProbeResult{
		{
			RuleID:     ruleGamma.ID,
			RuleName:   ruleGamma.Name,
			Group:      ruleGamma.Group,
			Signature:  d.ruleProbeSignature(ruleGamma, cfg),
			Status:     "ok",
			SelectedIP: "104.16.200.20",
			MeasuredAt: time.Now().UTC(),
			Selections: []v1.DomainSelection{
				{Domain: "gamma.invalid", IPv4: "104.16.200.20", LatencyMs: 10, TLSVerified: true},
			},
		},
	}
	d.snapMu.Unlock()

	directOut, err := d.DirectApply(ctx, v1.ProbeJobRequest{Fresh: false, Source: "test"}, nil)
	if err != nil {
		t.Fatalf("DirectApply partial success failed: %v", err)
	}
	if !directOut.HostsCommitted || directOut.EntryCount != 1 {
		t.Fatalf("unexpected direct apply outcome: %+v", directOut)
	}
	inspected = d.hostsMgr.Inspect(cfg.Hosts)
	if len(inspected.Entries) != 1 || inspected.Entries[0].Domain != "gamma.invalid" || inspected.Entries[0].IP != "104.16.200.20" {
		t.Fatalf("expected gamma.invalid -> 104.16.200.20 after DirectApply, got %+v", inspected.Entries)
	}

	// 3. Explicit RestoreHosts(false) still clears the managed block cleanly.
	restoreOut, err := d.RestoreHosts(ctx, false)
	if err != nil {
		t.Fatalf("RestoreHosts(false) failed: %v", err)
	}
	if !restoreOut.HostsCommitted {
		t.Fatalf("expected HostsCommitted=true on restore: %+v", restoreOut)
	}
	raw, _ := os.ReadFile(hostsFile)
	if strings.Contains(string(raw), "gamma.invalid") || strings.Contains(string(raw), "#networkhelper-start") {
		t.Fatalf("expected explicit RestoreHosts(false) to remove managed block:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "127.0.0.1 localhost") {
		t.Fatalf("expected unmanaged localhost entry preserved:\n%s", string(raw))
	}
}
