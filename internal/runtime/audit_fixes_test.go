package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/state"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestLoopbackEntriesFromResultsIncludesReusedAndSkipsBlocked(t *testing.T) {
	results := []v1.RuleProbeResult{
		{
			RuleID: "reused-ok",
			Status: "reused",
			Reused: true,
			Selections: []v1.DomainSelection{
				{Domain: "a.example.test", IPv4: "104.16.1.20"},
				{Domain: "empty.example.test"},
			},
		},
		{
			RuleID:     "reused-blocked",
			Status:     "reused",
			Reused:     true,
			SNIBlocked: true,
			Selections: []v1.DomainSelection{
				{Domain: "blocked.example.test", IPv4: "104.16.1.2"},
			},
		},
		{
			RuleID: "no-cand",
			Status: "no_candidate",
			Selections: []v1.DomainSelection{
				{Domain: "stale.example.test", IPv4: "104.16.1.3"},
			},
		},
		{
			RuleID: "fresh-ok",
			Status: "ok",
			Selections: []v1.DomainSelection{
				{Domain: "ok.example.test", IPv4: "104.16.1.4"},
			},
		},
	}

	entries := loopbackEntriesFromResults(results, "127.0.0.1")
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Domain)
	}
	want := []string{"a.example.test", "ok.example.test"}
	if !slices.Equal(got, want) {
		t.Fatalf("loopbackEntriesFromResults = %v, want %v", got, want)
	}
}

func TestShutdownRestorePreservesUpstreamsAndAutoRestoresOnRestart(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	ctx := context.Background()

	d1, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon d1: %v", err)
	}
	d1.IPUpdater().Stop()

	if _, err := d1.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(true),
		SNIGuard:        boolPtr(true),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: strPtr(config.ProxyHTTPOff),
	}); err != nil {
		t.Fatalf("enable combined mode: %v", err)
	}
	if _, _, err := d1.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		c.Hosts.Backup = false
		c.Hosts.LoopbackIP = "127.0.0.1"
		c.Probe.ReuseWithinMinutes = 30
		c.Scheduler.AutoStart = false
		c.Scheduler.RefreshOnStartup = false
		c.IPAutoUpdate.Enabled = false
		c.FallbackToSystem = false
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	if _, _, _, err := d1.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("disable builtins: %v", err)
	}
	rule := v1.Rule{
		ID:        "restore-rule",
		Name:      "Restore Rule",
		Group:     "Custom",
		Enabled:   true,
		Domains:   []string{"restore.example.test"},
		StaticIPs: []string{"104.16.132.229"},
	}
	if _, _, _, err := d1.RuleStore().Upsert(ctx, rule); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}

	cfg, _ := d1.ConfigStore().Snapshot()
	_, _, rulesVer := d1.RuleStore().Snapshot()
	res := []v1.RuleProbeResult{
		{
			RuleID:     rule.ID,
			RuleName:   rule.Name,
			Status:     "ok",
			Signature:  d1.ruleProbeSignature(rule, cfg),
			MeasuredAt: time.Now().UTC(),
			Selections: []v1.DomainSelection{{Domain: "restore.example.test", IPv4: "104.16.132.229"}},
		},
	}
	d1.mergeLastResults(res, false, false)
	if _, err := d1.commitEvaluatedResults(ctx, res, "test", "combined", rulesVer, "127.0.0.1"); err != nil {
		t.Fatalf("commitEvaluatedResults: %v", err)
	}
	d1.snapMu.RLock()
	appliedBefore := d1.lastAppliedAt
	d1.snapMu.RUnlock()

	if err := d1.Close(ctx); err != nil {
		t.Fatalf("d1.Close: %v", err)
	}

	// While stopped, loopback hosts must be removed while state retains optimizedUpstreams and RestoreOnStartup=true.
	rawHosts, _ := os.ReadFile(hostsFile)
	if strings.Contains(string(rawHosts), "restore.example.test") {
		t.Fatalf("expected loopback hosts removed on shutdown, got:\n%s", string(rawHosts))
	}
	stStore := state.NewStore(filepath.Join(dir, "state.json"))
	doc, corrupt, err := stStore.Load()
	if err != nil || corrupt {
		t.Fatalf("load state after shutdown: corrupt=%v err=%v", corrupt, err)
	}
	if !doc.RestoreOnStartup {
		t.Fatalf("expected RestoreOnStartup=true after shutdown cleanup, got false")
	}
	if len(doc.OptimizedUpstreams["restore.example.test"]) == 0 {
		t.Fatalf("expected OptimizedUpstreams preserved across shutdown, got %+v", doc.OptimizedUpstreams)
	}
	if !doc.LastAppliedAt.Equal(appliedBefore) {
		t.Fatalf("expected LastAppliedAt preserved: before=%v after=%v", appliedBefore, doc.LastAppliedAt)
	}
	auditRaw, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(auditRaw), `"actor":"shutdown"`) {
		t.Fatalf("expected shutdown actor in audit.jsonl, got:\n%s", string(auditRaw))
	}

	// Restart: daemon must automatically restore restore.example.test from cached result and clear RestoreOnStartup.
	d2, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon d2: %v", err)
	}
	d2Closed := false
	defer func() {
		if !d2Closed {
			_ = d2.Close(ctx)
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	restored := false
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(hostsFile)
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "127.0.0.1" && fields[1] == "restore.example.test" {
				restored = true
				break
			}
		}
		if restored {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !restored {
		b, _ := os.ReadFile(hostsFile)
		t.Fatalf("expected startup-restore to reinstate loopback hosts, got:\n%s", string(b))
	}

	// Wait briefly for state persistence after hosts commit.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		doc, _, _ = stStore.Load()
		if !doc.RestoreOnStartup {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if doc.RestoreOnStartup {
		t.Fatalf("expected RestoreOnStartup cleared after startup-restore committed")
	}

	// Explicit RestoreHosts must clear OptimizedUpstreams and RestoreOnStartup and log actor="api".
	if _, err := d2.RestoreHosts(ctx, false); err != nil {
		t.Fatalf("d2.RestoreHosts: %v", err)
	}
	d2Closed = true
	if err := d2.Close(ctx); err != nil {
		t.Fatalf("d2.Close: %v", err)
	}
	doc, _, _ = stStore.Load()
	if doc.RestoreOnStartup {
		t.Fatalf("expected RestoreOnStartup=false after explicit RestoreHosts")
	}
	if len(doc.OptimizedUpstreams) != 0 {
		t.Fatalf("expected OptimizedUpstreams cleared after explicit RestoreHosts, got %+v", doc.OptimizedUpstreams)
	}
	auditRaw, _ = os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(auditRaw), `"actor":"api"`) {
		t.Fatalf("expected api actor in audit.jsonl after explicit RestoreHosts, got:\n%s", string(auditRaw))
	}
}

func startSlowDoHServer(t *testing.T, delay time.Duration) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		// Return a valid empty/NXDOMAIN DoH JSON or wire-format error so the cascade records the query cleanly.
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestCandidatesForDomainFastPathSkipsDNSAndFreshResolvesConcurrently(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dohSrv, hits := startSlowDoHServer(t, 120*time.Millisecond)
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = true
		c.Modes.SNIGuard = true
		c.FallbackToSystem = false
		c.Probe.ResolveTimeoutMs = 400
		c.Probe.ResolveEarlyExitMs = 400
		c.Resolvers = []v1.ResolverConfig{{Name: "mock", Type: "doh", Address: dohSrv.URL + "/dns-query"}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()

	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:             "fast-rule",
		Name:           "Fast",
		Group:          "Custom",
		Enabled:        true,
		Domains:        []string{"fast.example.test"},
		StaticIPs:      []string{"104.16.132.20"},
		ResolveDomains: []string{"r1.example.test", "r2.example.test", "r3.example.test"},
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	d.setOptimizedUpstreams(map[string][]string{"fast.example.test": {"104.16.132.10"}})

	got, err := d.CandidatesForDomain(ctx, "fast.example.test")
	if err != nil {
		t.Fatalf("CandidatesForDomain: %v", err)
	}
	if !slices.Equal(got, []string{"104.16.132.10", "104.16.132.20"}) {
		t.Fatalf("unexpected candidates: %v", got)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 DNS hits when optimized/static candidates exist, got %d", hits.Load())
	}

	start := time.Now()
	_, _ = d.FreshCandidatesForDomain(ctx, "fast.example.test")
	elapsed := time.Since(start)
	if hits.Load() < 3 {
		t.Fatalf("expected >= 3 DNS hits for 3 resolveDomains, got %d", hits.Load())
	}
	if elapsed >= 340*time.Millisecond {
		t.Fatalf("expected concurrent DNS resolution (<340ms for 3x120ms), took %v", elapsed)
	}
}

func TestStaticIPsFirstSkipsDNSWhenSatisfied(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dohSrv, hits := startSlowDoHServer(t, 0)
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	var staticReachable atomic.Bool
	staticReachable.Store(true)
	var staticMeasureCalls atomic.Int32
	d.measureSeedBatchFn = func(_ context.Context, seeds []candSeed, _ int) []v1.CandidateMetric {
		out := make([]v1.CandidateMetric, len(seeds))
		for i, s := range seeds {
			if s.source == "static" {
				staticMeasureCalls.Add(1)
			}
			out[i] = v1.CandidateMetric{
				IP:           s.ip,
				Family:       "ipv4",
				Source:       s.source,
				TCPReachable: staticReachable.Load(),
				TCPLatencyMs: 12.5,
			}
		}
		return out
	}

	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Probe.TLSCheck = false
		c.Probe.ICMP = false
		c.Probe.Samples = 1
		c.Probe.Rounds = 1
		c.Probe.TimeoutMs = 200
		c.Probe.ResolveTimeoutMs = 150
		c.Probe.CloudflareOptimize = false
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Name: "mock", Type: "doh", Address: dohSrv.URL + "/dns-query"}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()

	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:        "static-first",
		Name:      "Static First",
		Group:     "Custom",
		Enabled:   true,
		Domains:   []string{"s1.example.test", "s2.example.test"},
		StaticIPs: []string{"104.16.132.229"},
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// 1. Reachable static IP satisfies both domains -> DNS must NOT be queried.
	results, err := d.EvaluateRules(ctx, []string{"static-first"}, true, false, nil)
	if err != nil {
		t.Fatalf("EvaluateRules: %v", err)
	}
	if len(results) != 1 || results[0].Status != "ok" || len(results[0].Selections) != 2 {
		t.Fatalf("unexpected static-first result: %+v", results)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 DNS hits when staticIPs satisfies all domains, got %d", hits.Load())
	}

	// 2. Unreachable static IP -> falls back to DNS without re-measuring the static IP twice.
	staticReachable.Store(false)
	staticMeasureCalls.Store(0)
	_, err = d.EvaluateRules(ctx, []string{"static-first"}, true, false, nil)
	if err != nil {
		t.Fatalf("EvaluateRules fallback: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatalf("expected DNS fallback query when staticIPs failed")
	}
	if got := staticMeasureCalls.Load(); got != 1 {
		t.Fatalf("expected static IP to be measured exactly once (not re-measured during fallback), got %d", got)
	}
}

func TestConcurrentFullProbeSerializedAndCancelDoneCountAccurate(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dohStarted := make(chan struct{}, 1)
	releaseDoH := make(chan struct{})
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case dohStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-releaseDoH:
		}
	}))
	defer dohSrv.Close()
	defer close(releaseDoH)

	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()
	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("disable builtins: %v", err)
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:      "slow-rule",
		Name:    "Slow Rule",
		Group:   "Custom",
		Enabled: true,
		Domains: []string{"slow.example.test"},
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Probe.CloudflareOptimize = false
		c.Probe.ResolveTimeoutMs = 2000
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Name: "slow", Type: "doh", Address: dohSrv.URL + "/dns-query"}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()

	// 1. Holding fullProbeSem blocks another full probe until canceled.
	d.fullProbeSem <- struct{}{}
	waitCtx, waitCancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer waitCancel()
	if _, err := d.EvaluateRules(waitCtx, nil, true, false, nil); err == nil {
		<-d.fullProbeSem
		t.Fatal("expected full EvaluateRules to block while fullProbeSem is held")
	}

	// Targeted rule probe (len(ruleIDs) > 0) must NOT block on fullProbeSem.
	targCtx, targCancel := context.WithCancel(ctx)
	doneCh := make(chan error, 1)
	go func() {
		_, err := d.EvaluateRules(targCtx, []string{"slow-rule"}, true, false, nil)
		doneCh <- err
	}()
	select {
	case <-dohStarted:
	case <-time.After(2 * time.Second):
		targCancel()
		<-d.fullProbeSem
		t.Fatal("expected targeted probe to bypass fullProbeSem and reach DNS")
	}
	targCancel()
	if err := <-doneCh; err == nil {
		<-d.fullProbeSem
		t.Fatal("expected canceled targeted probe to return error")
	}
	<-d.fullProbeSem

	// 2. Verify canceled log reports done=0 (not done=1).
	foundCancel := false
	for _, entry := range d.Logs().Query("", 200, 0) {
		if entry.Message == "Probe canceled after 0/1 rules" {
			foundCancel = true
			break
		}
		if strings.Contains(entry.Message, "Probe canceled after 1/1") {
			t.Fatalf("canceled rule was erroneously counted as done: %+v", entry)
		}
	}
	if !foundCancel {
		raw, _ := json.Marshal(d.Logs().Query("", 200, 0))
		t.Fatalf("expected 'Probe canceled after 0/1 rules' log entry, got %s", string(raw))
	}
}

func TestIPUpdaterSkipsScheduledProbeWhenPoolUnchangedButRunsManual(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	var feedBody atomic.Value
	feedBody.Store("104.18.20.10\n")
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, feedBody.Load().(string))
	}))
	defer feedSrv.Close()

	dohSrv, dnsHits := startSlowDoHServer(t, 0)
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("disable builtins: %v", err)
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:              "probe-rule",
		Name:            "Probe Rule",
		Group:           "Custom",
		Enabled:         true,
		ForceCloudflare: true,
		Domains:         []string{"probe.example.test"},
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	feeds := []string{feedSrv.URL + "/ips.txt"}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.IPAutoUpdate.Enabled = false
		c.IPAutoUpdate.RefreshCloudflarePool = false
		c.IPAutoUpdate.ProbeOnUpdate = true
		c.IPAutoUpdate.ApplyOnUpdate = false
		c.IPAutoUpdate.CustomFeedURLs = feeds
		c.Probe.CloudflareOptimize = true
		c.Probe.CloudflareSource = "builtin"
		c.Probe.ResolveTimeoutMs = 200
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Name: "mock", Type: "doh", Address: dohSrv.URL + "/dns-query"}}
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()

	// Seed pool and lastResults with initial feed content.
	d.mergeLastResults([]v1.RuleProbeResult{{RuleID: "probe-rule", Status: "ok", MeasuredAt: time.Now().UTC()}}, false, false)
	if !d.IPUpdater().executeAttempt(ctx, "manual", time.Minute) {
		t.Fatal("initial manual attempt did not run")
	}
	if dnsHits.Load() == 0 {
		t.Fatal("expected initial manual attempt to trigger probe")
	}

	// Scheduled attempt with unchanged feed must skip the probe.
	dnsHits.Store(0)
	if !d.IPUpdater().executeAttempt(ctx, "scheduled", time.Minute) {
		t.Fatal("scheduled attempt did not run")
	}
	if dnsHits.Load() != 0 {
		t.Fatalf("expected 0 probe DNS hits on unchanged scheduled attempt, got %d", dnsHits.Load())
	}
	evs := d.IPUpdater().Status().RecentEvents
	if len(evs) == 0 || !strings.Contains(evs[len(evs)-1].Message, "probe skipped (pool unchanged)") {
		t.Fatalf("expected skipped-probe event message, got %+v", evs)
	}

	// Manual attempt with unchanged feed must STILL run the probe.
	dnsHits.Store(0)
	if !d.IPUpdater().executeAttempt(ctx, "manual", time.Minute) {
		t.Fatal("second manual attempt did not run")
	}
	if dnsHits.Load() == 0 {
		t.Fatal("expected manual attempt to run probe even when pool is unchanged")
	}

	// Scheduled attempt AFTER feed content changes must run the probe.
	feedBody.Store("104.18.20.99\n")
	dnsHits.Store(0)
	if !d.IPUpdater().executeAttempt(ctx, "scheduled", time.Minute) {
		t.Fatal("changed scheduled attempt did not run")
	}
	if dnsHits.Load() == 0 {
		t.Fatal("expected scheduled attempt to run probe after feed content changed")
	}
}
