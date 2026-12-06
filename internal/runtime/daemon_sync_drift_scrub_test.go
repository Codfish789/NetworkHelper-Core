package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSubscriptionManagerPatchAndUpsertReturnBusyDuringSyncOne(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	syncStarted := make(chan struct{})
	releaseSync := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-syncStarted:
		default:
			close(syncStarted)
		}
		<-releaseSync
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = fmt.Fprint(w, "name: Slow Pack\nrules:\n  - id: slow-rule-1\n    name: Slow Rule\n    group: Cloud\n    enabled: true\n    domains: [slow.example.test]\n    staticIPs: [104.16.200.10]\n")
	}))
	defer srv.Close()

	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	ctx := context.Background()
	subURL := srv.URL + "/pack.yaml"
	if _, err := d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:      "slow-sub",
		Name:    "Slow Sub",
		URL:     subURL,
		Enabled: true,
	}); err != nil {
		t.Fatalf("Upsert initial: %v", err)
	}

	syncDone := make(chan error, 1)
	go func() {
		_, serr := d.Subscriptions().SyncOne(ctx, "slow-sub", v1.SubscriptionSyncRequest{})
		syncDone <- serr
	}()

	select {
	case <-syncStarted:
	case <-time.After(3 * time.Second):
		close(releaseSync)
		t.Fatal("SyncOne never reached mock HTTP server")
	}

	// Concurrent Patch while SyncOne is in flight MUST return 409 JOB_BUSY.
	_, patchErr := d.Subscriptions().Patch(ctx, "slow-sub", v1.SubscriptionPatch{Enabled: boolPtr(false)})
	var apiErr *v1.APIError
	if !errors.As(patchErr, &apiErr) || apiErr.Code != v1.ErrCodeJobBusy || apiErr.HTTPStatus() != http.StatusConflict {
		close(releaseSync)
		t.Fatalf("expected 409 JOB_BUSY from Patch during SyncOne, got: %v", patchErr)
	}

	// Concurrent Upsert on the same ID while SyncOne is in flight MUST also return 409 JOB_BUSY.
	_, upsertErr := d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:      "slow-sub",
		Name:    "Mutated During Sync",
		URL:     subURL,
		Enabled: false,
	})
	apiErr = nil
	if !errors.As(upsertErr, &apiErr) || apiErr.Code != v1.ErrCodeJobBusy || apiErr.HTTPStatus() != http.StatusConflict {
		close(releaseSync)
		t.Fatalf("expected 409 JOB_BUSY from Upsert during SyncOne, got: %v", upsertErr)
	}

	close(releaseSync)
	if err := <-syncDone; err != nil {
		t.Fatalf("SyncOne failed after release: %v", err)
	}

	// After SyncOne finishes, Patch succeeds cleanly.
	if _, err := d.Subscriptions().Patch(ctx, "slow-sub", v1.SubscriptionPatch{Enabled: boolPtr(false)}); err != nil {
		t.Fatalf("expected Patch after SyncOne to succeed, got: %v", err)
	}
}

func TestEvaluateRulesPreservesActiveEntriesInStateJSON(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	ctx := context.Background()
	seededEntries := []v1.HostsEntry{
		{Domain: "persisted.example.test", IP: "104.16.132.229", RuleID: "seeded-rule"},
	}
	if err := d.persistState(ctx, true, true, seededEntries); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	// Disable TLSCheck and add an offline rule with unroutable/unreachable static IP so EvaluateRules finishes deterministically.
	_, _, err = d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Probe.TimeoutMs = 50
		c.Probe.Samples = 1
		c.Probe.Rounds = 1
		c.Probe.ICMP = false
		c.Probe.TLSCheck = false
		c.Probe.CloudflareOptimize = false
		c.IPAutoUpdate.Enabled = false
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Type: "system", Address: "system"}}
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()

	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:        "probe-only-rule",
		Name:      "Probe Only",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"probe-only.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}

	if _, err := d.EvaluateRules(ctx, []string{"probe-only-rule"}, true, false, nil); err != nil {
		t.Fatalf("EvaluateRules: %v", err)
	}

	doc, corrupt, err := d.stateStore.Load()
	if err != nil || corrupt {
		t.Fatalf("stateStore.Load: err=%v corrupt=%v", err, corrupt)
	}
	if len(doc.ActiveEntries) != 1 || doc.ActiveEntries[0].Domain != "persisted.example.test" || doc.ActiveEntries[0].IP != "104.16.132.229" {
		t.Fatalf("EvaluateRules overwrote persisted ActiveEntries in state.json: got %+v", doc.ActiveEntries)
	}
}

func TestDirectApplyDetectsRulesVersionAndLoopbackDrift(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	ctx := context.Background()
	proxyAddr := freeLoopbackAddr(t)
	_, _, err = d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = false
		c.Modes.SNIGuard = true
		c.Hosts.Mode = "loopback"
		c.Hosts.LoopbackIP = "127.0.0.1"
		c.Hosts.FlushDNS = false
		c.Proxy.Listen = proxyAddr
		c.Proxy.HTTPListen = "off"
		c.IPAutoUpdate.Enabled = false
		return nil
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.IPUpdater().Stop()
	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	// Capture computedPlan, then mutate rulesVersion and LoopbackIP before committing.
	cp, err := d.computeApplyPlan(ctx, v1.ProbeJobRequest{Source: "test"}, nil)
	if err != nil {
		t.Fatalf("computeApplyPlan: %v", err)
	}
	if cp.rulesVer == 0 || cp.loopbackIP != "127.0.0.1" {
		t.Fatalf("expected computedPlan to capture rulesVer & loopbackIP, got ver=%d lb=%q", cp.rulesVer, cp.loopbackIP)
	}

	// Hold coordinator lock while DirectApply computes its plan, mutate rules before coordinator releases.
	started := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = d.coordinator.Do(ctx, "blocker", func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	applyDone := make(chan error, 1)
	go func() {
		_, aerr := d.DirectApply(ctx, v1.ProbeJobRequest{Source: "drift-test"}, nil)
		applyDone <- aerr
	}()

	// Wait briefly so DirectApply finishes computeApplyPlan (SNI Guard is instant) and blocks on coordinator.Do.
	time.Sleep(80 * time.Millisecond)

	// Mutate rules while DirectApply is waiting to enter coordinator.Do.
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:      "drift-rule",
		Name:    "Drift Rule",
		Group:   "Test",
		Enabled: true,
		Domains: []string{"drift.example.test"},
	}); err != nil {
		close(release)
		t.Fatalf("upsert drift rule: %v", err)
	}
	close(release)

	applyErr := <-applyDone
	var apiErr *v1.APIError
	if !errors.As(applyErr, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict || !apiErr.Retryable {
		t.Fatalf("expected retryable ErrCodePlanConflict on rulesVer drift during DirectApply, got: %v", applyErr)
	}

	// Now verify LoopbackIP drift during DirectApply also returns retryable ErrCodePlanConflict.
	started2 := make(chan struct{})
	release2 := make(chan struct{})
	go func() {
		_ = d.coordinator.Do(ctx, "blocker-2", func() error {
			close(started2)
			<-release2
			return nil
		})
	}()
	<-started2

	applyDone2 := make(chan error, 1)
	go func() {
		_, aerr := d.DirectApply(ctx, v1.ProbeJobRequest{Source: "drift-lb-test"}, nil)
		applyDone2 <- aerr
	}()
	time.Sleep(80 * time.Millisecond)

	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.LoopbackIP = "127.0.0.2"
		return nil
	}); err != nil {
		close(release2)
		t.Fatalf("update loopbackIP: %v", err)
	}
	close(release2)

	applyErr2 := <-applyDone2
	apiErr = nil
	if !errors.As(applyErr2, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict || !apiErr.Retryable {
		t.Fatalf("expected retryable ErrCodePlanConflict on loopbackIP drift during DirectApply, got: %v", applyErr2)
	}
}

func TestSupportBundleScrubsRelativeQueryBasicAuthSlicesAndRedirect(t *testing.T) {
	// Direct helper checks for relative query params, Basic auth, Bearer auth, and nested slices.
	raw := "GET /api/v1/events?ticket=tkt12345&token=tok99&secret=sec77&key=k55&password=pw11 Authorization: Basic dXNlcjpwYXNz Authorization: Bearer tok123456789"
	scrubbed := scrubTextSecrets(raw)
	for _, leaked := range []string{"tkt12345", "tok99", "sec77", "k55", "pw11", "dXNlcjpwYXNz", "tok123456789"} {
		if strings.Contains(scrubbed, leaked) {
			t.Fatalf("scrubTextSecrets leaked %q in %q", leaked, scrubbed)
		}
	}
	// Normal prose containing the word "basic" must not be corrupted.
	prose := "basic mode enabled"
	if got := scrubTextSecrets(prose); got != prose {
		t.Fatalf("normal prose corrupted: got %q want %q", got, prose)
	}

	nested := scrubMapSecrets(map[string]any{
		"urls": []string{"/events?ticket=s1", "https://u:p@example.com/x?token=s2"},
		"anySlice": []any{
			"Authorization: Basic c2VjcmV0",
			map[string]any{"inner": "/path?password=hunter2"},
			[]string{"Bearer supersecret1234"},
		},
	})
	urls := nested["urls"].([]string)
	if strings.Contains(urls[0], "s1") || strings.Contains(urls[1], "s2") || strings.Contains(urls[1], "u:p") {
		t.Fatalf("[]string slice not scrubbed: %+v", urls)
	}
	anySlice := nested["anySlice"].([]any)
	if strings.Contains(anySlice[0].(string), "c2VjcmV0") {
		t.Fatalf("[]any string element not scrubbed: %+v", anySlice)
	}
	if strings.Contains(anySlice[1].(map[string]any)["inner"].(string), "hunter2") {
		t.Fatalf("[]any nested map not scrubbed: %+v", anySlice)
	}
	if strings.Contains(anySlice[2].([]string)[0], "supersecret1234") {
		t.Fatalf("[]any nested []string not scrubbed: %+v", anySlice)
	}
}

func TestJobReporterIgnoresProgressAfterTerminalState(t *testing.T) {
	bus := NewEventBus()
	mgr := NewJobManager(bus)

	var capturedRep JobReporter
	snap, err := mgr.Start("probe", "test", "", "fp-1", func(_ context.Context, rep JobReporter) (any, error) {
		capturedRep = rep
		rep.Progress("probe", 1, 1, "working")
		return "done", nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	mgr.WaitAll(2 * time.Second)

	finalSnap, ok := mgr.Get(snap.JobID)
	if !ok || finalSnap.Status != v1.JobCompleted {
		t.Fatalf("expected completed job, got %+v", finalSnap)
	}
	seqBefore := finalSnap.Seq

	// Late progress call after completion must be ignored completely.
	capturedRep.Progress("stale-phase", 0, 1, "should-be-ignored")

	afterSnap, _ := mgr.Get(snap.JobID)
	if afterSnap.Seq != seqBefore || afterSnap.Phase != "completed" || afterSnap.Message != "Completed" {
		t.Fatalf("jobReporter.Progress mutated terminal job: before=%+v after=%+v", finalSnap, afterSnap)
	}
}

func TestIPUpdaterSubscriptionFeedIsolationOnDelete(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("104.22.99.77\n"))
	}))
	defer feedSrv.Close()

	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	ctx := context.Background()
	_, err = d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		IPAutoUpdate: &v1.IPAutoUpdatePatch{
			Enabled:               boolPtr(false),
			RefreshCloudflarePool: boolPtr(false),
			ProbeOnUpdate:         boolPtr(false),
			ApplyOnUpdate:         boolPtr(false),
		},
	})
	if err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	d.IPUpdater().Stop()

	// Register a subscription feed and run IPUpdater.
	d.cfPool.SetSubscriptionFeeds("sub-ephemeral", []string{feedSrv.URL + "/sub.txt"})
	d.IPUpdater().RunNow(ctx)

	cfg, _ := d.ConfigStore().Snapshot()
	contains := func(list []string, target string) bool {
		for _, item := range list {
			if item == target {
				return true
			}
		}
		return false
	}
	if !contains(d.cfPool.Candidates(ctx, cfg.Probe, false), "104.22.99.77") {
		t.Fatal("expected subscription feed IP 104.22.99.77 to appear after IPUpdater run")
	}

	// Clearing the deleted subscription's feeds must immediately remove 104.22.99.77
	// (proving it was kept in subFeedIPs[subID] and NEVER leaked into extraFeedIPs).
	d.cfPool.SetSubscriptionFeeds("sub-ephemeral", nil)
	if contains(d.cfPool.Candidates(ctx, cfg.Probe, false), "104.22.99.77") {
		t.Fatal("deleted subscription feed IP persisted in extraFeedIPs!")
	}
}
