package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/control"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func newTestDaemonAndServer(t *testing.T) (*runtime.Daemon, *httptest.Server, string, string) {
	t.Helper()
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := runtime.NewDaemon(runtime.DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	d.IPUpdater().Stop()
	// Disable DNS flush and speed up probes for deterministic offline tests.
	if _, _, err := d.ConfigStore().Update(context.Background(), nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		c.Probe.TimeoutMs = 40
		c.Probe.ResolveTimeoutMs = 100
		c.Probe.Samples = 1
		c.Probe.Rounds = 1
		c.Probe.ICMP = false
		c.Probe.TLSCheck = false
		c.Probe.CloudflareOptimize = false
		c.Speed.Seconds = 1
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Type: "system", Address: "system"}}
		return nil
	}); err != nil {
		t.Fatalf("update test config: %v", err)
	}
	// Reload runtime DNS cascade and limiter snapshots from the updated test config.
	if _, err := d.UpdateConfig(context.Background(), v1.ConfigPatchRequest{}); err != nil {
		t.Fatalf("reload test runtime snapshot: %v", err)
	}

	secret := "test-control-secret-features"
	srv := control.NewServer(control.Options{
		Daemon: d,
		Secret: secret,
		RateLimits: control.RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = d.Close(context.Background())
	})
	return d, ts, secret, hostsFile
}

func doAPIJSON(t *testing.T, method, url, secret string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func TestSpeedTestSchedulerLifecycleReconfigureAndEvents(t *testing.T) {
	d, _, _, _ := newTestDaemonAndServer(t)
	ctx := context.Background()

	// Initial state: disabled & stopped, default interval 3600.
	st0 := d.SpeedTestScheduler().Status()
	if st0.Running || st0.Enabled || st0.IntervalSec != 3600 {
		t.Fatalf("unexpected initial SpeedTestScheduler status: %+v", st0)
	}

	// Subscribe to SSE events to verify speedtest.event notifications.
	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	// Start scheduler manually.
	st1 := d.SpeedTestScheduler().Start()
	if !st1.Running || st1.NextRunAt.IsZero() {
		t.Fatalf("expected running status with nextRunAt after Start: %+v", st1)
	}
	if len(st1.RecentEvents) == 0 || st1.RecentEvents[len(st1.RecentEvents)-1].Kind != "started" {
		t.Fatalf("expected 'started' event recorded, got %+v", st1.RecentEvents)
	}

	waitForEvent := func(wantKind string) v1.SpeedTestScheduleStatus {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case evt := <-ch:
				if evt.Type == "speedtest.event" {
					if payload, ok := evt.Payload.(v1.SpeedTestScheduleStatus); ok {
						if len(payload.RecentEvents) > 0 && payload.RecentEvents[len(payload.RecentEvents)-1].Kind == wantKind {
							return payload
						}
					}
				}
			case <-deadline:
				t.Fatalf("timed out waiting for speedtest.event kind=%q", wantKind)
			}
		}
	}

	waitForEvent("started")

	// Stop scheduler cleanly.
	st2 := d.SpeedTestScheduler().Stop()
	if st2.Running || !st2.NextRunAt.IsZero() {
		t.Fatalf("expected stopped status after Stop: %+v", st2)
	}
	waitForEvent("stopped")

	// Reconfigure via UpdateConfig: enabling starts the loop and clamps intervalSec.
	enabled := true
	interval := 120
	applyOnSuccess := false
	resp, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SpeedTestSchedule: &v1.SpeedTestSchedulePatch{
			Enabled:        &enabled,
			IntervalSec:    &interval,
			ApplyOnSuccess: &applyOnSuccess,
		},
	})
	if err != nil {
		t.Fatalf("UpdateConfig enable speedTestSchedule: %v", err)
	}
	if !resp.Config.SpeedTestSchedule.Enabled || resp.Config.SpeedTestSchedule.IntervalSec != 120 {
		t.Fatalf("unexpected updated config: %+v", resp.Config.SpeedTestSchedule)
	}
	st3 := d.SpeedTestScheduler().Status()
	if !st3.Running || st3.IntervalSec != 120 {
		t.Fatalf("expected scheduler running after UpdateConfig enable: %+v", st3)
	}
	waitForEvent("started")

	// Snapshot must include SpeedTestSchedule.
	snap := d.Snapshot(ctx)
	if !snap.SpeedTestSchedule.Running || snap.SpeedTestSchedule.IntervalSec != 120 {
		t.Fatalf("Snapshot missing SpeedTestSchedule status: %+v", snap.SpeedTestSchedule)
	}

	// Disabling via partial UpdateConfig stops the loop while preserving IntervalSec.
	disabled := false
	resp2, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SpeedTestSchedule: &v1.SpeedTestSchedulePatch{
			Enabled: &disabled,
		},
	})
	if err != nil {
		t.Fatalf("UpdateConfig disable speedTestSchedule: %v", err)
	}
	if resp2.Config.SpeedTestSchedule.Enabled || resp2.Config.SpeedTestSchedule.IntervalSec != 120 {
		t.Fatalf("expected disabled with preserved interval=120, got %+v", resp2.Config.SpeedTestSchedule)
	}
	if d.SpeedTestScheduler().Status().Running {
		t.Fatal("expected SpeedTestScheduler stopped after disabling in config")
	}
	waitForEvent("stopped")
}

func TestControlAPIHostsRawEndpoints(t *testing.T) {
	d, ts, secret, hostsFile := newTestDaemonAndServer(t)

	// 1. GET /api/v1/hosts/raw
	resp, raw := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/hosts/raw", secret, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /hosts/raw status=%d body=%s", resp.StatusCode, string(raw))
	}
	var doc v1.HostsRawDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode HostsRawDocument: %v", err)
	}
	if !doc.Writable || doc.Digest == "" || !strings.Contains(doc.Content, "127.0.0.1 localhost") || doc.Path != hostsFile {
		t.Fatalf("unexpected HostsRawDocument: %+v", doc)
	}

	// 2. PUT /api/v1/hosts/raw with invalid syntax -> 400 VALIDATION_FAILED
	respBad, rawBad := doAPIJSON(t, http.MethodPut, ts.URL+"/api/v1/hosts/raw", secret, v1.HostsRawWriteRequest{
		Content:        "127.0.0.1 localhost\nnot-an-ip bad.example.test\n",
		ExpectedDigest: doc.Digest,
	})
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad syntax, got %d body=%s", respBad.StatusCode, string(rawBad))
	}
	var errEnv v1.ErrorEnvelope
	_ = json.Unmarshal(rawBad, &errEnv)
	if errEnv.Error.Code != v1.ErrCodeValidationFailed || !strings.Contains(errEnv.Error.Message, "line 2") {
		t.Fatalf("expected VALIDATION_FAILED mentioning line 2, got %+v", errEnv.Error)
	}

	// 3. PUT /api/v1/hosts/raw with stale expectedDigest -> 409 VERSION_CONFLICT
	respConflict, rawConflict := doAPIJSON(t, http.MethodPut, ts.URL+"/api/v1/hosts/raw", secret, v1.HostsRawWriteRequest{
		Content:        "127.0.0.1 localhost\n104.16.132.229 test.example.com\n",
		ExpectedDigest: "deadbeef",
	})
	if respConflict.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for stale digest, got %d body=%s", respConflict.StatusCode, string(rawConflict))
	}
	errEnv = v1.ErrorEnvelope{}
	_ = json.Unmarshal(rawConflict, &errEnv)
	if errEnv.Error.Code != v1.ErrCodeVersionConflict {
		t.Fatalf("expected VERSION_CONFLICT, got %+v", errEnv.Error)
	}

	// Subscribe to verify hosts.applied SSE event on successful manual write.
	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	// 4. PUT /api/v1/hosts/raw valid write with backup=true and flushDns=false
	backupTrue := true
	flushFalse := false
	newContent := "127.0.0.1 localhost\n#networkhelper-start\n104.16.132.229 manual.example.com # rule:manual\n#networkhelper-end\n"
	respOK, rawOK := doAPIJSON(t, http.MethodPut, ts.URL+"/api/v1/hosts/raw", secret, v1.HostsRawWriteRequest{
		Content:        newContent,
		ExpectedDigest: doc.Digest,
		CreateBackup:   &backupTrue,
		FlushDNS:       &flushFalse,
	})
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("PUT /hosts/raw status=%d body=%s", respOK.StatusCode, string(rawOK))
	}
	var outcome v1.ApplyOutcome
	if err := json.Unmarshal(rawOK, &outcome); err != nil {
		t.Fatalf("decode ApplyOutcome: %v", err)
	}
	if outcome.Action != "manual" || !outcome.Success || !outcome.HostsCommitted || outcome.EntryCount != 1 || outcome.Flush.Status != "skipped" {
		t.Fatalf("unexpected manual write outcome: %+v", outcome)
	}

	// Verify hosts.applied SSE event emitted (skipping interleaved log.entry events).
	deadline := time.After(time.Second)
	gotApplied := false
	for !gotApplied {
		select {
		case evt := <-ch:
			if evt.Type == "hosts.applied" {
				gotApplied = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for hosts.applied SSE event")
		}
	}

	// Verify GET /api/v1/hosts/raw reflects updated content and digest.
	resp2, raw2 := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/hosts/raw", secret, nil)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("GET /hosts/raw after write status=%d", resp2.StatusCode)
	}
	var doc2 v1.HostsRawDocument
	_ = json.Unmarshal(raw2, &doc2)
	if doc2.Digest == doc.Digest || !strings.Contains(doc2.Content, "manual.example.com") {
		t.Fatalf("expected updated raw hosts document, got %+v", doc2)
	}
}

func TestControlAPISpeedTestAndCDNRefreshEndpoints(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	d, ts, secret, _ := newTestDaemonAndServer(t)
	ctx := context.Background()

	// Disable built-in rules and seed one fast offline rule so POST /api/v1/speed-test/run completes quickly.
	rules, _, _ := d.RuleStore().Snapshot()
	for _, r := range rules {
		if r.Enabled {
			f := false
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: &f})
		}
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:        "speed-test-rule",
		Name:      "Speed Test Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"speed-test.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}

	// 1. GET /api/v1/speed-test/status
	resp, raw := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/speed-test/status", secret, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /speed-test/status status=%d body=%s", resp.StatusCode, string(raw))
	}
	var st v1.SpeedTestScheduleStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Running {
		t.Fatalf("expected stopped initially, got %+v", st)
	}

	// 2. POST /api/v1/speed-test/start -> running=true
	respStart, rawStart := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/speed-test/start", secret, map[string]any{})
	if respStart.StatusCode != http.StatusOK {
		t.Fatalf("POST /speed-test/start status=%d body=%s", respStart.StatusCode, string(rawStart))
	}
	_ = json.Unmarshal(rawStart, &st)
	if !st.Running {
		t.Fatalf("expected running after start, got %+v", st)
	}

	// 3. POST /api/v1/speed-test/stop -> running=false
	respStop, rawStop := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/speed-test/stop", secret, map[string]any{})
	if respStop.StatusCode != http.StatusOK {
		t.Fatalf("POST /speed-test/stop status=%d body=%s", respStop.StatusCode, string(rawStop))
	}
	_ = json.Unmarshal(rawStop, &st)
	if st.Running {
		t.Fatalf("expected stopped after stop, got %+v", st)
	}

	// 4. POST /api/v1/speed-test/run -> 202 JobSnapshot, updates runCount on completion
	respRun, rawRun := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/speed-test/run", secret, map[string]any{})
	if respRun.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /speed-test/run status=%d body=%s", respRun.StatusCode, string(rawRun))
	}
	var job v1.JobSnapshot
	if err := json.Unmarshal(rawRun, &job); err != nil {
		t.Fatalf("decode JobSnapshot: %v", err)
	}
	if job.JobID == "" || job.Kind != "probe" || job.Source != "speed-scheduler" {
		t.Fatalf("unexpected speed-test job snapshot: %+v", job)
	}

	// Wait for async job completion and verify telemetry updated.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cur, ok := d.Jobs().Get(job.JobID)
		if ok && (cur.Status == v1.JobCompleted || cur.Status == v1.JobFailed || cur.Status == v1.JobCanceled) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	afterSt := d.SpeedTestScheduler().Status()
	if afterSt.RunCount < 1 || afterSt.LastRunAt.IsZero() {
		t.Fatalf("expected SpeedTestScheduler telemetry updated after RunNow, got %+v", afterSt)
	}

	// 5. Verify JOB_BUSY (409) when another job is already running.
	blockerStarted := make(chan struct{})
	releaseBlocker := make(chan struct{})
	_, err := d.Jobs().Start("probe", "test", "", "blocker-fp", func(jobCtx context.Context, _ runtime.JobReporter) (any, error) {
		close(blockerStarted)
		select {
		case <-releaseBlocker:
		case <-jobCtx.Done():
		}
		return nil, nil
	})
	if err != nil {
		t.Fatalf("start blocker job: %v", err)
	}
	<-blockerStarted

	respBusy, rawBusy := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/speed-test/run", secret, map[string]any{})
	close(releaseBlocker)
	d.Jobs().WaitAll(2 * time.Second)
	if respBusy.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 JOB_BUSY when another job is active, got %d body=%s", respBusy.StatusCode, string(rawBusy))
	}
	var busyEnv v1.ErrorEnvelope
	_ = json.Unmarshal(rawBusy, &busyEnv)
	if busyEnv.Error.Code != v1.ErrCodeJobBusy {
		t.Fatalf("expected JOB_BUSY error code, got %+v", busyEnv.Error)
	}

	// 6. POST /api/v1/cloudflare/refresh?provider=<id> validation & selective refresh.
	respInvalidProv, _ := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/cloudflare/refresh?provider=unknown", secret, map[string]any{})
	if respInvalidProv.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown provider query param, got %d", respInvalidProv.StatusCode)
	}

	fastlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"addresses":["151.101.88.0/24"]}`))
	}))
	defer fastlySrv.Close()

	cdnSrcs := map[string]string{netprobe.CDNProviderFastly: fastlySrv.URL + "/ips"}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{CDNSources: &cdnSrcs}); err != nil {
		t.Fatalf("UpdateConfig CDNSources: %v", err)
	}

	respFastly, rawFastly := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/cloudflare/refresh?provider=fastly", secret, map[string]any{})
	if respFastly.StatusCode != http.StatusOK {
		t.Fatalf("POST /cloudflare/refresh?provider=fastly status=%d body=%s", respFastly.StatusCode, string(rawFastly))
	}
	var cfSt v1.CloudflarePoolStatus
	if err := json.Unmarshal(rawFastly, &cfSt); err != nil {
		t.Fatalf("decode CloudflarePoolStatus: %v", err)
	}
	foundFastlyRemote := false
	for _, prov := range cfSt.Providers {
		if prov.ID == netprobe.CDNProviderFastly && prov.Origin == "remote" {
			foundFastlyRemote = true
		}
	}
	if !foundFastlyRemote {
		t.Fatalf("expected fastly provider refreshed to origin=remote, got %+v", cfSt.Providers)
	}

	// 7. POST /api/v1/cloudflare/refresh without ?provider refreshes all configured public providers concurrently.
	allSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf":
			_, _ = w.Write([]byte("104.16.20.0/24\n"))
		case "/fastly":
			_, _ = w.Write([]byte(`{"addresses":["151.101.90.0/24"]}`))
		case "/cloudfront":
			_, _ = w.Write([]byte(`{"CLOUDFRONT_GLOBAL_IP_LIST":["13.32.20.0/24"]}`))
		case "/gcore":
			_, _ = w.Write([]byte(`{"addresses":["92.223.90.0/24"]}`))
		case "/bunny":
			_, _ = w.Write([]byte(`["185.152.64.55"]`))
		case "/google-gfe":
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"142.250.20.0/24"}]}`))
		case "/azure-frontdoor":
			_, _ = w.Write([]byte("13.107.246.0/24\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer allSrv.Close()

	allSources := map[string]string{
		netprobe.CDNProviderCloudflare:     allSrv.URL + "/cf",
		netprobe.CDNProviderFastly:         allSrv.URL + "/fastly",
		netprobe.CDNProviderCloudFront:     allSrv.URL + "/cloudfront",
		netprobe.CDNProviderGcore:          allSrv.URL + "/gcore",
		netprobe.CDNProviderBunny:          allSrv.URL + "/bunny",
		netprobe.CDNProviderGoogleGFE:      allSrv.URL + "/google-gfe",
		netprobe.CDNProviderAzureFrontDoor: allSrv.URL + "/azure-frontdoor",
	}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{CDNSources: &allSources}); err != nil {
		t.Fatalf("UpdateConfig all CDNSources: %v", err)
	}

	respAll, rawAll := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/cloudflare/refresh", secret, map[string]any{})
	if respAll.StatusCode != http.StatusOK {
		t.Fatalf("POST /cloudflare/refresh (all) status=%d body=%s", respAll.StatusCode, string(rawAll))
	}
	var allSt v1.CloudflarePoolStatus
	if err := json.Unmarshal(rawAll, &allSt); err != nil {
		t.Fatalf("decode all CloudflarePoolStatus: %v", err)
	}
	if len(allSt.Providers) != 8 {
		t.Fatalf("expected 8 CDN providers, got %d", len(allSt.Providers))
	}
	for _, prov := range allSt.Providers {
		if prov.ID == netprobe.CDNProviderAkamai {
			if prov.Origin != "builtin" {
				t.Fatalf("expected akamai builtin, got %+v", prov)
			}
			continue
		}
		if prov.Origin != "remote" {
			t.Fatalf("expected provider %s refreshed to remote, got %+v", prov.ID, prov)
		}
	}

	// 8. Verify typed v1.Client SDK wrappers for the new endpoints.
	cli := v1.NewClient(ts.URL, v1.WithSecret(secret))
	defer cli.Close()
	if rawDoc, err := cli.GetHostsRaw(ctx); err != nil || rawDoc.Digest == "" {
		t.Fatalf("client.GetHostsRaw: doc=%+v err=%v", rawDoc, err)
	}
	if stSDK, err := cli.SpeedTestStatus(ctx); err != nil || stSDK.RunCount < 1 {
		t.Fatalf("client.SpeedTestStatus: st=%+v err=%v", stSDK, err)
	}
}

func TestSpeedTestSchedulerRunNowRespectsApplyOnSuccess(t *testing.T) {
	d, ts, secret, _ := newTestDaemonAndServer(t)
	ctx := context.Background()

	// Disable rules so the scheduled apply job finishes immediately offline.
	rules, _, _ := d.RuleStore().Snapshot()
	for _, r := range rules {
		if r.Enabled {
			f := false
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: &f})
		}
	}
	applyTrue := true
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SpeedTestSchedule: &v1.SpeedTestSchedulePatch{
			ApplyOnSuccess: &applyTrue,
		},
	}); err != nil {
		t.Fatalf("UpdateConfig applyOnSuccess=true: %v", err)
	}

	resp, raw := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/speed-test/run", secret, map[string]any{})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /speed-test/run status=%d body=%s", resp.StatusCode, string(raw))
	}
	var job v1.JobSnapshot
	if err := json.Unmarshal(raw, &job); err != nil {
		t.Fatalf("decode JobSnapshot: %v", err)
	}
	d.Jobs().WaitAll(2 * time.Second)
	if job.Kind != "apply" {
		t.Fatalf("CORE-L3: expected JobSnapshot.Kind='apply' when applyOnSuccess=true, got %q", job.Kind)
	}
}
