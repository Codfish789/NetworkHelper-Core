package runtime

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSchedulerAndIPUpdaterIntervalBounds(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)

	// Scheduler.Start rejects out-of-range and overflow intervals.
	for _, bad := range []int{-1, 5, 604801, 1 << 40} {
		v := bad
		if _, err := d.Scheduler().Start(v1.SchedulerStartRequest{RefreshIntervalSec: &v}); err == nil {
			t.Fatalf("expected Scheduler.Start to reject refreshIntervalSec=%d", bad)
		}
		if _, err := d.Scheduler().Start(v1.SchedulerStartRequest{HealthCheckSec: &v}); err == nil {
			t.Fatalf("expected Scheduler.Start to reject healthCheckSec=%d", bad)
		}
	}

	// computeAttemptSpacing enforces >= 30s minimum and never overflows on huge intervalSec.
	sp1, sp1Sec := computeAttemptSpacing(v1.IPAutoUpdateConfig{IntervalSec: 60, AttemptsPerInterval: 120})
	if sp1 < 30*time.Second || sp1Sec < 30 {
		t.Fatalf("expected computeAttemptSpacing >= 30s, got %v (%ds)", sp1, sp1Sec)
	}
	sp2, _ := computeAttemptSpacing(v1.IPAutoUpdateConfig{IntervalSec: 1 << 40, AttemptsPerInterval: 3})
	if sp2 <= 0 || sp2 > 604800*time.Second {
		t.Fatalf("expected overflow-clamped positive spacing, got %v", sp2)
	}

	// UpdateConfig rejects explicit out-of-range IPAutoUpdate.IntervalSec (including 0 and <60).
	for _, bad := range []int{0, 5, 604801} {
		v := bad
		if _, err := d.UpdateConfig(context.Background(), v1.ConfigPatchRequest{
			IPAutoUpdate: &v1.IPAutoUpdatePatch{IntervalSec: &v},
		}); err == nil {
			t.Fatalf("expected UpdateConfig to reject explicit ipAutoUpdate.intervalSec=%d", bad)
		}
	}
}

func TestRotatingLogFileStageFirstCooldownAndRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	rf := newRotatingLogFile(dir, v1.LoggingConfig{
		Level:       "info",
		FileEnabled: true,
		MaxFileMB:   1,
		MaxBackups:  2,
	})
	defer rf.Close()
	rf.setMaxBytes(64)

	now := time.Now()
	rf.nowFn = func() time.Time { return now }
	rf.rotateCooldown = 10 * time.Second

	// 1. Pre-seed a leftover core.log.rotating file from a simulated prior interrupted rotation.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "core.log.rotating"), []byte("interrupted-staging-data\n"), 0o600); err != nil {
		t.Fatalf("seed .rotating: %v", err)
	}
	rf.WriteLine([]byte(strings.Repeat("a", 80) + "\n"))
	rf.WriteLine([]byte("after-recovery\n"))

	// Leftover .rotating must be recovered into core.log.2 (shifted after active core.log rotated to .1).
	b1, err := os.ReadFile(filepath.Join(dir, "core.log.1"))
	if err != nil {
		t.Fatalf("read core.log.1: %v", err)
	}
	b2, err := os.ReadFile(filepath.Join(dir, "core.log.2"))
	if err != nil {
		t.Fatalf("read core.log.2: %v", err)
	}
	if !strings.Contains(string(b2), "interrupted-staging-data") {
		t.Fatalf("expected interrupted .rotating recovered to .2, got .1=%q .2=%q", string(b1), string(b2))
	}

	// 2. If staging fails (simulate directory blocking core.log.rotating), existing .1 and .2 backups MUST NOT be wiped,
	// and rotation failure must enter cooldown while continuing to append to core.log.
	_ = rf.Close()
	if err := os.Mkdir(filepath.Join(dir, "core.log.rotating"), 0o700); err != nil {
		t.Fatalf("mkdir rotating trap: %v", err)
	}
	rf.WriteLine([]byte(strings.Repeat("b", 80) + "\n"))
	rf.WriteLine([]byte("line-during-cooldown\n"))

	// Both backups must still exist intact!
	if got2, err := os.ReadFile(filepath.Join(dir, "core.log.2")); err != nil || !strings.Contains(string(got2), "interrupted-staging-data") {
		t.Fatalf("existing .2 backup was destroyed on failed rotation: err=%v content=%q", err, string(got2))
	}
	if _, err := os.Stat(filepath.Join(dir, "core.log.1")); err != nil {
		t.Fatalf("existing .1 backup was destroyed on failed rotation: %v", err)
	}
	_, _, lastErr := rf.Status()
	if lastErr == "" {
		t.Fatal("expected lastError recorded after failed rotation")
	}
	activeRaw, err := os.ReadFile(filepath.Join(dir, "core.log"))
	if err != nil || !strings.Contains(string(activeRaw), "line-during-cooldown") {
		t.Fatalf("expected active core.log to continue appending during cooldown, got err=%v content=%q", err, string(activeRaw))
	}

	// 3. Remove trap, advance clock past cooldown -> rotation succeeds and clears lastError.
	if err := os.Remove(filepath.Join(dir, "core.log.rotating")); err != nil {
		t.Fatalf("remove trap: %v", err)
	}
	now = now.Add(15 * time.Second)
	rf.WriteLine([]byte("post-cooldown-trigger\n"))
	_, _, lastErrAfter := rf.Status()
	if lastErrAfter != "" {
		t.Fatalf("expected lastError cleared after successful post-cooldown rotation, got %q", lastErrAfter)
	}
}

func TestLogLineStripsANSIAndControlChars(t *testing.T) {
	entry := v1.LogEntry{
		Seq:       1,
		Timestamp: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Level:     "warn",
		Component: "ctrl\x1b[31m\ncomp",
		Message:   "hello \x1b]0;title\x07\x1b[2Jworld\x07\x7f\u0085\u2028\u2029",
		Fields: map[string]any{
			"bad\x1b[32mkey": "val\x1b[31m\x00\u2028ok",
		},
	}
	line := formatLogLine(entry)
	// Strip only the single trailing newline for inspection.
	trimmed := strings.TrimSuffix(line, "\n")
	if strings.ContainsAny(trimmed, "\r\n\x1b\x00\x07\x7f") {
		t.Fatalf("formatted log line retained raw control/ESC bytes: %q", line)
	}
	if strings.ContainsRune(trimmed, '\u0085') || strings.ContainsRune(trimmed, '\u2028') || strings.ContainsRune(trimmed, '\u2029') {
		t.Fatalf("formatted log line retained C1/Unicode line separators: %q", line)
	}
	if strings.Contains(trimmed, "[31m") || strings.Contains(trimmed, "]0;title") {
		t.Fatalf("formatted log line retained ANSI CSI/OSC payload: %q", line)
	}
}

func TestSyntheticLocalTCPBatchExpansionAndDigestInvalidation(t *testing.T) {
	// 1. Batch with >=4 reachable candidates and median TCP < 8ms expands TLS probe budget beyond MaxTLSProbes.
	var tunMetrics []v1.CandidateMetric
	for i := 0; i < 20; i++ {
		tunMetrics = append(tunMetrics, v1.CandidateMetric{
			IP:           "104.16.0.1",
			TCPReachable: true,
			TCPLatencyMs: 1.5 + float64(i%3)*0.5,
		})
	}
	if !looksLikeSyntheticLocalTCPBatch(tunMetrics) {
		t.Fatal("expected TUN-like sub-8ms TCP batch to be detected")
	}
	if got := effectiveTLSProbeLimit(tunMetrics, 8); got != 20 {
		t.Fatalf("expected expanded TLS probe limit=20 under synthetic local TCP, got %d", got)
	}

	// Normal direct batch (median 35ms) keeps configured MaxTLSProbes=8.
	var directMetrics []v1.CandidateMetric
	for i := 0; i < 20; i++ {
		directMetrics = append(directMetrics, v1.CandidateMetric{
			IP:           "104.16.0.1",
			TCPReachable: true,
			TCPLatencyMs: 30.0 + float64(i),
		})
	}
	if looksLikeSyntheticLocalTCPBatch(directMetrics) {
		t.Fatal("expected normal 30-50ms batch NOT to trigger synthetic local TCP")
	}
	if got := effectiveTLSProbeLimit(directMetrics, 8); got != 8 {
		t.Fatalf("expected normal batch TLS limit=8, got %d", got)
	}

	// 2. probeConfigDigest includes Speed.ProbeURL, CloudflareSource, and CDNSources;
	// d.ruleProbeSignature tracks cfPool.ContentDigest() (changes on pool content updates,
	// stays stable when content is unchanged).
	d, _ := newRuntimeTestDaemon(t)
	cfgBase, _ := d.ConfigStore().Snapshot()
	d0 := probeConfigDigest(cfgBase)

	cfgSpeed := config.Clone(cfgBase)
	cfgSpeed.Speed.ProbeURL = "https://{domain}/custom-probe.bin"
	if probeConfigDigest(cfgSpeed) == d0 {
		t.Fatal("expected probeConfigDigest to change when Speed.ProbeURL changes")
	}

	cfgCFSrc := config.Clone(cfgBase)
	cfgCFSrc.Probe.CloudflareSource = "https://example.com/cf-ips"
	if probeConfigDigest(cfgCFSrc) == d0 {
		t.Fatal("expected probeConfigDigest to change when CloudflareSource changes")
	}

	cfgCDNSrc := config.Clone(cfgBase)
	cfgCDNSrc.Probe.CDNSources = map[string]string{netprobe.CDNProviderFastly: "https://example.com/fastly.json"}
	if probeConfigDigest(cfgCDNSrc) == d0 {
		t.Fatal("expected probeConfigDigest to change when CDNSources changes")
	}

	rule := v1.Rule{ID: "sig-gen", Name: "Sig", Group: "Test", Enabled: true, ForceCloudflare: true, Domains: []string{"sig.invalid"}}
	nonCDNRule := v1.Rule{ID: "sig-static", Name: "Static", Group: "Test", Enabled: true, Domains: []string{"static.invalid"}}
	cfgWithCF := config.Clone(cfgBase)
	cfgWithCF.Probe.CloudflareOptimize = true
	sigBefore := d.ruleProbeSignature(rule, cfgWithCF)
	staticBefore := d.ruleProbeSignature(nonCDNRule, cfgWithCF)
	d.cfPool.InvalidateProviders(netprobe.CDNProviderFastly)
	if sigUnchanged := d.ruleProbeSignature(rule, cfgWithCF); sigUnchanged != sigBefore {
		t.Fatalf("expected ruleProbeSignature to remain stable when pool content is unchanged: before=%q after=%q", sigBefore, sigUnchanged)
	}
	d.cfPool.SetSubscriptionIPs("sub-sig-test", []string{"104.18.12.34"})
	sigAfter := d.ruleProbeSignature(rule, cfgWithCF)
	if sigBefore == sigAfter {
		t.Fatalf("expected ruleProbeSignature to change after cfPool content update: %q", sigBefore)
	}
	if staticAfter := d.ruleProbeSignature(nonCDNRule, cfgWithCF); staticAfter != staticBefore {
		t.Fatalf("expected non-CDN ruleProbeSignature to stay stable after cfPool update: before=%q after=%q", staticBefore, staticAfter)
	}
}

func TestDirectApplyAndSpeedSchedulerPreserveHostsOnZeroCandidates(t *testing.T) {
	d, hostsFile := newRuntimeTestDaemon(t)
	ctx := context.Background()

	// Seed existing managed hosts block that must be preserved during an outage.
	seededHosts := "127.0.0.1 localhost\n#networkhelper-start\n104.16.132.229 preserve.invalid # rule:outage-rule\n#networkhelper-end\n"
	if err := os.WriteFile(hostsFile, []byte(seededHosts), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	// Disable all other rules and configure one rule that is guaranteed to yield zero candidates (dead static IP + port 1, offline).
	rules, _, _ := d.RuleStore().Snapshot()
	for _, r := range rules {
		if r.Enabled {
			f := false
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: &f})
		}
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:        "outage-rule",
		Name:      "Outage Rule",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"preserve.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}); err != nil {
		t.Fatalf("upsert outage-rule: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = true
		c.Modes.SNIGuard = false
		c.Hosts.FlushDNS = false
		c.Probe.TimeoutMs = 60
		c.Probe.ResolveTimeoutMs = 60
		c.Probe.Samples = 1
		c.Probe.Rounds = 1
		c.Probe.ICMP = false
		c.Probe.TLSCheck = true
		c.Probe.CloudflareOptimize = false
		c.Speed.Seconds = 1
		c.FallbackToSystem = false
		c.Resolvers = []v1.ResolverConfig{{Type: "system", Address: "system"}}
		c.SpeedTestSchedule.ApplyOnSuccess = true
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}
	d.rebuildRuntimeSnapshot()

	// 1. DirectApply under hosts_optimize must fail safely and preserve existing managed hosts entries.
	_, err := d.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "scheduler"}, nil)
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || !apiErr.Retryable || !strings.Contains(apiErr.Message, "preserving existing hosts entries") {
		t.Fatalf("expected retryable preservation error on zero-candidate DirectApply, got %v", err)
	}
	afterDirect, _ := os.ReadFile(hostsFile)
	if !strings.Contains(string(afterDirect), "104.16.132.229 preserve.invalid") {
		t.Fatalf("DirectApply wiped existing managed hosts entries:\n%s", string(afterDirect))
	}

	// 2. SpeedTestScheduler with ApplyOnSuccess=true must NOT wipe hosts when tested == 0.
	d.SpeedTestScheduler().executeScheduled(ctx)
	afterSpeed, _ := os.ReadFile(hostsFile)
	if !strings.Contains(string(afterSpeed), "104.16.132.229 preserve.invalid") {
		t.Fatalf("SpeedTestScheduler wiped existing managed hosts entries on tested==0:\n%s", string(afterSpeed))
	}
	if st := d.SpeedTestScheduler().Status(); st.LastError == "" {
		t.Fatalf("expected SpeedTestScheduler LastError recorded when tested==0 and applyOnSuccess=true")
	}
}

func TestSpeedTestRunNowMutualExclusionAndPersistStateSerialization(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	// Simulate an active scheduled speed test holding runActive.
	d.SpeedTestScheduler().runActive.Store(true)
	_, err := d.SpeedTestScheduler().RunNow(ctx)
	d.SpeedTestScheduler().runActive.Store(false)
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeJobBusy {
		t.Fatalf("expected 409 JOB_BUSY when runActive is already held, got %v", err)
	}

	// Concurrent persistState calls must serialize cleanly under stateSaveMu without corruption.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs <- d.persistState(ctx, true, true, []v1.HostsEntry{
				{Domain: "concurrent.example.com", IP: "104.16.132.229", RuleID: "r1"},
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for perr := range errs {
		if perr != nil {
			t.Fatalf("concurrent persistState failed: %v", perr)
		}
	}
}

func TestWriteHostsRawMarkersRequiredDigestAndCombinedPruning(t *testing.T) {
	d, hostsFile := newRuntimeTestDaemon(t)
	ctx := context.Background()
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		return nil
	}); err != nil {
		t.Fatalf("disable flushDNS: %v", err)
	}

	doc, err := d.ReadHostsRaw()
	if err != nil {
		t.Fatalf("ReadHostsRaw: %v", err)
	}

	// 1. Missing expectedDigest must be rejected when hosts file exists.
	_, err = d.WriteHostsRaw(ctx, v1.HostsRawWriteRequest{
		Content: "127.0.0.1 localhost\n",
	})
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
		t.Fatalf("expected VALIDATION_FAILED when expectedDigest is omitted, got %v", err)
	}

	// 2. Broken / unclosed / duplicate managed markers must be rejected BEFORE writing.
	for _, broken := range []string{
		"127.0.0.1 localhost\n#networkhelper-start\n1.1.1.1 example.com\n",
		"127.0.0.1 localhost\n#networkhelper-end\n",
		"127.0.0.1 localhost\n#networkhelper-start\n#networkhelper-end\n#networkhelper-start\n#networkhelper-end\n",
	} {
		_, berr := d.WriteHostsRaw(ctx, v1.HostsRawWriteRequest{
			Content:        broken,
			ExpectedDigest: doc.Digest,
		})
		if !errors.As(berr, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
			t.Fatalf("expected VALIDATION_FAILED for malformed markers %q, got %v", broken, berr)
		}
	}

	// 3. In Combined mode, WriteHostsRaw must prune removed domains from d.optimizedUpstreams.
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = true
		c.Modes.SNIGuard = true
		return nil
	}); err != nil {
		t.Fatalf("enable combined mode in config: %v", err)
	}
	d.setOptimizedUpstreams(map[string][]string{
		"keep.example.com": {"104.16.132.229"},
		"drop.example.com": {"104.16.133.229"},
	})
	backupFalse := false
	flushFalse := false
	validCombined := "127.0.0.1 localhost\n#networkhelper-start\n127.0.0.1 keep.example.com # rule:r1\n#networkhelper-end\n"
	if _, err := d.WriteHostsRaw(ctx, v1.HostsRawWriteRequest{
		Content:        validCombined,
		ExpectedDigest: doc.Digest,
		CreateBackup:   &backupFalse,
		FlushDNS:       &flushFalse,
	}); err != nil {
		t.Fatalf("WriteHostsRaw valid combined: %v", err)
	}

	d.snapMu.RLock()
	_, hasKeep := d.optimizedUpstreams["keep.example.com"]
	_, hasDrop := d.optimizedUpstreams["drop.example.com"]
	d.snapMu.RUnlock()
	if !hasKeep || hasDrop {
		t.Fatalf("expected keep.example.com retained (%v) and drop.example.com pruned (%v)", hasKeep, hasDrop)
	}
	_ = hostsFile
}

func TestUpdateConfigInvalidatesCDNCacheOnSourceChange(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"addresses":["45.134.30.0/24"]}`))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"addresses":["45.134.40.0/24"]}`))
	}))
	defer srv2.Close()

	src1 := map[string]string{netprobe.CDNProviderFastly: srv1.URL + "/ips"}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{CDNSources: &src1}); err != nil {
		t.Fatalf("UpdateConfig src1: %v", err)
	}
	if _, err := d.CloudflareRefresh(ctx, netprobe.CDNProviderFastly); err != nil {
		t.Fatalf("CloudflareRefresh fastly: %v", err)
	}
	cacheFile := filepath.Join(d.dataDir, "cdn-pool-fastly.cache")
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("expected fastly disk cache created: %v", err)
	}
	genBefore := d.cfPool.Generation()

	// Updating CDNSources for fastly must invalidate fastly's disk cache and bump cfPool.Generation().
	src2 := map[string]string{netprobe.CDNProviderFastly: srv2.URL + "/ips"}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{CDNSources: &src2}); err != nil {
		t.Fatalf("UpdateConfig src2: %v", err)
	}
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatalf("expected old fastly disk cache invalidated on source change, err=%v", err)
	}
	if d.cfPool.Generation() <= genBefore {
		t.Fatalf("expected cfPool.Generation() bumped on CDNSources change (before=%d after=%d)", genBefore, d.cfPool.Generation())
	}
}
