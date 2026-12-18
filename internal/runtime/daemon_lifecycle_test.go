package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func newRuntimeTestDaemon(t *testing.T) (*Daemon, string) {
	t.Helper()
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	d.IPUpdater().Stop()
	t.Cleanup(func() { _ = d.Close(context.Background()) })
	return d, hostsFile
}

func TestProbeReuseCacheThreeRunsAndCDNConfigInvalidation(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	rule := v1.Rule{
		ID:        "reuse-test-rule",
		Name:      "Reuse Test",
		Group:     "Test",
		Enabled:   true,
		Domains:   []string{"reuse.invalid"},
		StaticIPs: []string{"1.1.1.1"},
		Port:      1,
	}

	cfg, _ := d.ConfigStore().Snapshot()
	cfg.Probe.TimeoutMs = 40
	cfg.Probe.Samples = 1
	cfg.Probe.Rounds = 1
	cfg.Probe.ICMP = false
	cfg.Probe.TLSCheck = false
	cfg.Probe.ReuseWithinMinutes = 30
	cfg.Probe.CloudflareOptimize = true
	cfg.FallbackToSystem = false

	sig1 := d.ruleProbeSignature(rule, cfg)

	// Run 1 produced Status="ok".
	run1 := v1.RuleProbeResult{
		RuleID:     rule.ID,
		RuleName:   rule.Name,
		Group:      rule.Group,
		Signature:  sig1,
		Status:     "ok",
		SelectedIP: "104.16.132.229",
		MeasuredAt: time.Now().UTC(),
	}

	// Run 2 must reuse Run 1 and return Status="reused".
	run2 := d.evaluateSingleRule(ctx, cfg, rule, map[string]v1.RuleProbeResult{rule.ID: run1}, 30*time.Minute, false, false)
	if !run2.Reused || run2.Status != "reused" || run2.SelectedIP != "104.16.132.229" {
		t.Fatalf("Run 2 failed to reuse Run 1: %+v", run2)
	}

	// Run 3 fed Run 2 (Status="reused") must STILL reuse instead of oscillating!
	run3 := d.evaluateSingleRule(ctx, cfg, rule, map[string]v1.RuleProbeResult{rule.ID: run2}, 30*time.Minute, false, false)
	if !run3.Reused || run3.Status != "reused" || run3.SelectedIP != "104.16.132.229" {
		t.Fatalf("Run 3 oscillated instead of reusing Run 2 (Status=reused): %+v", run3)
	}

	// Changing CDNCustomIPs / CloudflareOptimize / Score weights must change probeConfigDigest and invalidate cache.
	cfgCDNChanged := config.Clone(cfg)
	cfgCDNChanged.Probe.CDNCustomIPs = map[string][]string{
		netprobe.CDNProviderCloudflare: {"104.16.0.99"},
	}
	if probeConfigDigest(cfgCDNChanged) == probeConfigDigest(cfg) {
		t.Fatal("expected probeConfigDigest to change when CDNCustomIPs changes")
	}

	cfgOptChanged := config.Clone(cfg)
	cfgOptChanged.Probe.CloudflareOptimize = false
	if probeConfigDigest(cfgOptChanged) == probeConfigDigest(cfg) {
		t.Fatal("expected probeConfigDigest to change when CloudflareOptimize changes")
	}

	cfgScoreChanged := config.Clone(cfg)
	cfgScoreChanged.Score.LatencyWeight = 0.9
	if probeConfigDigest(cfgScoreChanged) == probeConfigDigest(cfg) {
		t.Fatal("expected probeConfigDigest to change when Score weights change")
	}
}

func TestUpdateConfigSNIGuardRollbackOnBindFailureAndAlignment(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	// Occupy a loopback TCP port so StartProxy bind fails deterministically across all OSes.
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupiedLn.Close()
	occupiedAddr := occupiedLn.Addr().String()
	httpOff := config.ProxyHTTPOff

	// 1. Enabling SNIGuard against an occupied port must fail with PROXY_NOT_READY and roll back SNIGuard=false.
	_, err = d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard:        boolPtr(true),
		ProxyListen:     strPtr(occupiedAddr),
		ProxyHTTPListen: &httpOff,
	})
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeProxyNotReady {
		t.Fatalf("expected PROXY_NOT_READY on occupied port bind failure, got: %v", err)
	}
	cfgAfterFail, _ := d.ConfigStore().Snapshot()
	if cfgAfterFail.Modes.SNIGuard {
		t.Fatal("expected SNIGuard to roll back to false after StartProxy bind failure")
	}
	if d.ProxyStatus().LastError == "" {
		t.Fatal("expected ProxyStatus.LastError to record bind failure")
	}

	// 2. Enabling SNIGuard with ProxyEnabled=false and ProxySNIMode="real" must align to Enabled=true and SNIMode="auto".
	resp, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard:        boolPtr(true),
		ProxyEnabled:    boolPtr(false),
		ProxySNIMode:    strPtr("real"),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
	})
	if err != nil {
		t.Fatalf("UpdateConfig(SNIGuard=true ephemeral): %v", err)
	}
	if !resp.Config.Proxy.Enabled {
		t.Fatal("expected SNIGuard=true to enforce Proxy.Enabled=true")
	}
	if resp.Config.Proxy.SNIMode != "auto" {
		t.Fatalf("expected SNIGuard=true to normalize Proxy.SNIMode='real' to 'auto', got %q", resp.Config.Proxy.SNIMode)
	}
	if !d.ProxyStatus().Running {
		t.Fatal("expected proxy running after SNIGuard enabled")
	}

	// 3. Direct RestartProxy failure after stopping a running proxy must publish "proxy.stopped".
	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	// Point stored config directly at occupiedAddr without triggering UpdateConfig rollback.
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Proxy.Listen = occupiedAddr
		return nil
	}); err != nil {
		t.Fatalf("mutate config listen: %v", err)
	}
	if err := d.RestartProxy(); err == nil {
		t.Fatal("expected RestartProxy to fail on occupied port")
	}
	if d.ProxyStatus().Running {
		t.Fatal("expected proxy to be stopped after failed restart")
	}

	gotStopped := false
	deadline := time.After(time.Second)
	for !gotStopped {
		select {
		case evt := <-ch:
			if evt.Type == "proxy.stopped" {
				gotStopped = true
			}
		case <-deadline:
			t.Fatal("expected proxy.stopped SSE event when RestartProxy stopped active listener and failed to rebind")
		}
	}
}

func TestDaemonCloseRestoresLoopbackHostsEvenWhenProxyAlreadyStopped(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	d.IPUpdater().Stop()
	ctx := context.Background()

	httpOff := config.ProxyHTTPOff
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(false),
		SNIGuard:        boolPtr(true),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
	}); err != nil {
		t.Fatalf("enable SNIGuard: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		return nil
	}); err != nil {
		t.Fatalf("disable flushDns: %v", err)
	}

	plan, err := d.BuildApplyPreview(ctx, v1.ProbeJobRequest{RuleIDs: []string{"steam-store"}}, nil)
	if err != nil {
		t.Fatalf("BuildApplyPreview: %v", err)
	}
	outcome, err := d.CommitPreviewPlan(ctx, plan.PlanID)
	if err != nil {
		t.Fatalf("CommitPreviewPlan: %v", err)
	}
	// Verify CA trust warning is appended when OS Root CA is not installed in test environment.
	if !d.CAStatus(ctx).SystemTrusted {
		hasCAWarn := false
		for _, w := range outcome.Warnings {
			if strings.Contains(w, "Root CA") {
				hasCAWarn = true
				break
			}
		}
		if !hasCAWarn {
			t.Fatalf("expected CA trust warning in ApplyOutcome.Warnings under SNIGuard, got %v", outcome.Warnings)
		}
	}

	// Simulate proxy having already stopped before Daemon.Close().
	_ = d.proxySrv.Stop()
	if d.ProxyStatus().Running {
		t.Fatal("expected proxy stopped prior to Close")
	}

	if err := d.Close(ctx); err != nil {
		t.Fatalf("Daemon.Close: %v", err)
	}

	rawHosts, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts after Close: %v", err)
	}
	if strings.Contains(string(rawHosts), "store.steampowered.com") {
		t.Fatalf("expected Daemon.Close to clean up loopback hosts even when proxy was already stopped, got:\n%s", string(rawHosts))
	}
}

func TestCloudflareRefreshPublishesSSEEvent(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("104.16.0.0/24\n104.17.0.0/24\n"))
	}))
	defer cfSrv.Close()

	d, _ := newRuntimeTestDaemon(t)
	if _, _, err := d.ConfigStore().Update(context.Background(), nil, func(c *v1.Config) error {
		c.Probe.CloudflareSource = cfSrv.URL + "/ips-v4"
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}

	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	st, err := d.CloudflareRefresh(context.Background(), netprobe.CDNProviderCloudflare)
	if err != nil {
		t.Fatalf("CloudflareRefresh: %v", err)
	}
	if st.PoolSize == 0 || st.Origin != "remote" {
		t.Fatalf("expected refreshed remote Cloudflare pool status: %+v", st)
	}

	select {
	case evt := <-ch:
		if evt.Type != "cloudflare.updated" {
			t.Fatalf("expected cloudflare.updated SSE event, got %q", evt.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for cloudflare.updated SSE event from CloudflareRefresh")
	}
}

func TestMultiCDNInterleavingBeforeMaxCandidates(t *testing.T) {
	// Mock DoH server returning both a Cloudflare IP and a Fastly IP for the target domain.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		txID := uint16(body[0])<<8 | uint16(body[1])
		qEnd := 12
		for qEnd < len(body) {
			l := int(body[qEnd])
			qEnd++
			if l == 0 {
				break
			}
			qEnd += l
		}
		qtype := uint16(body[qEnd])<<8 | uint16(body[qEnd+1])
		qSection := body[12 : qEnd+4]

		var resp []byte
		resp = append(resp, byte(txID>>8), byte(txID), 0x81, 0x80, 0, 1)
		if qtype == wire.TypeA {
			resp = append(resp, 0, 2, 0, 0, 0, 0)
			resp = append(resp, qSection...)
			for _, ipStr := range []string{"104.16.132.229", "151.101.1.69"} {
				ip4 := netip.MustParseAddr(ipStr).As4()
				resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ip4[0], ip4[1], ip4[2], ip4[3])
			}
		} else {
			resp = append(resp, 0, 0, 0, 0, 0, 0)
			resp = append(resp, qSection...)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	d, _ := newRuntimeTestDaemon(t)
	// Inject a loopback-permitted mock Cascade resolver directly for deterministic offline testing.
	mockCas := resolver.NewCascade(resolver.Options{
		Resolvers:        []v1.ResolverConfig{{Type: "doh", Address: dohSrv.URL + "/dns-query", Name: "mock-doh"}},
		FallbackToSystem: false,
		Concurrency:      2,
		NodeTimeout:      time.Second,
		HTTPClient:       dohSrv.Client(),
		AllowLoopback:    true,
	})
	d.snapMu.Lock()
	oldCas := d.dnsCascade
	d.dnsCascade = mockCas
	d.snapMu.Unlock()
	if oldCas != nil {
		oldCas.Close()
	}

	cfg, _ := d.ConfigStore().Snapshot()
	cfg.Probe.CloudflareOptimize = true
	cfg.Probe.CloudflareSource = "builtin"
	cfg.Probe.MaxCandidatesPerRule = 6
	cfg.Probe.TimeoutMs = 40
	cfg.Probe.Samples = 1
	cfg.Probe.Rounds = 1
	cfg.Probe.ICMP = false
	cfg.Probe.TLSCheck = false

	rule := v1.Rule{
		ID:      "multi-cdn-rule",
		Name:    "Multi CDN",
		Group:   "Test",
		Enabled: true,
		Domains: []string{"multi-cdn.example.test"},
		Port:    1,
	}

	res := d.evaluateSingleRule(context.Background(), cfg, rule, nil, 0, true, false)
	if len(res.Candidates) != 6 {
		t.Fatalf("expected 6 candidates capped by maxCandidatesPerRule, got %d", len(res.Candidates))
	}
	hasCF, hasFastly := false, false
	for _, c := range res.Candidates {
		if c.Source == netprobe.CDNProviderCloudflare {
			hasCF = true
		}
		if c.Source == netprobe.CDNProviderFastly {
			hasFastly = true
		}
	}
	if !hasCF || !hasFastly {
		t.Fatalf("expected round-robin multi-CDN interleaving to include both cloudflare (%v) and fastly (%v) in top 6 candidates: %+v", hasCF, hasFastly, res.Candidates)
	}
}

func TestDisabledSubscriptionSyncDoesNotInjectCFPool(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	packSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = fmt.Fprint(w, "name: Disabled Sub Pack\ncloudflareCustomIPs:\n  - 104.22.77.88\nrules:\n  - id: disabled-sub-rule\n    name: Disabled Sub Rule\n    group: Cloud\n    enabled: false\n    domains: [disabled-sub.example.test]\n")
	}))
	defer packSrv.Close()

	if _, err := d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:      "sub-disabled",
		Name:    "Disabled Sub",
		URL:     packSrv.URL + "/pack.yaml",
		Enabled: false,
	}); err != nil {
		t.Fatalf("Upsert disabled sub: %v", err)
	}

	if _, err := d.Subscriptions().SyncOne(ctx, "sub-disabled", v1.SubscriptionSyncRequest{}); err != nil {
		t.Fatalf("SyncOne disabled sub: %v", err)
	}

	cfg, _ := d.ConfigStore().Snapshot()
	hasIP := func(target string) bool {
		for _, ip := range d.cfPool.Candidates(ctx, cfg.Probe, false) {
			if ip == target {
				return true
			}
		}
		return false
	}
	if hasIP("104.22.77.88") {
		t.Fatal("disabled subscription injected custom IP 104.22.77.88 into cfPool during SyncOne")
	}

	// Enabling the subscription via Patch must hydrate its cached custom IPs into cfPool.
	if _, err := d.Subscriptions().Patch(ctx, "sub-disabled", v1.SubscriptionPatch{Enabled: boolPtr(true)}); err != nil {
		t.Fatalf("Patch enable sub: %v", err)
	}
	if !hasIP("104.22.77.88") {
		t.Fatal("expected enabling subscription to hydrate cached custom IP 104.22.77.88 into cfPool")
	}
}

func TestStopProxySerializedByCoordinator(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	httpOff := config.ProxyHTTPOff
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
	}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	// Hold coordinator to simulate an active DirectApply/CommitPreviewPlan.
	entered := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = d.coordinator.Do(ctx, "simulated-apply", func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	// StopProxy with a short deadline must block on coordinator (never race past an active hosts apply).
	shortCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	err := d.StopProxy(shortCtx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("expected StopProxy to wait on MutationCoordinator, got: %v", err)
	}
	if !d.ProxyStatus().Running {
		close(release)
		t.Fatal("proxy stopped while coordinator was held!")
	}

	close(release)
	if err := d.StopProxy(ctx); err != nil {
		t.Fatalf("StopProxy after coordinator released: %v", err)
	}
	if d.ProxyStatus().Running {
		t.Fatal("expected proxy stopped cleanly after coordinator released")
	}
}

func TestDirectIPResolversFromConfigExcludesHostnamesAndEnsuresDoT(t *testing.T) {
	disabled := false
	configured := []v1.ResolverConfig{
		{Type: "doh", Address: "https://doh.pub/dns-query", Name: "Hostname DoH"},
		{Type: "doh", Address: "https://1.1.1.1/dns-query", Name: "IP DoH"},
		{Type: "dot", Address: "dns.google:853", Name: "Hostname DoT"},
		{Type: "dot", Address: "127.0.0.1:853", Name: "Loopback DoT"},
		{Type: "dot", Address: "223.5.5.5:853", Name: "Disabled DoT", Enabled: &disabled},
		{Type: "udp", Address: "119.29.29.29:53", Name: "Public UDP"},
		{Type: "system", Address: "system", Name: "System"},
	}
	got := directIPResolversFromConfig(configured)
	if len(got) != 2 {
		t.Fatalf("expected only literal public IP DoH and UDP resolvers (2 total), got %+v", got)
	}
	if got[0].Address != "https://1.1.1.1/dns-query" || got[1].Address != "119.29.29.29:53" {
		t.Fatalf("unexpected direct IP resolvers: %+v", got)
	}

	// When no encrypted literal-IP resolver is configured, default raw-IP DoT resolvers are appended.
	onlyHostname := []v1.ResolverConfig{
		{Type: "doh", Address: "https://doh.pub/dns-query"},
		{Type: "system", Address: "system"},
	}
	fallback := directIPResolversFromConfig(onlyHostname)
	if len(fallback) == 0 {
		t.Fatal("expected default raw-IP DoT resolvers when only hostname resolvers are configured")
	}
	for _, r := range fallback {
		if r.Type != "dot" {
			t.Fatalf("expected raw-IP DoT fallback resolver, got %+v", r)
		}
	}
}

func TestDaemonCloseRestoresLoopbackHostsOnCoordinatorTimeout(t *testing.T) {
	origCoord := daemonCloseCoordTimeout
	daemonCloseCoordTimeout = 150 * time.Millisecond
	t.Cleanup(func() { daemonCloseCoordTimeout = origCoord })

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	d.IPUpdater().Stop()
	ctx := context.Background()

	httpOff := config.ProxyHTTPOff
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(false),
		SNIGuard:        boolPtr(true),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
	}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		return nil
	}); err != nil {
		t.Fatalf("disable flushDns: %v", err)
	}

	cfg, _ := d.ConfigStore().Snapshot()
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: cfg.Hosts.LoopbackIP, Domain: "store.steampowered.com", RuleID: "steam-store"},
	}, "", false); err != nil {
		t.Fatalf("hosts Apply: %v", err)
	}

	// Hold coordinator longer than daemonCloseCoordTimeout so Close must hit the fallback restore path.
	entered := make(chan struct{})
	release := make(chan struct{})
	doneHold := make(chan struct{})
	go func() {
		defer close(doneHold)
		_ = d.coordinator.Do(ctx, "stuck-mutation", func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	if err := d.Close(ctx); err != nil {
		close(release)
		<-doneHold
		t.Fatalf("Daemon.Close: %v", err)
	}
	close(release)
	<-doneHold

	rawHosts, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts after Close: %v", err)
	}
	if strings.Contains(string(rawHosts), "store.steampowered.com") {
		t.Fatalf("CORE-H2: expected Daemon.Close fallback path to restore loopback hosts when coordinator timed out, got:\n%s", string(rawHosts))
	}
}

func TestUpdateConfigSerializedUnderConcurrency(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sec := 60 + idx*10
			if _, uerr := d.UpdateConfig(ctx, v1.ConfigPatchRequest{RefreshSec: &sec}); uerr != nil {
				errCh <- uerr
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for uerr := range errCh {
		t.Fatalf("concurrent UpdateConfig failed: %v", uerr)
	}

	_, finalVer := d.ConfigStore().Snapshot()
	var seenVersions []int64
	deadline := time.After(2 * time.Second)
	for len(seenVersions) < workers {
		select {
		case evt := <-sub.Events:
			if evt.Type == "config.updated" {
				if resp, ok := evt.Payload.(v1.ConfigResponse); ok {
					seenVersions = append(seenVersions, resp.Version)
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %d config.updated events, got %v", workers, seenVersions)
		}
	}
	for i := 1; i < len(seenVersions); i++ {
		if seenVersions[i] <= seenVersions[i-1] {
			t.Fatalf("CORE-H3: expected strictly increasing config.updated versions, got %v", seenVersions)
		}
	}
	if seenVersions[len(seenVersions)-1] != finalVer {
		t.Fatalf("CORE-H3: final emitted config version %d != snapshot version %d", seenVersions[len(seenVersions)-1], finalVer)
	}
}

func TestWriteHostsRawMissingFileReturnsNotFound(t *testing.T) {
	d, hostsFile := newRuntimeTestDaemon(t)
	if err := os.Remove(hostsFile); err != nil {
		t.Fatalf("remove hosts: %v", err)
	}
	_, err := d.WriteHostsRaw(context.Background(), v1.HostsRawWriteRequest{
		Content: "127.0.0.1 localhost\n",
	})
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeNotFound {
		t.Fatalf("CORE-L7: expected NOT_FOUND when hosts file is missing, got %v", err)
	}
}
