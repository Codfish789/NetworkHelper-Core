package runtime

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestSubscriptionPullReconcileAndAutoApply(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	// Versioned mock cloud configuration endpoint with ETag support (using valid public IPs).
	var cloudVersion atomic.Int32
	cloudVersion.Store(1)
	var requestCount atomic.Int32

	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		ver := cloudVersion.Load()
		etag := fmt.Sprintf(`"cloud-v%d"`, ver)
		if r.Header.Get("If-None-Match") == etag {
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", "application/yaml")
		if ver == 1 {
			fmt.Fprint(w, `name: Cloud Pack V1
cloudflareCustomIPs:
  - 104.16.200.10
rules:
  - id: cloud-alpha
    name: Cloud Alpha
    group: Edge
    enabled: true
    domains: [alpha.cloud.test]
    staticIPs: [104.16.200.10]
  - id: cloud-beta
    name: Cloud Beta
    group: Edge
    enabled: true
    domains: [beta.cloud.test]
    staticIPs: [104.16.200.11]
`)
		} else {
			fmt.Fprint(w, `name: Cloud Pack V2
cloudflareCustomIPs:
  - 104.16.200.20
rules:
  - id: cloud-gamma
    name: Cloud Gamma
    group: Edge
    enabled: true
    domains: [gamma.cloud.test]
    staticIPs: [104.16.200.20]
`)
		}
	}))
	defer cloudSrv.Close()

	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())
	ctx := context.Background()

	// Configure SNI Guard mode (deterministic offline loopback apply) on an ephemeral proxy port
	// and disable unrelated built-in rules so apply only touches test rules.
	proxyAddr := freeLoopbackAddr(t)
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = false
		c.Modes.SNIGuard = true
		c.Hosts.Mode = "loopback"
		c.Hosts.FlushDNS = false
		c.Proxy.Listen = proxyAddr
		c.Proxy.HTTPListen = "off"
		c.IPAutoUpdate.Enabled = false
		return nil
	}); err != nil {
		t.Fatalf("ConfigStore.Update: %v", err)
	}
	d.IPUpdater().Stop()
	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	allRules, _, _ := d.RuleStore().Snapshot()
	for _, r := range allRules {
		if r.Enabled {
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: boolPtr(false)})
		}
	}

	// Add a user custom rule that must survive subscription syncs and deletions.
	if _, _, _, err := d.RuleStore().Upsert(ctx, v1.Rule{
		ID:        "user-local",
		Name:      "User Local",
		Group:     "User",
		Enabled:   false,
		Domains:   []string{"user.local.test"},
		StaticIPs: []string{"1.1.1.1"},
	}); err != nil {
		t.Fatalf("upsert user rule: %v", err)
	}

	// 1. Register cloud subscription with autoApply=true and groupPrefix="Cloud".
	subsResp, err := d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:                "corp-cloud",
		Name:              "Corp Cloud Rules",
		URL:               cloudSrv.URL + "/pack.yaml",
		Enabled:           true,
		UpdateIntervalSec: 0,
		AutoApply:         true,
		GroupPrefix:       "Cloud",
	})
	if err != nil || len(subsResp.Subscriptions) != 1 {
		t.Fatalf("Upsert subscription failed: %v, resp=%+v", err, subsResp)
	}

	// 2. First sync pulls v1, adds 2 rules under Cloud/Edge, merges cloud IP, and auto-applies hosts.
	res1, err := d.Subscriptions().SyncOne(ctx, "corp-cloud", v1.SubscriptionSyncRequest{})
	if err != nil {
		t.Fatalf("SyncOne v1 failed: %v", err)
	}
	if !res1.Changed || res1.RuleCount != 2 || !res1.Applied {
		t.Fatalf("unexpected v1 sync result: %+v", res1)
	}
	rawHosts, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	if !strings.Contains(string(rawHosts), "alpha.cloud.test") || !strings.Contains(string(rawHosts), "beta.cloud.test") {
		t.Fatalf("expected auto-applied v1 domains in hosts, got:\n%s", string(rawHosts))
	}

	rulesNow, _, _ := d.RuleStore().Snapshot()
	foundAlpha := false
	for _, r := range rulesNow {
		if r.ID == "cloud-alpha" {
			foundAlpha = true
			if r.Group != "Cloud/Edge" || r.SubscriptionID != "corp-cloud" {
				t.Fatalf("unexpected rule metadata: %+v", r)
			}
		}
	}
	if !foundAlpha {
		t.Fatalf("expected cloud-alpha rule in catalog")
	}

	// 3. Second sync with unchanged ETag must short-circuit with NotModified=true.
	res2, err := d.Subscriptions().SyncOne(ctx, "corp-cloud", v1.SubscriptionSyncRequest{})
	if err != nil {
		t.Fatalf("SyncOne 304 failed: %v", err)
	}
	if res2.Changed || !res2.NotModified {
		t.Fatalf("expected 304 NotModified result, got: %+v", res2)
	}

	// 4. Advance cloud server to v2 -> alpha & beta pruned, gamma added & auto-applied, user-local preserved.
	cloudVersion.Store(2)
	res3, err := d.Subscriptions().SyncOne(ctx, "corp-cloud", v1.SubscriptionSyncRequest{})
	if err != nil {
		t.Fatalf("SyncOne v2 failed: %v", err)
	}
	if !res3.Changed || res3.RuleCount != 1 || !res3.Applied {
		t.Fatalf("unexpected v2 sync result: %+v", res3)
	}
	rawHosts2, _ := os.ReadFile(hostsFile)
	if strings.Contains(string(rawHosts2), "alpha.cloud.test") || !strings.Contains(string(rawHosts2), "gamma.cloud.test") {
		t.Fatalf("expected hosts reconciled to v2 only, got:\n%s", string(rawHosts2))
	}

	// 5. Delete subscription with removeRules=true -> removes cloud-gamma, keeps user-local.
	if _, err := d.Subscriptions().Delete(ctx, "corp-cloud", true); err != nil {
		t.Fatalf("Delete subscription: %v", err)
	}
	rulesAfterDel, _, _ := d.RuleStore().Snapshot()
	hasUser, hasCloud := false, false
	for _, r := range rulesAfterDel {
		if r.ID == "user-local" {
			hasUser = true
		}
		if r.SubscriptionID == "corp-cloud" {
			hasCloud = true
		}
	}
	if !hasUser || hasCloud {
		t.Fatalf("expected user-local preserved (%v) and cloud rules deleted (%v)", hasUser, hasCloud)
	}
}

func TestSubscriptionMultiProviderCDNCustomIPsSyncPreviewRestartAndCleanup(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	var packVersion atomic.Int32
	packVersion.Store(1)

	packSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/multi.yaml":
			ver := packVersion.Load()
			etag := fmt.Sprintf(`"multi-v%d"`, ver)
			if r.Header.Get("If-None-Match") == etag {
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Type", "application/yaml")
			if ver == 1 {
				fmt.Fprint(w, `name: Multi CDN V1
cloudflareCustomIPs:
  - 104.16.210.1
cdnCustomIPs:
  cloudflare:
    - 104.16.210.1
    - 104.16.210.2
  fastly:
    - 151.101.1.81
    - 127.0.0.1
  cloudfront:
    - 13.32.121.81
  akamai:
    - 23.32.240.81
  gcore:
    - 92.223.64.81
  bunny:
    - 185.152.64.81
  unsupportedcdn:
    - 1.1.1.1
rules:
  - id: multi-cdn-r1
    name: Multi CDN Rule
    group: CDN
    enabled: false
    domains: [multi-cdn.example.test]
`)
			} else {
				fmt.Fprint(w, `name: Multi CDN V2
cdnCustomIPs:
  fastly:
    - 151.101.1.82
  bunny:
    - 185.152.64.82
rules:
  - id: multi-cdn-r1
    name: Multi CDN Rule
    group: CDN
    enabled: false
    domains: [multi-cdn.example.test]
`)
			}
		case "/other.yaml":
			w.Header().Set("ETag", `"other-v1"`)
			w.Header().Set("Content-Type", "application/yaml")
			fmt.Fprint(w, `name: Other Sub
cdnCustomIPs:
  fastly:
    - 151.101.1.99
rules:
  - id: other-cdn-r1
    name: Other CDN Rule
    group: CDN
    enabled: false
    domains: [other-cdn.example.test]
`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer packSrv.Close()

	newDaemon := func() *Daemon {
		d, err := NewDaemon(DaemonOptions{
			DataDir:   dir,
			HostsPath: hostsFile,
			Mode:      "user",
		})
		if err != nil {
			t.Fatalf("NewDaemon: %v", err)
		}
		d.IPUpdater().Stop()
		return d
	}

	ctx := context.Background()
	d := newDaemon()
	closedFirst := false
	defer func() {
		if !closedFirst {
			_ = d.Close(context.Background())
		}
	}()

	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Probe.CloudflareOptimize = true
		c.Probe.CloudflareSource = "builtin"
		c.IPAutoUpdate.Enabled = false
		return nil
	}); err != nil {
		t.Fatalf("ConfigStore.Update: %v", err)
	}

	if _, err := d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:      "sub-multi",
		Name:    "Multi CDN",
		URL:     packSrv.URL + "/multi.yaml",
		Enabled: true,
	}); err != nil {
		t.Fatalf("Upsert sub-multi: %v", err)
	}
	if _, err := d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:      "sub-other",
		Name:    "Other CDN",
		URL:     packSrv.URL + "/other.yaml",
		Enabled: true,
	}); err != nil {
		t.Fatalf("Upsert sub-other: %v", err)
	}

	// 1. Preview counts deduplicated valid IPs across cloudflareCustomIPs + all 6 supported cdnCustomIPs providers
	// (2 unique CF + 1 Fastly + 1 CloudFront + 1 Akamai + 1 Gcore + 1 Bunny = 7; private 127.0.0.1 and unsupportedcdn ignored).
	prev, err := d.Subscriptions().Preview(ctx, "sub-multi")
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if prev.CustomIPsCount != 7 {
		t.Fatalf("Preview.CustomIPsCount = %d, want 7", prev.CustomIPsCount)
	}

	// Capture Fastly rule probe signature before sync to verify invalidation when Fastly subscription IPs arrive.
	cfg, _ := d.ConfigStore().Snapshot()
	fastlyRule := v1.Rule{ID: "fastly-sig", Name: "Fastly Sig", Group: "Test", Enabled: true, Domains: []string{"fastly.example.test"}}
	sigBefore := d.ruleProbeSignatureForProviders(fastlyRule, cfg, []string{netprobe.CDNProviderFastly})

	// 2. Sync both subscriptions.
	if res, err := d.Subscriptions().SyncOne(ctx, "sub-multi", v1.SubscriptionSyncRequest{}); err != nil || !res.Changed {
		t.Fatalf("SyncOne sub-multi v1: res=%+v err=%v", res, err)
	}
	if res, err := d.Subscriptions().SyncOne(ctx, "sub-other", v1.SubscriptionSyncRequest{}); err != nil || !res.Changed {
		t.Fatalf("SyncOne sub-other: res=%+v err=%v", res, err)
	}

	// Verify persisted CachedCDNCustomIPs on sub-multi contains all 6 providers and stripped unsupported/private entries.
	saved, ok := d.subStore.Get("sub-multi")
	if !ok {
		t.Fatal("expected sub-multi in store")
	}
	if len(saved.CachedCustomIPs) != 1 || saved.CachedCustomIPs[0] != "104.16.210.1" {
		t.Fatalf("unexpected CachedCustomIPs: %v", saved.CachedCustomIPs)
	}
	if len(saved.CachedCDNCustomIPs) != 6 {
		t.Fatalf("expected 6 providers in CachedCDNCustomIPs, got %+v", saved.CachedCDNCustomIPs)
	}
	if _, hasBad := saved.CachedCDNCustomIPs["unsupportedcdn"]; hasBad {
		t.Fatalf("unsupported provider leaked into CachedCDNCustomIPs: %+v", saved.CachedCDNCustomIPs)
	}

	// Verify all 6 providers' candidates are merged into cfPool.
	v1Expected := map[string][]string{
		netprobe.CDNProviderCloudflare: {"104.16.210.1", "104.16.210.2"},
		netprobe.CDNProviderFastly:     {"151.101.1.81", "151.101.1.99"},
		netprobe.CDNProviderCloudFront: {"13.32.121.81"},
		netprobe.CDNProviderAkamai:     {"23.32.240.81"},
		netprobe.CDNProviderGcore:      {"92.223.64.81"},
		netprobe.CDNProviderBunny:      {"185.152.64.81"},
	}
	for pid, wantIPs := range v1Expected {
		cands := d.cfPool.CandidatesForProvider(ctx, pid, cfg.Probe, false)
		for _, ip := range wantIPs {
			if !slices.Contains(cands, ip) {
				t.Fatalf("expected %s candidates to include %s, got %v", pid, ip, cands)
			}
		}
	}
	if sigAfter := d.ruleProbeSignatureForProviders(fastlyRule, cfg, []string{netprobe.CDNProviderFastly}); sigAfter == sigBefore {
		t.Fatal("expected Fastly ruleProbeSignature to change after multi-CDN subscription sync")
	}

	// 3. 304 Not Modified keeps all 6 providers hydrated.
	if res304, err := d.Subscriptions().SyncOne(ctx, "sub-multi", v1.SubscriptionSyncRequest{}); err != nil || !res304.NotModified {
		t.Fatalf("expected 304 NotModified, got res=%+v err=%v", res304, err)
	}
	if !slices.Contains(d.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderGcore, cfg.Probe, false), "92.223.64.81") {
		t.Fatal("expected Gcore subscription IP to remain hydrated after 304 Not Modified")
	}

	// 4. Restart daemon on same DataDir -> all 6 providers must re-hydrate from persisted subscriptions.yaml!
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close first daemon: %v", err)
	}
	closedFirst = true

	d2 := newDaemon()
	defer d2.Close(context.Background())
	cfg2, _ := d2.ConfigStore().Snapshot()
	for pid, wantIPs := range v1Expected {
		cands := d2.cfPool.CandidatesForProvider(ctx, pid, cfg2.Probe, false)
		for _, ip := range wantIPs {
			if !slices.Contains(cands, ip) {
				t.Fatalf("after restart: expected %s candidates to include %s, got %v", pid, ip, cands)
			}
		}
	}

	// 5. Sync v2 updates Fastly/Bunny and removes old Cloudflare/CloudFront/Akamai/Gcore IPs from sub-multi.
	packVersion.Store(2)
	if res2, err := d2.Subscriptions().SyncOne(ctx, "sub-multi", v1.SubscriptionSyncRequest{}); err != nil || !res2.Changed {
		t.Fatalf("SyncOne v2: res=%+v err=%v", res2, err)
	}
	if !slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.82") ||
		slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.81") {
		t.Fatal("expected v2 sync to replace Fastly subscription IP 151.101.1.81 -> 151.101.1.82")
	}
	if slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderAkamai, cfg2.Probe, false), "23.32.240.81") ||
		slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderCloudFront, cfg2.Probe, false), "13.32.121.81") ||
		slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderGcore, cfg2.Probe, false), "92.223.64.81") ||
		slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderCloudflare, cfg2.Probe, false), "104.16.210.2") {
		t.Fatal("expected removed v1 provider IPs to be pruned on v2 sync")
	}
	if !slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderBunny, cfg2.Probe, false), "185.152.64.82") {
		t.Fatal("expected v2 Bunny IP 185.152.64.82 hydrated")
	}

	// 6. Disabling sub-multi removes its CDN IPs; re-enabling restores them (while leaving sub-other untouched).
	if _, err := d2.Subscriptions().Patch(ctx, "sub-multi", v1.SubscriptionPatch{Enabled: boolPtr(false)}); err != nil {
		t.Fatalf("Patch disable: %v", err)
	}
	if slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.82") ||
		slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderBunny, cfg2.Probe, false), "185.152.64.82") {
		t.Fatal("expected disabled sub-multi CDN IPs cleared from pool")
	}
	if !slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.99") {
		t.Fatal("disabling sub-multi must not affect sub-other Fastly IP")
	}
	if _, err := d2.Subscriptions().Patch(ctx, "sub-multi", v1.SubscriptionPatch{Enabled: boolPtr(true)}); err != nil {
		t.Fatalf("Patch enable: %v", err)
	}
	if !slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.82") ||
		!slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderBunny, cfg2.Probe, false), "185.152.64.82") {
		t.Fatal("expected re-enabling sub-multi to restore cached CDN IPs into pool")
	}

	// 7. Deleting sub-multi removes all of its CDN IPs while keeping sub-other's Fastly IP intact.
	if _, err := d2.Subscriptions().Delete(ctx, "sub-multi", true); err != nil {
		t.Fatalf("Delete sub-multi: %v", err)
	}
	if slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.82") ||
		slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderBunny, cfg2.Probe, false), "185.152.64.82") {
		t.Fatal("expected deleted sub-multi CDN IPs cleaned up from pool")
	}
	if !slices.Contains(d2.cfPool.CandidatesForProvider(ctx, netprobe.CDNProviderFastly, cfg2.Probe, false), "151.101.1.99") {
		t.Fatal("deleting sub-multi must preserve sub-other Fastly IP")
	}
}

func TestIPAutoUpdateIntervalAttemptsAndCustomFeeds(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	var feedHits atomic.Int32
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("# custom edge feed\n104.18.10.1\n104.18.10.2:443\n172.64.200.0/24\n127.0.0.1\n169.254.169.254\n"))
	}))
	defer feedSrv.Close()

	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())
	ctx := context.Background()

	// Override minIPUpdateAttemptSpacing only for this fast unit test while using valid production config bounds.
	prevMinSpacing := minIPUpdateAttemptSpacing
	minIPUpdateAttemptSpacing = 500 * time.Millisecond
	defer func() { minIPUpdateAttemptSpacing = prevMinSpacing }()

	// Configure 120 attempts within a 60-second interval (spacing = 500ms) using local mock custom feed.
	intPtr := func(v int) *int { return &v }
	feeds := []string{feedSrv.URL + "/ips.txt"}
	ipPatch := v1.IPAutoUpdatePatch{
		Enabled:               boolPtr(true),
		IntervalSec:           intPtr(60),
		AttemptsPerInterval:   intPtr(120),
		RetryBackoffSec:       intPtr(1),
		RefreshCloudflarePool: boolPtr(false),
		ProbeOnUpdate:         boolPtr(false),
		ApplyOnUpdate:         boolPtr(false),
		CustomFeedURLs:        &feeds,
	}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{IPAutoUpdate: &ipPatch}); err != nil {
		t.Fatalf("UpdateConfig IPAutoUpdate: %v", err)
	}

	// Trigger one immediate manual run first and verify feed IPs are merged into Cloudflare pool.
	stNow := d.IPUpdater().RunNow(ctx)
	if stNow.LastError != "" || stNow.TotalAttempts < 1 || stNow.LastPoolSize == 0 {
		t.Fatalf("unexpected RunNow status: %+v", stNow)
	}

	// Wait up to 3s for at least 2 additional scheduled attempts to both start and fetch the custom feed.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if d.IPUpdater().Status().TotalAttempts >= 3 && feedHits.Load() >= 3 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	st := d.IPUpdater().Status()
	if !st.Running {
		t.Fatalf("expected IPUpdater to be running")
	}
	if st.TotalAttempts < 3 {
		t.Fatalf("expected >= 3 scheduled+manual attempts within interval, got %d (feedHits=%d)", st.TotalAttempts, feedHits.Load())
	}
	if feedHits.Load() < 3 {
		t.Fatalf("expected custom IP feed to be fetched >= 3 times, got %d", feedHits.Load())
	}
	if len(st.RecentEvents) == 0 {
		t.Fatalf("expected recorded IP auto-update events")
	}

	// Disabling via partial UpdateConfig must cleanly stop the background updater while preserving other fields.
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		IPAutoUpdate: &v1.IPAutoUpdatePatch{Enabled: boolPtr(false)},
	}); err != nil {
		t.Fatalf("disable IPAutoUpdate: %v", err)
	}
	if d.IPUpdater().Status().Running {
		t.Fatalf("expected IPUpdater stopped after disabling in config")
	}
}

func TestIPUpdaterWindowAttemptsNeverExceedCapOrResetEarly(t *testing.T) {
	ctx := context.Background()
	d, err := NewDaemon(DaemonOptions{DataDir: t.TempDir(), Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(closeCtx)
	})
	d.IPUpdater().Stop()

	interval3600 := 3600
	attempts3 := 3
	backoff0 := 0
	ipPatch := v1.IPAutoUpdatePatch{
		Enabled:               boolPtr(false),
		IntervalSec:           &interval3600,
		AttemptsPerInterval:   &attempts3,
		RetryBackoffSec:       &backoff0,
		RefreshCloudflarePool: boolPtr(false),
		ProbeOnUpdate:         boolPtr(false),
		ApplyOnUpdate:         boolPtr(false),
	}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{IPAutoUpdate: &ipPatch}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	wantSeq := []int{1, 2, 3, 1, 2, 3}
	for i, want := range wantSeq {
		st := d.IPUpdater().RunNow(ctx)
		if st.AttemptsInWindow != want {
			t.Fatalf("attempt %d: got AttemptsInWindow=%d, want %d (events=%+v)", i+1, st.AttemptsInWindow, want, st.RecentEvents)
		}
		if st.AttemptsInWindow > 3 {
			t.Fatalf("attempt %d: AttemptsInWindow=%d exceeded AttemptsPerInterval=3", i+1, st.AttemptsInWindow)
		}
	}
}
