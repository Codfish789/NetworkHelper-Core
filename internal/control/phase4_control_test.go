package control

import (
	"context"
	"encoding/json"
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
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/sysdns"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

type testSysDNSBackend struct {
	mu           sync.Mutex
	applyCalls   int
	restoreCalls int
	active       bool
}

func (b *testSysDNSBackend) PlatformName() string { return "test" }

func (b *testSysDNSBackend) Capture(_ context.Context, _ string) (sysdns.BackupState, error) {
	return sysdns.BackupState{
		Platform: "test",
		Backend:  "mock",
		Interfaces: []sysdns.InterfaceBackup{
			{Name: "Ethernet", DHCP: true, Servers: []string{"192.168.1.1"}},
		},
		OriginalServers: []string{"192.168.1.1"},
	}, nil
}

func (b *testSysDNSBackend) Apply(_ context.Context, _ string, _ sysdns.BackupState) error {
	b.mu.Lock()
	b.applyCalls++
	b.active = true
	b.mu.Unlock()
	return nil
}

func (b *testSysDNSBackend) Restore(_ context.Context, _ sysdns.BackupState) error {
	b.mu.Lock()
	b.restoreCalls++
	b.active = false
	b.mu.Unlock()
	return nil
}

func (b *testSysDNSBackend) DiscoverSystemDNS(_ context.Context) []string {
	return []string{"192.168.1.1"}
}

func TestPhase4ControlEndpointsECHSysDNSFirefoxPolicyCABundleAndValidation(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	ffPolicyPath := filepath.Join(dir, "firefox", "distribution", "policies.json")
	if err := os.MkdirAll(filepath.Dir(ffPolicyPath), 0o755); err != nil {
		t.Fatalf("mkdir firefox: %v", err)
	}
	if err := os.WriteFile(ffPolicyPath, []byte(`{"policies":{"DisableTelemetry":true}}`+"\n"), 0o644); err != nil {
		t.Fatalf("seed policies.json: %v", err)
	}

	bk := &testSysDNSBackend{}
	d, err := runtime.NewDaemon(runtime.DaemonOptions{
		DataDir:           dir,
		HostsPath:         hostsFile,
		SysDNSBackend:     bk,
		FirefoxPolicyPath: ffPolicyPath,
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	secret := "phase4-control-secret-0123456789abcdef"
	srv := NewServer(Options{
		Daemon:     d,
		Secret:     secret,
		RateLimits: RateLimitConfig{DisableRateLimiting: true},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cli := v1.NewClient(ts.URL, v1.WithSecret(secret), v1.WithTimeout(10*time.Second))
	defer cli.Close()
	ctx := context.Background()

	// 1. GET /api/v1/ca/bundle returns 404 before CA init and requires auth.
	if _, err := cli.DownloadCABundle(ctx); err == nil {
		t.Fatal("expected 404 from /api/v1/ca/bundle before CA init")
	}
	unauthResp, err := http.Get(ts.URL + "/api/v1/ca/bundle")
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/v1/ca/bundle, got resp=%v err=%v", unauthResp, err)
	}
	_ = unauthResp.Body.Close()

	// 2. CA init generates ca-bundle.pem and populates CAStatus.BundlePath; GET /api/v1/ca/bundle serves PEM without keys.
	caSt, err := cli.CAInit(ctx)
	if err != nil {
		t.Fatalf("CAInit: %v", err)
	}
	if caSt.BundlePath == "" {
		t.Fatalf("expected CAStatus.BundlePath populated after CAInit, got %+v", caSt)
	}
	bundleBytes, err := cli.DownloadCABundle(ctx)
	if err != nil || !strings.Contains(string(bundleBytes), "BEGIN CERTIFICATE") || strings.Contains(string(bundleBytes), "PRIVATE KEY") {
		t.Fatalf("unexpected /api/v1/ca/bundle response: err=%v len=%d", err, len(bundleBytes))
	}

	// 3. POST /api/v1/ca/firefox-policy/apply & /remove preserve unrelated policies and update CAStatus.
	ffApply, err := cli.ApplyFirefoxPolicy(ctx)
	if err != nil || !ffApply.Applied || !ffApply.Installed || ffApply.Path != ffPolicyPath {
		t.Fatalf("ApplyFirefoxPolicy failed: %+v err=%v", ffApply, err)
	}
	caAfterApply, err := cli.CAStatus(ctx)
	if err != nil || !caAfterApply.FirefoxPolicyInstalled || caAfterApply.FirefoxPolicyPath != ffPolicyPath {
		t.Fatalf("expected CAStatus.FirefoxPolicyInstalled=true after apply, got %+v err=%v", caAfterApply, err)
	}
	ffRemove, err := cli.RemoveFirefoxPolicy(ctx)
	if err != nil || !ffRemove.Removed || ffRemove.Installed {
		t.Fatalf("RemoveFirefoxPolicy failed: %+v err=%v", ffRemove, err)
	}
	rawFF, err := os.ReadFile(ffPolicyPath)
	if err != nil {
		t.Fatalf("expected policies.json preserved because DisableTelemetry remained: %v", err)
	}
	var ffDoc map[string]any
	if err := json.Unmarshal(rawFF, &ffDoc); err != nil || ffDoc["policies"].(map[string]any)["DisableTelemetry"] != true {
		t.Fatalf("expected unrelated DisableTelemetry preserved after remove, got %s", string(rawFF))
	}
	caAfterRemove, _ := cli.CAStatus(ctx)
	if caAfterRemove.FirefoxPolicyInstalled {
		t.Fatalf("expected CAStatus.FirefoxPolicyInstalled=false after remove, got %+v", caAfterRemove)
	}

	// 4. Config & Rule validation for "ech" SNI mode and DNSServer Phase 4 fields.
	echMode := "ech"
	privDoms := []string{"lan", "corp.internal", "home.arpa"}
	allowPriv := true
	listen5353 := "127.0.0.1:5353"
	cfgResp, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{
		ProxySNIMode: &echMode,
		DNSServer: &v1.DNSServerPatch{
			Listen:              &listen5353,
			AllowPrivateForward: &allowPriv,
			PrivateDomains:      &privDoms,
		},
	})
	if err != nil {
		t.Fatalf("PatchConfig with ech + dnsServer fields failed: %v", err)
	}
	if cfgResp.Config.Proxy.SNIMode != "ech" || !cfgResp.Config.DNSServer.AllowPrivateForward || len(cfgResp.Config.DNSServer.PrivateDomains) != 3 {
		t.Fatalf("unexpected patched config: proxy=%+v dns=%+v", cfgResp.Config.Proxy, cfgResp.Config.DNSServer)
	}

	// Reject invalid SNIMode and invalid privateDomains suffixes.
	badSNI := "invalid-mode"
	if _, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{ProxySNIMode: &badSNI}); err == nil {
		t.Fatal("expected invalid proxySniMode rejected")
	}
	badPriv := []string{"*.lan"}
	if _, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{DNSServer: &v1.DNSServerPatch{PrivateDomains: &badPriv}}); err == nil {
		t.Fatal("expected wildcard in dnsServer.privateDomains rejected")
	}

	// Rule with sniMode="ech" succeeds.
	echRule := v1.Rule{
		ID:      "ech-test-rule",
		Name:    "ECH Test Rule",
		Group:   "Test",
		Enabled: true,
		Domains: []string{"ech.example.com"},
		SNIMode: "ech",
	}
	if _, err := cli.UpsertRule(ctx, echRule); err != nil {
		t.Fatalf("UpsertRule with sniMode=ech failed: %v", err)
	}

	// 5. POST /api/v1/dns/system/apply enforces port 53 & running localdns; /restore works cleanly.
	_, err = cli.ApplySystemDNS(ctx)
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
		t.Fatalf("expected VALIDATION_FAILED for ApplySystemDNS on port 5353, got %v", err)
	}
	listen53 := "127.0.0.1:53"
	if _, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{
		DNSServer: &v1.DNSServerPatch{Listen: &listen53},
	}); err != nil {
		t.Fatalf("PatchConfig listen53: %v", err)
	}
	_, err = cli.ApplySystemDNS(ctx)
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed || !strings.Contains(apiErr.Message, "running") {
		t.Fatalf("expected VALIDATION_FAILED when localdns is not running on port 53, got %v", err)
	}
	// Restore when not active succeeds idempotently.
	restRes, err := cli.RestoreSystemDNS(ctx)
	if err != nil || restRes.Restored || restRes.Active {
		t.Fatalf("expected idempotent no-op RestoreSystemDNS, got %+v err=%v", restRes, err)
	}
	// Seed a backup file on disk and verify POST /api/v1/dns/system/restore restores & returns 200.
	seedMgr := sysdns.NewManagerWithBackend(dir, bk)
	if _, err := seedMgr.Apply(ctx, "127.0.0.1:53"); err != nil {
		t.Fatalf("seed sysdns backup: %v", err)
	}
	restRes2, err := cli.RestoreSystemDNS(ctx)
	if err != nil || !restRes2.Restored || restRes2.Active || len(restRes2.Interfaces) != 1 {
		t.Fatalf("expected RestoreSystemDNS to restore seeded backup, got %+v err=%v", restRes2, err)
	}

	// 6. Verify /api/v1/metrics includes Phase-4 localdns private forwarded counter.
	metricsText, err := cli.Metrics(ctx)
	if err != nil {
		t.Fatalf("Metrics: %v", err)
	}
	if !strings.Contains(metricsText, "networkhelper_localdns_private_forwarded_total") {
		t.Fatalf("missing networkhelper_localdns_private_forwarded_total in /api/v1/metrics")
	}
	_ = config.DefaultPrivateDomains()
}

func TestDaemonStartupCrashRecoveryRestoresOrphanedSystemDNSBackup(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	// Simulate a previous crash that left sysdns_backup.json behind while config has dnsServer.enabled=false.
	bk := &testSysDNSBackend{}
	preMgr := sysdns.NewManagerWithBackend(dir, bk)
	if _, err := preMgr.Apply(context.Background(), "127.0.0.1:53"); err != nil {
		t.Fatalf("seed sysdns backup: %v", err)
	}
	if !preMgr.HasBackup() {
		t.Fatal("expected sysdns_backup.json seeded on disk")
	}

	d, err := runtime.NewDaemon(runtime.DaemonOptions{
		DataDir:       dir,
		HostsPath:     hostsFile,
		SysDNSBackend: bk,
	})
	if err != nil {
		t.Fatalf("NewDaemon crash recovery: %v", err)
	}
	defer func() { _ = d.Close(context.Background()) }()

	bk.mu.Lock()
	restored := bk.restoreCalls
	active := bk.active
	bk.mu.Unlock()
	if restored != 1 || active {
		t.Fatalf("expected NewDaemon startup crash recovery to call Restore once (restoreCalls=%d active=%v)", restored, active)
	}
	if preMgr.HasBackup() {
		t.Fatal("expected orphaned sysdns_backup.json removed after startup crash recovery")
	}
}
