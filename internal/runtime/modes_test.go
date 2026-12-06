package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }

func TestOperatingModesMatrix(t *testing.T) {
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
	defer d.Close(context.Background())
	ctx := context.Background()

	// Default mode: Hosts Optimize only
	snap := d.Snapshot(ctx)
	if !snap.Modes.HostsOptimize || snap.Modes.SNIGuard || snap.Modes.EffectiveMode != "hosts_optimize" {
		t.Fatalf("expected default hosts_optimize mode, got %+v", snap.Modes)
	}
	if snap.Config.Hosts.Mode != "ip" {
		t.Fatalf("expected hosts.mode=ip when sniGuard=false, got %s", snap.Config.Hosts.Mode)
	}

	// 1. Both disabled -> preview must be rejected.
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize: boolPtr(false),
		SNIGuard:      boolPtr(false),
	}); err != nil {
		t.Fatalf("update disabled: %v", err)
	}
	if d.Snapshot(ctx).Modes.EffectiveMode != "disabled" {
		t.Fatalf("expected disabled effective mode")
	}
	if _, err := d.BuildApplyPreview(ctx, v1.ProbeJobRequest{}, nil); err == nil {
		t.Fatalf("expected BuildApplyPreview to fail when both modes are disabled")
	}

	// 2. SNI Guard ONLY (hostsOptimize=false, sniGuard=true)
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(false),
		SNIGuard:        boolPtr(true),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: strPtr(config.ProxyHTTPOff),
	}); err != nil {
		t.Fatalf("update sni_guard: %v", err)
	}
	snapSG := d.Snapshot(ctx)
	if snapSG.Modes.EffectiveMode != "sni_guard" || snapSG.Config.Hosts.Mode != "loopback" {
		t.Fatalf("expected sni_guard + loopback hosts mode, got %+v / %s", snapSG.Modes, snapSG.Config.Hosts.Mode)
	}

	// Enabling SNI Guard automatically starts the local SNI Proxy.
	if !snapSG.Proxy.Running {
		t.Fatalf("expected SNI Proxy to auto-start when SNI Guard is enabled")
	}

	// If the proxy stops unexpectedly, preview must fail closed with PROXY_NOT_READY.
	_ = d.proxySrv.Stop()
	if _, err := d.BuildApplyPreview(ctx, v1.ProbeJobRequest{RuleIDs: []string{"steam-store"}}, nil); err == nil {
		t.Fatalf("expected PROXY_NOT_READY error when proxy is stopped in SNI Guard mode")
	}

	// Start proxy -> SNI Guard ONLY preview must skip probing (len(Results)==0) and emit loopback entries.
	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	planSG, err := d.BuildApplyPreview(ctx, v1.ProbeJobRequest{RuleIDs: []string{"steam-store"}}, nil)
	if err != nil {
		t.Fatalf("SNI Guard preview failed: %v", err)
	}
	if len(planSG.Results) != 0 {
		t.Fatalf("SNI Guard only mode must NOT perform acceleration probing; got %d results", len(planSG.Results))
	}
	if len(planSG.Entries) == 0 || planSG.Entries[0].IP != "127.0.0.1" {
		t.Fatalf("expected loopback entries in SNI Guard mode, got %+v", planSG.Entries)
	}

	// Verify CandidatesForDomain ignores optimizedUpstreams in SNI Guard ONLY mode,
	// and prioritizes optimizedUpstreams in Combined mode.
	d.setOptimizedUpstreams(map[string][]string{"example.test": {"104.16.132.10"}})
	_, _, _, err = d.RuleStore().Upsert(ctx, v1.Rule{
		ID:        "mode-test",
		Name:      "Mode Test",
		Group:     "Custom",
		Enabled:   true,
		Domains:   []string{"example.test"},
		StaticIPs: []string{"104.16.132.20"},
	})
	if err != nil {
		t.Fatalf("upsert rule: %v", err)
	}

	candsSG, err := d.CandidatesForDomain(ctx, "example.test")
	if err != nil || len(candsSG) == 0 || candsSG[0] != "104.16.132.20" {
		t.Fatalf("SNI Guard only should NOT use optimized upstreams; got %v err=%v", candsSG, err)
	}

	// 3. Combined mode (hostsOptimize=true, sniGuard=true)
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize: boolPtr(true),
		SNIGuard:      boolPtr(true),
	}); err != nil {
		t.Fatalf("update combined: %v", err)
	}
	if d.Snapshot(ctx).Modes.EffectiveMode != "combined" {
		t.Fatalf("expected combined effective mode")
	}
	candsCombined, err := d.CandidatesForDomain(ctx, "example.test")
	if err != nil || len(candsCombined) < 2 || candsCombined[0] != "104.16.132.10" {
		t.Fatalf("Combined mode MUST prioritize fastest optimized upstream IP first; got %v err=%v", candsCombined, err)
	}
}
