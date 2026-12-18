package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSNIGuardAutoStartsAndLocksProxy(t *testing.T) {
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
	listen := "127.0.0.1:0"
	httpOff := config.ProxyHTTPOff
	sniOn := true
	hostsOn := true

	// Configure ephemeral loopback listen + enable SNI Guard: proxy must auto-init CA and auto-start.
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		ProxyListen:     &listen,
		ProxyHTTPListen: &httpOff,
		HostsOptimize:   &hostsOn,
		SNIGuard:        &sniOn,
	}); err != nil {
		t.Fatalf("UpdateConfig(SNIGuard=true): %v", err)
	}

	if !d.ProxyStatus().Running {
		t.Fatalf("expected SNI Proxy to start automatically when SNI Guard is enabled")
	}

	// Attempting to turn off SNI Proxy while SNI Guard is active must be rejected.
	if err := d.StopProxy(ctx); err == nil {
		t.Fatalf("expected StopProxy to be rejected while SNI Guard is enabled")
	}
	if !d.ProxyStatus().Running {
		t.Fatalf("expected SNI Proxy to remain running after rejected StopProxy")
	}

	// Disabling SNI Guard clears proxy.Enabled and automatically stops the running proxy.
	sniOff := false
	respOff, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard: &sniOff,
	})
	if err != nil {
		t.Fatalf("UpdateConfig(SNIGuard=false): %v", err)
	}
	if respOff.Config.Proxy.Enabled {
		t.Fatalf("expected Proxy.Enabled cleared when SNI Guard is disabled without explicit proxyEnabled")
	}
	if d.ProxyStatus().Running {
		t.Fatalf("expected SNI Proxy to stop automatically when SNI Guard is disabled")
	}
	if err := d.StopProxy(ctx); err != nil {
		t.Fatalf("idempotent StopProxy after disabling SNI Guard failed: %v", err)
	}
}

func TestProxyLifecycleDriftOnConfigDisableAndProxyConfigChanged(t *testing.T) {
	if !proxyConfigChanged(v1.ProxyConfig{Enabled: false}, v1.ProxyConfig{Enabled: true}) {
		t.Fatal("expected proxyConfigChanged to detect Enabled false->true")
	}
	if !proxyConfigChanged(v1.ProxyConfig{Enabled: true}, v1.ProxyConfig{Enabled: false}) {
		t.Fatal("expected proxyConfigChanged to detect Enabled true->false")
	}

	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()
	httpOff := config.ProxyHTTPOff

	// 1. Disabling SNI Guard with explicit ProxyEnabled=true keeps proxy running and marks RestartRequired.
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
		SNIGuard:        boolPtr(true),
	}); err != nil {
		t.Fatalf("enable SNIGuard: %v", err)
	}
	respKeep, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard:     boolPtr(false),
		ProxyEnabled: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("disable SNIGuard while keeping proxy enabled: %v", err)
	}
	if !respKeep.Config.Proxy.Enabled {
		t.Fatal("expected explicit ProxyEnabled=true preserved")
	}
	if st := d.ProxyStatus(); !st.Running || !st.RestartRequired {
		t.Fatalf("expected proxy still running with RestartRequired=true, got %+v", st)
	}

	// 2. Explicitly patching ProxyEnabled=false stops the running proxy.
	respStop, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		ProxyEnabled: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("disable ProxyEnabled: %v", err)
	}
	if respStop.Config.Proxy.Enabled {
		t.Fatal("expected Proxy.Enabled=false")
	}
	if d.ProxyStatus().Running {
		t.Fatal("expected running proxy to stop when ProxyEnabled is patched to false")
	}

	// 3. Switching legacy hostsMode="ip" from SNI Guard clears Proxy.Enabled and stops the proxy.
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard: boolPtr(true),
	}); err != nil {
		t.Fatalf("re-enable SNIGuard: %v", err)
	}
	if !d.ProxyStatus().Running {
		t.Fatal("expected proxy running after re-enabling SNIGuard")
	}
	respIP, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsMode: strPtr("ip"),
	})
	if err != nil {
		t.Fatalf("switch hostsMode=ip: %v", err)
	}
	if respIP.Config.Proxy.Enabled || d.ProxyStatus().Running {
		t.Fatalf("expected hostsMode=ip to clear Proxy.Enabled and stop proxy; enabled=%v running=%v",
			respIP.Config.Proxy.Enabled, d.ProxyStatus().Running)
	}
}
