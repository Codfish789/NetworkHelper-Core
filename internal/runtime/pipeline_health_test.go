package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestRunHealthCheckLoopbackWithDistinctProxyIPAndStrictNetguard(t *testing.T) {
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
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(closeCtx)
	}()

	httpOff := "off"
	ctx := context.Background()
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(false),
		SNIGuard:        boolPtr(true),
		LoopbackIP:      strPtr("127.0.0.7"),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
		ProxySNIMode:    strPtr("real"),
	}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		return nil
	}); err != nil {
		t.Fatalf("disable flushDns: %v", err)
	}

	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}

	cfg, _ := d.cfgStore.Snapshot()
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "steamcommunity.com", RuleID: "steam-community"},
		{IP: "127.0.0.7", Domain: "store.steampowered.com", RuleID: "steam-store"},
	}, "", false); err != nil {
		t.Fatalf("hosts Apply: %v", err)
	}

	// Production default netguard rejects loopback targets; RunHealthCheck must probe the
	// local reverse proxy listener address (127.0.0.1:<port>) cleanly without false negatives.
	rep, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck: %v", err)
	}
	if rep.Total != 2 || rep.Healthy != 2 || rep.Unhealthy != 0 {
		t.Fatalf("expected 2/2 healthy loopback entries, got healthy=%d unhealthy=%d items=%+v", rep.Healthy, rep.Unhealthy, rep.Items)
	}
	for _, it := range rep.Items {
		if !it.LoopbackOnly || !it.TCPReachable || !it.Healthy {
			t.Fatalf("unexpected loopback health item: %+v", it)
		}
	}

	// Stopping the proxy must report loopback entries unhealthy immediately.
	if err := d.proxySrv.Stop(); err != nil {
		t.Fatalf("proxySrv.Stop: %v", err)
	}
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "steamcommunity.com", RuleID: "steam-community"},
	}, "", false); err != nil {
		t.Fatalf("re-apply hosts for stopped-proxy test: %v", err)
	}
	repStopped, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (proxy stopped): %v", err)
	}
	if repStopped.Total != 1 || repStopped.Healthy != 0 || repStopped.Unhealthy != 1 {
		t.Fatalf("expected 0/1 healthy when proxy stopped, got %+v", repStopped)
	}
}
