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

	// Disabling SNI Guard unlocks StopProxy.
	sniOff := false
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard: &sniOff,
	}); err != nil {
		t.Fatalf("UpdateConfig(SNIGuard=false): %v", err)
	}
	if err := d.StopProxy(ctx); err != nil {
		t.Fatalf("StopProxy after disabling SNI Guard failed: %v", err)
	}
	if d.ProxyStatus().Running {
		t.Fatalf("expected SNI Proxy to be stopped")
	}
}
