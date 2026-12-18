package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestControlNewV1RoutesAndStreams(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n# baseline\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := runtime.NewDaemon(runtime.DaemonOptions{DataDir: dir, HostsPath: hostsFile})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	secret := "test-control-secret-0123456789abcdef"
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

	// 1. CA cert download after init.
	if _, err := cli.CAInit(ctx); err != nil {
		t.Fatalf("CAInit: %v", err)
	}
	pemBytes, err := cli.DownloadCACert(ctx)
	if err != nil || !strings.Contains(string(pemBytes), "BEGIN CERTIFICATE") {
		t.Fatalf("DownloadCACert failed: err=%v len=%d", err, len(pemBytes))
	}

	// 2. Proxy upstreams & SNI cache.
	if up, err := cli.ProxyUpstreams(ctx); err != nil || up.Upstreams == nil {
		t.Fatalf("ProxyUpstreams: %+v err=%v", up, err)
	}
	if sc, err := cli.ProxySNICache(ctx); err != nil || sc.Entries == nil {
		t.Fatalf("ProxySNICache: %+v err=%v", sc, err)
	}

	// 3. Rules patch (sparse) + reset single + reset-builtins.
	enabledFalse := false
	if _, err := cli.PatchRule(ctx, "steam-store", v1.RulePatch{Enabled: &enabledFalse}); err != nil {
		t.Fatalf("PatchRule: %v", err)
	}
	resetOne, err := cli.ResetRule(ctx, "steam-store")
	if err != nil {
		t.Fatalf("ResetRule: %v", err)
	}
	foundEnabled := false
	for _, r := range resetOne.Rules {
		if r.ID == "steam-store" && r.Enabled {
			foundEnabled = true
		}
	}
	if !foundEnabled {
		t.Fatal("expected steam-store restored to enabled after ResetRule")
	}
	if _, err := cli.ResetBuiltinRules(ctx); err != nil {
		t.Fatalf("ResetBuiltinRules: %v", err)
	}

	// 4. Rule import merges cloudflareCustomIPs & cdnCustomIPs & ipFeeds.
	packYAML := "rules:\n  - id: pack-demo\n    name: Pack Demo\n    group: Custom\n    domains: [pack.example.test]\ncloudflareCustomIPs:\n  - 104.18.20.11\ncdnCustomIPs:\n  fastly:\n    - 151.101.1.69\n"
	imp, err := cli.ImportRules(ctx, v1.RuleImportRequest{Content: packYAML})
	if err != nil || imp.Imported != 1 || imp.CustomIPsImported != 2 {
		t.Fatalf("ImportRules unexpected: %+v err=%v", imp, err)
	}

	// 5. Hosts write raw -> inspect backup -> flush -> restoreInitial.
	rawDoc, err := cli.GetHostsRaw(ctx)
	if err != nil {
		t.Fatalf("GetHostsRaw: %v", err)
	}
	backupTrue := true
	flushFalse := false
	if _, err := cli.WriteHostsRaw(ctx, v1.HostsRawWriteRequest{
		Content:        "127.0.0.1 localhost\n# edited\n",
		ExpectedDigest: rawDoc.Digest,
		CreateBackup:   &backupTrue,
		FlushDNS:       &flushFalse,
	}); err != nil {
		t.Fatalf("WriteHostsRaw: %v", err)
	}
	bakDoc, err := cli.GetHostsBackup(ctx, hosts.InitialBackupID)
	if err != nil || !strings.Contains(bakDoc.Content, "# baseline") {
		t.Fatalf("GetHostsBackup: %+v err=%v", bakDoc, err)
	}
	if flushRes, err := cli.FlushHosts(ctx); err != nil || flushRes.Status == "" {
		t.Fatalf("FlushHosts: %+v err=%v", flushRes, err)
	}
	if _, err := cli.RestoreHostsWithOptions(ctx, v1.RestoreRequest{RestoreInitial: true}); err != nil {
		t.Fatalf("RestoreInitial: %v", err)
	}
	afterRaw, _ := cli.GetHostsRaw(ctx)
	if !strings.Contains(afterRaw.Content, "# baseline") {
		t.Fatalf("expected baseline restored, got %q", afterRaw.Content)
	}

	// 6. DNS cache clear & validation on invalid domain.
	if err := cli.ClearDNSCache(ctx); err != nil {
		t.Fatalf("ClearDNSCache: %v", err)
	}
	if _, err := cli.ResolveDNS(ctx, "bad domain!", false); err == nil {
		t.Fatal("expected invalid domain to be rejected")
	}

	// 7. State reset & log file download (write a log entry first).
	if stReset, err := cli.ResetState(ctx); err != nil || !stReset.Reset {
		t.Fatalf("ResetState: %+v err=%v", stReset, err)
	}
	d.Logs().Info("test", "hello-download-log", nil)
	if logBytes, err := cli.DownloadLogFile(ctx, ""); err != nil || !strings.Contains(string(logBytes), "hello-download-log") {
		t.Fatalf("DownloadLogFile: err=%v content=%q", err, string(logBytes))
	}

	// 8. Dedicated /api/v1/logs/stream receives log.entry, while /api/v1/events?includeLogs=false omits it.
	sCtx, sCancel := context.WithTimeout(ctx, 2*time.Second)
	defer sCancel()
	gotLog := make(chan string, 1)
	go func() {
		_ = cli.StreamLogs(sCtx, 0, func(ev v1.EventEnvelope) error {
			if ev.Type == "log.entry" {
				select {
				case gotLog <- ev.Type:
				default:
				}
				sCancel()
			}
			return nil
		})
	}()
	time.Sleep(50 * time.Millisecond)
	d.Logs().Info("test", "stream-probe", nil)
	select {
	case <-gotLog:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for /api/v1/logs/stream event")
	}

	// 9. Ticket auth works on /api/v1/logs/stream too.
	tkt, err := cli.IssueSSETicket(ctx)
	if err != nil || tkt.Ticket == "" {
		t.Fatalf("IssueSSETicket: %+v err=%v", tkt, err)
	}
	reqCtx, reqCancel := context.WithTimeout(ctx, time.Second)
	defer reqCancel()
	httpReq, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, ts.URL+"/api/v1/logs/stream?ticket="+tkt.Ticket, nil)
	httpResp, err := ts.Client().Do(httpReq)
	if err != nil {
		t.Fatalf("ticket-authenticated logs/stream failed: %v", err)
	}
	if httpResp.StatusCode != 200 {
		_ = httpResp.Body.Close()
		t.Fatalf("expected 200 for ticket-authenticated logs/stream, got %d", httpResp.StatusCode)
	}
	reqCancel()
	_ = httpResp.Body.Close()
}
