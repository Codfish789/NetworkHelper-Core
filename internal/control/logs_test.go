package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestDetailedLoggingControlEndpointsAndLiveReconfigure(t *testing.T) {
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
	defer d.Close(context.Background())

	secret := "detailed-logging-secret-xyz987"
	ctrl := NewServer(Options{Daemon: d, Secret: secret})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	client := v1.NewClient(ts.URL, v1.WithSecret(secret), v1.WithTimeout(5*time.Second))
	defer client.Close()
	ctx := context.Background()

	// 1. Snapshot exposes LoggingStatus and Config.Logging defaults.
	snap, err := client.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Config.Logging.Level != "info" || !snap.Config.Logging.FileEnabled ||
		snap.Config.Logging.MaxFileMB != 10 || snap.Config.Logging.MaxBackups != 5 {
		t.Fatalf("unexpected default config.logging: %+v", snap.Config.Logging)
	}
	if snap.Logging.Level != "info" || !snap.Logging.FileEnabled || snap.Logging.RingCap != 4000 || snap.Logging.RingCount == 0 {
		t.Fatalf("unexpected snapshot.logging: %+v", snap.Logging)
	}
	if !strings.HasSuffix(snap.Logging.FilePath, filepath.Join("logs", "core.log")) || snap.Logging.FileSize <= 0 {
		t.Fatalf("expected active core.log in snapshot.logging, got path=%q size=%d", snap.Logging.FilePath, snap.Logging.FileSize)
	}

	// 2. Invalid level / minLevel query parameters must return 400 VALIDATION_FAILED.
	for _, bad := range []string{"/api/v1/logs?level=trace", "/api/v1/logs?minLevel=bogus"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+bad, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("GET %s err: %v", bad, rerr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", bad, resp.StatusCode)
		}
	}

	// 3. Invalid logLevel in PATCH /api/v1/config must fail with 400 VALIDATION_FAILED.
	badLevel := "verbose"
	if _, err := client.PatchConfig(ctx, v1.ConfigPatchRequest{LogLevel: &badLevel}); err == nil {
		t.Fatalf("expected PATCH /api/v1/config with invalid logLevel to fail")
	}

	// 4. Live reconfigure logLevel -> debug, logMaxFileMB -> 25, logMaxBackups -> 8.
	dbg := "debug"
	maxMB := 25
	maxB := 8
	cfgResp, err := client.PatchConfig(ctx, v1.ConfigPatchRequest{
		LogLevel:      &dbg,
		LogMaxFileMB:  &maxMB,
		LogMaxBackups: &maxB,
	})
	if err != nil {
		t.Fatalf("PatchConfig debug: %v", err)
	}
	if cfgResp.Config.Logging.Level != "debug" || cfgResp.Config.Logging.MaxFileMB != 25 || cfgResp.Config.Logging.MaxBackups != 8 {
		t.Fatalf("unexpected patched config.logging: %+v", cfgResp.Config.Logging)
	}

	// Trigger a normal API request (/api/v1/info -> Debug) and an error request (/api/v1/jobs/missing -> Warn).
	if _, err := client.Info(ctx); err != nil {
		t.Fatalf("Info: %v", err)
	}
	_, _ = client.GetJob(ctx, "does-not-exist")

	// Also emit a noisy /api/v1/healthz to ensure it is skipped at Debug.
	if err := client.Healthz(ctx); err != nil {
		t.Fatalf("Healthz: %v", err)
	}

	// 5. Query filtered logs via SDK LogsWithQuery.
	ctrlDebug, err := client.LogsWithQuery(ctx, v1.LogsQuery{
		Level:     "debug",
		Component: "control",
		Query:     "/api/v1/info",
		Limit:     50,
	})
	if err != nil || len(ctrlDebug) == 0 {
		t.Fatalf("expected control debug log for /api/v1/info, got len=%d err=%v", len(ctrlDebug), err)
	}
	if ctrlDebug[0].Fields["method"] != "GET" || ctrlDebug[0].Fields["path"] != "/api/v1/info" {
		t.Fatalf("unexpected control debug fields: %+v", ctrlDebug[0].Fields)
	}

	healthLogs, err := client.LogsWithQuery(ctx, v1.LogsQuery{
		Component: "control",
		Query:     "/api/v1/healthz",
	})
	if err != nil || len(healthLogs) != 0 {
		t.Fatalf("expected noisy /api/v1/healthz to be skipped from logs, got %+v err=%v", healthLogs, err)
	}

	ctrlWarn, err := client.LogsWithQuery(ctx, v1.LogsQuery{
		MinLevel:  "warn",
		Component: "control",
		Query:     "does-not-exist",
	})
	if err != nil || len(ctrlWarn) == 0 {
		t.Fatalf("expected control warn log for 404 request, got %+v err=%v", ctrlWarn, err)
	}

	// Ensure bearer secret NEVER leaked into logs or core.log.
	allLogs, err := client.LogsWithQuery(ctx, v1.LogsQuery{Limit: 2000})
	if err != nil {
		t.Fatalf("LogsWithQuery all: %v", err)
	}
	rawLogsJSON, _ := json.Marshal(allLogs)
	if strings.Contains(string(rawLogsJSON), secret) {
		t.Fatalf("control secret leaked into /api/v1/logs!")
	}
	coreLogBytes, err := os.ReadFile(filepath.Join(dir, "logs", "core.log"))
	if err != nil {
		t.Fatalf("read core.log: %v", err)
	}
	if strings.Contains(string(coreLogBytes), secret) {
		t.Fatalf("control secret leaked into core.log!")
	}

	// 6. Support bundle includes logging status, and metrics includes networkhelper_logs_total.
	bundle, err := client.SupportBundle(ctx)
	if err != nil {
		t.Fatalf("SupportBundle: %v", err)
	}
	if _, ok := bundle["logging"]; !ok {
		t.Fatalf("expected support-bundle to include 'logging' key")
	}
	metricsText, err := client.Metrics(ctx)
	if err != nil {
		t.Fatalf("Metrics: %v", err)
	}
	if !strings.Contains(metricsText, "networkhelper_logs_total ") {
		t.Fatalf("expected networkhelper_logs_total metric, got:\n%s", metricsText)
	}

	// 7. Browser DELETE /api/v1/logs without X-NH-Control header must be rejected with 403.
	csrfReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/logs", nil)
	csrfReq.Header.Set("Authorization", "Bearer "+secret)
	csrfReq.Header.Set("Origin", ts.URL)
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatalf("CSRF DELETE /api/v1/logs: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for browser DELETE /api/v1/logs without X-NH-Control, got %d", csrfResp.StatusCode)
	}

	// 8. Authenticated ClearLogs clears in-memory ring and records logs.clear audit entry.
	if err := client.ClearLogs(ctx); err != nil {
		t.Fatalf("ClearLogs: %v", err)
	}
	afterClear, err := client.Logs(ctx, "", 100, 0)
	if err != nil {
		t.Fatalf("Logs after clear: %v", err)
	}
	if len(afterClear) != 0 {
		t.Fatalf("expected 0 logs immediately after DELETE /api/v1/logs, got %+v", afterClear)
	}
	audits, err := client.AuditEntries(ctx, 20)
	if err != nil {
		t.Fatalf("AuditEntries: %v", err)
	}
	foundClearAudit := false
	for _, a := range audits {
		if a.Action == "logs.clear" && a.Outcome == "ok" {
			foundClearAudit = true
			break
		}
	}
	if !foundClearAudit {
		t.Fatalf("expected logs.clear audit entry, got %+v", audits)
	}

	// 9. Live disable file logging via PATCH /api/v1/config.
	fileOff := false
	if _, err := client.PatchConfig(ctx, v1.ConfigPatchRequest{LogFileEnabled: &fileOff}); err != nil {
		t.Fatalf("PatchConfig fileOff: %v", err)
	}
	snap2, err := client.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after fileOff: %v", err)
	}
	if snap2.Logging.FileEnabled {
		t.Fatalf("expected Logging.FileEnabled=false after live patch, got %+v", snap2.Logging)
	}
}
