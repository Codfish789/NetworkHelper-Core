package control

import (
	"context"
	"encoding/json"
	"io"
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

func TestControlPlaneEndToEnd(t *testing.T) {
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

	secret := "test-secret-token-123"
	ctrl := NewServer(Options{Daemon: d, Secret: secret})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// 1. Unauthenticated /api/v1/info must fail with 401.
	unauthClient := v1.NewClient(ts.URL)
	if _, err := unauthClient.Info(context.Background()); err == nil {
		t.Fatalf("expected 401 for unauthenticated /info")
	}

	// 2. /api/v1/healthz works without auth.
	if err := unauthClient.Healthz(context.Background()); err != nil {
		t.Fatalf("healthz failed: %v", err)
	}

	// 3. Authenticated SDK operations
	client := v1.NewClient(ts.URL, v1.WithSecret(secret), v1.WithTimeout(5*time.Second))
	ctx := context.Background()

	info, err := client.Info(ctx)
	if err != nil || info.ProtocolVersion != "1.0" || !info.Capabilities.HostsWritable {
		t.Fatalf("unexpected info: %+v err=%v", info, err)
	}

	snap, err := client.Snapshot(ctx)
	if err != nil || len(snap.Rules) < 30 || snap.CA.Exists {
		t.Fatalf("unexpected snapshot: rules=%d caExists=%v err=%v", len(snap.Rules), snap.CA.Exists, err)
	}

	// 4. Upsert custom rule & toggle group
	rResp, err := client.UpsertRule(ctx, v1.Rule{
		ID:      "smoke-test",
		Name:    "Smoke Test",
		Group:   "Custom",
		Enabled: true,
		Domains: []string{"smoke.example.test"},
	})
	if err != nil || rResp.Version != 2 {
		t.Fatalf("upsert rule failed: ver=%d err=%v", rResp.Version, err)
	}

	// 5. Optimistic config update
	cfgVer := snap.ConfigVersion
	lang := "en-US"
	cResp, err := client.PatchConfig(ctx, v1.ConfigPatchRequest{
		ExpectedVersion: &cfgVer,
		Language:        &lang,
	})
	if err != nil || cResp.Config.Language != "en-US" || cResp.Version != cfgVer+1 {
		t.Fatalf("patch config failed: %+v err=%v", cResp, err)
	}

	// 6. Stale version must return 409 VERSION_CONFLICT
	if _, err := client.PatchConfig(ctx, v1.ConfigPatchRequest{
		ExpectedVersion: &cfgVer,
		Language:        &lang,
	}); err == nil {
		t.Fatalf("expected VERSION_CONFLICT on stale config version")
	}

	// 7. Doctor read-only report
	doc, err := client.Doctor(ctx)
	if err != nil || len(doc.Items) < 5 {
		t.Fatalf("doctor failed: %+v err=%v", doc, err)
	}

	// 8. Cross-origin & unrelated localhost-port rejection check
	for _, badOrigin := range []string{"https://evil.example.com", "http://localhost:59999"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/shutdown", nil)
		req.Header.Set("Origin", badOrigin)
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("cross-origin request err: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for origin %q, got %d", badOrigin, resp.StatusCode)
		}
	}

	// 9. Secret must never leak in /api/v1/snapshot or /api/v1/support-bundle
	for _, ep := range []string{"/api/v1/snapshot", "/api/v1/support-bundle", "/api/v1/audit", "/api/v1/hosts/backups"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+ep, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s failed: %v", ep, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", ep, resp.StatusCode, string(body))
		}
		if strings.Contains(string(body), secret) {
			t.Fatalf("GET %s leaked bearer secret!", ep)
		}
	}

	// 10. Prometheus / OpenMetrics endpoint
	mReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+secret)
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !strings.Contains(string(mBody), "networkhelper_rules_total") {
		t.Fatalf("unexpected /metrics response (%d): %s", mResp.StatusCode, string(mBody))
	}

	// 11. Single-use SSE ticket issuance and replay rejection
	tReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/events/ticket", strings.NewReader("{}"))
	tReq.Header.Set("Authorization", "Bearer "+secret)
	tReq.Header.Set("X-NH-Control", "1")
	tResp, err := http.DefaultClient.Do(tReq)
	if err != nil || tResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /events/ticket failed: err=%v status=%v", err, tResp)
	}
	var ticket v1.SSETicketResponse
	_ = json.NewDecoder(tResp.Body).Decode(&ticket)
	_ = tResp.Body.Close()
	if ticket.Ticket == "" {
		t.Fatal("expected non-empty SSE ticket")
	}
	// Persistent ?token= must be rejected on /api/v1/events
	badSSE, _ := http.Get(ts.URL + "/api/v1/events?token=" + secret)
	if badSSE.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for ?token= query secret, got %d", badSSE.StatusCode)
	}
	_ = badSSE.Body.Close()

	// Valid single-use ?ticket= succeeds once, then replay fails with 401
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/events?ticket="+ticket.Ticket, nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /events?ticket= failed: %v", err)
	}
	_ = sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid SSE ticket, got %d", sseResp.StatusCode)
	}
	replayResp, _ := http.Get(ts.URL + "/api/v1/events?ticket=" + ticket.Ticket)
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed SSE ticket, got %d", replayResp.StatusCode)
	}
	_ = replayResp.Body.Close()

	// 12. Security headers & tauri HTTP origin rejection & SDK parity methods
	if tkt2, err := client.IssueSSETicket(ctx); err != nil || tkt2.Ticket == "" {
		t.Fatalf("SDK IssueSSETicket failed: %+v err=%v", tkt2, err)
	}
	if _, err := client.ListHostsBackups(ctx); err != nil {
		t.Fatalf("SDK ListHostsBackups failed: %v", err)
	}
	if entries, err := client.AuditEntries(ctx, 20); err != nil || len(entries) == 0 {
		t.Fatalf("SDK AuditEntries failed: len=%d err=%v", len(entries), err)
	}
	if bundle, err := client.SupportBundle(ctx); err != nil || bundle["info"] == nil {
		t.Fatalf("SDK SupportBundle failed: err=%v", err)
	}
	if met, err := client.Metrics(ctx); err != nil || !strings.Contains(met, "networkhelper_rules_total") {
		t.Fatalf("SDK Metrics failed: err=%v", err)
	}

	hReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/healthz", nil)
	hReq.Header.Set("Origin", "http://tauri.localhost")
	hResp, err := http.DefaultClient.Do(hReq)
	if err != nil {
		t.Fatalf("healthz check err: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.Header.Get("X-Content-Type-Options") != "nosniff" || hResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", hResp.Header)
	}
	if hResp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("http://tauri.localhost must NOT receive CORS allow header")
	}

	// 13. Sec-Fetch-Site: cross-site rejected on GET and POST
	sfsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/snapshot", nil)
	sfsReq.Header.Set("Authorization", "Bearer "+secret)
	sfsReq.Header.Set("Sec-Fetch-Site", "cross-site")
	sfsResp, err := http.DefaultClient.Do(sfsReq)
	if err != nil {
		t.Fatalf("Sec-Fetch-Site test err: %v", err)
	}
	_ = sfsResp.Body.Close()
	if sfsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", sfsResp.StatusCode)
	}

	// 14. Invalid negative/non-numeric query params return 400 VALIDATION_FAILED
	for _, badPath := range []string{"/api/v1/logs?limit=-1", "/api/v1/logs?sinceSeq=bad", "/api/v1/audit?limit=-5", "/api/v1/events?cursor=nope"} {
		qReq, _ := http.NewRequest(http.MethodGet, ts.URL+badPath, nil)
		qReq.Header.Set("Authorization", "Bearer "+secret)
		qResp, err := http.DefaultClient.Do(qReq)
		if err != nil {
			t.Fatalf("GET %s err: %v", badPath, err)
		}
		_ = qResp.Body.Close()
		if qResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", badPath, qResp.StatusCode)
		}
	}

	// 15. CA rotate endpoint & SecretConfigured reflection
	d.SetSecretConfigured(true)
	cfgAfter, err := client.GetConfig(ctx)
	if err != nil || !cfgAfter.Config.Control.SecretConfigured {
		t.Fatalf("expected secretConfigured=true, got %+v err=%v", cfgAfter, err)
	}
	caInit, err := client.CAInit(ctx)
	if err != nil || !caInit.Valid {
		t.Fatalf("CAInit failed: %+v err=%v", caInit, err)
	}
	caRot, err := client.CARotate(ctx, false)
	if err != nil || !caRot.Valid || caRot.FingerprintSHA256 == caInit.FingerprintSHA256 {
		t.Fatalf("CARotate failed to produce distinct valid CA: init=%s rot=%+v err=%v", caInit.FingerprintSHA256, caRot, err)
	}
}

func TestExternalBindDoesNotAutoAllowHostOrigin(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)
	d, err := runtime.NewDaemon(runtime.DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	origins := []string{"https://trusted.admin.example"}
	if _, err := d.UpdateConfig(context.Background(), v1.ConfigPatchRequest{
		ControlAllowedOrigins: &origins,
	}); err != nil {
		t.Fatalf("seed allowedOrigins: %v", err)
	}

	extSecret := "ext-secret-0123456789abcdef0123456789"
	ctrl := NewServer(Options{
		Daemon:         d,
		Secret:         extSecret,
		AllowExternal:  true,
		AllowedOrigins: origins,
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// Origin matching r.Host must NOT be auto-allowed when allowExternal=true.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/info", nil)
	req.Header.Set("Authorization", "Bearer "+extSecret)
	req.Header.Set("Origin", ts.URL)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("external origin test err: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when allowExternal=true without explicit allowedOrigins match, got %d", resp.StatusCode)
	}

	// Explicitly allowlisted origin succeeds.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/info", nil)
	req2.Header.Set("Authorization", "Bearer "+extSecret)
	req2.Header.Set("Origin", "https://trusted.admin.example")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("explicit allowed origin test err: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for explicitly allowed origin, got %d", resp2.StatusCode)
	}
}

func TestOpenAPIContractIncludesCoreRoutes(t *testing.T) {
	specRaw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi-v1.yaml"))
	if err != nil {
		t.Fatalf("read openapi-v1.yaml: %v", err)
	}
	spec := string(specRaw)
	requiredPaths := []string{
		"/api/v1/healthz:",
		"/api/v1/info:",
		"/api/v1/snapshot:",
		"/api/v1/events/ticket:",
		"/api/v1/events:",
		"/api/v1/logs/stream:",
		"/api/v1/logs/download:",
		"/api/v1/proxy/status:",
		"/api/v1/proxy/upstreams:",
		"/api/v1/proxy/sni-cache:",
		"/api/v1/ca/status:",
		"/api/v1/ca/cert:",
		"/api/v1/ca/rotate:",
		"/api/v1/dns/resolve:",
		"/api/v1/dns/cache/clear:",
		"/api/v1/redirect/status:",
		"/api/v1/scheduler/status:",
		"/api/v1/rules/reset-builtins:",
		"/api/v1/rules/{id}/reset:",
		"/api/v1/subscriptions/{id}/preview:",
		"/api/v1/hosts/backups:",
		"/api/v1/hosts/backups/{backupId}:",
		"/api/v1/hosts/flush:",
		"/api/v1/hosts/restore/{backupId}:",
		"/api/v1/state/reset:",
		"/api/v1/audit:",
		"/api/v1/support-bundle:",
		"/api/v1/metrics:",
	}
	for _, p := range requiredPaths {
		if !strings.Contains(spec, p) {
			t.Fatalf("openapi-v1.yaml missing path %s", p)
		}
	}
}
