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
}
