package runtime_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/control"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestPhase3ControlEndpointsAlertsHistoryStatsFirefoxPolicyMetrics(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.Default()
	cfg.Control.Secret = "phase3-test-secret-0123456789abcdef"
	cfg.Logging.FileEnabled = false

	d, err := runtime.NewDaemon(runtime.DaemonOptions{
		DataDir: dataDir,
		Mode:    "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() { _ = d.Close(context.Background()) }()

	ctrl := control.NewServer(control.Options{
		Daemon: d,
		Secret: cfg.Control.Secret,
		RateLimits: control.RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// 1. Local webhook receiver for Alerts test & Notify cooldown verification
	var received atomic.Int32
	var lastAuth atomic.Value
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		lastAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer hookSrv.Close()

	enabled := true
	prov := "webhook"
	hookURL := hookSrv.URL
	tok := "super-secret-webhook-token-xyz"
	cooldown := 3600
	events := []string{"health_fail", "ip_update_fail"}
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		Alerts: &v1.AlertsPatch{
			Enabled:     &enabled,
			Provider:    &prov,
			URL:         &hookURL,
			Token:       &tok,
			Events:      &events,
			CooldownSec: &cooldown,
		},
	}); err != nil {
		t.Fatalf("UpdateConfig Alerts: %v", err)
	}

	// Ensure Snapshot NEVER leaks the raw alert token
	snap := d.Snapshot(ctx)
	snapBytes, _ := json.Marshal(snap)
	if strings.Contains(string(snapBytes), tok) {
		t.Fatal("Snapshot must NEVER leak raw Alerts.Token")
	}
	if !snap.Alerts.Enabled || !snap.Alerts.TokenConfigured || !snap.Alerts.URLConfigured {
		t.Fatalf("unexpected Snapshot.Alerts status: %+v", snap.Alerts)
	}

	// POST /api/v1/alerts/test
	resp, raw := doAPIJSON(t, http.MethodPost, ts.URL+"/api/v1/alerts/test", cfg.Control.Secret, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/alerts/test status=%d body=%s", resp.StatusCode, string(raw))
	}
	var testRes v1.AlertTestResponse
	if err := json.Unmarshal(raw, &testRes); err != nil || !testRes.Sent || testRes.StatusCode != http.StatusOK {
		t.Fatalf("unexpected AlertTestResponse: %+v (err=%v)", testRes, err)
	}
	if got := received.Load(); got != 1 {
		t.Fatalf("expected 1 webhook delivery from /alerts/test, got %d", got)
	}
	if gotAuth, _ := lastAuth.Load().(string); gotAuth != "Bearer "+tok {
		t.Fatalf("expected Authorization Bearer header, got %q", gotAuth)
	}

	// Cooldown debounce on Notify
	d.Alerts().Notify("health_fail", "rule:test", "Health Warning", "rule failed", nil)
	d.Alerts().Notify("health_fail", "rule:test", "Health Warning", "rule failed again", nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && received.Load() < 2 {
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)
	if got := received.Load(); got != 2 {
		t.Fatalf("expected exactly 2 total deliveries (1 test + 1 debounced notify), got %d", got)
	}

	// 2. GET & DELETE /api/v1/proxy/stats
	respStats, rawStats := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/proxy/stats?limit=20", cfg.Control.Secret, nil)
	if respStats.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/proxy/stats status=%d body=%s", respStats.StatusCode, string(rawStats))
	}
	var pStats v1.ProxyDomainStatsResponse
	if err := json.Unmarshal(rawStats, &pStats); err != nil {
		t.Fatalf("decode proxy stats: %v", err)
	}
	respReset, _ := doAPIJSON(t, http.MethodDelete, ts.URL+"/api/v1/proxy/stats", cfg.Control.Secret, nil)
	if respReset.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/v1/proxy/stats status=%d", respReset.StatusCode)
	}

	// 3. GET /api/v1/diagnostics/history
	respHist, rawHist := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/diagnostics/history?limit=10", cfg.Control.Secret, nil)
	if respHist.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/diagnostics/history status=%d body=%s", respHist.StatusCode, string(rawHist))
	}
	var histResp v1.DiagnosticsHistoryResponse
	if err := json.Unmarshal(rawHist, &histResp); err != nil {
		t.Fatalf("decode history: %v", err)
	}

	// 4. GET /api/v1/ca/firefox-policy
	respFF, rawFF := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/ca/firefox-policy", cfg.Control.Secret, nil)
	if respFF.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ca/firefox-policy status=%d body=%s", respFF.StatusCode, string(rawFF))
	}
	var ffResp v1.FirefoxPolicyResponse
	if err := json.Unmarshal(rawFF, &ffResp); err != nil || !strings.Contains(ffResp.PolicyJSON, "ImportEnterpriseRoots") {
		t.Fatalf("unexpected FirefoxPolicyResponse: %+v (err=%v)", ffResp, err)
	}

	// 5. GET /api/v1/doctor includes vpn-conflict check
	respDoc, rawDoc := doAPIJSON(t, http.MethodGet, ts.URL+"/api/v1/doctor", cfg.Control.Secret, nil)
	if respDoc.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/doctor status=%d body=%s", respDoc.StatusCode, string(rawDoc))
	}
	var doc v1.DoctorReport
	if err := json.Unmarshal(rawDoc, &doc); err != nil {
		t.Fatalf("decode doctor: %v", err)
	}
	foundVPN := false
	for _, it := range doc.Items {
		if it.ID == "vpn-conflict" {
			foundVPN = true
			break
		}
	}
	if !foundVPN {
		t.Fatalf("expected vpn-conflict item in Doctor report, got %+v", doc.Items)
	}

	// 6. Expanded Prometheus /api/v1/metrics exposes Phase-3 counters
	reqMet, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/metrics", nil)
	reqMet.Header.Set("Authorization", "Bearer "+cfg.Control.Secret)
	respMet, err := http.DefaultClient.Do(reqMet)
	if err != nil {
		t.Fatalf("GET /api/v1/metrics: %v", err)
	}
	defer respMet.Body.Close()
	buf := new(strings.Builder)
	b := make([]byte, 4096)
	for {
		n, rerr := respMet.Body.Read(b)
		if n > 0 {
			buf.Write(b[:n])
		}
		if rerr != nil {
			break
		}
	}
	metricsText := buf.String()
	for _, metricName := range []string{
		"networkhelper_proxy_bytes_in_total",
		"networkhelper_proxy_bytes_out_total",
		"networkhelper_proxy_forward_conns_total",
		"networkhelper_proxy_quic_blocked_total",
		"networkhelper_dns_cache_hits_total",
		"networkhelper_dns_cache_misses_total",
		"networkhelper_localdns_queries_total",
		"networkhelper_localdns_https_suppressed_total",
	} {
		if !strings.Contains(metricsText, metricName) {
			t.Errorf("missing Phase-3 Prometheus metric %q", metricName)
		}
	}
}
