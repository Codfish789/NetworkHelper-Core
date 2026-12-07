package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestDynamicAllowedOriginsRevocation(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "test-origins-external-secret-0123456789abcdef"
	origin := "https://console.example.test"

	// Seed startup config with the allowed origin.
	origins := []string{origin}
	if _, err := d.UpdateConfig(t.Context(), v1.ConfigPatchRequest{
		ControlAllowedOrigins: &origins,
	}); err != nil {
		t.Fatalf("seed allowedOrigins: %v", err)
	}

	// Pass the startup AllowedOrigins into NewServer (just like main.go does).
	srv := NewServer(Options{
		Daemon:         d,
		Secret:         secret,
		AllowExternal:  true,
		AllowedOrigins: origins,
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Before revocation: origin is authorized.
	req1, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/info", nil)
	req1.Header.Set("Authorization", "Bearer "+secret)
	req1.Header.Set("Origin", origin)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("pre-revoke GET /info: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 before origin revocation, got %d", resp1.StatusCode)
	}

	// 2. Revoke origin live via PATCH /api/v1/config.
	patchReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/config", strings.NewReader(`{"controlAllowedOrigins":[]}`))
	patchReq.Header.Set("Authorization", "Bearer "+secret)
	patchReq.Header.Set("Content-Type", "application/json")
	patchResp, err := http.DefaultClient.Do(patchReq)
	if err != nil {
		t.Fatalf("PATCH /config revoke: %v", err)
	}
	_ = patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on revoke PATCH, got %d", patchResp.StatusCode)
	}

	// 3. Immediately after revocation (without restart): previously trusted origin MUST be 403.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/info", nil)
	req2.Header.Set("Authorization", "Bearer "+secret)
	req2.Header.Set("Origin", origin)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("post-revoke GET /info: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 immediately after revoking control.allowedOrigins, got %d", resp2.StatusCode)
	}
}

func TestGroupToggleNoOpDoesNotEmitRulesUpdatedEvent(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "test-toggle-secret"
	srv := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doToggle := func(body string) v1.GroupToggleResponse {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/rules/group-toggle", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST group-toggle: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out v1.GroupToggleResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode GroupToggleResponse: %v", err)
		}
		return out
	}

	first := doToggle(`{"group":"*","enabled":true}`)
	if first.Changed == 0 || first.Total == 0 {
		t.Fatalf("expected first toggle-all to change rules, got %+v", first)
	}

	// Subscribe to live events after the first toggle.
	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	second := doToggle(`{"group":"*","enabled":true}`)
	if second.Changed != 0 {
		t.Fatalf("expected second toggle-all to report changed=0, got %+v", second)
	}
	if second.Version != first.Version {
		t.Fatalf("no-op group-toggle bumped rules version: %d -> %d", first.Version, second.Version)
	}

	select {
	case evt := <-ch:
		if evt.Type == "rules.updated" {
			t.Fatalf("no-op group-toggle must NOT emit rules.updated event: %+v", evt)
		}
	default:
	}
}

func TestPatchConfigRejectsInvalidAndConflictingCDNCustomIPs(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "test-cdn-secret-0123456789"
	srv := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	badPayloads := []string{
		`{"cloudflareCustomIPs":["104.16.0.1","127.0.0.1"]}`,
		`{"cdnCustomIPs":{"fastly":["151.101.1.69","192.168.1.10"]}}`,
		`{"cdnCustomIPs":{"fastly":["151.101.1.69"],"Fastly":["151.101.65.69"]}}`,
		`{"cloudflareCustomIPs":["104.16.0.1"],"cdnCustomIPs":{"cloudflare":["104.16.0.2"]}}`,
	}
	for _, body := range badPayloads {
		req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/config", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PATCH %s: %v", body, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 VALIDATION_FAILED for %s, got %d", body, resp.StatusCode)
		}
	}
}

func TestNamedPipeRemoteAddrTreatedAsIPC(t *testing.T) {
	pipeAddr := `\\.\pipe\networkhelper-core`
	if !isLoopbackOrIPCRemote(pipeAddr) {
		t.Fatalf("expected Windows named pipe address %q to be treated as IPC", pipeAddr)
	}
	req := httptest.NewRequest(http.MethodGet, "http://ipc/api/v1/info", nil)
	req.RemoteAddr = pipeAddr
	if got := clientRateKey(req); got != "ipc" {
		t.Fatalf("expected clientRateKey(%q) = \"ipc\", got %q", pipeAddr, got)
	}
}
