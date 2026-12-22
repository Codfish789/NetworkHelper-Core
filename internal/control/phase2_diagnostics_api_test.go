package control

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestControlDiagnosticsDomainEndpointAndPhase2Config(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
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

	secret := "phase2-control-secret-0123456789"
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

	// 1. Reject private IP / SSRF / wildcard / invalid domains with 400 VALIDATION_FAILED.
	for _, bad := range []string{"", "127.0.0.1", "10.1.2.3", "localhost", "*.github.com", "box.local"} {
		_, err := cli.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: bad})
		var apiErr *v1.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
			t.Fatalf("DiagnoseDomain(%q) expected VALIDATION_FAILED, got %v", bad, err)
		}
	}

	// 2. Patch config to proxySniMode="passthrough" + disable resolvers so DiagnoseDomain returns fast offline.
	passMode := "passthrough"
	sniGuardOn := true
	listen := "127.0.0.1:0"
	httpOff := config.ProxyHTTPOff
	fbOff := false
	emptyResolvers := []v1.ResolverConfig{}
	if _, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{
		SNIGuard:         &sniGuardOn,
		ProxySNIMode:     &passMode,
		ProxyListen:      &listen,
		ProxyHTTPListen:  &httpOff,
		FallbackToSystem: &fbOff,
		Resolvers:        &emptyResolvers,
	}); err != nil {
		t.Fatalf("PatchConfig passthrough failed: %v", err)
	}

	// Upsert a rule with Phase 2 overrides via POST /api/v1/rules.
	tlsOff := false
	rule := v1.Rule{
		ID:             "diag-rule",
		Name:           "Diag Rule",
		Group:          "Test",
		Enabled:        true,
		Domains:        []string{"*.diag.example.com"},
		ExcludeDomains: []string{"skip.diag.example.com"},
		SNIMode:        "passthrough",
		Mode:           "combined",
		PreferFamily:   "ipv4",
		TLSCheck:       &tlsOff,
		CDNProvider:    "cloudflare",
		CustomSNI:      "decoy.example.net",
	}
	if _, err := cli.UpsertRule(ctx, rule); err != nil {
		t.Fatalf("UpsertRule with Phase 2 fields failed: %v", err)
	}

	// 3. Call POST /api/v1/diagnostics/domain for a domain matching the wildcard rule (offline -> dns_failed).
	rep, err := cli.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "api.diag.example.com", Fresh: true})
	if err != nil {
		t.Fatalf("DiagnoseDomain failed: %v", err)
	}
	if rep.Domain != "api.diag.example.com" || rep.MatchedRuleID != "diag-rule" ||
		rep.MatchedRuleName != "Diag Rule" || rep.EffectiveMode != "combined" ||
		rep.EffectiveSNIMode != "passthrough" || rep.Verdict != "dns_failed" {
		t.Fatalf("unexpected DiagnoseDomain response: %+v", rep)
	}
}
