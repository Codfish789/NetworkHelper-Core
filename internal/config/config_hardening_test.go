package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

func TestPrepareAllowsBuiltinCloudflareSource(t *testing.T) {
	for _, raw := range []string{"builtin", "BUILTIN", "  BuiltIn  "} {
		cfg := Default()
		cfg.Probe.CloudflareSource = raw
		prep, err := Prepare(cfg)
		if err != nil {
			t.Fatalf("Prepare(CloudflareSource=%q) failed: %v", raw, err)
		}
		if prep.Probe.CloudflareSource != "builtin" {
			t.Fatalf("expected normalized CloudflareSource='builtin', got %q", prep.Probe.CloudflareSource)
		}
	}

	// Non-builtin invalid URLs must still fail closed.
	cfgBad := Default()
	cfgBad.Probe.CloudflareSource = "http://127.0.0.1/ips"
	if _, err := Prepare(cfgBad); err == nil {
		t.Fatal("expected Prepare to reject non-HTTPS loopback cloudflareSource")
	}
}

func TestLoadFileEnforcesPrivatePermissionsWhenSecretPresent(t *testing.T) {
	dir := t.TempDir()
	secretYAML := []byte("control:\n  secret: super-secret-control-token-123456\n")

	// 1. Plain os.WriteFile (0644 on Unix, unprotected inherited DACL on Windows) MUST be rejected when control.secret is set.
	insecurePath := filepath.Join(dir, "insecure-secret.yaml")
	if err := os.WriteFile(insecurePath, secretYAML, 0o644); err != nil {
		t.Fatalf("write insecure config: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(insecurePath, 0o644)
	}
	if _, err := LoadFile(insecurePath); err == nil {
		t.Fatal("expected LoadFile to reject config.yaml containing control.secret without strict private permissions")
	}

	// 2. Private file written via atomic.WritePrivateFile MUST succeed.
	securePath := filepath.Join(dir, "secure-secret.yaml")
	if err := atomic.WritePrivateFile(securePath, secretYAML); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	cfg, err := LoadFile(securePath)
	if err != nil {
		t.Fatalf("expected LoadFile to accept private secret-bearing config, got %v", err)
	}
	if cfg.Control.Secret != "super-secret-control-token-123456" {
		t.Fatalf("unexpected loaded secret %q", cfg.Control.Secret)
	}
}
