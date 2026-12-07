package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

func TestRunDoctorStrictlyReadOnly(t *testing.T) {
	base := t.TempDir()
	missingDataDir := filepath.Join(base, "never-created-data-dir")
	hostsFile := filepath.Join(base, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	code := runDoctor([]string{"--data-dir", missingDataDir, "--hosts-file", hostsFile, "--json"})
	if code != 0 {
		t.Fatalf("expected doctor exit code 0 on writable mock hosts, got %d", code)
	}
	if _, err := os.Stat(missingDataDir); !os.IsNotExist(err) {
		t.Fatalf("runDoctor must NEVER create dataDir %s (err=%v)", missingDataDir, err)
	}
}

func TestRunServeRejectsExternalNoSecretAndEmptySecretFile(t *testing.T) {
	dir := t.TempDir()
	if code := runServe([]string{"--data-dir", dir, "--control-listen", "0.0.0.0:35999", "--no-secret"}); code != 2 {
		t.Fatalf("expected exit 2 refusing external bind with --no-secret, got %d", code)
	}

	emptySec := filepath.Join(dir, "empty.secret")
	if err := atomic.WritePrivateFile(emptySec, []byte("   \n")); err != nil {
		t.Fatalf("write empty secret file: %v", err)
	}
	if code := runServe([]string{"--data-dir", dir, "--control-listen", "127.0.0.1:0", "--secret-file", emptySec}); code != 2 {
		t.Fatalf("expected exit 2 for empty --secret-file, got %d", code)
	}

	// CORE-M2: short (<16 bytes) local secret file must be rejected.
	shortLocalSec := filepath.Join(dir, "short-local.secret")
	if err := atomic.WritePrivateFile(shortLocalSec, []byte("short-secret\n")); err != nil {
		t.Fatalf("write short local secret file: %v", err)
	}
	if code := runServe([]string{"--data-dir", dir, "--control-listen", "127.0.0.1:0", "--secret-file", shortLocalSec}); code != 2 {
		t.Fatalf("CORE-M2: expected exit 2 for <16-byte local --secret-file, got %d", code)
	}

	// CORE-M2: 20-byte (<32 bytes) secret file must be rejected for external control bind.
	shortExtSec := filepath.Join(dir, "short-ext.secret")
	if err := atomic.WritePrivateFile(shortExtSec, []byte("0123456789abcdefghij\n")); err != nil {
		t.Fatalf("write short ext secret file: %v", err)
	}
	if code := runServe([]string{"--data-dir", dir, "--control-listen", "0.0.0.0:35999", "--secret-file", shortExtSec}); code != 2 {
		t.Fatalf("CORE-M2: expected exit 2 for <32-byte external --secret-file, got %d", code)
	}
}
