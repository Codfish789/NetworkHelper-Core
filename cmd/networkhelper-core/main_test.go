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
}
