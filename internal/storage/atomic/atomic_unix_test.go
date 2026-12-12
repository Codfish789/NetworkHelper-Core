//go:build unix

package atomic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadBoundedSafeConfigFileUnixPermissions(t *testing.T) {
	dir := t.TempDir()

	// 0644 (owner rw, group/other r) is allowed for general non-secret config files.
	okPath := filepath.Join(dir, "ok.yaml")
	if err := os.WriteFile(okPath, []byte("language: en-US\n"), 0o644); err != nil {
		t.Fatalf("write ok.yaml: %v", err)
	}
	if err := os.Chmod(okPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if raw, err := ReadBoundedSafeConfigFile(okPath, 1<<20); err != nil || string(raw) != "language: en-US\n" {
		t.Fatalf("expected 0644 config file to pass, got raw=%q err=%v", string(raw), err)
	}

	// Group-writable (0664) and world-writable (0666) MUST be rejected.
	for _, mode := range []os.FileMode{0o664, 0o666, 0o620, 0o602} {
		badPath := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(badPath, []byte("language: en-US\n"), 0o600); err != nil {
			t.Fatalf("write bad.yaml: %v", err)
		}
		if err := os.Chmod(badPath, mode); err != nil {
			t.Fatalf("chmod %04o: %v", mode, err)
		}
		if _, err := ReadBoundedSafeConfigFile(badPath, 1<<20); err == nil {
			t.Fatalf("expected ReadBoundedSafeConfigFile to reject mode %04o", mode)
		}
		_ = os.Remove(badPath)
	}

	// EnsurePrivateDir tightens 0755 to 0700 and rejects symlinks.
	privDir := filepath.Join(dir, "priv")
	if err := os.Mkdir(privDir, 0o755); err != nil {
		t.Fatalf("mkdir priv: %v", err)
	}
	_ = os.Chmod(privDir, 0o755)
	if err := EnsurePrivateDir(privDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	fi, err := os.Lstat(privDir)
	if err != nil {
		t.Fatalf("lstat priv: %v", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected EnsurePrivateDir to tighten mode to 0700, got %04o", fi.Mode().Perm())
	}
	symDir := filepath.Join(dir, "sym-priv")
	if err := os.Symlink(privDir, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := EnsurePrivateDir(symDir); err == nil {
		t.Fatal("expected EnsurePrivateDir to reject symlink")
	}
}
