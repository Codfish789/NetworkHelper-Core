package atomic

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAndPrivateFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sample.yaml")

	if err := WriteFile(target, []byte("v1\n"), 0o644); err != nil {
		t.Fatalf("initial write failed: %v", err)
	}
	if err := WriteFile(target, []byte("v2\n"), 0o644); err != nil {
		t.Fatalf("atomic replace failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "v2\n" {
		t.Fatalf("unexpected content %q err=%v", string(got), err)
	}

	priv := filepath.Join(dir, "secret.key")
	if err := WritePrivateFile(priv, []byte("PRIVATE")); err != nil {
		t.Fatalf("write private failed: %v", err)
	}
	if err := CheckPrivateFile(priv); err != nil {
		t.Fatalf("check private failed: %v", err)
	}

	if err := WriteFile(dir, []byte("bad"), 0o644); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("expected ErrUnsafeTarget for directory, got %v", err)
	}
}

func TestOpenRegularNoFollowAndBoundedPrivateRead(t *testing.T) {
	dir := t.TempDir()

	// Missing file returns os.ErrNotExist.
	if _, err := OpenRegularNoFollow(filepath.Join(dir, "missing.txt")); !os.IsNotExist(err) {
		t.Fatalf("CORE-M5: expected os.IsNotExist on missing file, got %v", err)
	}

	// Directory returns ErrUnsafeTarget.
	if _, err := OpenRegularNoFollow(dir); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("CORE-M5: expected ErrUnsafeTarget on directory, got %v", err)
	}

	// Bounded private file read enforces maxBytes and verifies private perms on same open handle.
	privPath := filepath.Join(dir, "nested", "priv.key")
	if err := WritePrivateFile(privPath, []byte("0123456789")); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	got, err := ReadBoundedPrivateFile(privPath, 16)
	if err != nil || string(got) != "0123456789" {
		t.Fatalf("ReadBoundedPrivateFile valid: got=%q err=%v", string(got), err)
	}
	if _, err := ReadBoundedPrivateFile(privPath, 5); err == nil {
		t.Fatal("CORE-M5: expected ReadBoundedPrivateFile to reject oversized file")
	}
}
