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
