//go:build windows

package atomic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckPrivateFileRejectsInheritedUnprotectedDACL(t *testing.T) {
	dir := t.TempDir()
	unprotected := filepath.Join(dir, "inherited.secret")
	if err := os.WriteFile(unprotected, []byte("plain"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if err := CheckPrivateFile(unprotected); err == nil {
		t.Fatal("expected CheckPrivateFile to reject file without SE_DACL_PROTECTED private ACL")
	}

	protected := filepath.Join(dir, "protected.secret")
	if err := WritePrivateFile(protected, []byte("secret")); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	if err := CheckPrivateFile(protected); err != nil {
		t.Fatalf("expected CheckPrivateFile to accept WritePrivateFile output, got %v", err)
	}
}
