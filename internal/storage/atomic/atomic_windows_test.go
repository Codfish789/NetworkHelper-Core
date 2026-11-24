//go:build windows

package atomic

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCheckPrivateFileRejectsEveryoneACE(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "secret.key")
	if err := WritePrivateFile(privPath, []byte("secret-bytes")); err != nil {
		t.Fatalf("WritePrivateFile failed: %v", err)
	}
	if err := CheckPrivateFile(privPath); err != nil {
		t.Fatalf("expected WritePrivateFile output to pass CheckPrivateFile: %v", err)
	}

	// Explicitly grant Everyone Read access on a separate file and verify CheckPrivateFile rejects it.
	openPath := filepath.Join(dir, "world.key")
	if err := os.WriteFile(openPath, []byte("open"), 0o644); err != nil {
		t.Fatalf("write open file: %v", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;WD)")
	if err != nil {
		t.Fatalf("build SDDL: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("extract DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(openPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatalf("set open DACL: %v", err)
	}
	if err := CheckPrivateFile(openPath); err == nil {
		t.Fatal("expected CheckPrivateFile to reject file readable by Everyone (WD)")
	}
}
