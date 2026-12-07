//go:build windows

package atomic

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsProgramDataCanonicalizationAndExistingDACLTightening(t *testing.T) {
	// 1. resolveWindowsProgramData returns a non-empty canonical path.
	progData := resolveWindowsProgramData()
	if progData == "" {
		t.Fatal("resolveWindowsProgramData returned empty path")
	}

	// Verify sibling prefix does NOT falsely match ProgramData.
	if isUnderWindowsProgramData(progData+"Evil\\config.yaml", progData) {
		t.Fatalf("sibling path %sEvil must not match ProgramData", progData)
	}
	if !isUnderWindowsProgramData(filepath.Join(progData, "NetworkHelper", "core", "config.yaml"), "") {
		t.Fatalf("expected subpath under canonical ProgramData to match")
	}

	// Verify relative path canonicalization (via filepath.Abs) works under ProgramData base.
	tmpBase := filepath.Join(t.TempDir(), "ProgramDataMock")
	sub := filepath.Join(tmpBase, "NetworkHelper", "core")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if !isUnderWindowsProgramData(filepath.Join(sub, "..", "core", "config.yaml"), tmpBase) {
		t.Fatalf("expected dot-dot normalized path under base to match")
	}

	// Verify 8.3 short path name canonicalization when the filesystem generates one.
	longDir := filepath.Join(t.TempDir(), "LongProgramDataName")
	if err := os.MkdirAll(longDir, 0o755); err != nil {
		t.Fatalf("mkdir longDir: %v", err)
	}
	if inPtr, err := windows.UTF16PtrFromString(longDir); err == nil {
		buf := make([]uint16, windows.MAX_PATH)
		if n, serr := windows.GetShortPathName(inPtr, &buf[0], uint32(len(buf))); serr == nil && n > 0 && int(n) <= len(buf) {
			shortDir := windows.UTF16ToString(buf[:n])
			if !isUnderWindowsProgramData(filepath.Join(shortDir, "core", "secret.key"), longDir) {
				t.Fatalf("expected 8.3 short path %q to match canonical base %q", shortDir, longDir)
			}
		}
	}

	// 2. OpenPrivateAppendFile must tighten a pre-existing unprotected file so CheckPrivateFile passes.
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	existingLog := filepath.Join(dir, "core.log")
	if err := os.WriteFile(existingLog, []byte("preexisting\n"), 0o644); err != nil {
		t.Fatalf("seed unprotected log: %v", err)
	}
	if err := CheckPrivateFile(existingLog); err == nil {
		t.Fatal("expected pre-existing os.WriteFile log to fail CheckPrivateFile before tightening")
	}

	f, err := OpenPrivateAppendFile(existingLog)
	if err != nil {
		t.Fatalf("OpenPrivateAppendFile on existing file: %v", err)
	}
	if _, err := f.Write([]byte("appended\n")); err != nil {
		_ = f.Close()
		t.Fatalf("append: %v", err)
	}
	_ = f.Close()

	if err := CheckPrivateFile(existingLog); err != nil {
		t.Fatalf("expected OpenPrivateAppendFile to tighten pre-existing DACL, got %v", err)
	}

	// 3. EnsurePrivateDir must tighten a pre-existing unprotected directory to SE_DACL_PROTECTED.
	pDir, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	h, err := windows.CreateFile(
		pDir,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		t.Fatalf("open dir handle: %v", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo on dir: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected EnsurePrivateDir to set SE_DACL_PROTECTED on pre-existing directory")
	}

	// 4. CORE-M5: OpenRegularNoFollow must reject hardlinked files on Windows.
	origFile := filepath.Join(t.TempDir(), "orig.key")
	if err := WritePrivateFile(origFile, []byte("secret-data")); err != nil {
		t.Fatalf("WritePrivateFile orig: %v", err)
	}
	hardLink := filepath.Join(filepath.Dir(origFile), "hardlink.key")
	if err := os.Link(origFile, hardLink); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if f, err := OpenRegularNoFollow(hardLink); !errors.Is(err, ErrUnsafeTarget) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("CORE-M5: expected OpenRegularNoFollow to reject hardlinked file with ErrUnsafeTarget, got %v", err)
	}

	// 5. CORE-M5: WritePrivateFile creates brand-new parent directories with SE_DACL_PROTECTED.
	newParent := filepath.Join(t.TempDir(), "fresh-private-dir")
	if err := WritePrivateFile(filepath.Join(newParent, "ca.key"), []byte("key")); err != nil {
		t.Fatalf("WritePrivateFile nested: %v", err)
	}
	pNewParent, err := windows.UTF16PtrFromString(newParent)
	if err != nil {
		t.Fatalf("UTF16PtrFromString newParent: %v", err)
	}
	hNew, err := windows.CreateFile(
		pNewParent,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		t.Fatalf("open newParent handle: %v", err)
	}
	defer func() { _ = windows.CloseHandle(hNew) }()
	sdNew, err := windows.GetSecurityInfo(hNew, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo newParent: %v", err)
	}
	ctrlNew, _, err := sdNew.Control()
	if err != nil {
		t.Fatalf("sdNew.Control: %v", err)
	}
	if ctrlNew&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("CORE-M5: expected WritePrivateFile parent dir to have SE_DACL_PROTECTED")
	}
}
