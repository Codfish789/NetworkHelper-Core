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

func TestBuildPrivateSDDLPreservesUserAccessOutsideProgramData(t *testing.T) {
	userSID := "S-1-5-21-3623811015-3361044348-30300820-1001"
	entraSID := "S-1-12-1-2491234567-1234567890-3456789012-1001234567"

	// User profile paths include the invoking user's SID so elevated runs never lock out non-elevated runs.
	gotUser := buildPrivateSDDL(`C:\Users\Alice\AppData\Roaming\networkhelper-core\config.yaml`, userSID, `C:\ProgramData`)
	wantUser := privateSDDL + "(A;;FA;;;" + userSID + ")"
	if gotUser != wantUser {
		t.Fatalf("user-dir SDDL mismatch:\n got: %s\nwant: %s", gotUser, wantUser)
	}

	gotEntra := buildPrivateSDDL(`C:\Users\Alice\AppData\Roaming\networkhelper-core\state.json`, entraSID, `C:\ProgramData`)
	wantEntra := privateSDDL + "(A;;FA;;;" + entraSID + ")"
	if gotEntra != wantEntra {
		t.Fatalf("Entra user-dir SDDL mismatch:\n got: %s\nwant: %s", gotEntra, wantEntra)
	}

	// ProgramData service storage MUST stay strictly SY/BA (no OW, no TokenUser).
	gotService := buildPrivateSDDL(`C:\ProgramData\NetworkHelper\core\config.yaml`, userSID, `C:\ProgramData`)
	if gotService != programDataPrivateSDDL {
		t.Fatalf("ProgramData SDDL must be strictly SY/BA without OW or user SID, got: %s", gotService)
	}

	// LocalSystem and broad/invalid SIDs MUST NOT be appended.
	for _, bad := range []string{"", "S-1-5-18", "S-1-1-0", "S-1-5-11", "S-1-5-21-1-2-3-1001)(A;;GA;;;WD"} {
		if got := buildPrivateSDDL(`C:\Users\Alice\AppData\Roaming\networkhelper-core\config.yaml`, bad, `C:\ProgramData`); got != privateSDDL {
			t.Fatalf("unexpected SDDL for SID %q: %s", bad, got)
		}
	}
}

func TestOpenPrivateAppendFileAndDirSDDL(t *testing.T) {
	userSID := "S-1-5-21-3623811015-3361044348-30300820-1001"
	gotUserDir := buildPrivateDirSDDL(`C:\Users\Alice\AppData\Roaming\networkhelper-core\logs`, userSID, `C:\ProgramData`)
	wantUserDir := privateDirSDDL + "(A;OICI;FA;;;" + userSID + ")"
	if gotUserDir != wantUserDir {
		t.Fatalf("user dir SDDL mismatch:\n got: %s\nwant: %s", gotUserDir, wantUserDir)
	}
	gotSvcDir := buildPrivateDirSDDL(`C:\ProgramData\NetworkHelper\core\logs`, userSID, `C:\ProgramData`)
	if gotSvcDir != programDataPrivateDirSDDL {
		t.Fatalf("ProgramData dir SDDL must be strictly SY/BA without OW or user SID, got: %s", gotSvcDir)
	}

	logPath := filepath.Join(t.TempDir(), "logs", "core.log")
	f, err := OpenPrivateAppendFile(logPath)
	if err != nil {
		t.Fatalf("OpenPrivateAppendFile: %v", err)
	}
	if _, err := f.Write([]byte("line1\n")); err != nil {
		_ = f.Close()
		t.Fatalf("write line1: %v", err)
	}
	_ = f.Close()

	if err := CheckPrivateFile(logPath); err != nil {
		t.Fatalf("CheckPrivateFile failed on append log file: %v", err)
	}

	f2, err := OpenPrivateAppendFile(logPath)
	if err != nil {
		t.Fatalf("reopen OpenPrivateAppendFile: %v", err)
	}
	if _, err := f2.Write([]byte("line2\n")); err != nil {
		_ = f2.Close()
		t.Fatalf("write line2: %v", err)
	}
	_ = f2.Close()

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read logPath: %v", err)
	}
	if string(raw) != "line1\nline2\n" {
		t.Fatalf("expected appended lines, got %q", string(raw))
	}
}
