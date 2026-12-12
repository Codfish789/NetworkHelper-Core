//go:build windows

package atomic

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestProgramDataSDDLOmitsOwnerRightsAndOwnerValidation(t *testing.T) {
	if strings.Contains(programDataPrivateSDDL, "OW") || strings.Contains(programDataPrivateDirSDDL, "OW") {
		t.Fatalf("ProgramData SDDLs must NOT contain OWNER RIGHTS (OW): file=%q dir=%q", programDataPrivateSDDL, programDataPrivateDirSDDL)
	}

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("WinLocalSystemSid: %v", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("WinBuiltinAdministratorsSid: %v", err)
	}
	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("WinWorldSid: %v", err)
	}
	unprivUserSID, err := windows.StringToSid("S-1-5-21-3623811015-3361044348-30300820-1001")
	if err != nil {
		t.Fatalf("StringToSid: %v", err)
	}

	// Under %ProgramData%, only SYSTEM and Builtin Administrators are accepted as owners.
	if err := verifyWindowsOwnerSID(`C:\ProgramData\NetworkHelper\data`, systemSID, true); err != nil {
		t.Fatalf("expected SYSTEM owner accepted under ProgramData: %v", err)
	}
	if err := verifyWindowsOwnerSID(`C:\ProgramData\NetworkHelper\data`, adminsSID, true); err != nil {
		t.Fatalf("expected Administrators owner accepted under ProgramData: %v", err)
	}
	if err := verifyWindowsOwnerSID(`C:\ProgramData\NetworkHelper\data`, unprivUserSID, true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("expected unprivileged user owner rejected under ProgramData, got %v", err)
	}
	if err := verifyWindowsOwnerSID(`C:\ProgramData\NetworkHelper\data`, everyoneSID, false); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("expected Everyone owner rejected outside ProgramData, got %v", err)
	}

	// Outside %ProgramData%, current process user owner is accepted.
	tokUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tokUser == nil || tokUser.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	if err := verifyWindowsOwnerSID(`C:\Users\Alice\AppData\Roaming\networkhelper-core`, tokUser.User.Sid, false); err != nil {
		t.Fatalf("expected current user owner accepted outside ProgramData: %v", err)
	}
	if !tokUser.User.Sid.Equals(systemSID) && !tokUser.User.Sid.Equals(adminsSID) {
		if err := verifyWindowsOwnerSID(`C:\ProgramData\NetworkHelper\data`, tokUser.User.Sid, true); !errors.Is(err, ErrUnsafeTarget) {
			t.Fatalf("expected non-privileged current user owner rejected under ProgramData, got %v", err)
		}
	}
}

func TestReadBoundedSafeConfigFileRejectsWorldWritableWindowsACL(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := WritePrivateFile(cfgPath, []byte("language: en-US\n")); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	if raw, err := ReadBoundedSafeConfigFile(cfgPath, 1<<20); err != nil || string(raw) != "language: en-US\n" {
		t.Fatalf("expected private config file to pass ReadBoundedSafeConfigFile, got raw=%q err=%v", string(raw), err)
	}

	// Apply a DACL granting Everyone (WD) Generic Write access -> must fail closed.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;GW;;;WD)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	if err := setHandleDACL(cfgPath, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, dacl); err != nil {
		t.Fatalf("setHandleDACL: %v", err)
	}
	if _, err := ReadBoundedSafeConfigFile(cfgPath, 1<<20); err == nil {
		t.Fatal("expected ReadBoundedSafeConfigFile to reject config file writable by Everyone")
	}

	// Also verify a ProgramData security descriptor containing OW is rejected by verifyPrivateSecurityDescriptor.
	progPath := filepath.Join(resolveWindowsProgramData(), "NetworkHelper", "core", "secret.key")
	sdWithOW, err := windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString OW: %v", err)
	}
	if err := verifyPrivateSecurityDescriptor(progPath, sdWithOW); err == nil {
		t.Fatal("expected verifyPrivateSecurityDescriptor to reject OW ACE under %ProgramData%")
	}

	sdClean, err := windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString clean: %v", err)
	}
	if err := verifyPrivateSecurityDescriptor(progPath, sdClean); err != nil {
		t.Fatalf("expected clean SY/BA descriptor under %%ProgramData%% to pass, got %v", err)
	}

	// Ensure os.Remove works cleanly during TempDir cleanup by restoring private DACL.
	_ = os.Remove(cfgPath)
}
