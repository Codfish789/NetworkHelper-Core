//go:build windows

package atomic

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestVerifySafeConfigRejectsNonStandardAndInheritedWriteACEs(t *testing.T) {
	cfgPath := `C:\Users\Alice\AppData\Roaming\networkhelper-core\config.yaml`

	// Clean protected config descriptor owned by SYSTEM with explicit deny for Everyone passes.
	sdClean, err := windows.SecurityDescriptorFromString("O:SYG:SYD:P(D;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString clean: %v", err)
	}
	if err := verifySafeConfigSecurityDescriptor(cfgPath, sdClean); err != nil {
		t.Fatalf("expected clean config SD to pass, got %v", err)
	}

	// Non-broad user SID with inherited read-only ACE passes outside ProgramData.
	sdInheritedRead, err := windows.SecurityDescriptorFromString("O:SYG:SYD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;GR;;;S-1-5-21-3623811015-3361044348-30300820-9999)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString inherited read: %v", err)
	}
	if err := verifySafeConfigSecurityDescriptor(cfgPath, sdInheritedRead); err != nil {
		t.Fatalf("expected inherited read-only ACE to pass outside ProgramData, got %v", err)
	}

	// Inherited write ACE for a non-broad unauthorized user SID MUST be rejected (no INHERITED_ACE bypass).
	sdInheritedWrite, err := windows.SecurityDescriptorFromString("O:SYG:SYD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;GW;;;S-1-5-21-3623811015-3361044348-30300820-9999)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString inherited write: %v", err)
	}
	if err := verifySafeConfigSecurityDescriptor(cfgPath, sdInheritedWrite); err == nil {
		t.Fatal("expected verifySafeConfigSecurityDescriptor to reject inherited write ACE for unauthorized SID")
	}

	// Non-standard allow ACE types (object allow OA, callback allow XA, callback object allow ZA) MUST fail closed.
	for _, tc := range []struct {
		name string
		sddl string
	}{
		{
			name: "ACCESS_ALLOWED_OBJECT_ACE",
			sddl: "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(OA;;CR;bf9679c0-0de6-11d0-a285-00aa003049e2;;WD)",
		},
		{
			name: "ACCESS_ALLOWED_CALLBACK_ACE",
			sddl: "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(XA;;GW;;;WD;(WIN://SYSAPPID))",
		},
		{
			name: "ACCESS_ALLOWED_CALLBACK_OBJECT_ACE",
			sddl: "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(ZA;;CR;bf9679c0-0de6-11d0-a285-00aa003049e2;;WD;(WIN://SYSAPPID))",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, serr := windows.SecurityDescriptorFromString(tc.sddl)
			if serr != nil {
				t.Fatalf("SecurityDescriptorFromString(%s): %v", tc.name, serr)
			}
			if verr := verifySafeConfigSecurityDescriptor(cfgPath, sd); verr == nil {
				t.Fatalf("expected verifySafeConfigSecurityDescriptor to reject %s", tc.name)
			}
		})
	}
}

func TestOpenPrivateAppendFileRejectsHardlinkAndResolvesFinalHandlePath(t *testing.T) {
	dir := t.TempDir()
	orig := filepath.Join(dir, "audit.jsonl")
	if err := WritePrivateFile(orig, []byte("seed\n")); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	link := filepath.Join(dir, "audit-link.jsonl")
	if err := os.Link(orig, link); err != nil {
		t.Fatalf("os.Link: %v", err)
	}

	if f, err := OpenPrivateAppendFile(link); !errors.Is(err, ErrUnsafeTarget) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected OpenPrivateAppendFile to reject hardlink with ErrUnsafeTarget, got %v", err)
	}

	// Verify finalPathFromHandle resolves an open file handle to a path under dir.
	if err := os.Remove(link); err != nil {
		t.Fatalf("remove link: %v", err)
	}
	f, err := OpenRegularNoFollow(orig)
	if err != nil {
		t.Fatalf("OpenRegularNoFollow: %v", err)
	}
	defer f.Close()
	resolved := finalPathFromHandle(windows.Handle(f.Fd()), "")
	if resolved == "" || !isUnderWindowsProgramData(resolved, dir) {
		t.Fatalf("expected finalPathFromHandle(%q) under %q, got %q", orig, dir, resolved)
	}
}
