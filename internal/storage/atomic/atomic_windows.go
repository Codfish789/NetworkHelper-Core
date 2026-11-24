//go:build windows

package atomic

import (
	"fmt"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const privateSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"

// createPrivateTempFile creates tmpPath atomically with a protected DACL applied at handle-creation time,
// eliminating any race window where private key or secret bytes could inherit permissive parent ACLs.
func createPrivateTempFile(tmpPath string) (*os.File, error) {
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		return nil, fmt.Errorf("build private SDDL: %w", err)
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	p, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_WRITE,
		0,
		&sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), tmpPath), nil
}

func replaceFile(tmpPath, targetPath string, _ fs.FileMode, private bool) error {
	// Capture existing DACL and attributes before replacing, if target exists and is non-private.
	var savedSD *windows.SECURITY_DESCRIPTOR
	var savedAttrs uint32
	hasExisting := false

	if targetPtr, err := windows.UTF16PtrFromString(targetPath); err == nil {
		if attrs, aerr := windows.GetFileAttributes(targetPtr); aerr == nil && attrs != windows.INVALID_FILE_ATTRIBUTES {
			hasExisting = true
			savedAttrs = attrs
			if !private {
				if sd, serr := windows.GetNamedSecurityInfo(
					targetPath,
					windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION,
				); serr == nil {
					savedSD = sd
				}
			}
		}
	}

	fromPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return err
	}

	if err := windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return err
	}

	if hasExisting {
		if !private && savedSD != nil {
			if dacl, _, derr := savedSD.DACL(); derr == nil && dacl != nil {
				_ = windows.SetNamedSecurityInfo(
					targetPath,
					windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION,
					nil,
					nil,
					dacl,
					nil,
				)
			}
		}
		preserveMask := uint32(windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
		if currentAttrs, cerr := windows.GetFileAttributes(toPtr); cerr == nil {
			nextAttrs := (currentAttrs &^ preserveMask) | (savedAttrs & preserveMask)
			if nextAttrs != currentAttrs {
				_ = windows.SetFileAttributes(toPtr, nextAttrs)
			}
		}
	}
	return nil
}

func hardenPrivatePermissions(path string) error {
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		return fmt.Errorf("build private SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

type aceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type accessAllowedAce struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

var (
	advapi32DLL = windows.NewLazySystemDLL("advapi32.dll")
	procGetAce  = advapi32DLL.NewProc("GetAce")
)

func verifyPrivatePermissions(path string, _ fs.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect DACL on %s: %w", path, err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return fmt.Errorf("missing explicit DACL on private file %s", path)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("inspect owner SID on %s: %w", path, err)
	}

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	ownerRightsSID, _ := windows.CreateWellKnownSid(windows.WinCreatorOwnerRightsSid)

	// Enumerate every ACE in the DACL and reject any ACCESS_ALLOWED_ACE granted to unauthorized principals
	// (such as Everyone, Users, Authenticated Users, or other non-owner accounts).
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *accessAllowedAce
		r1, _, callErr := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if r1 == 0 || ace == nil {
			return fmt.Errorf("GetAce(%d) on %s failed: %w", i, path, callErr)
		}
		// ACCESS_ALLOWED_ACE_TYPE == 0
		if ace.Header.AceType != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(systemSID) || sid.Equals(adminsSID) || sid.Equals(ownerSID) || (ownerRightsSID != nil && sid.Equals(ownerRightsSID)) {
			continue
		}
		return fmt.Errorf("insecure Windows DACL on private file %s: grants access to unauthorized principal %s", path, sid.String())
	}
	return nil
}
