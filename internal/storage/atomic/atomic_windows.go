//go:build windows

package atomic

import (
	"fmt"
	"io/fs"

	"golang.org/x/sys/windows"
)

func replaceFile(tmpPath, targetPath string, _ fs.FileMode) error {
	// Capture existing DACL and attributes before replacing, if target exists.
	var savedSD *windows.SECURITY_DESCRIPTOR
	var savedAttrs uint32
	hasExisting := false

	if targetPtr, err := windows.UTF16PtrFromString(targetPath); err == nil {
		if attrs, aerr := windows.GetFileAttributes(targetPtr); aerr == nil && attrs != windows.INVALID_FILE_ATTRIBUTES {
			hasExisting = true
			savedAttrs = attrs
			if sd, serr := windows.GetNamedSecurityInfo(
				targetPath,
				windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION,
			); serr == nil {
				savedSD = sd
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
		if savedSD != nil {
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
	// Protected DACL granting Full Control strictly to SYSTEM, Administrators, and Owner.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)")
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

func verifyPrivatePermissions(path string, _ fs.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect DACL on %s: %w", path, err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return fmt.Errorf("missing explicit DACL on private file %s", path)
	}
	return nil
}
