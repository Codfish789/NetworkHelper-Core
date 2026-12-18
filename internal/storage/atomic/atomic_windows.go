//go:build windows

package atomic

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	privateSDDL               = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
	privateDirSDDL            = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
	programDataPrivateSDDL    = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	programDataPrivateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

func isWindowsUserSID(sid string) bool {
	if !strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-") {
		return false
	}
	parts := strings.Split(sid, "-")
	if len(parts) < 8 {
		return false
	}
	for _, p := range parts[1:] {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func resolveWindowsProgramData() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	if env := strings.TrimSpace(os.Getenv("ProgramData")); env != "" {
		return env
	}
	return `C:\ProgramData`
}

func windowsLongPathName(p string) string {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return p
	}
	if int(n) > len(buf) {
		buf = make([]uint16, n)
		n, err = windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) > len(buf) {
			return p
		}
	}
	return windows.UTF16ToString(buf[:n])
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func stripWindowsDevicePrefix(s string) string {
	s = filepath.FromSlash(s)
	if len(s) >= 8 && (strings.EqualFold(s[:8], `\\?\UNC\`) || strings.EqualFold(s[:8], `\\.\UNC\`)) {
		return `\\` + s[8:]
	}
	if strings.HasPrefix(s, `\\?\`) {
		return s[4:]
	}
	if strings.HasPrefix(s, `\\.\`) {
		rest := s[4:]
		if len(rest) >= 2 && isASCIIAlpha(rest[0]) && rest[1] == ':' && (len(rest) == 2 || rest[2] == '\\') {
			return rest
		}
	}
	return s
}

func canonicalizeWindowsPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = stripWindowsDevicePrefix(s)
	if abs, err := filepath.Abs(s); err == nil {
		s = abs
	}
	s = filepath.Clean(s)

	cur := s
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	resolved := windowsLongPathName(cur)
	if eval, err := filepath.EvalSymlinks(resolved); err == nil && eval != "" {
		resolved = windowsLongPathName(eval)
	}
	for i := len(tail) - 1; i >= 0; i-- {
		resolved = filepath.Join(resolved, tail[i])
	}
	resolved = filepath.Clean(stripWindowsDevicePrefix(resolved))
	return strings.ToLower(resolved)
}

const (
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

func finalPathFromHandle(h windows.Handle, fallback string) string {
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
	if err != nil || n == 0 {
		return fallback
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
		if err != nil || n == 0 || int(n) >= len(buf) {
			return fallback
		}
	}
	resolved := strings.TrimSpace(windows.UTF16ToString(buf[:n]))
	if resolved == "" {
		return fallback
	}
	return resolved
}

func isUnderWindowsProgramData(targetPath, programData string) bool {
	base := strings.TrimSpace(programData)
	if base == "" {
		base = resolveWindowsProgramData()
	}
	cleanBase := canonicalizeWindowsPath(base)
	cleanTarget := canonicalizeWindowsPath(targetPath)
	if cleanBase == "" || cleanTarget == "" {
		return false
	}
	if cleanTarget == cleanBase {
		return true
	}
	if !strings.HasSuffix(cleanBase, `\`) {
		cleanBase += `\`
	}
	return strings.HasPrefix(cleanTarget, cleanBase)
}

// buildPrivateSDDL returns the protected Windows SDDL for private files.
// Under `%ProgramData%` (SYSTEM/service storage), access stays strictly scoped to
// LocalSystem and Built-in Administrators (omitting OWNER RIGHTS so a pre-created
// unprivileged-owned path can never gain access). Outside `%ProgramData%`
// (user-profile directories such as `%APPDATA%\networkhelper-core`), when invoked
// under a real user account (even an elevated UAC Administrator token whose default
// file owner is BUILTIN\Administrators), an explicit ACE for that user's own SID is
// appended so later non-elevated runs by the same user are never locked out.
func buildPrivateSDDL(targetPath, tokenUserSID, programData string) string {
	if isUnderWindowsProgramData(targetPath, programData) {
		return programDataPrivateSDDL
	}
	sid := strings.TrimSpace(tokenUserSID)
	if !isWindowsUserSID(sid) {
		return privateSDDL
	}
	return privateSDDL + "(A;;FA;;;" + sid + ")"
}

func buildPrivateDirSDDL(targetPath, tokenUserSID, programData string) string {
	if isUnderWindowsProgramData(targetPath, programData) {
		return programDataPrivateDirSDDL
	}
	sid := strings.TrimSpace(tokenUserSID)
	if !isWindowsUserSID(sid) {
		return privateDirSDDL
	}
	return privateDirSDDL + "(A;OICI;FA;;;" + sid + ")"
}

func currentProcessUserSID() string {
	if tokUser, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tokUser != nil && tokUser.User.Sid != nil {
		return tokUser.User.Sid.String()
	}
	return ""
}

// createPrivateTempFile creates tmpPath atomically with a protected DACL applied at handle-creation time,
// eliminating any race window where private key or secret bytes could inherit permissive parent ACLs.
func createPrivateTempFile(tmpPath string) (*os.File, error) {
	tokenUserSID := ""
	if tokUser, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tokUser != nil && tokUser.User.Sid != nil {
		tokenUserSID = tokUser.User.Sid.String()
	}
	sddl := buildPrivateSDDL(tmpPath, tokenUserSID, resolveWindowsProgramData())
	sd, err := windows.SecurityDescriptorFromString(sddl)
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

func getHandleSecurityInfo(path string, access uint32, secInfo windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, fmt.Errorf("%w: %s is a reparse point or directory", ErrUnsafeTarget, path)
	}
	return windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, secInfo)
}

func setHandleDACL(path string, secFlags windows.SECURITY_INFORMATION, dacl *windows.ACL) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		p,
		windows.WRITE_DAC|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fmt.Errorf("%w: %s is a reparse point or directory", ErrUnsafeTarget, path)
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, secFlags, nil, nil, dacl, nil)
}

func replaceFile(tmpPath, targetPath string, _ fs.FileMode, private bool) error {
	// Capture existing DACL and attributes before replacing, if target exists and is non-private.
	var savedSD *windows.SECURITY_DESCRIPTOR
	var savedAttrs uint32
	hasExisting := false

	toPtr, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return err
	}
	if attrs, aerr := windows.GetFileAttributes(toPtr); aerr == nil && attrs != windows.INVALID_FILE_ATTRIBUTES {
		hasExisting = true
		savedAttrs = attrs
		if !private {
			if sd, serr := getHandleSecurityInfo(targetPath, windows.READ_CONTROL, windows.DACL_SECURITY_INFORMATION); serr == nil {
				savedSD = sd
			}
		}
		// MoveFileEx fails with ERROR_ACCESS_DENIED when replacing a FILE_ATTRIBUTE_READONLY file.
		if attrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
			_ = windows.SetFileAttributes(toPtr, attrs&^windows.FILE_ATTRIBUTE_READONLY)
		}
	}

	fromPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		if hasExisting && savedAttrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
			_ = windows.SetFileAttributes(toPtr, savedAttrs)
		}
		return err
	}

	var moveErr error
	backoff := 25 * time.Millisecond
	for attempt := 0; attempt <= 4; attempt++ {
		moveErr = windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if moveErr == nil {
			break
		}
		if !errors.Is(moveErr, windows.ERROR_SHARING_VIOLATION) && !errors.Is(moveErr, windows.ERROR_ACCESS_DENIED) {
			break
		}
		if attempt < 4 {
			time.Sleep(backoff)
			backoff *= 2
			if backoff > 200*time.Millisecond {
				backoff = 200 * time.Millisecond
			}
		}
	}
	if moveErr != nil {
		if hasExisting && savedAttrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
			_ = windows.SetFileAttributes(toPtr, savedAttrs)
		}
		return moveErr
	}

	if hasExisting {
		if !private && savedSD != nil {
			if dacl, _, derr := savedSD.DACL(); derr == nil && dacl != nil {
				secFlags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
				if ctrl, _, cerr := savedSD.Control(); cerr == nil && ctrl&windows.SE_DACL_PROTECTED != 0 {
					secFlags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
				}
				_ = setHandleDACL(targetPath, secFlags, dacl)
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

const (
	aceTypeAccessAllowed              = 0
	aceTypeAccessDenied               = 1
	aceTypeAccessDeniedObject         = 6
	aceTypeAccessDeniedCallback       = 10
	aceTypeAccessDeniedCallbackObject = 12
)

func openRegularNoFollowPlatform(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if attrs, aerr := windows.GetFileAttributes(p); aerr == nil &&
				attrs&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
				return nil, fmt.Errorf("%w: %s is a reparse point or directory", ErrUnsafeTarget, path)
			}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s is a reparse point or directory", ErrUnsafeTarget, path)
	}
	if fi.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s has multiple hard links (%d)", ErrUnsafeTarget, path, fi.NumberOfLinks)
	}
	if ft, terr := windows.GetFileType(h); terr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s is not a regular disk file", ErrUnsafeTarget, path)
	}
	return os.NewFile(uintptr(h), path), nil
}

const (
	windowsWriteAccessMask = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_ATTRIBUTES |
		windows.FILE_WRITE_EA |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.DELETE |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL
)

func verifyWindowsOwnerSID(path string, ownerSID *windows.SID, underProgramData bool) error {
	if ownerSID == nil {
		return fmt.Errorf("%w: missing owner SID on %s", ErrUnsafeTarget, path)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if ownerSID.Equals(systemSID) || ownerSID.Equals(adminsSID) {
		return nil
	}
	if !underProgramData {
		if tokUser, terr := windows.GetCurrentProcessToken().GetTokenUser(); terr == nil && tokUser != nil && tokUser.User.Sid != nil {
			if ownerSID.Equals(tokUser.User.Sid) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: unsafe owner SID %s on %s", ErrUnsafeTarget, ownerSID.String(), path)
}

func verifySafeConfigOpenFile(path string, f *os.File) error {
	h := windows.Handle(f.Fd())
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		runtime.KeepAlive(f)
		return fmt.Errorf("inspect security info on %s: %w", path, err)
	}
	finalPath := finalPathFromHandle(h, path)
	runtime.KeepAlive(f)
	return verifySafeConfigSecurityDescriptor(finalPath, sd)
}

func verifySafeConfigSecurityDescriptor(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	defer runtime.KeepAlive(sd)
	underProgramData := isUnderWindowsProgramData(path, resolveWindowsProgramData())
	if underProgramData {
		return verifyPrivateSecurityDescriptor(path, sd)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("inspect owner SID on %s: %w", path, err)
	}
	if err := verifyWindowsOwnerSID(path, ownerSID, false); err != nil {
		return err
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return fmt.Errorf("missing explicit DACL on config file %s", path)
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
	var currentUserSID *windows.SID
	if tokUser, terr := windows.GetCurrentProcessToken().GetTokenUser(); terr == nil && tokUser != nil {
		currentUserSID = tokUser.User.Sid
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if callErr := windows.GetAce(dacl, i, &ace); callErr != nil || ace == nil {
			return fmt.Errorf("GetAce(%d) on %s failed: %w", i, path, callErr)
		}
		switch ace.Header.AceType {
		case aceTypeAccessAllowed:
			if uint32(ace.Mask)&windowsWriteAccessMask == 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.Equals(systemSID) || sid.Equals(adminsSID) || sid.Equals(ownerSID) ||
				(currentUserSID != nil && sid.Equals(currentUserSID)) ||
				(ownerRightsSID != nil && sid.Equals(ownerRightsSID)) {
				continue
			}
			return fmt.Errorf("insecure Windows DACL on config file %s: grants write access to unauthorized principal %s", path, sid.String())
		case aceTypeAccessDenied, aceTypeAccessDeniedObject, aceTypeAccessDeniedCallback, aceTypeAccessDeniedCallbackObject:
			// Explicit deny ACEs do not grant access.
			continue
		default:
			return fmt.Errorf("insecure Windows DACL on config file %s: unsupported ACE type %d", path, ace.Header.AceType)
		}
	}
	return nil
}

func verifyPrivateOpenFile(path string, f *os.File) error {
	h := windows.Handle(f.Fd())
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		runtime.KeepAlive(f)
		return fmt.Errorf("inspect DACL on %s: %w", path, err)
	}
	finalPath := finalPathFromHandle(h, path)
	runtime.KeepAlive(f)
	return verifyPrivateSecurityDescriptor(finalPath, sd)
}

func verifyPrivateSecurityDescriptor(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	defer runtime.KeepAlive(sd)
	ctrl, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("inspect security descriptor control on %s: %w", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("insecure Windows DACL on private file %s: inheritance is not disabled (SE_DACL_PROTECTED unset)", path)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return fmt.Errorf("missing explicit DACL on private file %s", path)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("inspect owner SID on %s: %w", path, err)
	}

	underProgramData := isUnderWindowsProgramData(path, resolveWindowsProgramData())
	if err := verifyWindowsOwnerSID(path, ownerSID, underProgramData); err != nil {
		return err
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

	var currentUserSID *windows.SID
	if tokUser, terr := windows.GetCurrentProcessToken().GetTokenUser(); terr == nil && tokUser != nil {
		currentUserSID = tokUser.User.Sid
	}

	// Enumerate every ACE in the DACL using a strict ACE-type allowlist:
	// only standard ACCESS_ALLOWED ACEs for trusted principals and explicit ACCESS_DENIED ACEs are accepted.
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if callErr := windows.GetAce(dacl, i, &ace); callErr != nil || ace == nil {
			return fmt.Errorf("GetAce(%d) on %s failed: %w", i, path, callErr)
		}
		switch ace.Header.AceType {
		case aceTypeAccessAllowed:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.Equals(systemSID) || sid.Equals(adminsSID) {
				continue
			}
			if !underProgramData && (sid.Equals(ownerSID) ||
				(currentUserSID != nil && sid.Equals(currentUserSID)) ||
				(ownerRightsSID != nil && sid.Equals(ownerRightsSID))) {
				continue
			}
			return fmt.Errorf("insecure Windows DACL on private file %s: grants access to unauthorized principal %s", path, sid.String())
		case aceTypeAccessDenied, aceTypeAccessDeniedObject, aceTypeAccessDeniedCallback, aceTypeAccessDeniedCallbackObject:
			// Explicit deny ACEs do not grant access.
			continue
		default:
			return fmt.Errorf("insecure Windows DACL on private file %s: unsupported ACE type %d", path, ace.Header.AceType)
		}
	}
	return nil
}

var hardenedPrivateDirs sync.Map // lowercased cleaned dir -> expected SDDL

func ensurePrivateDirPlatform(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sddl := buildPrivateDirSDDL(dir, currentProcessUserSID(), resolveWindowsProgramData())
	cacheKey := strings.ToLower(filepath.Clean(dir))
	if cachedSDDL, ok := hardenedPrivateDirs.Load(cacheKey); ok && cachedSDDL == sddl {
		if info, lerr := os.Lstat(dir); lerr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			if attrs, aerr := windows.GetFileAttributes(p); aerr == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 && attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
				return nil
			}
		}
		hardenedPrivateDirs.Delete(cacheKey)
	}
	sd, serr := windows.SecurityDescriptorFromString(sddl)
	if serr != nil {
		return fmt.Errorf("build private dir SDDL: %w", serr)
	}
	dacl, _, derr := sd.DACL()
	if derr != nil || dacl == nil {
		return fmt.Errorf("extract private dir DACL: %w", derr)
	}

	_, aerr := windows.GetFileAttributes(p)
	if aerr != nil {
		if !errors.Is(aerr, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(aerr, windows.ERROR_PATH_NOT_FOUND) {
			return fmt.Errorf("stat directory %s: %w", dir, aerr)
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return fmt.Errorf("create parent directory %s: %w", filepath.Dir(dir), err)
		}
		sa := windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
			InheritHandle:      0,
		}
		if cerr := windows.CreateDirectory(p, &sa); cerr != nil && !errors.Is(cerr, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("create private directory %s: %w", dir, cerr)
		}
	}

	// Open the directory handle without following reparse points and enforce the protected DACL
	// so pre-existing directories with inherited permissive ACLs are tightened safely.
	h, oerr := windows.CreateFile(
		p,
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if oerr != nil {
		return fmt.Errorf("open private directory %s: %w", dir, oerr)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var fi windows.ByHandleFileInformation
	if ferr := windows.GetFileInformationByHandle(h, &fi); ferr != nil {
		return fmt.Errorf("inspect directory %s: %w", dir, ferr)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: directory %s is a symlink or reparse point", ErrUnsafeTarget, dir)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeTarget, dir)
	}
	curSD, gerr := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if gerr != nil {
		return fmt.Errorf("inspect owner of private directory %s: %w", dir, gerr)
	}
	ownerSID, _, oerr := curSD.Owner()
	if oerr != nil {
		return fmt.Errorf("read owner SID of private directory %s: %w", dir, oerr)
	}
	programData := resolveWindowsProgramData()
	finalDir := finalPathFromHandle(h, dir)
	underProgramData := isUnderWindowsProgramData(finalDir, programData)
	if verr := verifyWindowsOwnerSID(finalDir, ownerSID, underProgramData); verr != nil {
		return fmt.Errorf("refuse untrusted private directory %s: %w", dir, verr)
	}
	runtime.KeepAlive(curSD)
	if finalSDDL := buildPrivateDirSDDL(finalDir, currentProcessUserSID(), programData); finalSDDL != sddl {
		finalSD, fserr := windows.SecurityDescriptorFromString(finalSDDL)
		if fserr != nil {
			return fmt.Errorf("build private dir SDDL: %w", fserr)
		}
		finalDACL, _, fderr := finalSD.DACL()
		if fderr != nil || finalDACL == nil {
			return fmt.Errorf("extract private dir DACL: %w", fderr)
		}
		sd = finalSD
		dacl = finalDACL
	}
	if setErr := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); setErr != nil {
		runtime.KeepAlive(sd)
		return fmt.Errorf("enforce private DACL on directory %s: %w", dir, setErr)
	}
	runtime.KeepAlive(sd)
	hardenedPrivateDirs.Store(cacheKey, sddl)
	return nil
}

func openPrivateAppendFilePlatform(path string) (*os.File, error) {
	sddl := buildPrivateSDDL(path, currentProcessUserSID(), resolveWindowsProgramData())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build private SDDL: %w", err)
	}
	dacl, _, derr := sd.DACL()
	if derr != nil || dacl == nil {
		return nil, fmt.Errorf("extract private file DACL: %w", derr)
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.FILE_APPEND_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE|windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		&sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s is a reparse point or directory", ErrUnsafeTarget, path)
	}
	if fi.NumberOfLinks > 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s has multiple hard links (%d)", ErrUnsafeTarget, path, fi.NumberOfLinks)
	}
	if ft, terr := windows.GetFileType(h); terr != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s is not a regular disk file", ErrUnsafeTarget, path)
	}
	curSD, gerr := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if gerr != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("inspect owner of %s: %w", path, gerr)
	}
	ownerSID, _, oerr := curSD.Owner()
	if oerr != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("read owner SID of %s: %w", path, oerr)
	}
	programData := resolveWindowsProgramData()
	finalPath := finalPathFromHandle(h, path)
	if verr := verifyWindowsOwnerSID(finalPath, ownerSID, isUnderWindowsProgramData(finalPath, programData)); verr != nil {
		runtime.KeepAlive(curSD)
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refuse untrusted append target %s: %w", path, verr)
	}
	runtime.KeepAlive(curSD)
	if finalSDDL := buildPrivateSDDL(finalPath, currentProcessUserSID(), programData); finalSDDL != sddl {
		finalSD, fserr := windows.SecurityDescriptorFromString(finalSDDL)
		if fserr != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("build private SDDL: %w", fserr)
		}
		finalDACL, _, fderr := finalSD.DACL()
		if fderr != nil || finalDACL == nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("extract private file DACL: %w", fderr)
		}
		sd = finalSD
		dacl = finalDACL
	}
	// Enforce the protected DACL directly on the opened handle so pre-existing files
	// created with inherited permissive ACLs are immediately tightened without TOCTOU.
	if setErr := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); setErr != nil {
		runtime.KeepAlive(sd)
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("enforce private DACL on %s: %w", path, setErr)
	}
	runtime.KeepAlive(sd)
	return os.NewFile(uintptr(h), path), nil
}

func verifySafeRegularOrAbsentPlatform(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: %s is a symlink or reparse point", ErrUnsafeTarget, path)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fmt.Errorf("%w: %s is a directory", ErrUnsafeTarget, path)
	}
	return nil
}

func renameSafeFileOncePlatform(src, dst string) error {
	fromPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func renameSafeFilePlatform(src, dst string) error {
	fromPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	var moveErr error
	backoff := 20 * time.Millisecond
	for attempt := 0; attempt <= 4; attempt++ {
		moveErr = windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if moveErr == nil {
			return nil
		}
		if !errors.Is(moveErr, windows.ERROR_SHARING_VIOLATION) && !errors.Is(moveErr, windows.ERROR_ACCESS_DENIED) {
			return moveErr
		}
		if attempt < 4 {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
	return moveErr
}
