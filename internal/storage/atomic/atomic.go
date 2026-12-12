package atomic

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrUnsafeTarget indicates a path is a directory, symlink, or special file.
var ErrUnsafeTarget = errors.New("unsafe file target")

// ErrFileTooLarge indicates a file exceeds the caller's strict maximum size cap.
var ErrFileTooLarge = errors.New("file exceeds maximum size limit")

// WriteFile atomically replaces path with data using temp-write + fsync + replace.
// Symlinks and directories are rejected. Existing regular file permissions are preserved
// when mode is 0; otherwise mode is applied.
func WriteFile(path string, data []byte, mode fs.FileMode) error {
	return writeFileInternal(path, data, mode, false)
}

// WritePrivateFile writes a sensitive file (such as a CA private key or bearer secret)
// with strict owner-only permissions (0600 on Unix, protected DACL on Windows applied at creation time
// before any secret bytes are written).
func WritePrivateFile(path string, data []byte) error {
	return writeFileInternal(path, data, 0o600, true)
}

func writeFileInternal(path string, data []byte, mode fs.FileMode, private bool) error {
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	dir := filepath.Dir(path)
	if private {
		if err := EnsurePrivateDir(dir); err != nil {
			return fmt.Errorf("create private parent directory: %w", err)
		}
	} else {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create parent directory: %w", err)
		}
	}

	targetMode := mode
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: target %s is a symlink", ErrUnsafeTarget, path)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: target %s is a directory", ErrUnsafeTarget, path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: target %s is not a regular file", ErrUnsafeTarget, path)
		}
		if targetMode == 0 {
			targetMode = info.Mode().Perm()
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat target %s: %w", path, err)
	}
	if targetMode == 0 {
		targetMode = 0o644
	}
	if private {
		targetMode = 0o600
	}

	tmpPath, err := uniqueTempPath(dir, filepath.Base(path))
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	var f *os.File
	if private {
		f, err = createPrivateTempFile(tmpPath)
	} else {
		f, err = os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, targetMode)
	}
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := replaceFile(tmpPath, path, targetMode, private); err != nil {
		return fmt.Errorf("atomic replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// OpenRegularNoFollow opens path read-only without following symlinks or reparse points,
// verifying on the open descriptor/handle that the target is a regular file.
func OpenRegularNoFollow(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	return openRegularNoFollowPlatform(path)
}

// CheckPrivateFile verifies that path is a regular non-symlink file with safe private permissions,
// inspecting the opened file descriptor/handle directly without Lstat-then-Open TOCTOU.
func CheckPrivateFile(path string) error {
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyPrivateOpenFile(path, f)
}

// ReadBoundedPrivateFile opens path without following symlinks/reparse points, verifies strict
// private permissions directly on the open handle, and reads at most maxBytes.
// Missing files return an error satisfying os.IsNotExist.
func ReadBoundedPrivateFile(path string, maxBytes int64) ([]byte, error) {
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := verifyPrivateOpenFile(path, f); err != nil {
		return nil, err
	}
	return readBoundedOpenFile(path, f, maxBytes)
}

// ReadBoundedSafeConfigFile opens path without following symlinks/reparse points, verifies
// trusted ownership and non-group/world-writable permissions directly on the open handle
// (enforcing strict private permissions under Windows %ProgramData%), and reads at most maxBytes.
// Missing files return an error satisfying os.IsNotExist.
func ReadBoundedSafeConfigFile(path string, maxBytes int64) ([]byte, error) {
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := verifySafeConfigOpenFile(path, f); err != nil {
		return nil, err
	}
	return readBoundedOpenFile(path, f, maxBytes)
}

// EnsurePrivateDir ensures dir exists as a real non-symlink/non-reparse directory
// with private permissions (0700 on Unix; protected DACL on Windows).
func EnsurePrivateDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("%w: empty directory path", ErrUnsafeTarget)
	}
	return ensurePrivateDirPlatform(dir)
}

// OpenPrivateAppendFile ensures path's parent directory is safe/private and opens path
// for append-only writing with private permissions (0600 on Unix; protected DACL on Windows),
// refusing symlinks, reparse points, and directories.
func OpenPrivateAppendFile(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	if err := ensurePrivateDirPlatform(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return openPrivateAppendFilePlatform(path)
}

// VerifySafeRegularOrAbsent verifies that path either does not exist or is a regular
// non-symlink, non-reparse-point file.
func VerifySafeRegularOrAbsent(path string) error {
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	return verifySafeRegularOrAbsentPlatform(path)
}

// RenameSafeRegularFile verifies both src and dst are not symlinks/reparse points/directories
// and atomically renames src over dst.
func RenameSafeRegularFile(src, dst string) error {
	if src == "" || dst == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	if err := verifySafeRegularOrAbsentPlatform(src); err != nil {
		return err
	}
	if err := verifySafeRegularOrAbsentPlatform(dst); err != nil {
		return err
	}
	return renameSafeFilePlatform(src, dst)
}

// RenameSafeRegularFileOnce verifies both src and dst are safe regular/absent files
// and attempts a single non-blocking atomic rename without sleep/retry backoff.
func RenameSafeRegularFileOnce(src, dst string) error {
	if src == "" || dst == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	if err := verifySafeRegularOrAbsentPlatform(src); err != nil {
		return err
	}
	if err := verifySafeRegularOrAbsentPlatform(dst); err != nil {
		return err
	}
	return renameSafeFileOncePlatform(src, dst)
}

// ReadBoundedRegularFile reads a regular non-symlink file enforcing an upper byte limit
// directly via OpenRegularNoFollow (avoiding Lstat-then-Open TOCTOU).
// Missing files return an error satisfying os.IsNotExist.
func ReadBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedOpenFile(path, f, maxBytes)
}

func readBoundedOpenFile(path string, f *os.File, maxBytes int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s (%d > %d bytes)", ErrFileTooLarge, path, fi.Size(), maxBytes)
	}
	if maxBytes <= 0 {
		return io.ReadAll(f)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrFileTooLarge, path, maxBytes)
	}
	return raw, nil
}

func uniqueTempPath(dir, base string) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate temp suffix: %w", err)
	}
	return filepath.Join(dir, fmt.Sprintf(".%s.tmp-%s", base, hex.EncodeToString(rnd[:]))), nil
}
