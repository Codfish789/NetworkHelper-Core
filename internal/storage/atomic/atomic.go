package atomic

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrUnsafeTarget indicates a path is a directory, symlink, or special file.
var ErrUnsafeTarget = errors.New("unsafe file target")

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
	if err := writeFileInternal(path, data, 0o600, true); err != nil {
		return err
	}
	return hardenPrivatePermissions(path)
}

func writeFileInternal(path string, data []byte, mode fs.FileMode, private bool) error {
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeTarget)
	}
	dir := filepath.Dir(path)
	dirPerm := fs.FileMode(0o755)
	if private {
		dirPerm = 0o700
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create parent directory: %w", err)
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

// CheckPrivateFile verifies that path is a regular non-symlink file with safe private permissions.
func CheckPrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	return verifyPrivatePermissions(path, info)
}

func uniqueTempPath(dir, base string) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate temp suffix: %w", err)
	}
	return filepath.Join(dir, fmt.Sprintf(".%s.tmp-%s", base, hex.EncodeToString(rnd[:]))), nil
}
