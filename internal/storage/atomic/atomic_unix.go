//go:build unix

package atomic

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func createPrivateTempFile(tmpPath string) (*os.File, error) {
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	// Explicitly enforce 0600 on the open fd regardless of umask.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return f, nil
}

func replaceFile(tmpPath, targetPath string, mode fs.FileMode, private bool) error {
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		// On Linux containers (Docker/Kubernetes), /etc/hosts is often bind-mounted so rename returns EBUSY or EXDEV.
		// For non-private files, fall back safely to locked O_NOFOLLOW in-place truncate + write + fsync.
		if !private && (errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.EXDEV)) {
			data, rerr := os.ReadFile(tmpPath)
			if rerr != nil {
				return err
			}
			f, oerr := os.OpenFile(targetPath, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
			if oerr != nil {
				return err
			}
			_, werr := f.Write(data)
			serr := f.Sync()
			cerr := f.Close()
			_ = os.Remove(tmpPath)
			if werr != nil {
				return werr
			}
			if serr != nil {
				return serr
			}
			return cerr
		}
		return err
	}
	// Best-effort directory fsync for crash durability.
	if dirF, err := os.Open(filepath.Dir(targetPath)); err == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func openRegularNoFollowPlatform(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeTarget, path)
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	return f, nil
}

func verifyUnixOwner(path string, info fs.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid := os.Geteuid()
		if int(st.Uid) != uid && st.Uid != 0 {
			return fmt.Errorf("%w: unsafe owner uid %d on %s (expected current uid %d or root)", ErrUnsafeTarget, st.Uid, path, uid)
		}
	}
	return nil
}

func verifySafeConfigOpenFile(path string, f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	perm := info.Mode().Perm()
	if perm&0o022 != 0 {
		return fmt.Errorf("insecure permissions %04o on config file %s (must not be group/world writable)", perm, path)
	}
	return verifyUnixOwner(path, info)
}

func verifyPrivateOpenFile(path string, f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	return verifyPrivatePermissions(path, info)
}

func verifyPrivatePermissions(path string, info fs.FileInfo) error {
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf("insecure permissions %04o on private file %s (must not be group/world accessible)", perm, path)
	}
	return verifyUnixOwner(path, info)
}

func ensurePrivateDirPlatform(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat directory %s: %w", dir, err)
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return fmt.Errorf("create parent directory %s: %w", filepath.Dir(dir), err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create private directory %s: %w", dir, err)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("stat created directory %s: %w", dir, err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %s is a symlink", ErrUnsafeTarget, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeTarget, dir)
	}
	if err := verifyUnixOwner(dir, info); err != nil {
		return err
	}
	f, oerr := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if oerr != nil {
		if errors.Is(oerr, syscall.ELOOP) {
			return fmt.Errorf("%w: directory %s is a symlink", ErrUnsafeTarget, dir)
		}
		return fmt.Errorf("open directory %s: %w", dir, oerr)
	}
	defer f.Close()
	fi, serr := f.Stat()
	if serr != nil {
		return fmt.Errorf("stat directory %s: %w", dir, serr)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeTarget, dir)
	}
	if err := verifyUnixOwner(dir, fi); err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if cerr := f.Chmod(0o700); cerr != nil {
			return fmt.Errorf("chmod directory %s: %w", dir, cerr)
		}
	}
	return nil
}

func openPrivateAppendFilePlatform(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	if err := verifyUnixOwner(path, fi); err != nil {
		_ = f.Close()
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

func verifySafeRegularOrAbsentPlatform(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrUnsafeTarget, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeTarget, path)
	}
	return nil
}

func renameSafeFilePlatform(src, dst string) error {
	return os.Rename(src, dst)
}

func renameSafeFileOncePlatform(src, dst string) error {
	return os.Rename(src, dst)
}
