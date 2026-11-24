//go:build unix

package atomic

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func replaceFile(tmpPath, targetPath string, mode fs.FileMode) error {
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	// Best-effort directory fsync for crash durability.
	if dirF, err := os.Open(filepath.Dir(targetPath)); err == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func hardenPrivatePermissions(path string) error {
	return os.Chmod(path, 0o600)
}

func verifyPrivatePermissions(path string, info fs.FileInfo) error {
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Errorf("insecure permissions %04o on private file %s (must not be group/world accessible)", perm, path)
	}
	return nil
}
