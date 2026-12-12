//go:build unix

package hosts

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func canWriteTargetPlatform(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("unsafe hosts file target %s: symlink", path)
		}
		return err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("unsafe hosts file target %s: not a regular file", path)
	}
	return nil
}
