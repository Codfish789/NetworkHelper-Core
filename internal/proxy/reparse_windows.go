//go:build windows

package proxy

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func isSymlinkOrReparsePoint(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true, nil
	}
	p, perr := windows.UTF16PtrFromString(path)
	if perr != nil {
		return false, perr
	}
	attrs, aerr := windows.GetFileAttributes(p)
	if aerr != nil {
		if errors.Is(aerr, windows.ERROR_FILE_NOT_FOUND) || errors.Is(aerr, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, aerr
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}
