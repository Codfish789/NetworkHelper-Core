//go:build !windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// SystemDirectory returns the OS system binary root on non-Windows platforms.
func SystemDirectory() string {
	return "/usr/bin"
}

// ResolveSystemBinary resolves a trusted OS utility strictly from standard system binary
// directories rather than searching an attacker-modifiable PATH.
func ResolveSystemBinary(name string) (string, error) {
	dirs := []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("system binary %q not found in standard system directories", name)
}
