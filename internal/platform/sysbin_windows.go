//go:build windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// SystemDirectory returns the trusted Windows System32 path from Kernel32 GetSystemDirectoryW
// without relying on the mutable %SystemRoot% environment variable.
func SystemDirectory() string {
	if dir, err := windows.GetSystemDirectory(); err == nil && dir != "" {
		return dir
	}
	return `C:\Windows\System32`
}

// ResolveSystemBinary resolves a trusted OS utility strictly from System32.
func ResolveSystemBinary(name string) (string, error) {
	sys32 := SystemDirectory()
	candidates := []string{
		filepath.Join(sys32, name),
		filepath.Join(sys32, name+".exe"),
		filepath.Join(sys32, "WindowsPowerShell", "v1.0", name),
		filepath.Join(sys32, "WindowsPowerShell", "v1.0", name+".exe"),
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("system binary %q not found under %s", name, sys32)
}
