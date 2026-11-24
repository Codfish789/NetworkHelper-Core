package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// ResolveSystemBinary resolves a trusted OS utility strictly from standard system binary
// directories rather than searching an attacker-modifiable PATH.
func ResolveSystemBinary(name string) (string, error) {
	if runtime.GOOS == "windows" {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		sys32 := filepath.Join(sysRoot, "System32")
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

	dirs := []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("system binary %q not found in standard system directories", name)
}
