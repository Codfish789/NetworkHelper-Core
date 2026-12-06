//go:build windows

package atomic

import (
	"path/filepath"
	"testing"
)

func TestWindowsCanonicalizeDeviceAndUNCPrefixes(t *testing.T) {
	progData := resolveWindowsProgramData()
	if progData == "" {
		t.Fatal("resolveWindowsProgramData returned empty path")
	}

	// 1. \\.\<drive>:\... and \\?\<drive>:\... paths under ProgramData must classify as under ProgramData.
	devPath := `\\.\` + filepath.Join(progData, "NetworkHelper", "core", "config.yaml")
	if !isUnderWindowsProgramData(devPath, progData) {
		t.Fatalf("expected device-prefixed path %q to match ProgramData %q", devPath, progData)
	}
	extPath := `\\?\` + filepath.Join(progData, "NetworkHelper", "core", "config.yaml")
	if !isUnderWindowsProgramData(extPath, progData) {
		t.Fatalf("expected extended-prefixed path %q to match ProgramData %q", extPath, progData)
	}

	// 2. Case-insensitive \\?\unc\ and \\.\unc\ prefixes must normalize identically to \\server\share\...
	wantUNC := `\\127.0.0.1\share\dir`
	for _, raw := range []string{
		`\\?\UNC\127.0.0.1\Share\Dir`,
		`\\?\unc\127.0.0.1\Share\Dir`,
		`\\?\Unc\127.0.0.1\Share\Dir`,
		`\\.\unc\127.0.0.1\Share\Dir`,
	} {
		if got := canonicalizeWindowsPath(raw); got != wantUNC {
			t.Fatalf("canonicalizeWindowsPath(%q) = %q, want %q", raw, got, wantUNC)
		}
	}
	if got := stripWindowsDevicePrefix(`\\?\unc\MyServer\Share\Dir`); got != `\\MyServer\Share\Dir` {
		t.Fatalf("stripWindowsDevicePrefix lowercase unc = %q", got)
	}

	// 3. Non-drive device paths (e.g. named pipes) must NOT have \\.\ stripped.
	pipePath := `\\.\pipe\networkhelper-core`
	if got := stripWindowsDevicePrefix(pipePath); got != pipePath {
		t.Fatalf("stripWindowsDevicePrefix(%q) = %q, must not strip non-drive device prefix", pipePath, got)
	}
}
