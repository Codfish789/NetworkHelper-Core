//go:build linux || darwin

package platform

import (
	"os"
	"path/filepath"
	"testing"
)

func TestListenIPCUnixHardensDirAndRejectsUnsafePaths(t *testing.T) {
	// Keep the socket path well below macOS's 104-byte sockaddr_un.sun_path limit.
	tmpRoot, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		tmpRoot = "/tmp"
	}
	if len(tmpRoot) > 40 {
		tmpRoot = "/tmp"
	}
	base, err := os.MkdirTemp(tmpRoot, "nh-ipc-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	// 1. Shared system directory directly is rejected.
	if ln, err := ListenIPC("/tmp/nh-direct-test.sock"); err == nil {
		_ = ln.Close()
		t.Fatal("expected ListenIPC to reject socket directly in /tmp")
	}

	// 2. Permissive 0755 IPC directory is tightened to 0700 via EnsurePrivateDir.
	ipcDir := filepath.Join(base, "run")
	if err := os.Mkdir(ipcDir, 0o755); err != nil {
		t.Fatalf("mkdir ipcDir: %v", err)
	}
	if err := os.Chmod(ipcDir, 0o755); err != nil {
		t.Fatalf("chmod 0755: %v", err)
	}
	sockPath := filepath.Join(ipcDir, "core.sock")
	ln, err := ListenIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenIPC(%s): %v", sockPath, err)
	}
	defer ln.Close()
	fi, err := os.Lstat(ipcDir)
	if err != nil {
		t.Fatalf("lstat ipcDir: %v", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected ipcDir tightened to 0700, got %#o", fi.Mode().Perm())
	}

	// 3. Symlinked IPC directory is rejected.
	symDir := filepath.Join(base, "sym-run")
	if err := os.Symlink(ipcDir, symDir); err != nil {
		t.Fatalf("symlink ipcDir: %v", err)
	}
	if ln2, err := ListenIPC(filepath.Join(symDir, "other.sock")); err == nil {
		_ = ln2.Close()
		t.Fatal("expected ListenIPC to reject symlinked IPC directory")
	}

	// 4. Symlinked ancestor directory is rejected.
	if ln3, err := ListenIPC(filepath.Join(symDir, "nested", "other.sock")); err == nil {
		_ = ln3.Close()
		t.Fatal("expected ListenIPC to reject symlinked ancestor directory")
	}

	// 5. Non-sticky group-writable ancestor directory is rejected.
	writableParent := filepath.Join(base, "writable")
	if err := os.Mkdir(writableParent, 0o755); err != nil {
		t.Fatalf("mkdir writableParent: %v", err)
	}
	if err := os.Chmod(writableParent, 0o775); err != nil {
		t.Fatalf("chmod 0775: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(writableParent, 0o700) })
	if ln4, err := ListenIPC(filepath.Join(writableParent, "sub", "core.sock")); err == nil {
		_ = ln4.Close()
		t.Fatal("expected ListenIPC to reject non-sticky group-writable ancestor directory")
	}
}
