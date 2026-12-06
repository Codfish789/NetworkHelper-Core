//go:build linux || darwin

package platform

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type unixPeerListener struct {
	inner      *net.UnixListener
	socketPath string
	ownerUID   int
}

func isSharedSystemDir(dir string) bool {
	clean := filepath.Clean(dir)
	switch clean {
	case "/", "/tmp", "/var", "/var/tmp", "/var/run", "/run", "/private/tmp", "/private/var/run":
		return true
	default:
		return false
	}
}

// ListenIPC creates a Unix Domain Socket in an owner-restricted dedicated directory with 0600 permissions
// and peer UID authentication on every accepted connection.
func ListenIPC(socketPath string) (net.Listener, error) {
	if socketPath == "" {
		return nil, fmt.Errorf("empty unix socket path")
	}
	absPath, err := filepath.Abs(socketPath)
	if err != nil {
		return nil, fmt.Errorf("resolve unix socket path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if isSharedSystemDir(dir) {
		return nil, fmt.Errorf("refusing to place IPC socket directly in shared system directory %s; use a dedicated subdirectory", dir)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create ipc dir %s: %w", dir, err)
	}
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat ipc dir %s: %w", dir, err)
	}
	if dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
		return nil, fmt.Errorf("refusing symlink or non-directory ipc dir %s", dir)
	}
	uid := os.Geteuid()
	if st, ok := dinfo.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != uid && st.Uid != 0 {
			return nil, fmt.Errorf("ipc dir %s owned by uid %d (expected %d or root)", dir, st.Uid, uid)
		}
		if dinfo.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return nil, fmt.Errorf("tighten ipc dir %s permissions: %w", dir, err)
			}
		}
	}

	if info, err := os.Lstat(absPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket file %s", absPath)
		}
		// Probe whether another live daemon is already listening on this socket before unlinking.
		if conn, derr := net.DialTimeout("unix", absPath, 150*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("ipc socket %s is already in use by another live process", absPath)
		}
		if err := os.Remove(absPath); err != nil {
			return nil, fmt.Errorf("remove stale ipc socket %s: %w", absPath, err)
		}
	}

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: absPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", absPath, err)
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(absPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(absPath)
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}
	return &unixPeerListener{
		inner:      ln,
		socketPath: absPath,
		ownerUID:   uid,
	}, nil
}

func (l *unixPeerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.inner.AcceptUnix()
		if err != nil {
			return nil, err
		}
		peerUID, perr := getUnixPeerUID(conn)
		if perr != nil || (peerUID != l.ownerUID && peerUID != 0) {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func (l *unixPeerListener) Close() error {
	// net.UnixListener unlinks the socket automatically via SetUnlinkOnClose(true).
	return l.inner.Close()
}

func (l *unixPeerListener) Addr() net.Addr {
	return l.inner.Addr()
}
