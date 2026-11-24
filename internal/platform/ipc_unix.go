//go:build linux || darwin

package platform

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

type unixPeerListener struct {
	inner      *net.UnixListener
	socketPath string
	ownerUID   int
}

// ListenIPC creates a Unix Domain Socket with 0700 parent dir, 0600 permissions,
// and peer UID authentication on every accepted connection.
func ListenIPC(socketPath string) (net.Listener, error) {
	if socketPath == "" {
		return nil, fmt.Errorf("empty unix socket path")
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create ipc dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket file %s", socketPath)
		}
		_ = os.Remove(socketPath)
	}

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}
	return &unixPeerListener{
		inner:      ln,
		socketPath: socketPath,
		ownerUID:   os.Geteuid(),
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
	err := l.inner.Close()
	_ = os.Remove(l.socketPath)
	return err
}

func (l *unixPeerListener) Addr() net.Addr {
	return l.inner.Addr()
}
