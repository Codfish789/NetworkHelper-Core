//go:build linux || darwin

package platform

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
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

func isRootCompatSymlink(cleanPath string) bool {
	switch cleanPath {
	case "/tmp", "/var", "/var/run", "/etc":
		return true
	default:
		return false
	}
}

func validateIPCAncestors(dir string, uid int, requireExist bool) error {
	cleaned := filepath.Clean(dir)
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return fmt.Errorf("unsafe ipc directory %s", dir)
	}
	checkDir := func(p string) (bool, error) {
		info, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) && !requireExist {
				return false, nil
			}
			return false, fmt.Errorf("stat ipc ancestor %s: %w", p, err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false, fmt.Errorf("inspect ipc ancestor %s: unsupported stat metadata", p)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if st.Uid == 0 && isRootCompatSymlink(p) {
				target, rerr := filepath.EvalSymlinks(p)
				if rerr != nil {
					return false, fmt.Errorf("resolve ipc ancestor symlink %s: %w", p, rerr)
				}
				tinfo, serr := os.Stat(target)
				if serr != nil || !tinfo.IsDir() {
					return false, fmt.Errorf("ipc ancestor symlink %s does not point to a directory", p)
				}
				tst, tok := tinfo.Sys().(*syscall.Stat_t)
				if !tok || tst.Uid != 0 {
					return false, fmt.Errorf("ipc ancestor symlink %s target is not owned by root", p)
				}
				if tinfo.Mode().Perm()&0o022 != 0 && tinfo.Mode()&os.ModeSticky == 0 {
					return false, fmt.Errorf("ipc ancestor symlink %s target is group/world-writable without sticky bit (%#o)", p, tinfo.Mode().Perm())
				}
				return true, nil
			}
			return false, fmt.Errorf("refusing symlinked ipc ancestor %s", p)
		}
		if !info.IsDir() {
			return false, fmt.Errorf("ipc ancestor %s is not a directory", p)
		}
		if st.Uid != 0 && int(st.Uid) != uid {
			return false, fmt.Errorf("ipc ancestor %s owned by uid %d (expected %d or root)", p, st.Uid, uid)
		}
		if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return false, fmt.Errorf("ipc ancestor %s is group/world-writable without sticky bit (%#o)", p, info.Mode().Perm())
		}
		return true, nil
	}
	if _, err := checkDir("/"); err != nil {
		return err
	}
	parent := filepath.Dir(cleaned)
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(parent, "/"), "/") {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		exists, err := checkDir(cur)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
	}
	return nil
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

	uid := os.Geteuid()
	if err := validateIPCAncestors(dir, uid, false); err != nil {
		return nil, err
	}
	if err := atomic.EnsurePrivateDir(dir); err != nil {
		return nil, fmt.Errorf("harden ipc dir %s: %w", dir, err)
	}
	if err := validateIPCAncestors(dir, uid, true); err != nil {
		return nil, err
	}
	if realDir, rerr := filepath.EvalSymlinks(dir); rerr != nil {
		return nil, fmt.Errorf("resolve ipc dir %s: %w", dir, rerr)
	} else if isSharedSystemDir(realDir) {
		return nil, fmt.Errorf("refusing to place IPC socket directly in shared system directory %s; use a dedicated subdirectory", realDir)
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
