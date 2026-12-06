//go:build linux

package v1

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func getUnixServerPeerUID(conn *net.UnixConn) (int, bool, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, true, fmt.Errorf("inspect IPC peer credentials: %w", err)
	}
	var uid int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if cerr != nil {
			sockErr = cerr
			return
		}
		uid = int(cred.Uid)
	}); err != nil {
		return -1, true, fmt.Errorf("inspect IPC peer credentials: %w", err)
	}
	if sockErr != nil {
		return -1, true, fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	return uid, true, nil
}
