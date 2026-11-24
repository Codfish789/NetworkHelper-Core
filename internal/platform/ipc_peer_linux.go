//go:build linux

package platform

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func getUnixPeerUID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, err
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
		return -1, err
	}
	if sockErr != nil {
		return -1, fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	return uid, nil
}
