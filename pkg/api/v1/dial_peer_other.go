//go:build !windows && !linux && !darwin

package v1

import "net"

func getUnixServerPeerUID(_ *net.UnixConn) (int, bool, error) {
	return -1, false, nil
}
