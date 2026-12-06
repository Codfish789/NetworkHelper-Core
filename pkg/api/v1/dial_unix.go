//go:build !windows

package v1

import (
	"context"
	"fmt"
	"net"
	"os"
)

// DialIPC connects to a local Unix Domain Socket for Control API v1 and verifies
// peer credentials (SO_PEERCRED / LOCAL_PEERCRED) against the current user or root.
func DialIPC(ctx context.Context, socketPath string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected IPC connection type %T", conn)
	}
	uid, supported, err := getUnixServerPeerUID(uc)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if supported && uid != 0 && uid != os.Geteuid() {
		_ = conn.Close()
		return nil, fmt.Errorf("refusing IPC socket owned by untrusted peer UID %d", uid)
	}
	return conn, nil
}
