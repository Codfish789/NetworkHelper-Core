//go:build !windows

package v1

import (
	"context"
	"net"
)

// DialIPC connects to a local Unix Domain Socket for Control API v1.
func DialIPC(ctx context.Context, socketPath string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", socketPath)
}
