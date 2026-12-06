//go:build !windows && !linux && !darwin

package platform

import "net"

// ListenIPC is unsupported on this OS.
func ListenIPC(_ string) (net.Listener, error) {
	return nil, ErrUnsupportedIPC
}
