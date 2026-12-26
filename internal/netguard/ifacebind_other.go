//go:build !linux && !darwin && !windows

package netguard

import (
	"fmt"
	"net"
	"strings"
	"syscall"
)

// BindInterfaceControl is unsupported on platforms other than Linux, macOS, and Windows.
func BindInterfaceControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	name := strings.TrimSpace(ifaceName)
	if name == "" {
		return func(string, string, syscall.RawConn) error { return nil }
	}
	return func(_, address string, _ syscall.RawConn) error {
		if isLoopbackDialAddress(address) {
			return nil
		}
		if _, err := net.InterfaceByName(name); err != nil {
			bindErr := fmt.Errorf("outbound interface %q not found: %w", name, err)
			emitInterfaceBindWarning(name, bindErr.Error())
			return bindErr
		}
		bindErr := fmt.Errorf("outbound interface binding for %q is not supported on this platform", name)
		emitInterfaceBindWarning(name, bindErr.Error())
		return bindErr
	}
}
