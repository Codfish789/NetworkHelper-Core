//go:build darwin

package netguard

import (
	"fmt"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	darwinIPBoundIF   = 0x19 // IP_BOUND_IF on IPPROTO_IP
	darwinIPv6BoundIF = 0x7d // IPV6_BOUND_IF on IPPROTO_IPV6
)

// BindInterfaceControl returns a net.Dialer.Control callback that binds non-loopback sockets to
// ifaceName via IP_BOUND_IF (IPv4) or IPV6_BOUND_IF (IPv6) on macOS.
func BindInterfaceControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	name := strings.TrimSpace(ifaceName)
	if name == "" {
		return func(string, string, syscall.RawConn) error { return nil }
	}
	return func(network, address string, c syscall.RawConn) error {
		if isLoopbackDialAddress(address) {
			return nil
		}
		iface, err := net.InterfaceByName(name)
		if err != nil {
			bindErr := fmt.Errorf("outbound interface %q not found: %w", name, err)
			emitInterfaceBindWarning(name, bindErr.Error())
			return bindErr
		}
		isV6 := dialFamilyIsV6(network, address)
		var bindErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if isV6 {
				if serr := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, darwinIPv6BoundIF, iface.Index); serr != nil {
					bindErr = fmt.Errorf("bind IPv6 outbound interface %q (index %d) via IPV6_BOUND_IF: %w", name, iface.Index, serr)
					emitInterfaceBindWarning(name, bindErr.Error())
				}
				return
			}
			if serr := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, darwinIPBoundIF, iface.Index); serr != nil {
				bindErr = fmt.Errorf("bind IPv4 outbound interface %q (index %d) via IP_BOUND_IF: %w", name, iface.Index, serr)
				emitInterfaceBindWarning(name, bindErr.Error())
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return bindErr
	}
}
