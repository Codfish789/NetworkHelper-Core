//go:build windows

package netguard

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	winIPUnicastIF   = 31 // IP_UNICAST_IF on IPPROTO_IP (big-endian htonl(uint32(idx)))
	winIPv6UnicastIF = 31 // IPV6_UNICAST_IF on IPPROTO_IPV6 (host-order uint32(idx))
)

// BindInterfaceControl returns a net.Dialer.Control callback that binds non-loopback sockets to
// ifaceName via IP_UNICAST_IF (IPv4, big-endian interface index) or IPV6_UNICAST_IF (IPv6,
// host-order interface index) on Windows.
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
				if serr := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, winIPv6UnicastIF, iface.Index); serr != nil {
					bindErr = fmt.Errorf("bind IPv6 outbound interface %q (index %d) via IPV6_UNICAST_IF: %w", name, iface.Index, serr)
					emitInterfaceBindWarning(name, bindErr.Error())
				}
				return
			}
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], uint32(iface.Index))
			if serr := windows.Setsockopt(windows.Handle(fd), windows.IPPROTO_IP, winIPUnicastIF, &buf[0], int32(len(buf))); serr != nil {
				bindErr = fmt.Errorf("bind IPv4 outbound interface %q (index %d) via IP_UNICAST_IF: %w", name, iface.Index, serr)
				emitInterfaceBindWarning(name, bindErr.Error())
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return bindErr
	}
}
