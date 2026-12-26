//go:build linux

package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// BindInterfaceControl returns a net.Dialer.Control callback that binds non-loopback sockets to
// ifaceName using SO_BINDTODEVICE on Linux. When running non-root without CAP_NET_RAW (EPERM/EACCES),
// it falls back gracefully to binding the socket to a usable source IP on ifaceName.
func BindInterfaceControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	name := strings.TrimSpace(ifaceName)
	if name == "" {
		return func(string, string, syscall.RawConn) error { return nil }
	}
	return func(network, address string, c syscall.RawConn) error {
		if isLoopbackDialAddress(address) {
			return nil
		}
		var bindErr error
		ctrlErr := c.Control(func(fd uintptr) {
			err := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
			if err == nil {
				return
			}
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				laddr, lerr := ResolveInterfaceLocalAddr(name, network)
				if lerr != nil || laddr == nil {
					bindErr = fmt.Errorf("bind outbound interface %q failed (SO_BINDTODEVICE: %v; local IP fallback: %w)", name, err, lerr)
					emitInterfaceBindWarning(name, bindErr.Error())
					return
				}
				sa, ipStr, serr := localAddrToUnixSockaddr(laddr)
				if serr != nil {
					bindErr = fmt.Errorf("bind outbound interface %q failed (SO_BINDTODEVICE: %v; sockaddr fallback: %w)", name, err, serr)
					emitInterfaceBindWarning(name, bindErr.Error())
					return
				}
				if berr := unix.Bind(int(fd), sa); berr != nil {
					bindErr = fmt.Errorf("bind outbound interface %q failed (SO_BINDTODEVICE: %v; source IP %s bind: %w)", name, err, ipStr, berr)
					emitInterfaceBindWarning(name, bindErr.Error())
					return
				}
				emitInterfaceBindWarning(name, fmt.Sprintf("SO_BINDTODEVICE denied (%v); fell back to source IP %s on interface %q", err, ipStr, name))
				return
			}
			bindErr = fmt.Errorf("bind outbound interface %q via SO_BINDTODEVICE: %w", name, err)
			emitInterfaceBindWarning(name, bindErr.Error())
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return bindErr
	}
}

func localAddrToUnixSockaddr(addr net.Addr) (unix.Sockaddr, string, error) {
	var rawIP net.IP
	switch v := addr.(type) {
	case *net.TCPAddr:
		rawIP = v.IP
	case *net.UDPAddr:
		rawIP = v.IP
	case *net.IPAddr:
		rawIP = v.IP
	default:
		return nil, "", fmt.Errorf("unsupported local addr type %T", addr)
	}
	ip, ok := netip.AddrFromSlice(rawIP)
	if !ok || !ip.IsValid() {
		return nil, "", fmt.Errorf("invalid local IP %v", rawIP)
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return &unix.SockaddrInet4{Port: 0, Addr: ip.As4()}, ip.String(), nil
	}
	return &unix.SockaddrInet6{Port: 0, Addr: ip.As16()}, ip.String(), nil
}
