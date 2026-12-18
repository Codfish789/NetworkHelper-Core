//go:build windows

package netprobe

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmp6CreateFile = modIphlpapi.NewProc("Icmp6CreateFile")
	procIcmpCloseHandle = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modIphlpapi.NewProc("IcmpSendEcho")
	procIcmp6SendEcho2  = modIphlpapi.NewProc("Icmp6SendEcho2")
	icmpPayload         = []byte("networkhelper-icmp-probe")
)

type sockaddrIn6LH struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

// MeasureICMP sends a single native Windows ICMP/ICMPv6 echo request via iphlpapi.dll
// (avoiding locale-dependent OEM code-page parsing of ping.exe output).
func MeasureICMP(ctx context.Context, ip string, timeout time.Duration) (float64, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ip), "[]"))
	if err != nil {
		return 0, false
	}
	addr = addr.Unmap()
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem <= 0 {
			return 0, false
		} else if rem < timeout {
			timeout = rem
		}
	}
	timeoutMs := uint32(timeout.Milliseconds())
	if timeoutMs < 100 {
		timeoutMs = 100
	}
	if timeoutMs > 30000 {
		timeoutMs = 30000
	}

	type icmpOut struct {
		rtt float64
		ok  bool
	}
	ch := make(chan icmpOut, 1)
	go func() {
		if addr.Is4() {
			rtt, ok := measureICMPv4(addr.As4(), timeoutMs)
			ch <- icmpOut{rtt: rtt, ok: ok}
			return
		}
		rtt, ok := measureICMPv6(addr.As16(), timeoutMs)
		ch <- icmpOut{rtt: rtt, ok: ok}
	}()
	select {
	case <-ctx.Done():
		return 0, false
	case out := <-ch:
		return out.rtt, out.ok
	}
}

func measureICMPv4(ip4 [4]byte, timeoutMs uint32) (float64, bool) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == uintptr(windows.InvalidHandle) {
		return 0, false
	}
	defer func() { _, _, _ = procIcmpCloseHandle.Call(h) }()

	// IPAddr is in network byte order (first octet in lowest byte on little-endian hosts).
	dest := binary.LittleEndian.Uint32(ip4[:])
	reply := make([]byte, 128+len(icmpPayload))
	ret, _, _ := procIcmpSendEcho.Call(
		h,
		uintptr(dest),
		uintptr(unsafe.Pointer(&icmpPayload[0])),
		uintptr(len(icmpPayload)),
		0,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeoutMs),
	)
	if ret == 0 || len(reply) < 12 {
		return 0, false
	}
	status := binary.LittleEndian.Uint32(reply[4:8])
	if status != 0 {
		return 0, false
	}
	rttMs := binary.LittleEndian.Uint32(reply[8:12])
	return float64(rttMs), true
}

func measureICMPv6(ip6 [16]byte, timeoutMs uint32) (float64, bool) {
	h, _, _ := procIcmp6CreateFile.Call()
	if h == 0 || h == uintptr(windows.InvalidHandle) {
		return 0, false
	}
	defer func() { _, _, _ = procIcmpCloseHandle.Call(h) }()

	src := sockaddrIn6LH{Family: windows.AF_INET6}
	dst := sockaddrIn6LH{Family: windows.AF_INET6, Addr: ip6}
	reply := make([]byte, 128+len(icmpPayload))
	ret, _, _ := procIcmp6SendEcho2.Call(
		h,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&dst)),
		uintptr(unsafe.Pointer(&icmpPayload[0])),
		uintptr(len(icmpPayload)),
		0,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeoutMs),
	)
	if ret == 0 || len(reply) < 34 {
		return 0, false
	}
	// ICMPV6_ECHO_REPLY_LH is byte-packed: IPV6_ADDRESS_EX (26B), Status (uint32 @ 26), RoundTripTime (uint32 @ 30).
	status := binary.LittleEndian.Uint32(reply[26:30])
	if status != 0 {
		return 0, false
	}
	rttMs := binary.LittleEndian.Uint32(reply[30:34])
	return float64(rttMs), true
}
