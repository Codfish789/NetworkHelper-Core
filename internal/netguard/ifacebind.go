package netguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	// MaxOutboundInterfaceNameLen bounds configured outboundInterface names.
	MaxOutboundInterfaceNameLen = 64

	ifaceWarnCooldown   = 30 * time.Second
	maxIfaceWarnBuckets = 64
)

var virtualInterfaceKeywords = []string{
	"utun",
	"tun",
	"tap",
	"meta",
	"clash",
	"mihomo",
	"singbox",
	"sing-box",
	"wireguard",
	"wg",
	"tailscale",
	"zerotier",
	"veth",
	"docker",
	"br-",
	"cni",
	"podman",
	"vmware",
	"vmnet",
	"virtualbox",
	"vbox",
	"vethernet",
	"wsl",
	"hyper-v",
	"teredo",
	"isatap",
}

// InterfaceBindWarnFunc receives throttled operational warnings when outbound socket interface
// binding falls back (e.g. Linux non-root CAP_NET_RAW fallback) or fails (e.g. interface absent).
type InterfaceBindWarnFunc func(iface, msg string)

type outboundIfaceCtxKey struct{}

var (
	defaultOutboundInterfacePtr atomic.Pointer[string]
	ifaceWarnHandlerPtr         atomic.Pointer[InterfaceBindWarnFunc]

	ifaceWarnMu      sync.Mutex
	ifaceWarnLastLog = make(map[string]time.Time)
)

// ValidateOutboundInterfaceName validates an optional outbound network interface name.
// Empty/whitespace-only strings clear the override (using OS default routing).
// Non-empty strings are trimmed, capped at 64 bytes, and must not contain control characters,
// path separators (/ or \), or null bytes. Interface existence/UP status is intentionally NOT
// checked here so temporarily disconnected adapters can still be saved and loaded gracefully.
func ValidateOutboundInterfaceName(raw string) (string, error) {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == '/' || b == '\\' {
			return "", fmt.Errorf("invalid outboundInterface %q: must not contain control characters, path separators, or null bytes", raw)
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > MaxOutboundInterfaceNameLen {
		return "", fmt.Errorf("invalid outboundInterface %q: exceeds maximum length of %d bytes", trimmed, MaxOutboundInterfaceNameLen)
	}
	return trimmed, nil
}

// IsVirtualInterfaceName reports whether an OS network interface name resembles a virtual,
// TUN, VPN, bridge, container, hypervisor, or tunneling adapter.
func IsVirtualInterfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, kw := range virtualInterfaceKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// ListNetworkInterfaces enumerates host non-loopback network interfaces that hold at least one
// non-link-local IPv4 or IPv6 address, flagging virtual/TUN/VPN adapters and sorting physical
// UP interfaces first, then by name.
func ListNetworkInterfaces() ([]v1.NetworkInterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("enumerate network interfaces: %w", err)
	}
	return listNetworkInterfacesFrom(ifaces, func(iface net.Interface) ([]net.Addr, error) {
		return iface.Addrs()
	}), nil
}

func listNetworkInterfacesFrom(ifaces []net.Interface, addrsFn func(net.Interface) ([]net.Addr, error)) []v1.NetworkInterfaceInfo {
	out := make([]v1.NetworkInterfaceInfo, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.TrimSpace(iface.Name) == "" {
			continue
		}
		rawAddrs, err := addrsFn(iface)
		if err != nil || len(rawAddrs) == 0 {
			continue
		}
		v4, v6 := extractUsableInterfaceIPs(rawAddrs)
		if len(v4) == 0 && len(v6) == 0 {
			continue
		}
		out = append(out, v1.NetworkInterfaceInfo{
			Name:    iface.Name,
			Index:   iface.Index,
			IPv4:    v4,
			IPv6:    v6,
			Up:      iface.Flags&net.FlagUp != 0,
			Virtual: IsVirtualInterfaceName(iface.Name),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		physUpI := !out[i].Virtual && out[i].Up
		physUpJ := !out[j].Virtual && out[j].Up
		if physUpI != physUpJ {
			return physUpI
		}
		li := strings.ToLower(out[i].Name)
		lj := strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func extractUsableInterfaceIPs(rawAddrs []net.Addr) (ipv4, ipv6 []string) {
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	for _, a := range rawAddrs {
		ip, ok := addrToUnmappedNetip(a)
		if !ok || !isUsableInterfaceIP(ip) {
			continue
		}
		s := ip.String()
		if ip.Is4() {
			if !seenV4[s] {
				seenV4[s] = true
				ipv4 = append(ipv4, s)
			}
		} else {
			if !seenV6[s] {
				seenV6[s] = true
				ipv6 = append(ipv6, s)
			}
		}
	}
	sort.Strings(ipv4)
	sort.Strings(ipv6)
	return ipv4, ipv6
}

func addrToUnmappedNetip(a net.Addr) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	var ip net.IP
	switch v := a.(type) {
	case *net.IPNet:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	default:
		return netip.Addr{}, false
	}
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isUsableInterfaceIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	return true
}

// ResolveInterfaceLocalAddr resolves a usable non-link-local source net.Addr on ifaceName matching
// the requested socket network (tcp4/tcp6/udp4/udp6/tcp/udp/ip4/ip6/ip).
func ResolveInterfaceLocalAddr(ifaceName, network string) (net.Addr, error) {
	name := strings.TrimSpace(ifaceName)
	if name == "" {
		return nil, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("outbound interface %q not found: %w", name, err)
	}
	rawAddrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read addresses for outbound interface %q: %w", name, err)
	}
	return resolveLocalAddrFromAddrs(name, network, rawAddrs)
}

func resolveLocalAddrFromAddrs(ifaceName, network string, rawAddrs []net.Addr) (net.Addr, error) {
	v4, v6 := extractUsableInterfaceIPs(rawAddrs)
	netLow := strings.ToLower(strings.TrimSpace(network))

	var chosen string
	switch {
	case strings.HasSuffix(netLow, "4"):
		if len(v4) > 0 {
			chosen = v4[0]
		}
	case strings.HasSuffix(netLow, "6"):
		if len(v6) > 0 {
			chosen = v6[0]
		}
	default:
		if len(v4) > 0 {
			chosen = v4[0]
		} else if len(v6) > 0 {
			chosen = v6[0]
		}
	}
	if chosen == "" {
		return nil, fmt.Errorf("outbound interface %q has no usable %s address", ifaceName, network)
	}
	ip := net.ParseIP(chosen)
	if ip == nil {
		return nil, fmt.Errorf("outbound interface %q resolved invalid IP %q", ifaceName, chosen)
	}
	switch {
	case strings.HasPrefix(netLow, "udp"):
		return &net.UDPAddr{IP: ip, Port: 0}, nil
	case strings.HasPrefix(netLow, "ip"):
		return &net.IPAddr{IP: ip}, nil
	default:
		return &net.TCPAddr{IP: ip, Port: 0}, nil
	}
}

// isLoopbackDialAddress reports whether address targets a loopback IP (127.0.0.0/8, ::1) or "localhost".
// Loopback dials must NEVER be bound to a physical outbound network interface.
func isLoopbackDialAddress(address string) bool {
	s := strings.TrimSpace(address)
	if s == "" {
		return false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func dialFamilyIsV6(network, address string) bool {
	netLow := strings.ToLower(strings.TrimSpace(network))
	if strings.HasSuffix(netLow, "6") {
		return true
	}
	if strings.HasSuffix(netLow, "4") {
		return false
	}
	host := strings.TrimSpace(address)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().Is6()
	}
	return false
}

// SetDefaultOutboundInterface configures the process-wide default outbound interface used by
// helpers that do not pass an explicit Policy.OutboundInterface. Returns a CAS restore closure.
func SetDefaultOutboundInterface(iface string) func() {
	trimmed := strings.TrimSpace(iface)
	var next *string
	if trimmed != "" {
		v := trimmed
		next = &v
	}
	prev := defaultOutboundInterfacePtr.Swap(next)
	return func() {
		defaultOutboundInterfacePtr.CompareAndSwap(next, prev)
	}
}

// DefaultOutboundInterface returns the currently active process-wide default outbound interface.
func DefaultOutboundInterface() string {
	if p := defaultOutboundInterfacePtr.Load(); p != nil {
		return *p
	}
	return ""
}

// SetInterfaceBindWarningHandler registers a callback invoked (throttled) when socket interface
// binding falls back or fails at dial time. Returns a CAS restore closure.
func SetInterfaceBindWarningHandler(fn InterfaceBindWarnFunc) func() {
	var next *InterfaceBindWarnFunc
	if fn != nil {
		f := fn
		next = &f
	}
	prev := ifaceWarnHandlerPtr.Swap(next)
	return func() {
		ifaceWarnHandlerPtr.CompareAndSwap(next, prev)
	}
}

func emitInterfaceBindWarning(iface, msg string) {
	fnPtr := ifaceWarnHandlerPtr.Load()
	if fnPtr == nil || *fnPtr == nil {
		return
	}
	key := iface + "|" + msg
	now := time.Now()
	ifaceWarnMu.Lock()
	if last, ok := ifaceWarnLastLog[key]; ok && now.Sub(last) < ifaceWarnCooldown {
		ifaceWarnMu.Unlock()
		return
	}
	if len(ifaceWarnLastLog) >= maxIfaceWarnBuckets {
		for k, ts := range ifaceWarnLastLog {
			if now.Sub(ts) >= ifaceWarnCooldown {
				delete(ifaceWarnLastLog, k)
			}
		}
		if len(ifaceWarnLastLog) >= maxIfaceWarnBuckets {
			clear(ifaceWarnLastLog)
		}
	}
	ifaceWarnLastLog[key] = now
	ifaceWarnMu.Unlock()
	(*fnPtr)(iface, msg)
}

// WithOutboundInterface attaches an explicit outbound network interface override to ctx.
func WithOutboundInterface(ctx context.Context, iface string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, outboundIfaceCtxKey{}, trimmed)
}

// OutboundInterfaceFromContext retrieves an outbound interface previously attached via WithOutboundInterface.
func OutboundInterfaceFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(outboundIfaceCtxKey{}).(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// EffectiveOutboundInterface resolves the outbound interface to bind with precedence:
// explicit > context > process default.
func EffectiveOutboundInterface(ctx context.Context, explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if s := OutboundInterfaceFromContext(ctx); s != "" {
		return s
	}
	return DefaultOutboundInterface()
}

// NewOutboundDialer returns a net.Dialer configured with timeout and outbound interface binding
// (which always skips loopback targets automatically inside BindInterfaceControl).
func NewOutboundDialer(ifaceName string, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	if trimmed := strings.TrimSpace(ifaceName); trimmed != "" {
		d.Control = BindInterfaceControl(trimmed)
	}
	return d
}

// DialOutboundContext dials network/addr using explicitIface (or context/default outbound interface),
// automatically skipping physical interface binding for loopback destinations.
func DialOutboundContext(ctx context.Context, explicitIface string, timeout time.Duration, network, addr string) (net.Conn, error) {
	iface := EffectiveOutboundInterface(ctx, explicitIface)
	if isLoopbackDialAddress(addr) {
		iface = ""
	}
	return NewOutboundDialer(iface, timeout).DialContext(ctx, network, addr)
}
