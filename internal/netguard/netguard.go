package netguard

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ErrBlockedAddress indicates a target IP address or URL violates outbound network safety policy.
var ErrBlockedAddress = errors.New("outbound network target blocked by security policy")

var (
	fakeIPv4Prefix = netip.MustParsePrefix("198.18.0.0/15") // RFC 2544 benchmarking / local TUN Fake-IPv4 pool
	fakeIPv6Prefix = netip.MustParsePrefix("2001:2::/48")   // RFC 5180 benchmarking / local TUN Fake-IPv6 pool
	fakeIPv6ULA    = netip.MustParsePrefix("fc00::/18")     // Common TUN Fake-IPv6 pool (ONLY treated as Fake-IP when paired with 198.18.0.0/15)

	blockedV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 6to4 relay anycast
		fakeIPv4Prefix,                           // RFC 2544 benchmarking / Fake-IP
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved / broadcast
	}

	// allNonPublicV4Prefixes combines RFC 1918, loopback, link-local, multicast, and blockedV4Prefixes
	// for CIDR overlap verification in IsRoutablePublicPrefix.
	allNonPublicV4Prefixes = append([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918 private
		netip.MustParsePrefix("127.0.0.0/8"),    // RFC 1122 loopback
		netip.MustParsePrefix("169.254.0.0/16"), // RFC 3927 link-local / cloud metadata
		netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918 private
		netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918 private
		netip.MustParsePrefix("224.0.0.0/4"),    // RFC 5771 multicast
	}, blockedV4Prefixes...)

	// Global IPv6 unicast allocation (2000::/3) minus documentation, benchmarking,
	// Teredo, ORCHID, and 6to4 transition ranges. Automatically excludes NAT64 (64:ff9b::/96,
	// 64:ff9b:1::/48), IPv4-compatible (::/96), SIIT (::ffff:0:0:0/96), discard (100::/64),
	// and deprecated site-local (fec0::/10).
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")
	blockedV6Sub    = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),     // RFC 4380 Teredo
		fakeIPv6Prefix,                         // RFC 5180 benchmarking / Fake-IPv6
		netip.MustParsePrefix("2001:10::/28"),  // RFC 4843 ORCHID
		netip.MustParsePrefix("2001:20::/28"),  // RFC 7343 ORCHIDv2
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4 (embeds arbitrary IPv4)
	}
)

// Policy controls outbound SSRF checks and optional physical interface binding without requiring global mutation.
type Policy struct {
	AllowLoopback     bool
	OutboundInterface string
}

// DefaultPolicy enforces strict public-only outbound destinations.
var DefaultPolicy = Policy{AllowLoopback: false}

// allowLoopbackForTest supports cross-package unit tests targeting local httptest servers.
var allowLoopbackForTest atomic.Bool

// FallbackResolverFunc resolves a hostname without using the OS system resolver.
// SafeDialContext invokes it ONLY when system DNS returns exclusively Fake-IP
// addresses (198.18.0.0/15) or when a hostname is explicitly managed as a local
// loopback entry by NetworkHelper itself. All returned IPs remain subject to Policy checks.
type FallbackResolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// ManagedLoopbackHostFunc reports whether host is currently routed to loopback
// (127.0.0.1 / ::1) by NetworkHelper's own managed hosts / SNI Guard allowlist.
type ManagedLoopbackHostFunc func(host string) bool

type fallbackResolveCtxKey struct{}

var (
	fallbackResolverPtr    atomic.Pointer[FallbackResolverFunc]
	managedLoopbackHostPtr atomic.Pointer[ManagedLoopbackHostFunc]
	systemLookupPtr        atomic.Pointer[FallbackResolverFunc]
	directDNSServersPtr    atomic.Pointer[[]string]

	defaultDirectPublicDNSServers = []string{
		"223.5.5.5:53",
		"119.29.29.29:53",
		"1.1.1.1:53",
		"8.8.8.8:53",
	}
)

// SetFallbackResolver registers an out-of-band public DNS resolver (for example, raw-IP DoT/UDP)
// used strictly to recover real public IPs when local TUN / Fake-IP system DNS returns 198.18.0.0/15
// or when a hostname is routed to loopback by NetworkHelper itself.
// Returns a restore closure that safely reverts only if this registration is still active.
func SetFallbackResolver(fn FallbackResolverFunc) func() {
	var next *FallbackResolverFunc
	if fn != nil {
		f := fn
		next = &f
	}
	prev := fallbackResolverPtr.Swap(next)
	return func() {
		fallbackResolverPtr.CompareAndSwap(next, prev)
	}
}

// SetManagedLoopbackHostChecker registers a callback identifying public DNS hostnames
// that NetworkHelper itself has pointed to loopback (for SNI Guard), allowing SafeDialContext
// to resolve their real public IPs out-of-band without relaxing SSRF checks for other hosts.
func SetManagedLoopbackHostChecker(fn ManagedLoopbackHostFunc) func() {
	var next *ManagedLoopbackHostFunc
	if fn != nil {
		f := fn
		next = &f
	}
	prev := managedLoopbackHostPtr.Swap(next)
	return func() {
		managedLoopbackHostPtr.CompareAndSwap(next, prev)
	}
}

func setSystemLookupForTesting(fn FallbackResolverFunc) func() {
	var next *FallbackResolverFunc
	if fn != nil {
		f := fn
		next = &f
	}
	prev := systemLookupPtr.Swap(next)
	return func() {
		systemLookupPtr.CompareAndSwap(next, prev)
	}
}

func setDirectDNSServersForTesting(servers []string) func() {
	cp := append([]string(nil), servers...)
	prev := directDNSServersPtr.Swap(&cp)
	return func() {
		directDNSServersPtr.CompareAndSwap(&cp, prev)
	}
}

// IsFakeIP reports whether addr lies in RFC 2544 (198.18.0.0/15) or RFC 5180 (2001:2::/48),
// the benchmarking ranges commonly returned by local TUN / Fake-IP DNS interceptors.
func IsFakeIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return fakeIPv4Prefix.Contains(addr)
	}
	return fakeIPv6Prefix.Contains(addr)
}

// isFakeIPv6ULA reports whether addr is inside fc00::/18, a ULA subrange used by some
// local TUN Fake-IPv6 adapters. It is NEVER treated as Fake-IP standalone (keeping private
// IPv6 SSRF protection intact) and is only accepted as a Fake-IP pair alongside 198.18.0.0/15.
func isFakeIPv6ULA(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return addr.Is6() && fakeIPv6ULA.Contains(addr)
}

func hasFakeIPv4(ips []netip.Addr) bool {
	for _, ip := range ips {
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		u := ip.Unmap()
		if u.Is4() && fakeIPv4Prefix.Contains(u) {
			return true
		}
	}
	return false
}

// shouldBypassFakeIP reports whether system DNS results appear to be intercepted by a local TUN
// Fake-IP adapter: at least one 198.18.0.0/15 or 2001:2::/48 Fake-IP is present, and NO
// non-Fake-IP forbidden private/loopback/link-local address is present.
// Co-returned fc00::/18 addresses are treated as Fake-IP ONLY when paired with 198.18.0.0/15.
func shouldBypassFakeIP(ips []netip.Addr) bool {
	if len(ips) == 0 {
		return false
	}
	hasV4Fake := hasFakeIPv4(ips)
	hasAnyFake := hasV4Fake
	for _, ip := range ips {
		if IsFakeIP(ip) {
			hasAnyFake = true
			continue
		}
		if hasV4Fake && isFakeIPv6ULA(ip) {
			continue
		}
		if IsRoutablePublicIP(ip) {
			continue
		}
		// Any non-Fake-IP private, loopback, link-local, or standalone ULA address must fail closed immediately.
		return false
	}
	return hasAnyFake
}

func isManagedLoopbackHost(host string) bool {
	if !IsValidDNSName(host) {
		return false
	}
	low := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal") {
		return false
	}
	fn := managedLoopbackHostPtr.Load()
	return fn != nil && *fn != nil && (*fn)(low)
}

// shouldBypassManagedLoopback reports whether system DNS returned loopback because host is
// explicitly routed to loopback by NetworkHelper itself (e.g. www.cloudflare.com under SNI Guard).
// Fails closed immediately if any non-loopback, non-Fake-IP private/link-local address is present.
func shouldBypassManagedLoopback(host string, ips []netip.Addr) bool {
	if len(ips) == 0 || !isManagedLoopbackHost(host) {
		return false
	}
	hasV4Fake := hasFakeIPv4(ips)
	hasLoopback := false
	for _, ip := range ips {
		if !ip.IsValid() || ip.Zone() != "" {
			return false
		}
		u := ip.Unmap()
		if u.IsLoopback() {
			hasLoopback = true
			continue
		}
		if IsFakeIP(u) || (hasV4Fake && isFakeIPv6ULA(u)) {
			continue
		}
		if IsRoutablePublicIP(u) {
			continue
		}
		return false
	}
	return hasLoopback
}

func stripLoopbackAndFakeIPs(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	hasV4Fake := hasFakeIPv4(ips)
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		u := ip.Unmap()
		if u.IsLoopback() || IsFakeIP(u) || (hasV4Fake && isFakeIPv6ULA(u)) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// stripFakeIPs removes Fake-IP addresses (198.18.0.0/15, 2001:2::/48, and co-returned fc00::/18
// when paired with 198.18.0.0/15) while leaving all other addresses intact for strict policy checks.
func stripFakeIPs(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	hasV4Fake := hasFakeIPv4(ips)
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if IsFakeIP(ip) {
			continue
		}
		if hasV4Fake && isFakeIPv6ULA(ip) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func filterAddrsForNetwork(ips []netip.Addr, lookupNet string) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		switch lookupNet {
		case "ip4":
			if ip.Is4() {
				v4 = append(v4, ip)
			}
		case "ip6":
			if ip.Is6() {
				v6 = append(v6, ip)
			}
		default:
			if ip.Is4() {
				v4 = append(v4, ip)
			} else if ip.Is6() {
				v6 = append(v6, ip)
			}
		}
	}
	if len(v6) == 0 {
		return v4
	}
	if len(v4) == 0 {
		return v6
	}
	return append(v4, v6...)
}

func lookupSystemIPs(ctx context.Context, lookupNet, host string) ([]netip.Addr, error) {
	if fn := systemLookupPtr.Load(); fn != nil && *fn != nil {
		return (*fn)(ctx, lookupNet, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, lookupNet, host)
}

func resolveBypassingFakeIP(ctx context.Context, lookupNet, host string) ([]netip.Addr, error) {
	return resolveBypassingFakeIPWithInterface(ctx, lookupNet, host, EffectiveOutboundInterface(ctx, ""))
}

func resolveBypassingFakeIPWithInterface(ctx context.Context, lookupNet, host, outboundIface string) ([]netip.Addr, error) {
	var fallbackErr error
	if ctx.Value(fallbackResolveCtxKey{}) == nil {
		if fn := fallbackResolverPtr.Load(); fn != nil && *fn != nil {
			fbCtx, cancel := context.WithTimeout(context.WithValue(ctx, fallbackResolveCtxKey{}, true), 4*time.Second)
			addrs, err := (*fn)(fbCtx, lookupNet, host)
			cancel()
			if err != nil {
				fallbackErr = err
			} else {
				filtered := stripFakeIPs(filterAddrsForNetwork(addrs, lookupNet))
				if len(filtered) > 0 {
					return filtered, nil
				}
				fallbackErr = fmt.Errorf("fallback resolver returned only Fake-IP addresses for %q", host)
			}
		}
	}

	servers := defaultDirectPublicDNSServers
	if custom := directDNSServersPtr.Load(); custom != nil {
		servers = *custom
	}
	if len(servers) == 0 {
		if fallbackErr != nil {
			return nil, fallbackErr
		}
		return nil, fmt.Errorf("direct DNS fallback returned no non-Fake-IP addresses for %q", host)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Query direct public DNS servers concurrently with a short race budget (~2.5s),
	// honoring Go's requested network ("udp" vs "tcp" on TC=1 truncation retries).
	raceCtx, cancelRace := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancelRace()

	type queryRes struct {
		addrs []netip.Addr
		err   error
	}
	ch := make(chan queryRes, len(servers))
	for _, server := range servers {
		srv := server
		go func() {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
					dialNet := network
					if dialNet == "" {
						dialNet = "udp"
					}
					return DialOutboundContext(dCtx, outboundIface, 2*time.Second, dialNet, srv)
				},
			}
			addrs, err := r.LookupNetIP(raceCtx, lookupNet, host)
			if err != nil {
				ch <- queryRes{err: err}
				return
			}
			filtered := stripFakeIPs(filterAddrsForNetwork(addrs, lookupNet))
			if len(filtered) == 0 {
				ch <- queryRes{err: fmt.Errorf("server %s returned only Fake-IP addresses", srv)}
				return
			}
			ch <- queryRes{addrs: filtered}
		}()
	}

	var lastDirectErr error
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-ch:
			if res.err == nil && len(res.addrs) > 0 {
				cancelRace()
				return res.addrs, nil
			}
			if res.err != nil {
				lastDirectErr = res.err
			}
		case <-raceCtx.Done():
			if fallbackErr != nil {
				return nil, fmt.Errorf("direct DNS fallback timed out for %q (primary fallback: %w): %v", host, fallbackErr, raceCtx.Err())
			}
			return nil, fmt.Errorf("direct DNS fallback timed out for %q: %w", host, raceCtx.Err())
		}
	}
	if fallbackErr != nil && lastDirectErr != nil {
		return nil, fmt.Errorf("Fake-IP fallback failed for %q (primary: %w; direct: %v)", host, fallbackErr, lastDirectErr)
	}
	if fallbackErr != nil {
		return nil, fallbackErr
	}
	if lastDirectErr != nil {
		return nil, fmt.Errorf("direct DNS fallback failed for %q: %w", host, lastDirectErr)
	}
	return nil, fmt.Errorf("direct DNS fallback returned no non-Fake-IP addresses for %q", host)
}

// SetAllowLoopbackForTesting enables or disables loopback destinations exclusively for unit tests.
// Returns a restore function for defer.
func SetAllowLoopbackForTesting(allow bool) func() {
	prev := allowLoopbackForTest.Swap(allow)
	return func() {
		allowLoopbackForTest.Store(prev)
	}
}

// IsRoutablePublicIP reports whether addr is a globally routable unicast IP address.
// Loopback, unspecified, private (RFC1918/ULA), link-local (including cloud metadata 169.254.169.254),
// CGNAT, multicast, benchmark, documentation, transition (NAT64/6to4/Teredo/SIIT/IPv4-compat),
// and scoped IPv6 zone addresses are rejected.
func IsRoutablePublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		!addr.IsGlobalUnicast() {
		return false
	}
	if addr.Is4() {
		for _, p := range blockedV4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	if !globalUnicastV6.Contains(addr) {
		return false
	}
	for _, p := range blockedV6Sub {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// IsRoutablePublicPrefix reports whether every IP address inside pref is globally routable
// and public, rejecting prefixes that start, end, or overlap with any blocked/private/reserved range.
func IsRoutablePublicPrefix(pref netip.Prefix) bool {
	if !pref.IsValid() || pref.Addr().Zone() != "" {
		return false
	}
	pref = pref.Masked()
	addr := pref.Addr()
	if addr.Is4In6() {
		unmapped := addr.Unmap()
		bits := pref.Bits() - 96
		if bits < 0 || bits > 32 {
			return false
		}
		pref = netip.PrefixFrom(unmapped, bits).Masked()
		addr = pref.Addr()
	}
	if !IsRoutablePublicIP(addr) {
		return false
	}
	last := prefixLastAddr(pref)
	if !IsRoutablePublicIP(last) {
		return false
	}
	if addr.Is4() {
		for _, blocked := range allNonPublicV4Prefixes {
			if pref.Overlaps(blocked) {
				return false
			}
		}
		return true
	}
	if !globalUnicastV6.Contains(addr) || pref.Bits() < globalUnicastV6.Bits() {
		return false
	}
	for _, blocked := range blockedV6Sub {
		if pref.Overlaps(blocked) {
			return false
		}
	}
	return true
}

func prefixLastAddr(pref netip.Prefix) netip.Addr {
	pref = pref.Masked()
	bits := pref.Bits()
	if pref.Addr().Is4() {
		b := pref.Addr().As4()
		hostBits := 32 - bits
		for i := 0; i < hostBits; i++ {
			idx := 3 - (i / 8)
			b[idx] |= 1 << uint(i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := pref.Addr().As16()
	hostBits := 128 - bits
	for i := 0; i < hostBits; i++ {
		idx := 15 - (i / 8)
		b[idx] |= 1 << uint(i%8)
	}
	return netip.AddrFrom16(b)
}

// ParseRoutablePublicIP parses raw (optionally with port or IPv6 brackets) and returns a normalized
// globally routable IP string.
func ParseRoutablePublicIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	if addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	if !IsRoutablePublicIP(addr) {
		return "", false
	}
	return addr.String(), true
}

func (p Policy) loopbackAllowed() bool {
	return p.AllowLoopback || allowLoopbackForTest.Load()
}

func (p Policy) isPermittedDialAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if IsRoutablePublicIP(addr) {
		return true
	}
	return p.loopbackAllowed() && addr.IsLoopback()
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP literal (127.0.0.0/8, ::1).
func IsLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.Unmap().IsLoopback()
}

// ParseValidPort strictly parses a canonical decimal TCP/UDP port string in 1..65535
// (or 0..65535 when allowZero is true). Rejects service names, whitespace, signs,
// leading zeros (except literal "0" when allowZero is true), and out-of-range values.
func ParseValidPort(portStr string, allowZero bool) (int, error) {
	if portStr == "" {
		return 0, fmt.Errorf("empty port")
	}
	if len(portStr) > 1 && portStr[0] == '0' {
		return 0, fmt.Errorf("invalid port %q: leading zeros are not permitted", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, fmt.Errorf("invalid port %q: must be numeric", portStr)
		}
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q: out of range (1..65535)", portStr)
	}
	if p == 0 && !allowZero {
		return 0, fmt.Errorf("invalid port %q: port 0 is not permitted", portStr)
	}
	return p, nil
}

// ListenAddrsCollide reports whether two host:port TCP listen addresses would collide when bound
// concurrently (same non-zero port and matching or overlapping wildcard/localhost host).
// Ephemeral port 0 addresses never collide because the OS assigns distinct ports.
func ListenAddrsCollide(addrA, addrB string) bool {
	hostA, portStrA, errA := net.SplitHostPort(strings.TrimSpace(addrA))
	hostB, portStrB, errB := net.SplitHostPort(strings.TrimSpace(addrB))
	if errA != nil || errB != nil {
		return false
	}
	portA, errA := ParseValidPort(portStrA, true)
	portB, errB := ParseValidPort(portStrB, true)
	if errA != nil || errB != nil || portA == 0 || portB == 0 || portA != portB {
		return false
	}
	return listenHostsOverlap(hostA, hostB)
}

func listenHostsOverlap(rawA, rawB string) bool {
	a := strings.ToLower(strings.Trim(strings.TrimSpace(rawA), "[]"))
	b := strings.ToLower(strings.Trim(strings.TrimSpace(rawB), "[]"))

	// Empty host binds dual-stack wildcard and overlaps every address on the same port.
	if a == "" || b == "" {
		return true
	}
	if a == b {
		return true
	}

	isWildV4 := func(h string) bool { return h == "0.0.0.0" }
	isWildV6 := func(h string) bool { return h == "::" }
	isLocalhost := func(h string) bool { return h == "localhost" }

	// :: on dual-stack kernels can overlap 0.0.0.0 as well as IPv6 listeners.
	if (isWildV4(a) && isWildV6(b)) || (isWildV6(a) && isWildV4(b)) {
		return true
	}
	if isLocalhost(a) {
		return isWildV4(b) || isWildV6(b) || b == "127.0.0.1" || b == "::1"
	}
	if isLocalhost(b) {
		return isWildV4(a) || isWildV6(a) || a == "127.0.0.1" || a == "::1"
	}

	ipA, errA := netip.ParseAddr(a)
	ipB, errB := netip.ParseAddr(b)
	if errA == nil {
		ipA = ipA.Unmap()
	}
	if errB == nil {
		ipB = ipB.Unmap()
	}
	if errA == nil && errB == nil {
		if ipA == ipB {
			return true
		}
		if isWildV4(a) && ipB.Is4() {
			return true
		}
		if isWildV4(b) && ipA.Is4() {
			return true
		}
		if isWildV6(a) && ipB.Is6() {
			return true
		}
		if isWildV6(b) && ipA.Is6() {
			return true
		}
		return false
	}
	return isWildV4(a) || isWildV6(a) || isWildV4(b) || isWildV6(b)
}

// VerifyPeerCertificateForHost returns a tls.Config VerifyPeerCertificate callback that strictly
// validates the peer certificate chain and hostname against realDomain (even when wire SNI is empty/decoy).
func VerifyPeerCertificateForHost(realDomain string, rootCAs *x509.CertPool) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("upstream presented no certificates")
		}
		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for _, raw := range rawCerts {
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("parse upstream cert: %w", err)
			}
			certs = append(certs, c)
		}
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		opts := x509.VerifyOptions{
			DNSName:       realDomain,
			Roots:         rootCAs,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if _, err := certs[0].Verify(opts); err != nil {
			return fmt.Errorf("upstream certificate verification for %s failed: %w", realDomain, err)
		}
		return nil
	}
}

// IsValidDNSName reports whether host is a valid concrete RFC 1035/1123/3696 DNS hostname
// (no wildcards, no raw or legacy numeric IP literals, no underscores/control chars/whitespace, <=253 chars).
func IsValidDNSName(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	if strings.ContainsAny(h, " \t\r\n\x00*/\\:@") {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	allLegacyNumeric := len(labels) <= 4
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
		if allLegacyNumeric && !isLegacyNumericIPv4Label(lbl) {
			allLegacyNumeric = false
		}
	}
	// Reject legacy inet_aton numeric IPv4 encodings (e.g. 127.1, 0177.0.0.1, 0x7f.0.0.1, 127.0x1).
	if allLegacyNumeric {
		return false
	}
	// RFC 3696 §2: the top-level domain label must not be all-numeric.
	tld := labels[len(labels)-1]
	if isAllDigits(tld) {
		return false
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isLegacyNumericIPv4Label(lbl string) bool {
	if lbl == "" {
		return false
	}
	if isAllDigits(lbl) {
		return true
	}
	if strings.HasPrefix(lbl, "0x") && len(lbl) > 2 {
		_, err := strconv.ParseUint(lbl[2:], 16, 64)
		return err == nil
	}
	return false
}

// ValidateOutboundURL validates an external HTTP(S) URL under DefaultPolicy.
func ValidateOutboundURL(rawURL string, allowHTTP bool) (*url.URL, error) {
	return DefaultPolicy.ValidateOutboundURL(rawURL, allowHTTP)
}

// ValidateOutboundURL validates an external HTTP(S) URL under policy p.
func (p Policy) ValidateOutboundURL(rawURL string, allowHTTP bool) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrBlockedAddress)
	}
	if strings.ContainsAny(rawURL, "\r\n\x00") {
		return nil, fmt.Errorf("%w: URL contains control characters", ErrBlockedAddress)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded URL credentials are not permitted", ErrBlockedAddress)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: URL missing hostname", ErrBlockedAddress)
	}
	scheme := strings.ToLower(u.Scheme)
	loopbackHTTP := scheme == "http" && p.loopbackAllowed() && IsLoopbackHost(host)
	if scheme != "https" && !(allowHTTP && scheme == "http") && !loopbackHTTP {
		return nil, fmt.Errorf("%w: scheme %q is not permitted (HTTPS required)", ErrBlockedAddress, u.Scheme)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !p.isPermittedDialAddr(addr) {
			return nil, fmt.Errorf("%w: destination IP %s is not publicly routable", ErrBlockedAddress, addr.Unmap())
		}
	} else {
		low := strings.ToLower(strings.TrimSuffix(host, "."))
		if low == "localhost" {
			if !p.loopbackAllowed() {
				return nil, fmt.Errorf("%w: local hostname %q is not permitted", ErrBlockedAddress, host)
			}
		} else {
			if !p.loopbackAllowed() && (strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal")) {
				return nil, fmt.Errorf("%w: local hostname %q is not permitted", ErrBlockedAddress, host)
			}
			if !IsValidDNSName(low) {
				return nil, fmt.Errorf("%w: hostname %q is not a valid DNS name", ErrBlockedAddress, host)
			}
		}
	}
	return u, nil
}

func lookupNetworkFor(network string) string {
	switch strings.ToLower(network) {
	case "tcp4", "udp4", "ip4":
		return "ip4"
	case "tcp6", "udp6", "ip6":
		return "ip6"
	default:
		return "ip"
	}
}

// SafeDialContext resolves host and verifies that EVERY candidate IP is permitted before establishing a connection.
func SafeDialContext(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return DefaultPolicy.SafeDialContext(dialTimeout)
}

// SafeDialContext resolves host and verifies all resolved IPs under policy p before dialing.
func (p Policy) SafeDialContext(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		iface := EffectiveOutboundInterface(ctx, p.OutboundInterface)
		if ip, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
			if !p.isPermittedDialAddr(ip) {
				return nil, fmt.Errorf("%w: refusing connection to non-public IP %s", ErrBlockedAddress, ip.Unmap())
			}
			target := net.JoinHostPort(ip.Unmap().String(), port)
			return DialOutboundContext(ctx, iface, dialTimeout, network, target)
		}

		lookupNet := lookupNetworkFor(network)
		ips, err := lookupSystemIPs(ctx, lookupNet, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: hostname %q resolved to no addresses", ErrBlockedAddress, host)
		}
		// When a local TUN / Fake-IP transparent proxy hooks system DNS and returns
		// synthetic 198.18.0.0/15 or 2001:2::/48 addresses (alone, paired with fc00::/18, or
		// alongside real public records), OR when NetworkHelper itself has pointed host to
		// loopback in the system hosts file for SNI Guard, resolve real public IPs out-of-band
		// while still enforcing strict policy checks on every final address below.
		var fallbackErr error
		fallbackKind := ""
		if shouldBypassFakeIP(ips) {
			fallbackKind = "Fake-IP"
			if resolved, ferr := resolveBypassingFakeIPWithInterface(ctx, lookupNet, host, iface); ferr == nil && len(resolved) > 0 {
				ips = resolved
			} else {
				fallbackErr = ferr
				// If system DNS also returned real public records alongside Fake-IP, keep only the non-Fake-IPs.
				if stripped := stripFakeIPs(ips); len(stripped) > 0 {
					ips = stripped
				}
			}
		} else if !p.loopbackAllowed() && shouldBypassManagedLoopback(host, ips) {
			fallbackKind = "managed-loopback"
			if resolved, ferr := resolveBypassingFakeIPWithInterface(ctx, lookupNet, host, iface); ferr == nil && len(resolved) > 0 {
				ips = resolved
			} else {
				fallbackErr = ferr
				if stripped := stripLoopbackAndFakeIPs(ips); len(stripped) > 0 {
					ips = stripped
				}
			}
		}

		for _, ip := range ips {
			if !p.isPermittedDialAddr(ip) {
				if fallbackErr != nil {
					return nil, fmt.Errorf("%w: hostname %q resolved to blocked IP %s (%s fallback failed: %w)", ErrBlockedAddress, host, ip.Unmap(), fallbackKind, fallbackErr)
				}
				return nil, fmt.Errorf("%w: hostname %q resolved to blocked IP %s", ErrBlockedAddress, host, ip.Unmap())
			}
		}
		var lastErr error
		for _, ip := range ips {
			target := net.JoinHostPort(ip.Unmap().String(), port)
			conn, derr := DialOutboundContext(ctx, iface, dialTimeout, network, target)
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("failed to connect to %s", address)
	}
}

// NewSafeHTTPClient builds an http.Client with SSRF-protected DialContext, Proxy disabled (avoiding proxy DNS-rebinding),
// and validated redirect policy.
func NewSafeHTTPClient(timeout time.Duration, maxRedirects int, allowHTTP bool) *http.Client {
	return DefaultPolicy.NewSafeHTTPClient(timeout, maxRedirects, allowHTTP)
}

// NewSafeHTTPClient builds an SSRF-protected http.Client under policy p.
func (p Policy) NewSafeHTTPClient(timeout time.Duration, maxRedirects int, allowHTTP bool) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil, // Explicitly disable ambient env proxy to prevent proxy-side DNS rebinding SSRF.
		DialContext:           p.SafeDialContext(timeout),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if maxRedirects <= 0 {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			// Never permit HTTPS-to-HTTP protocol downgrade redirects.
			if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: refusing HTTPS-to-HTTP redirect downgrade", ErrBlockedAddress)
			}
			if _, err := p.ValidateOutboundURL(req.URL.String(), allowHTTP); err != nil {
				return err
			}
			return nil
		},
	}
}
