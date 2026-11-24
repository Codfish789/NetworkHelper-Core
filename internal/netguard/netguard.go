package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// ErrBlockedAddress indicates a target IP address or URL violates outbound network safety policy.
var ErrBlockedAddress = errors.New("outbound network target blocked by security policy")

var (
	blockedV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 6to4 relay anycast
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved / broadcast
	}

	// Global IPv6 unicast allocation (2000::/3) minus documentation, benchmarking,
	// Teredo, ORCHID, and 6to4 transition ranges. Automatically excludes NAT64 (64:ff9b::/96,
	// 64:ff9b:1::/48), IPv4-compatible (::/96), SIIT (::ffff:0:0:0/96), discard (100::/64),
	// and deprecated site-local (fec0::/10).
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")
	blockedV6Sub    = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),     // RFC 4380 Teredo
		netip.MustParsePrefix("2001:2::/48"),   // RFC 5180 benchmarking
		netip.MustParsePrefix("2001:10::/28"),  // RFC 4843 ORCHID
		netip.MustParsePrefix("2001:20::/28"),  // RFC 7343 ORCHIDv2
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4 (embeds arbitrary IPv4)
	}
)

// Policy controls outbound SSRF checks without requiring global mutation.
type Policy struct {
	AllowLoopback bool
}

// DefaultPolicy enforces strict public-only outbound destinations.
var DefaultPolicy = Policy{AllowLoopback: false}

// allowLoopbackForTest supports cross-package unit tests targeting local httptest servers.
var allowLoopbackForTest atomic.Bool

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

// IsValidDNSName reports whether host is a valid concrete RFC 1035 DNS hostname
// (no wildcards, no raw IP literals, no control chars or whitespace, <=253 chars, valid labels).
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
	}
	return true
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
	} else if !p.loopbackAllowed() {
		low := strings.ToLower(strings.TrimSuffix(host, "."))
		if low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal") {
			return nil, fmt.Errorf("%w: local hostname %q is not permitted", ErrBlockedAddress, host)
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
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if ip, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
			if !p.isPermittedDialAddr(ip) {
				return nil, fmt.Errorf("%w: refusing connection to non-public IP %s", ErrBlockedAddress, ip.Unmap())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, lookupNetworkFor(network), host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: hostname %q resolved to no addresses", ErrBlockedAddress, host)
		}

		for _, ip := range ips {
			if !p.isPermittedDialAddr(ip) {
				return nil, fmt.Errorf("%w: hostname %q resolved to blocked IP %s", ErrBlockedAddress, host, ip.Unmap())
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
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
