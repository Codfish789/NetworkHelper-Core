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
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	docV4Prefixes   = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	docV6Prefix = netip.MustParsePrefix("2001:db8::/32")
)

// allowLoopbackForTest is strictly toggled by internal unit tests exercising local httptest servers.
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
// CGNAT, multicast, benchmark, and documentation ranges are rejected.
func IsRoutablePublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	if !addr.IsGlobalUnicast() {
		return false
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchmarkPrefix.Contains(addr) {
			return false
		}
		for _, p := range docV4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		// Reject 0.0.0.0/8 ("this network") and 240.0.0.0/4 (reserved/broadcast)
		b := addr.As4()
		if b[0] == 0 || b[0] >= 240 {
			return false
		}
	} else {
		if docV6Prefix.Contains(addr) {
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
	addr = addr.Unmap()
	if !IsRoutablePublicIP(addr) {
		return "", false
	}
	return addr.String(), true
}

// ValidateOutboundURL validates an external HTTP(S) URL for outbound fetches (subscriptions, feeds, probes).
func ValidateOutboundURL(rawURL string, allowHTTP bool) (*url.URL, error) {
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
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return nil, fmt.Errorf("%w: scheme %q is not permitted", ErrBlockedAddress, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded URL credentials are not permitted", ErrBlockedAddress)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: URL missing hostname", ErrBlockedAddress)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !isPermittedDialAddr(addr) {
			return nil, fmt.Errorf("%w: destination IP %s is not publicly routable", ErrBlockedAddress, addr.Unmap())
		}
	} else if !allowLoopbackForTest.Load() {
		low := strings.ToLower(strings.TrimSuffix(host, "."))
		if low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal") {
			return nil, fmt.Errorf("%w: local hostname %q is not permitted", ErrBlockedAddress, host)
		}
	}
	return u, nil
}

func isPermittedDialAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if IsRoutablePublicIP(addr) {
		return true
	}
	return allowLoopbackForTest.Load() && addr.IsLoopback()
}

// SafeDialContext resolves host and verifies that EVERY candidate IP is permitted before establishing a TCP connection.
// This closes DNS-rebinding SSRF vectors where a public domain resolves to 127.0.0.1 or 169.254.169.254.
func SafeDialContext(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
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
			if !isPermittedDialAddr(ip) {
				return nil, fmt.Errorf("%w: refusing connection to non-public IP %s", ErrBlockedAddress, ip.Unmap())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: hostname %q resolved to no addresses", ErrBlockedAddress, host)
		}

		var lastErr error
		for _, ip := range ips {
			if !isPermittedDialAddr(ip) {
				return nil, fmt.Errorf("%w: hostname %q resolved to blocked IP %s", ErrBlockedAddress, host, ip.Unmap())
			}
		}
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

// NewSafeHTTPClient builds an http.Client with SSRF-protected DialContext and validated redirect policy.
func NewSafeHTTPClient(timeout time.Duration, maxRedirects int, allowHTTP bool) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           SafeDialContext(timeout),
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
			if _, err := ValidateOutboundURL(req.URL.String(), allowHTTP); err != nil {
				return err
			}
			return nil
		},
	}
}
