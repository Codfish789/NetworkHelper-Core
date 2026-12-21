package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsRoutablePublicIP(t *testing.T) {
	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"104.16.132.229",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if !IsRoutablePublicIP(addr) {
			t.Fatalf("expected %s to be routable public IP", s)
		}
	}

	blocked := []string{
		"127.0.0.1",
		"127.0.1.1",
		"::1",
		"0.0.0.0",
		"::",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.1",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"100.64.0.1",
		"198.18.0.1",
		"192.0.2.1",
		"224.0.0.1",
		"255.255.255.255",
		"2001:db8::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"0.1.2.3",
		"192.0.0.1",
		"192.88.99.1",
		"240.0.0.1",
		"64:ff9b::1.1.1.1",
		"2001::1",
		"2002:0101:0101::1",
		"2001:20::1",
		"100::1",
		"::ffff:0:1.1.1.1",
		"fec0::1",
		"2606:4700:4700::1111%eth0",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if IsRoutablePublicIP(addr) {
			t.Fatalf("expected %s to be blocked as non-public IP", s)
		}
	}
}

func TestValidateOutboundURL(t *testing.T) {
	if _, err := ValidateOutboundURL("https://example.com/pack.yaml", false); err != nil {
		t.Fatalf("unexpected error for valid https URL: %v", err)
	}
	if _, err := ValidateOutboundURL("http://example.com/pack.yaml", false); err == nil {
		t.Fatal("expected http scheme to be rejected when allowHTTP=false")
	}
	if _, err := ValidateOutboundURL("http://example.com/pack.yaml", true); err != nil {
		t.Fatalf("expected http scheme allowed when allowHTTP=true: %v", err)
	}
	for _, bad := range []string{
		"file:///etc/passwd",
		"https://127.0.0.1/admin",
		"https://169.254.169.254/latest/meta-data",
		"https://localhost/api",
		"https://user:pass@example.com/file",
		"https://example.com/a\r\nb",
	} {
		if _, err := ValidateOutboundURL(bad, true); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestSafeHTTPClientBlocksLoopbackByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cli := NewSafeHTTPClient(2*time.Second, 3, true)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if _, err := cli.Do(req); err == nil {
		t.Fatal("expected SafeHTTPClient to block loopback request by default")
	}

	restore := SetAllowLoopbackForTesting(true)
	defer restore()
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("expected loopback allowed under explicit test override: %v", err)
	}
	_ = resp.Body.Close()
}

func TestIsValidDNSNameAndIsLoopbackHost(t *testing.T) {
	for _, ok := range []string{"example.com", "sub.domain-1.example.org", "a.b"} {
		if !IsValidDNSName(ok) {
			t.Fatalf("expected %q to be valid DNS name", ok)
		}
	}
	for _, bad := range []string{"", "localhost", "*.example.com", "1.1.1.1", "-a.example.com", "a-.example.com", "a..example.com", "a_b.example.com"} {
		if IsValidDNSName(bad) {
			t.Fatalf("expected %q to be invalid DNS name", bad)
		}
	}
	if !IsLoopbackHost("127.0.0.1") || !IsLoopbackHost("::1") || !IsLoopbackHost("localhost") || IsLoopbackHost("1.1.1.1") {
		t.Fatal("unexpected IsLoopbackHost classification")
	}
}

func TestSafeHTTPClientBlocksHTTPSDowngradeRedirect(t *testing.T) {
	restore := SetAllowLoopbackForTesting(true)
	defer restore()

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plaintext"))
	}))
	defer httpTarget.Close()

	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpTarget.URL, http.StatusFound)
	}))
	defer httpsSrv.Close()

	cli := NewSafeHTTPClient(3*time.Second, 3, true)
	tr := cli.Transport.(*http.Transport)
	tr.TLSClientConfig = httpsSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, httpsSrv.URL, nil)
	if _, err := cli.Do(req); err == nil {
		t.Fatal("expected HTTPS -> HTTP downgrade redirect to be blocked unconditionally")
	}
}

func TestIsFakeIP(t *testing.T) {
	for _, s := range []string{"198.18.0.1", "198.18.0.21", "198.19.255.254", "::ffff:198.18.0.21", "2001:2::15", "2001:2:0:1::1"} {
		if !IsFakeIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected %s to be classified as Fake-IP", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "127.0.0.1", "10.0.0.1", "198.17.255.255", "198.20.0.1", "2606:4700::1", "fc00::1", "::1"} {
		if IsFakeIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected %s NOT to be classified as Fake-IP", s)
		}
	}
}

func TestSafeDialContextFakeIPFallbackAndSSRFEnforcement(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// Disable built-in public UDP DNS servers during unit test for offline determinism.
	defer setDirectDNSServersForTesting(nil)()

	// 1. When system DNS returns dual-stack Fake-IP (198.18.0.21 + 2001:2::15), fallback resolver recovers a permitted IP.
	var fallbackCalls atomic.Int32
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("2001:2::15")}, nil
	})()
	restoreFB := SetFallbackResolver(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		fallbackCalls.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	defer restoreFB()

	// Under Policy{AllowLoopback: true}, fallback IP 127.0.0.1 is permitted and dial succeeds.
	conn, err := (Policy{AllowLoopback: true}).SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("www.cloudflare.com", port))
	if err != nil {
		t.Fatalf("expected Fake-IP fallback dial to succeed under AllowLoopback policy: %v", err)
	}
	_ = conn.Close()
	if fallbackCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 fallback call, got %d", fallbackCalls.Load())
	}

	// 2. Under strict DefaultPolicy, fallback returning private/loopback IP is STILL blocked.
	_, err = DefaultPolicy.SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("www.cloudflare.com", port))
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress when fallback returns loopback under DefaultPolicy, got %v", err)
	}

	// 3. When system DNS returns a non-Fake-IP blocked address (or mixed Fake-IP + loopback),
	// fallback resolver must NOT be invoked and dial must fail immediately.
	fallbackCalls.Store(0)
	restoreSys2 := setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.21"), netip.MustParseAddr("127.0.0.1")}, nil
	})
	defer restoreSys2()
	_, err = DefaultPolicy.SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("evil.example", port))
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for mixed Fake-IP + loopback, got %v", err)
	}
	if fallbackCalls.Load() != 0 {
		t.Fatalf("fallback resolver must not run when non-Fake-IP addresses are present, got %d calls", fallbackCalls.Load())
	}

	// 4. When system DNS returns only Fake-IP and fallback also returns Fake-IP, dial stays blocked.
	restoreSys3 := setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.21")}, nil
	})
	defer restoreSys3()
	restoreFB2 := SetFallbackResolver(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.99")}, nil
	})
	defer restoreFB2()
	_, err = DefaultPolicy.SafeDialContext(2*time.Second)(context.Background(), "tcp", net.JoinHostPort("www.cloudflare.com", port))
	if !errors.Is(err, ErrBlockedAddress) || !strings.Contains(err.Error(), "198.18.0.21") {
		t.Fatalf("expected ErrBlockedAddress citing 198.18.0.21 when fallback fails, got %v", err)
	}
}

func TestSafeDialContextManagedLoopbackBypassPreservesSSRF(t *testing.T) {
	defer setDirectDNSServersForTesting(nil)()

	var fallbackCalls atomic.Int32
	defer SetManagedLoopbackHostChecker(func(host string) bool {
		return host == "www.cloudflare.com"
	})()
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})()

	// 1. Unmanaged host resolving to 127.0.0.1 must NEVER invoke fallback and must fail closed immediately.
	restoreFB := SetFallbackResolver(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		fallbackCalls.Add(1)
		return []netip.Addr{netip.MustParseAddr("104.16.123.96")}, nil
	})
	defer restoreFB()

	_, err := DefaultPolicy.SafeDialContext(200*time.Millisecond)(context.Background(), "tcp", "evil.example:443")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for unmanaged loopback host, got %v", err)
	}
	if fallbackCalls.Load() != 0 {
		t.Fatalf("fallback resolver must not run for unmanaged loopback host, got %d calls", fallbackCalls.Load())
	}

	// 2. Managed loopback host resolving to 127.0.0.1 triggers fallback; if fallback returns a
	// private/loopback IP, DefaultPolicy STILL rejects it.
	fallbackCalls.Store(0)
	restoreFBPriv := SetFallbackResolver(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		fallbackCalls.Add(1)
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	})
	defer restoreFBPriv()

	_, err = DefaultPolicy.SafeDialContext(200*time.Millisecond)(context.Background(), "tcp", "www.cloudflare.com:443")
	if !errors.Is(err, ErrBlockedAddress) || !strings.Contains(err.Error(), "169.254.169.254") {
		t.Fatalf("expected ErrBlockedAddress on private fallback IP, got %v", err)
	}
	if fallbackCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback call for managed loopback host, got %d", fallbackCalls.Load())
	}

	// 3. Managed loopback host returning mixed loopback + metadata IP must fail closed WITHOUT invoking fallback.
	fallbackCalls.Store(0)
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")}, nil
	})()
	_, err = DefaultPolicy.SafeDialContext(200*time.Millisecond)(context.Background(), "tcp", "www.cloudflare.com:443")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for mixed loopback + metadata IP, got %v", err)
	}
	if fallbackCalls.Load() != 0 {
		t.Fatalf("fallback must not run when private/metadata IP co-occurs with loopback, got %d calls", fallbackCalls.Load())
	}

	// 4. Managed loopback host whose fallback returns a valid public IP passes SSRF validation
	// (we cancel ctx right after fallback resolves so no live external dial happens).
	fallbackCalls.Store(0)
	defer setSystemLookupForTesting(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})()
	ctx, cancel := context.WithCancel(context.Background())
	defer SetFallbackResolver(func(fctx context.Context, network, host string) ([]netip.Addr, error) {
		fallbackCalls.Add(1)
		cancel()
		return []netip.Addr{netip.MustParseAddr("104.16.123.96")}, nil
	})()
	_, err = DefaultPolicy.SafeDialContext(200*time.Millisecond)(ctx, "tcp", "www.cloudflare.com:443")
	if errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected managed loopback host with public fallback IP to pass SSRF policy, got %v", err)
	}
	if fallbackCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback call for managed loopback host, got %d", fallbackCalls.Load())
	}
}
