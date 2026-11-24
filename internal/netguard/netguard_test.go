package netguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
