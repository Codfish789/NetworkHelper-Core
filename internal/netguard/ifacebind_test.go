package netguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateOutboundInterfaceName(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"eth0", "eth0"},
		{"  en0  ", "en0"},
		{"Ethernet 2", "Ethernet 2"},
		{"Wi-Fi", "Wi-Fi"},
		{"Local Area Connection", "Local Area Connection"},
		{strings.Repeat("a", MaxOutboundInterfaceNameLen), strings.Repeat("a", MaxOutboundInterfaceNameLen)},
	}
	for _, tc := range valid {
		got, err := ValidateOutboundInterfaceName(tc.in)
		if err != nil {
			t.Fatalf("ValidateOutboundInterfaceName(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateOutboundInterfaceName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		strings.Repeat("a", MaxOutboundInterfaceNameLen+1),
		"eth0/1",
		`eth0\1`,
		"eth0\x00",
		"eth0\n",
		"eth0\r",
		"eth0\t",
		"eth\x7f0",
	}
	for _, bad := range invalid {
		if got, err := ValidateOutboundInterfaceName(bad); err == nil {
			t.Fatalf("ValidateOutboundInterfaceName(%q) expected error, got %q", bad, got)
		}
	}
}

func TestIsVirtualInterfaceName(t *testing.T) {
	virtuals := []string{
		"utun0", "utun3", "tun0", "WinTun", "tap0", "TAP-Windows Adapter V9",
		"Meta", "Clash", "mihomo-tun", "singbox", "sing-box",
		"WireGuard Tunnel", "wg0", "tailscale0", "ZeroTier One",
		"veth12ab34", "docker0", "br-0123456789ab", "cni0", "podman0",
		"VMware Network Adapter VMnet8", "vmnet1",
		"VirtualBox Host-Only Network", "vboxnet0",
		"vEthernet (WSL)", "vEthernet (Default Switch)", "Hyper-V Virtual Switch",
		"Teredo Tunneling Pseudo-Interface", "isatap.{1234}",
	}
	for _, name := range virtuals {
		if !IsVirtualInterfaceName(name) {
			t.Errorf("IsVirtualInterfaceName(%q) = false, want true", name)
		}
	}

	physicals := []string{
		"eth0", "en0", "en1", "enp0s3", "ens33", "wlan0", "wlp2s0",
		"Ethernet", "Ethernet 2", "Wi-Fi", "Local Area Connection", "USB 10/100/1000 LAN",
	}
	for _, name := range physicals {
		if IsVirtualInterfaceName(name) {
			t.Errorf("IsVirtualInterfaceName(%q) = true, want false", name)
		}
	}
}

func TestListNetworkInterfacesEnumerationAndSorting(t *testing.T) {
	mustCIDR := func(s string) net.Addr {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}

	fakeIfaces := []net.Interface{
		{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "utun3", Flags: net.FlagUp},
		{Index: 3, Name: "wlan0", Flags: net.FlagUp},
		{Index: 4, Name: "eth1", Flags: 0}, // down physical with static IP
		{Index: 5, Name: "en0", Flags: net.FlagUp},
		{Index: 6, Name: "eth-linklocal-only", Flags: net.FlagUp},
		{Index: 7, Name: "docker0", Flags: net.FlagUp},
		{Index: 8, Name: "eth-empty", Flags: net.FlagUp},
	}
	addrsByName := map[string][]net.Addr{
		"lo":                 {mustCIDR("127.0.0.1/8"), mustCIDR("::1/128")},
		"utun3":              {mustCIDR("198.18.0.1/16"), mustCIDR("fe80::1/64")},
		"wlan0":              {mustCIDR("192.168.1.50/24"), mustCIDR("2001:db8::50/64"), mustCIDR("fe80::50/64")},
		"eth1":               {mustCIDR("10.0.0.9/24")},
		"en0":                {mustCIDR("192.168.1.10/24"), mustCIDR("169.254.1.1/16")},
		"eth-linklocal-only": {mustCIDR("169.254.10.10/16"), mustCIDR("fe80::abcd/64")},
		"docker0":            {mustCIDR("172.17.0.1/16")},
		"eth-empty":          nil,
	}

	got := listNetworkInterfacesFrom(fakeIfaces, func(iface net.Interface) ([]net.Addr, error) {
		return addrsByName[iface.Name], nil
	})

	// Expect loopback, link-local-only, and empty interfaces excluded;
	// Physical UP sorted first (en0, wlan0), then remaining by name (docker0, eth1, utun3).
	wantOrder := []string{"en0", "wlan0", "docker0", "eth1", "utun3"}
	if len(got) != len(wantOrder) {
		t.Fatalf("got %d interfaces (%+v), want %d (%v)", len(got), got, len(wantOrder), wantOrder)
	}
	for i, wantName := range wantOrder {
		if got[i].Name != wantName {
			t.Fatalf("index %d: got name %q, want %q (all=%+v)", i, got[i].Name, wantName, got)
		}
	}
	// Verify link-local stripped on en0 and wlan0.
	if len(got[0].IPv4) != 1 || got[0].IPv4[0] != "192.168.1.10" || len(got[0].IPv6) != 0 || got[0].Virtual || !got[0].Up {
		t.Fatalf("unexpected en0 entry: %+v", got[0])
	}
	if len(got[1].IPv4) != 1 || got[1].IPv4[0] != "192.168.1.50" || len(got[1].IPv6) != 1 || got[1].IPv6[0] != "2001:db8::50" {
		t.Fatalf("unexpected wlan0 entry: %+v", got[1])
	}
	if !got[2].Virtual || got[3].Virtual || got[3].Up || !got[4].Virtual {
		t.Fatalf("unexpected virtual/up flags in tail entries: %+v", got[2:])
	}

	// Smoke-test live OS enumeration.
	live, err := ListNetworkInterfaces()
	if err != nil {
		t.Fatalf("ListNetworkInterfaces() error: %v", err)
	}
	for _, info := range live {
		if info.Name == "" {
			t.Fatalf("unexpected empty interface name in live list: %+v", info)
		}
		if len(info.IPv4) == 0 && len(info.IPv6) == 0 {
			t.Fatalf("live interface %q has no usable IPs: %+v", info.Name, info)
		}
	}
}

func TestLoopbackSkipGuardAndInvalidInterfaceHandling(t *testing.T) {
	for _, lb := range []string{"127.0.0.1:443", "127.0.0.53:53", "[::1]:8080", "localhost:80", "127.0.0.1", "::1"} {
		if !isLoopbackDialAddress(lb) {
			t.Errorf("isLoopbackDialAddress(%q) = false, want true", lb)
		}
	}
	for _, pub := range []string{"1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443", "example.com:443"} {
		if isLoopbackDialAddress(pub) {
			t.Errorf("isLoopbackDialAddress(%q) = true, want false", pub)
		}
	}

	// Start a real loopback HTTP server and verify Policy.SafeDialContext + NewSafeHTTPClient
	// skip interface binding on loopback even when OutboundInterface points to a nonexistent NIC!
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	badIface := "nh-definitely-nonexistent-nic-99999"
	policy := Policy{AllowLoopback: true, OutboundInterface: badIface}
	client := policy.NewSafeHTTPClient(3*time.Second, 0, true)
	defer client.CloseIdleConnections()

	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("loopback HTTP GET failed despite loopback skip guard: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from loopback server, got %d", resp.StatusCode)
	}

	// Direct dial via BindInterfaceControl must also skip loopback cleanly.
	d := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: BindInterfaceControl(badIface),
	}
	conn, err := d.DialContext(context.Background(), "tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("BindInterfaceControl must skip loopback dial, got error: %v", err)
	}
	_ = conn.Close()

	// Empty interface name returns nil local addr and no-op control.
	if laddr, err := ResolveInterfaceLocalAddr("", "tcp4"); err != nil || laddr != nil {
		t.Fatalf("ResolveInterfaceLocalAddr('') = (%v, %v), want (nil, nil)", laddr, err)
	}

	// Nonexistent interface name fails cleanly on ResolveInterfaceLocalAddr and non-loopback dials.
	if _, err := ResolveInterfaceLocalAddr(badIface, "tcp4"); err == nil {
		t.Fatalf("ResolveInterfaceLocalAddr(%q) expected error, got nil", badIface)
	}

	var (
		warnMu   sync.Mutex
		warnings []string
	)
	restoreWarn := SetInterfaceBindWarningHandler(func(iface, msg string) {
		warnMu.Lock()
		warnings = append(warnings, iface+":"+msg)
		warnMu.Unlock()
	})
	defer restoreWarn()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if c, err := DialOutboundContext(ctx, badIface, time.Second, "tcp4", "1.1.1.1:443"); err == nil {
		_ = c.Close()
		t.Fatalf("expected DialOutboundContext with nonexistent interface %q to fail on non-loopback target", badIface)
	}
	warnMu.Lock()
	gotWarnCount := len(warnings)
	warnMu.Unlock()
	if gotWarnCount == 0 {
		t.Fatalf("expected warning callback invoked when binding nonexistent interface %q failed", badIface)
	}
}

func TestResolveLocalAddrFromAddrsFamilySelection(t *testing.T) {
	mustCIDR := func(s string) net.Addr {
		ip, ipNet, _ := net.ParseCIDR(s)
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}
	addrs := []net.Addr{
		mustCIDR("169.254.1.5/16"),
		mustCIDR("fe80::1/64"),
		mustCIDR("192.168.10.20/24"),
		mustCIDR("2001:db8::20/64"),
	}

	a4, err := resolveLocalAddrFromAddrs("eth0", "tcp4", addrs)
	if err != nil {
		t.Fatalf("tcp4: %v", err)
	}
	if ta, ok := a4.(*net.TCPAddr); !ok || ta.IP.String() != "192.168.10.20" {
		t.Fatalf("tcp4 got %#v, want 192.168.10.20", a4)
	}

	u6, err := resolveLocalAddrFromAddrs("eth0", "udp6", addrs)
	if err != nil {
		t.Fatalf("udp6: %v", err)
	}
	if ua, ok := u6.(*net.UDPAddr); !ok || ua.IP.String() != "2001:db8::20" {
		t.Fatalf("udp6 got %#v, want 2001:db8::20", u6)
	}

	if _, err := resolveLocalAddrFromAddrs("eth0", "tcp6", []net.Addr{mustCIDR("192.168.10.20/24")}); err == nil {
		t.Fatal("expected error requesting tcp6 on IPv4-only interface")
	}
}
