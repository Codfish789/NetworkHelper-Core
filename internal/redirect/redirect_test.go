package redirect

import (
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestParseTargetAndCommand(t *testing.T) {
	// 1. Primary loopback proxy uses REDIRECT on dedicated custom chain.
	cfg := v1.Config{
		Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "127.0.0.7"},
		Proxy: v1.ProxyConfig{Listen: "127.0.0.1:8443"},
	}
	ip, proxyHost, port, needed, err := ParseTarget(cfg)
	if err != nil || ip != "127.0.0.7" || proxyHost != "127.0.0.1" || port != 8443 || !needed {
		t.Fatalf("unexpected ParseTarget: ip=%s proxyHost=%s port=%d needed=%v err=%v", ip, proxyHost, port, needed, err)
	}
	cmd := CommandStringForTarget(ip, proxyHost, port)
	want := "iptables -t nat -A NETWORKHELPER_REDIRECT -d 127.0.0.7/32 -p tcp --dport 443 -j REDIRECT --to-ports 8443"
	if cmd != want {
		t.Fatalf("got %q want %q", cmd, want)
	}
	nft := nftRuleLine(ip, proxyHost, port)
	if nft != "ip daddr 127.0.0.7 tcp dport 443 redirect to :8443" {
		t.Fatalf("unexpected nft REDIRECT rule: %q", nft)
	}
	if !nftRulePattern(ip, proxyHost, port).MatchString("\t\t" + nft) {
		t.Fatalf("nft REDIRECT regex did not match %q", nft)
	}

	// 2. Specific non-primary loopback proxy uses DNAT --to-destination instead of REDIRECT.
	cfgDNAT := v1.Config{
		Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "127.0.0.7"},
		Proxy: v1.ProxyConfig{Listen: "127.0.0.7:8443"},
	}
	ip2, proxyHost2, port2, needed2, err := ParseTarget(cfgDNAT)
	if err != nil || ip2 != "127.0.0.7" || proxyHost2 != "127.0.0.7" || port2 != 8443 || !needed2 {
		t.Fatalf("unexpected DNAT ParseTarget: ip=%s proxyHost=%s port=%d needed=%v err=%v", ip2, proxyHost2, port2, needed2, err)
	}
	cmdDNAT := CommandStringForTarget(ip2, proxyHost2, port2)
	wantDNAT := "iptables -t nat -A NETWORKHELPER_REDIRECT -d 127.0.0.7/32 -p tcp --dport 443 -j DNAT --to-destination 127.0.0.7:8443"
	if cmdDNAT != wantDNAT {
		t.Fatalf("got %q want %q", cmdDNAT, wantDNAT)
	}
	nftDNAT := nftRuleLine(ip2, proxyHost2, port2)
	if nftDNAT != "ip daddr 127.0.0.7 tcp dport 443 dnat ip to 127.0.0.7:8443" {
		t.Fatalf("unexpected nft DNAT rule: %q", nftDNAT)
	}
	if !nftRulePattern(ip2, proxyHost2, port2).MatchString("\t\t" + nftDNAT) {
		t.Fatalf("nft DNAT regex did not match %q", nftDNAT)
	}

	// 3. IPv6 loopback matches IPv6 proxy and macOS pfctl uses inet6.
	cfgV6 := v1.Config{
		Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "::1"},
		Proxy: v1.ProxyConfig{Listen: "[::1]:8443"},
	}
	ip6, proxyHost6, port6, needed6, err := ParseTarget(cfgV6)
	if err != nil || ip6 != "::1" || proxyHost6 != "::1" || port6 != 8443 || !needed6 {
		t.Fatalf("unexpected IPv6 ParseTarget: ip=%s proxyHost=%s port=%d needed=%v err=%v", ip6, proxyHost6, port6, needed6, err)
	}
	pf6 := darwinPFCommand(ip6, proxyHost6, port6)
	if !strings.Contains(pf6, " on lo0 inet6 proto tcp ") {
		t.Fatalf("expected macOS pfctl IPv6 hint to use inet6, got %q", pf6)
	}
	pf4 := darwinPFCommand(ip2, proxyHost2, port2)
	if !strings.Contains(pf4, " on lo0 inet proto tcp ") {
		t.Fatalf("expected macOS pfctl IPv4 hint to use inet, got %q", pf4)
	}

	// 4. IP family mismatch between hosts.loopbackIP and proxy.listen must fail.
	for _, mismatch := range []v1.Config{
		{Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "::1"}, Proxy: v1.ProxyConfig{Listen: "127.0.0.1:8443"}},
		{Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "127.0.0.1"}, Proxy: v1.ProxyConfig{Listen: "[::1]:8443"}},
		{Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "::1"}, Proxy: v1.ProxyConfig{Listen: "0.0.0.0:8443"}},
		{Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "127.0.0.1"}, Proxy: v1.ProxyConfig{Listen: "[::]:8443"}},
	} {
		if _, _, _, _, err := ParseTarget(mismatch); err == nil {
			t.Fatalf("expected IP family mismatch error for loopback=%s proxy=%s", mismatch.Hosts.LoopbackIP, mismatch.Proxy.Listen)
		}
	}

	// 5. Port 0 or non-numeric port must be rejected.
	for _, badListen := range []string{"127.0.0.1:0", "127.0.0.1:https", "127.0.0.1:70000", "10.0.0.1:8443"} {
		cfgBad := v1.Config{
			Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "127.0.0.1"},
			Proxy: v1.ProxyConfig{Listen: badListen},
		}
		if _, _, _, _, err := ParseTarget(cfgBad); err == nil {
			t.Fatalf("expected ParseTarget to reject proxy.listen=%q", badListen)
		}
	}
}
