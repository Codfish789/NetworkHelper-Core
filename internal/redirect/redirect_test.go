package redirect

import (
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestParseTargetAndCommand(t *testing.T) {
	cfg := v1.Config{
		Hosts: v1.HostsConfig{Mode: "loopback", LoopbackIP: "127.0.0.7"},
		Proxy: v1.ProxyConfig{Listen: "127.0.0.1:8443"},
	}
	ip, port, needed, err := ParseTarget(cfg)
	if err != nil || ip != "127.0.0.7" || port != 8443 || !needed {
		t.Fatalf("unexpected ParseTarget: ip=%s port=%d needed=%v err=%v", ip, port, needed, err)
	}
	cmd := CommandString(ip, port)
	want := "iptables -t nat -A OUTPUT -d 127.0.0.7/32 -p tcp --dport 443 -j REDIRECT --to-ports 8443"
	if cmd != want {
		t.Fatalf("got %q want %q", cmd, want)
	}
}
