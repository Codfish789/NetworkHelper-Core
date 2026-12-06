package config

import (
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestPrepareTrimsProxyListenAndValidatesDotUDPResolvers(t *testing.T) {
	cfg := Default()
	cfg.Proxy.Listen = "  127.0.0.1:8443  "
	cfg.Proxy.HTTPListen = "  127.0.0.1:8080  "
	prepared, err := Prepare(cfg)
	if err != nil {
		t.Fatalf("Prepare with whitespace around proxy listen failed: %v", err)
	}
	if prepared.Proxy.Listen != "127.0.0.1:8443" || prepared.Proxy.HTTPListen != "127.0.0.1:8080" {
		t.Fatalf("expected trimmed proxy listen addresses, got listen=%q httpListen=%q", prepared.Proxy.Listen, prepared.Proxy.HTTPListen)
	}

	badResolvers := []v1.ResolverConfig{
		{Type: "udp", Address: "not a host:53"},
		{Type: "udp", Address: "1.1.1.1:99999"},
		{Type: "udp", Address: "1.1.1.1:0"},
		{Type: "dot", Address: "*.example.com:853"},
		{Type: "dot", Address: "1.1.1.1:853", ServerName: "bad host name"},
		{Type: "udp", Address: "127.0.0.1:53"},
	}
	for _, r := range badResolvers {
		c := Default()
		c.Resolvers = []v1.ResolverConfig{r}
		if _, err := Prepare(c); err == nil {
			t.Fatalf("expected Prepare to reject invalid resolver %+v", r)
		}
	}

	good := Default()
	good.Resolvers = []v1.ResolverConfig{
		{Type: "dot", Address: "dns.quad9.net:853", ServerName: "dns.quad9.net"},
		{Type: "udp", Address: "dns.google:53"},
	}
	if _, err := Prepare(good); err != nil {
		t.Fatalf("expected valid hostname DoT/UDP resolvers to pass, got: %v", err)
	}
}
