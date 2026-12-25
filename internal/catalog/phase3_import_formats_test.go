package catalog

import (
	"strings"
	"testing"
)

func TestParseRuleImportMultiFormats(t *testing.T) {
	// 1. Standard Hosts format
	hostsRaw := []byte(`
# comment line
1.2.3.4 example.com www.example.com
127.0.0.1 localhost
invalid-line-only
104.16.0.1 api.example.org
`)
	pack, warns, err := ParseRuleImport(hostsRaw)
	if err != nil {
		t.Fatalf("ParseRuleImport hosts failed: %v", err)
	}
	if len(pack.Rules) == 0 {
		t.Fatalf("expected rules parsed from hosts format")
	}
	allDoms := map[string]bool{}
	for _, r := range pack.Rules {
		for _, d := range r.Domains {
			allDoms[d] = true
		}
	}
	if !allDoms["example.com"] || !allDoms["www.example.com"] || !allDoms["api.example.org"] {
		t.Fatalf("missing expected domains from hosts import: %+v", allDoms)
	}
	if allDoms["localhost"] {
		t.Fatalf("localhost should not be imported as external acceleration domain: %+v", allDoms)
	}
	if len(warns) == 0 {
		t.Fatalf("expected warnings for skipped/invalid hosts entries")
	}

	// 2. Plain domain list (exact + wildcard)
	plainRaw := []byte(`
# My custom domains
github.com
*.githubusercontent.com
bad domain with spaces
api.github.com
`)
	pack2, warns2, err := ParseRuleImport(plainRaw)
	if err != nil {
		t.Fatalf("ParseRuleImport plain failed: %v", err)
	}
	doms2 := map[string]bool{}
	for _, r := range pack2.Rules {
		for _, d := range r.Domains {
			doms2[d] = true
		}
	}
	if !doms2["github.com"] || !doms2["*.githubusercontent.com"] || !doms2["api.github.com"] {
		t.Fatalf("missing expected plain domains: %+v", doms2)
	}
	if len(warns2) == 0 {
		t.Fatalf("expected warning for invalid line in plain domain import")
	}

	// 3. Clash payload YAML format
	clashRaw := []byte(`
payload:
  - DOMAIN,store.steampowered.com
  - DOMAIN-SUFFIX,steamstatic.com
  - '+.githubusercontent.com'
  - IP-CIDR,1.2.3.0/24
`)
	pack3, warns3, err := ParseRuleImport(clashRaw)
	if err != nil {
		t.Fatalf("ParseRuleImport clash payload failed: %v", err)
	}
	doms3 := map[string]bool{}
	for _, r := range pack3.Rules {
		for _, d := range r.Domains {
			doms3[d] = true
		}
	}
	if !doms3["store.steampowered.com"] || !doms3["steamstatic.com"] || !doms3["*.steamstatic.com"] || !doms3["*.githubusercontent.com"] {
		t.Fatalf("unexpected clash imported domains: %+v (warns=%v)", doms3, warns3)
	}

	// 4. Geosite-style lines
	geoRaw := []byte(`
full:api.openai.com
domain:openai.com
regexp:^bad\.regex$
`)
	pack4, warns4, err := ParseRuleImport(geoRaw)
	if err != nil {
		t.Fatalf("ParseRuleImport geosite failed: %v", err)
	}
	doms4 := map[string]bool{}
	for _, r := range pack4.Rules {
		for _, d := range r.Domains {
			doms4[d] = true
		}
	}
	if !doms4["api.openai.com"] || !doms4["openai.com"] || !doms4["*.openai.com"] {
		t.Fatalf("unexpected geosite imported domains: %+v", doms4)
	}
	if len(warns4) == 0 {
		t.Fatalf("expected warning for unsupported regexp: geosite entry")
	}

	// 5. Reject oversized payload
	oversized := []byte(strings.Repeat("a.example.com\n", MaxRuleImportBytes/10))
	if _, _, err := ParseRuleImport(oversized); err == nil {
		t.Fatal("expected oversized rule import to fail")
	}
}
