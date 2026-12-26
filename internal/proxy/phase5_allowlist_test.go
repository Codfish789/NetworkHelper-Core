package proxy

import (
	"testing"
)

func TestPhase5AllowlistGlobsRegexAndExcludePrecedence(t *testing.T) {
	// 1. Global allowlist with exact, prefix wildcard, mid-wildcard globs, RE2 regex, and excludes.
	al := NewAllowlistWithExcludes(
		false,
		[]string{
			"exact.example.com",
			"*.static.example.com",
			"cdn-*.example.net",
			"img-*-v2.media.example.org",
			`re:^edge-[0-9]+\.service\.example\.io$`,
		},
		[]string{
			"blocked.static.example.com",
			"cdn-admin-*.example.net",
			`re:^edge-99\.service\.example\.io$`,
		},
	)
	if al.Count() != 5 {
		t.Fatalf("expected Count()=5, got %d", al.Count())
	}

	allowedCases := []string{
		"exact.example.com",
		"a.static.example.com",
		"a.b.static.example.com",
		"cdn-1.example.net",
		"cdn-us-west.example.net",
		"img-42-v2.media.example.org",
		"edge-01.service.example.io",
		"edge-7.service.example.io",
	}
	for _, host := range allowedCases {
		if !al.Allowed(host) {
			t.Errorf("expected %q to be allowed", host)
		}
	}

	deniedCases := []string{
		"static.example.com",          // base domain not matched by *.static.example.com
		"blocked.static.example.com",  // exact exclude
		"cdn-admin-1.example.net",     // glob exclude overrides cdn-*.example.net
		"cdn-admin-prod.example.net",  // glob exclude
		"edge-99.service.example.io",  // regex exclude overrides regex include
		"edge-abc.service.example.io", // non-digit does not match regex
		"img-42-v3.media.example.org", // wrong version suffix
		"unrelated.example.com",       // not matched
		"127.0.0.1",                   // IP literal rejected
		"localhost",                   // invalid concrete public hostname
		"*.static.example.com",        // raw wildcard rejected as host
		"re:^edge-1\\.service\\.io$",  // raw regex string rejected as host
	}
	for _, host := range deniedCases {
		if al.Allowed(host) {
			t.Errorf("expected %q to be denied", host)
		}
	}

	// 2. Global excludes must override even allowAll=true.
	alAll := NewAllowlistWithExcludes(true, nil, []string{
		"secret-*.example.com",
		`re:^private-[0-9]+\.example\.org$`,
	})
	if !alAll.Allowed("public.example.com") {
		t.Fatal("expected public.example.com allowed under allowAll=true")
	}
	if alAll.Allowed("secret-db.example.com") {
		t.Fatal("glob exclude must override allowAll=true")
	}
	if alAll.Allowed("private-42.example.org") {
		t.Fatal("regex exclude must override allowAll=true")
	}

	// 3. Per-rule allowlist with mid-wildcard globs, RE2 regex, and per-rule excludeDomains.
	alRules := NewAllowlistFromRules(false, nil, []AllowlistRule{
		{
			Domains:        []string{"s*.steamstatic.com", `re:^api-v[12]\.example\.com$`},
			ExcludeDomains: []string{"s-internal.steamstatic.com", `re:^api-v2\.example\.com$`},
		},
	})
	if alRules.Count() != 2 {
		t.Fatalf("expected per-rule Count()=2, got %d", alRules.Count())
	}
	if !alRules.Allowed("shared.steamstatic.com") {
		t.Fatal("expected shared.steamstatic.com allowed by s*.steamstatic.com")
	}
	if alRules.Allowed("s-internal.steamstatic.com") {
		t.Fatal("expected s-internal.steamstatic.com excluded by rule ExcludeDomains")
	}
	if !alRules.Allowed("api-v1.example.com") {
		t.Fatal("expected api-v1.example.com allowed by regex rule")
	}
	if alRules.Allowed("api-v2.example.com") {
		t.Fatal("expected api-v2.example.com excluded by regex ExcludeDomains")
	}

	// 4. Invalid/overly broad patterns must be safely ignored by NewAllowlist (fail-closed).
	alBad := NewAllowlist(false, []string{"*", "*.com", "cdn-*.com", "re:.*", "re:.+"})
	if alBad.Count() != 0 {
		t.Fatalf("expected invalid patterns ignored (Count=0), got %d", alBad.Count())
	}
	if alBad.Allowed("example.com") {
		t.Fatal("invalid patterns must never allow arbitrary domains")
	}
}
