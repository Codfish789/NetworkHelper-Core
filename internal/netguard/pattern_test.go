package netguard

import (
	"strings"
	"testing"
	"time"
)

func TestValidateAndMatchExactAndPrefixWildcard(t *testing.T) {
	canon, err := ValidateRuleDomainPattern("  GitHub.COM. ")
	if err != nil || canon != "github.com" {
		t.Fatalf("exact pattern got (%q, %v), want ('github.com', nil)", canon, err)
	}
	if !IsStaticExactDomain(canon) {
		t.Fatal("expected github.com to be static exact domain")
	}
	if !MatchRuleDomain("github.com", "GITHUB.COM.") || MatchRuleDomain("github.com", "api.github.com") {
		t.Fatal("exact domain match mismatch")
	}

	wCanon, err := ValidateRuleDomainPattern("*.Example.COM")
	if err != nil || wCanon != "*.example.com" {
		t.Fatalf("prefix wildcard got (%q, %v)", wCanon, err)
	}
	if IsStaticExactDomain(wCanon) {
		t.Fatal("prefix wildcard must not be static exact domain")
	}
	if got := GlobConcreteSuffix(wCanon); got != "example.com" {
		t.Fatalf("GlobConcreteSuffix(%q) = %q, want example.com", wCanon, got)
	}

	// Verify existing *.example.com semantics: matches a.example.com and a.b.example.com, NOT example.com.
	for _, yes := range []string{"a.example.com", "a.b.example.com", "x.y.z.example.com"} {
		if !MatchRuleDomain("*.example.com", yes) {
			t.Errorf("*.example.com should match %q", yes)
		}
	}
	for _, no := range []string{"example.com", "badexample.com", "example.com.evil.org", "", "127.0.0.1"} {
		if MatchRuleDomain("*.example.com", no) {
			t.Errorf("*.example.com must NOT match %q", no)
		}
	}
}

func TestMidWildcardGlobsValidationAndMatching(t *testing.T) {
	cases := []struct {
		pattern    string
		wantSuffix string
		yes        []string
		no         []string
	}{
		{
			pattern:    "cdn-*.example.com",
			wantSuffix: "example.com",
			yes:        []string{"cdn-1.example.com", "cdn-us-east.example.com", "cdn-01.example.com"},
			no:         []string{"cdn-.example.com", "cdn.example.com", "a.cdn-1.example.com", "cdn-1.sub.example.com", "example.com"},
		},
		{
			pattern:    "s*.steamstatic.com",
			wantSuffix: "steamstatic.com",
			yes:        []string{"s1.steamstatic.com", "shared.steamstatic.com", "store-cdn.steamstatic.com"},
			no:         []string{"steamstatic.com", "a.s1.steamstatic.com", "cdn.steamstatic.com"},
		},
		{
			pattern:    "img-*-v2.cdn.example.net",
			wantSuffix: "cdn.example.net",
			yes:        []string{"img-01-v2.cdn.example.net", "img-ap-northeast-v2.cdn.example.net"},
			no:         []string{"img-v2.cdn.example.net", "img-01-v3.cdn.example.net", "sub.img-01-v2.cdn.example.net"},
		},
		{
			pattern:    "a.*.example.com",
			wantSuffix: "example.com",
			yes:        []string{"a.b.example.com", "a.us-east-1.example.com"},
			no:         []string{"a.example.com", "a.b.c.example.com", "b.c.example.com"},
		},
		{
			pattern:    "*.cdn-*.example.com",
			wantSuffix: "example.com",
			yes:        []string{"eu.cdn-1.example.com", "a.b.cdn-us.example.com"},
			no:         []string{"cdn-1.example.com", "eu.cdn.example.com"},
		},
	}

	for _, tc := range cases {
		canon, err := ValidateRuleDomainPattern(tc.pattern)
		if err != nil {
			t.Fatalf("ValidateRuleDomainPattern(%q) failed: %v", tc.pattern, err)
		}
		if IsStaticExactDomain(canon) {
			t.Errorf("glob %q must not be static exact domain", canon)
		}
		if got := GlobConcreteSuffix(canon); got != tc.wantSuffix {
			t.Errorf("GlobConcreteSuffix(%q) = %q, want %q", canon, got, tc.wantSuffix)
		}
		cp, err := CompileRuleDomainPattern(canon)
		if err != nil || cp.Kind != PatternGlob {
			t.Fatalf("CompileRuleDomainPattern(%q) = (%+v, %v), want PatternGlob", canon, cp, err)
		}
		for _, host := range tc.yes {
			if !MatchRuleDomain(canon, host) || !cp.Match(host) {
				t.Errorf("glob %q should match %q", canon, host)
			}
		}
		for _, host := range tc.no {
			if MatchRuleDomain(canon, host) || cp.Match(host) {
				t.Errorf("glob %q must NOT match %q", canon, host)
			}
		}
	}
}

func TestRegexPatternsValidationMatchingAndCanaryRejection(t *testing.T) {
	valid := []struct {
		raw  string
		want string
		yes  []string
		no   []string
	}{
		{
			raw:  `re:^cdn-[0-9]+\.example\.com$`,
			want: `re:^cdn-[0-9]+\.example\.com$`,
			yes:  []string{"cdn-0.example.com", "cdn-42.example.com", "CDN-99.EXAMPLE.COM"},
			no:   []string{"cdn-a.example.com", "sub.cdn-1.example.com", "example.com"},
		},
		{
			raw:  `  RE: ^s\d+\.steamstatic\.com$ `,
			want: `re:^s\d+\.steamstatic\.com$`,
			yes:  []string{"s1.steamstatic.com", "s123.steamstatic.com"},
			no:   []string{"shared.steamstatic.com", "steamstatic.com"},
		},
		{
			raw:  `re:^node-\D+\.example\.net$`,
			want: `re:^node-\D+\.example\.net$`, // uppercase \D preserved verbatim
			yes:  []string{"node-east.example.net"},
			no:   []string{"node-123.example.net"},
		},
	}

	for _, tc := range valid {
		canon, err := ValidateRuleDomainPattern(tc.raw)
		if err != nil {
			t.Fatalf("ValidateRuleDomainPattern(%q) failed: %v", tc.raw, err)
		}
		if canon != tc.want {
			t.Fatalf("ValidateRuleDomainPattern(%q) = %q, want %q", tc.raw, canon, tc.want)
		}
		if IsStaticExactDomain(canon) {
			t.Errorf("regex %q must not be static exact domain", canon)
		}
		if sfx := GlobConcreteSuffix(canon); sfx != "" {
			t.Errorf("GlobConcreteSuffix(%q) = %q, want empty", canon, sfx)
		}
		cp, err := CompileRuleDomainPattern(canon)
		if err != nil || cp.Kind != PatternRegex {
			t.Fatalf("CompileRuleDomainPattern(%q) = (%+v, %v), want PatternRegex", canon, cp, err)
		}
		for _, host := range tc.yes {
			if !MatchRuleDomain(canon, host) || !cp.Match(host) {
				t.Errorf("regex %q should match %q", canon, host)
			}
		}
		for _, host := range tc.no {
			if MatchRuleDomain(canon, host) || cp.Match(host) {
				t.Errorf("regex %q must NOT match %q", canon, host)
			}
		}
	}
}

func TestInvalidPatternsRejected(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"*",
		"*.",
		"*.com",
		"*.*",
		"cdn-*.com",
		"a.*.com",
		"example.*",
		"**.example.com",
		"a**b.example.com",
		"a.*.b.*.c.*.d.*.example.com", // 4 wildcards > 3
		"a..example.com",
		".a*.example.com",
		"-cdn*.example.com",
		"cdn*-.example.com",
		"cdn_1*.example.com",
		"*.localhost",
		"*.local",
		"*.foo.local",
		"*.foo.internal",
		"*.1.2.3.4",
		"127.0.0.1",
		"localhost",
		"box.local",
		"bad\n.example.com",
		strings.Repeat("a", 250) + ".com",
		"re:",
		"re:   ",
		"re:[unclosed",
		"re:.*",
		"re:.+",
		"re:^.*$",
		"re:^.+$",
		"re:[a-z0-9.-]+",
		`re:\.`,
		"re:[a-z]",
		"re:^" + strings.Repeat("a", MaxRegexPatternLen) + "$", // > 128 chars
		"re:^cdn\\.example\\.com$\n",
	}
	for _, pat := range invalid {
		if canon, err := ValidateRuleDomainPattern(pat); err == nil {
			t.Errorf("ValidateRuleDomainPattern(%q) expected error, got %q", pat, canon)
		}
	}
}

func TestLinearTimeRE2MatchingNoBacktracking(t *testing.T) {
	// Classic PCRE catastrophic backtracking pattern; Go RE2 executes in strict O(n) time.
	pat := `re:^(a+)+b\.example\.com$`
	cp, err := CompileRuleDomainPattern(pat)
	if err != nil {
		t.Fatalf("compile RE2 pattern: %v", err)
	}
	adversarial := strings.Repeat("a", 60) + "c.example.com"
	start := time.Now()
	if cp.Match(adversarial) {
		t.Fatal("adversarial domain should not match")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("RE2 match unexpectedly slow (%v); expected linear-time execution", elapsed)
	}
}
