package netguard

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

const (
	// MaxDomainPatternLen caps exact and glob domain patterns per RFC 1035.
	MaxDomainPatternLen = 253
	// MaxGlobWildcards bounds wildcard asterisks in a single glob pattern.
	MaxGlobWildcards = 3
	// MaxRegexPatternLen caps the expression length after the "re:" prefix.
	MaxRegexPatternLen = 128

	maxCompiledPatternCache = 4096
)

// PatternKind identifies the matching strategy of a validated rule domain pattern.
type PatternKind int

const (
	PatternExact PatternKind = iota
	PatternPrefixWildcard
	PatternGlob
	PatternRegex
)

var (
	// Unrelated canary hostnames used to reject overly broad catch-all regexes (e.g. re:.*, re:.+).
	regexCanaryDomains = []string{
		"unrelated-canary-1.invalid",
		"example.org",
		"a.b",
	}

	patternCacheMu sync.RWMutex
	patternCache   = make(map[string]*CompiledPattern, 128)
)

// CompiledPattern is an immutable, pre-compiled, linear-time matcher for an exact domain,
// prefix wildcard (*.example.com), mid-wildcard glob (cdn-*.example.com), or RE2 regex (re:<expr>).
type CompiledPattern struct {
	Kind           PatternKind
	Canonical      string
	Suffix         string // for PatternPrefixWildcard: ".example.com"
	ConcreteSuffix string // for PatternPrefixWildcard / PatternGlob: "example.com"
	RE             *regexp.Regexp
}

// Match reports whether host is a valid concrete DNS hostname matching p.
func (p *CompiledPattern) Match(host string) bool {
	if p == nil {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if !IsValidDNSName(h) {
		return false
	}
	return p.MatchNormalizedHost(h)
}

// MatchNormalizedHost matches an already lowercased, trailing-dot-stripped, valid DNS hostname.
func (p *CompiledPattern) MatchNormalizedHost(host string) bool {
	if p == nil || host == "" {
		return false
	}
	switch p.Kind {
	case PatternExact:
		return host == p.Canonical
	case PatternPrefixWildcard:
		return len(host) > len(p.Suffix) && strings.HasSuffix(host, p.Suffix)
	case PatternGlob, PatternRegex:
		return p.RE != nil && p.RE.MatchString(host)
	default:
		return false
	}
}

// IsReservedLocalDomain reports whether host is localhost or under .localhost/.local/.internal.
func IsReservedLocalDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal")
}

// NormalizeRuleDomainPattern returns the canonical string form of a rule domain pattern:
//   - "re:<expr>" normalizes the prefix to lowercase "re:" and trims surrounding whitespace while
//     preserving regex expression casing and escapes verbatim.
//   - Exact domains and wildcard/glob patterns are trimmed, lowercased, and stripped of a trailing dot.
func NormalizeRuleDomainPattern(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 3 && strings.EqualFold(s[:3], "re:") {
		return "re:" + strings.TrimSpace(s[3:])
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

// IsStaticExactDomain reports whether pattern is a concrete exact public DNS hostname suitable
// for writing into the OS hosts file (returns false for *.prefix, mid-wildcard globs, re:...,
// invalid hostnames, IPs, and reserved local domains).
func IsStaticExactDomain(pattern string) bool {
	s := strings.TrimSpace(pattern)
	if s == "" || strings.Contains(s, "*") {
		return false
	}
	if len(s) >= 3 && strings.EqualFold(s[:3], "re:") {
		return false
	}
	norm := strings.TrimSuffix(strings.ToLower(s), ".")
	if len(norm) > MaxDomainPatternLen || IsReservedLocalDomain(norm) {
		return false
	}
	return IsValidDNSName(norm)
}

// GlobConcreteSuffix extracts the trailing non-wildcard >=2-label public domain suffix from a
// prefix wildcard or mid-wildcard glob pattern (e.g. "*.example.com" -> "example.com",
// "img-*-v2.cdn.example.net" -> "cdn.example.net"). Returns "" for exact domains, regexes,
// or invalid patterns.
func GlobConcreteSuffix(pattern string) string {
	s := strings.TrimSpace(pattern)
	if s == "" || (len(s) >= 3 && strings.EqualFold(s[:3], "re:")) {
		return ""
	}
	norm := strings.TrimSuffix(strings.ToLower(s), ".")
	if !strings.Contains(norm, "*") {
		return ""
	}
	labels := strings.Split(norm, ".")
	lastWild := -1
	for i, lbl := range labels {
		if strings.Contains(lbl, "*") {
			lastWild = i
		}
	}
	if lastWild < 0 || len(labels)-(lastWild+1) < 2 {
		return ""
	}
	suffix := strings.Join(labels[lastWild+1:], ".")
	if !IsValidDNSName(suffix) || IsReservedLocalDomain(suffix) {
		return ""
	}
	return suffix
}

// ValidateRuleDomainPattern validates and canonicalizes an exact domain, prefix wildcard
// (*.example.com), mid-wildcard glob (e.g. cdn-*.example.com, s*.steamstatic.com), or
// bounded RE2 regex (re:<expr>).
func ValidateRuleDomainPattern(raw string) (string, error) {
	cp, err := compileRuleDomainPatternUncached(raw)
	if err != nil {
		return "", err
	}
	return cp.Canonical, nil
}

// CompileRuleDomainPattern validates, compiles, and caches a rule domain pattern for fast
// lock-minimized matching on proxy and local DNS hot paths.
func CompileRuleDomainPattern(raw string) (*CompiledPattern, error) {
	if hasControlChar(raw) {
		return nil, fmt.Errorf("invalid domain pattern %q: control characters are not permitted", raw)
	}
	canon := NormalizeRuleDomainPattern(raw)
	if canon == "" {
		return nil, fmt.Errorf("invalid domain pattern %q: empty", raw)
	}

	patternCacheMu.RLock()
	if cached, ok := patternCache[canon]; ok {
		patternCacheMu.RUnlock()
		return cached, nil
	}
	patternCacheMu.RUnlock()

	cp, err := compileRuleDomainPatternUncached(raw)
	if err != nil {
		return nil, err
	}

	patternCacheMu.Lock()
	if cached := patternCache[cp.Canonical]; cached != nil {
		patternCacheMu.Unlock()
		return cached, nil
	}
	if len(patternCache) >= maxCompiledPatternCache {
		// Evict one arbitrary key. Flushing the entire cache at capacity
		// makes a sequential pass over N+1 patterns recompile all N+1.
		for key := range patternCache {
			delete(patternCache, key)
			break
		}
	}
	patternCache[cp.Canonical] = cp
	patternCacheMu.Unlock()
	return cp, nil
}

// MatchRuleDomain reports whether concrete hostname host matches pattern (exact, prefix wildcard,
// mid-wildcard glob, or RE2 regex re:<expr>).
func MatchRuleDomain(pattern, host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if !IsValidDNSName(h) {
		return false
	}
	s := strings.TrimSpace(pattern)
	if s == "" {
		return false
	}
	// Fast path for exact domains and prefix wildcards with zero cache lock overhead.
	if !(len(s) >= 3 && strings.EqualFold(s[:3], "re:")) {
		norm := strings.TrimSuffix(strings.ToLower(s), ".")
		if !strings.Contains(norm, "*") {
			return h == norm && !IsReservedLocalDomain(norm)
		}
		if strings.HasPrefix(norm, "*.") && strings.Count(norm, "*") == 1 {
			base := norm[2:]
			suffix := norm[1:]
			return len(h) > len(suffix) && strings.HasSuffix(h, suffix) && IsValidDNSName(base) && !IsReservedLocalDomain(base)
		}
	}
	cp, err := CompileRuleDomainPattern(pattern)
	if err != nil {
		return false
	}
	return cp.MatchNormalizedHost(h)
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func compileRuleDomainPatternUncached(raw string) (*CompiledPattern, error) {
	if hasControlChar(raw) {
		return nil, fmt.Errorf("invalid domain pattern %q: control characters are not permitted", raw)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("invalid domain pattern %q: empty", raw)
	}

	// 1. Linear-time Go RE2 regex ("re:<expr>").
	if len(s) >= 3 && strings.EqualFold(s[:3], "re:") {
		expr := strings.TrimSpace(s[3:])
		if expr == "" {
			return nil, fmt.Errorf("invalid regex domain pattern %q: empty expression after re:", raw)
		}
		if len(expr) > MaxRegexPatternLen {
			return nil, fmt.Errorf("invalid regex domain pattern %q: expression length %d exceeds maximum of %d", raw, len(expr), MaxRegexPatternLen)
		}
		if _, err := regexp.Compile(expr); err != nil {
			return nil, fmt.Errorf("invalid regex domain pattern %q: %w", raw, err)
		}
		re, err := regexp.Compile("(?i:" + expr + ")")
		if err != nil {
			return nil, fmt.Errorf("invalid regex domain pattern %q: %w", raw, err)
		}
		matchedCanaries := 0
		for _, canary := range regexCanaryDomains {
			if re.MatchString(canary) {
				matchedCanaries++
			}
		}
		if matchedCanaries == len(regexCanaryDomains) {
			return nil, fmt.Errorf("invalid regex domain pattern %q: overly broad catch-all regex matches unrelated canary domains", raw)
		}
		return &CompiledPattern{
			Kind:      PatternRegex,
			Canonical: "re:" + expr,
			RE:        re,
		}, nil
	}

	// 2. Exact domain or wildcard/glob pattern.
	norm := strings.TrimSuffix(strings.ToLower(s), ".")
	if norm == "" || len(norm) > MaxDomainPatternLen {
		return nil, fmt.Errorf("invalid domain %q: empty or exceeds %d characters", raw, MaxDomainPatternLen)
	}

	if !strings.Contains(norm, "*") {
		if IsReservedLocalDomain(norm) {
			return nil, fmt.Errorf("invalid domain %q: reserved local/internal domains are not permitted", raw)
		}
		if !IsValidDNSName(norm) {
			return nil, fmt.Errorf("invalid domain %q: must be a valid RFC 1035/1123 DNS hostname", raw)
		}
		return &CompiledPattern{
			Kind:      PatternExact,
			Canonical: norm,
		}, nil
	}

	// Validate glob characters and bounds.
	starCount := 0
	for i := 0; i < len(norm); i++ {
		c := norm[i]
		if c == '*' {
			starCount++
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return nil, fmt.Errorf("invalid wildcard domain %q: only [a-z0-9.*-] characters are permitted", raw)
		}
	}
	if starCount > MaxGlobWildcards {
		return nil, fmt.Errorf("invalid wildcard domain %q: %d wildcards exceed maximum of %d", raw, starCount, MaxGlobWildcards)
	}
	if strings.Contains(norm, "**") {
		return nil, fmt.Errorf("invalid wildcard domain %q: adjacent wildcards '**' are not permitted", raw)
	}
	if strings.HasPrefix(norm, ".") || strings.HasSuffix(norm, ".") || strings.Contains(norm, "..") {
		return nil, fmt.Errorf("invalid wildcard domain %q: empty DNS labels are not permitted", raw)
	}

	labels := strings.Split(norm, ".")
	lastWildIdx := -1
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid wildcard domain %q: DNS label length out of bounds", raw)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return nil, fmt.Errorf("invalid wildcard domain %q: labels must not start or end with '-'", raw)
		}
		if strings.Contains(lbl, "*") {
			lastWildIdx = i
		}
	}

	suffixLabels := labels[lastWildIdx+1:]
	if len(suffixLabels) < 2 {
		return nil, fmt.Errorf("invalid wildcard domain %q: must end with a concrete non-wildcard suffix of at least 2 labels", raw)
	}
	suffix := strings.Join(suffixLabels, ".")
	if IsReservedLocalDomain(suffix) {
		return nil, fmt.Errorf("invalid wildcard domain %q: reserved local/internal suffix %q is not permitted", raw, suffix)
	}
	if !IsValidDNSName(suffix) {
		return nil, fmt.Errorf("invalid wildcard domain %q: concrete suffix %q is not a valid public DNS domain", raw, suffix)
	}

	// Prefix wildcard fast path: strictly "*.<concrete-domain>".
	if starCount == 1 && strings.HasPrefix(norm, "*.") {
		return &CompiledPattern{
			Kind:           PatternPrefixWildcard,
			Canonical:      norm,
			Suffix:         norm[1:], // ".example.com"
			ConcreteSuffix: suffix,
		}, nil
	}

	// Mid-label / multi-wildcard glob: compile deterministic linear-time anchored RE2.
	re, err := compileGlobToRE2(norm)
	if err != nil {
		return nil, fmt.Errorf("compile glob domain %q: %w", raw, err)
	}
	return &CompiledPattern{
		Kind:           PatternGlob,
		Canonical:      norm,
		ConcreteSuffix: suffix,
		RE:             re,
	}, nil
}

func compileGlobToRE2(norm string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.Grow(len(norm) * 2)
	b.WriteByte('^')
	rest := norm
	if strings.HasPrefix(rest, "*.") {
		b.WriteString(`[a-z0-9.-]+\.`)
		rest = rest[2:]
	}
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '.':
			b.WriteString(`\.`)
		case '*':
			b.WriteString(`[a-z0-9-]+`)
		default:
			b.WriteByte(rest[i])
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}
