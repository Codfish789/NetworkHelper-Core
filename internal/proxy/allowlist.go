package proxy

import (
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

// AllowlistRule represents one rule's allowed domain patterns paired with its own exclusions.
type AllowlistRule struct {
	Domains        []string
	ExcludeDomains []string
}

type compiledRule struct {
	exact           map[string]bool
	wildcards       []string // stored as ".example.com"
	patterns        []*netguard.CompiledPattern
	excludeExact    map[string]bool
	excludeWildcard []string // stored as ".example.com"
	excludePatterns []*netguard.CompiledPattern
}

func (r compiledRule) matches(host string) bool {
	if r.excludeExact[host] {
		return false
	}
	for _, suffix := range r.excludeWildcard {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return false
		}
	}
	for _, pat := range r.excludePatterns {
		if pat.MatchNormalizedHost(host) {
			return false
		}
	}
	if r.exact[host] {
		return true
	}
	for _, suffix := range r.wildcards {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	for _, pat := range r.patterns {
		if pat.MatchNormalizedHost(host) {
			return true
		}
	}
	return false
}

// Allowlist implements fail-closed MITM/passthrough domain matching with exact, prefix wildcard,
// mid-wildcard glob, linear-time RE2 regex, and exclusion support.
type Allowlist struct {
	allowAll        bool
	exact           map[string]bool
	wildcards       []string // stored as ".example.com"
	patterns        []*netguard.CompiledPattern
	excludeExact    map[string]bool
	excludeWildcard []string // stored as ".example.com"
	excludePatterns []*netguard.CompiledPattern
	rules           []compiledRule
	ruleDomainCount int
}

// NewAllowlist constructs a fail-closed matcher. When allowAll is false and entries is empty,
// zero domains are matched (all traffic tunnels untouched).
func NewAllowlist(allowAll bool, entries []string) *Allowlist {
	return NewAllowlistWithExcludes(allowAll, entries, nil)
}

// NewAllowlistWithExcludes constructs a fail-closed matcher honoring global exclude patterns.
func NewAllowlistWithExcludes(allowAll bool, entries, excludes []string) *Allowlist {
	al := &Allowlist{
		allowAll:     allowAll,
		exact:        make(map[string]bool, len(entries)),
		excludeExact: make(map[string]bool, len(excludes)),
	}
	addPatterns(entries, al.exact, &al.wildcards, &al.patterns)
	addPatterns(excludes, al.excludeExact, &al.excludeWildcard, &al.excludePatterns)
	return al
}

// NewAllowlistFromRules constructs a fail-closed matcher combining optional explicit global entries
// with per-rule domain patterns and per-rule exclusions.
func NewAllowlistFromRules(allowAll bool, explicitEntries []string, rules []AllowlistRule) *Allowlist {
	al := NewAllowlist(allowAll, explicitEntries)
	for _, rawRule := range rules {
		cr := compiledRule{
			exact:        make(map[string]bool, len(rawRule.Domains)),
			excludeExact: make(map[string]bool, len(rawRule.ExcludeDomains)),
		}
		addPatterns(rawRule.Domains, cr.exact, &cr.wildcards, &cr.patterns)
		addPatterns(rawRule.ExcludeDomains, cr.excludeExact, &cr.excludeWildcard, &cr.excludePatterns)
		domCnt := len(cr.exact) + len(cr.wildcards) + len(cr.patterns)
		if domCnt == 0 {
			continue
		}
		al.rules = append(al.rules, cr)
		al.ruleDomainCount += domCnt
	}
	return al
}

func addPatterns(entries []string, exact map[string]bool, wildcards *[]string, patterns *[]*netguard.CompiledPattern) {
	seenWild := make(map[string]bool)
	seenPat := make(map[string]bool)
	for _, raw := range entries {
		cp, err := netguard.CompileRuleDomainPattern(raw)
		if err != nil {
			continue
		}
		switch cp.Kind {
		case netguard.PatternExact:
			exact[cp.Canonical] = true
		case netguard.PatternPrefixWildcard:
			if !seenWild[cp.Suffix] {
				seenWild[cp.Suffix] = true
				*wildcards = append(*wildcards, cp.Suffix)
			}
		case netguard.PatternGlob, netguard.PatternRegex:
			if !seenPat[cp.Canonical] {
				seenPat[cp.Canonical] = true
				*patterns = append(*patterns, cp)
			}
		}
	}
}

// Count returns the number of configured allowlist entries.
func (a *Allowlist) Count() int {
	if a == nil {
		return 0
	}
	return len(a.exact) + len(a.wildcards) + len(a.patterns) + a.ruleDomainCount
}

// Allowed returns true if host is a valid concrete DNS hostname permitted by the allowlist
// and not excluded by matching ExcludeDomains.
func (a *Allowlist) Allowed(host string) bool {
	if a == nil {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	// Strictly require a valid RFC 1035 concrete hostname: rejects empty strings, wildcards,
	// raw IP literals, whitespace, control characters, and malformed labels even when allowAll=true.
	if !netguard.IsValidDNSName(host) {
		return false
	}
	if a.excludeExact[host] {
		return false
	}
	for _, suffix := range a.excludeWildcard {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return false
		}
	}
	for _, pat := range a.excludePatterns {
		if pat.MatchNormalizedHost(host) {
			return false
		}
	}
	if a.allowAll {
		return true
	}
	if a.exact[host] {
		return true
	}
	for _, suffix := range a.wildcards {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	for _, pat := range a.patterns {
		if pat.MatchNormalizedHost(host) {
			return true
		}
	}
	for _, cr := range a.rules {
		if cr.matches(host) {
			return true
		}
	}
	return false
}
