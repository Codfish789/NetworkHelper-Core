package runtime

import (
	"net"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func patternMatchRank(kind netguard.PatternKind) int {
	switch kind {
	case netguard.PatternExact:
		return 3
	case netguard.PatternGlob:
		return 2
	case netguard.PatternPrefixWildcard:
		return 1
	default: // PatternRegex
		return 0
	}
}

// findMatchingRule finds the best matching enabled rule for domain, honoring ExcludeDomains.
// Precedence: exact domain > mid-wildcard glob > prefix wildcard (*.example.com) > RE2 regex;
// ties within the same kind break by longer pattern length, then rule slice order.
func findMatchingRule(rules []v1.Rule, domain string) (v1.Rule, string, bool) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" {
		return v1.Rule{}, "", false
	}
	var (
		bestRule v1.Rule
		bestPat  string
		bestRank int
		bestLen  int
		found    bool
	)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if !catalog.RuleMatchesDomain(r, dom) {
			continue
		}
		for _, rawPat := range r.Domains {
			cp, err := netguard.CompileRuleDomainPattern(rawPat)
			if err != nil || !cp.Match(dom) {
				continue
			}
			rank := patternMatchRank(cp.Kind)
			patLen := len(cp.Canonical)
			if !found || rank > bestRank || (rank == bestRank && patLen > bestLen) {
				bestRule = r
				bestPat = cp.Canonical
				bestRank = rank
				bestLen = patLen
				found = true
			}
		}
	}
	return bestRule, bestPat, found
}

// effectiveRuleMode returns the rule's explicit Mode override or falls back to global config mode.
func effectiveRuleMode(rule v1.Rule, cfg v1.Config) string {
	switch m := strings.ToLower(strings.TrimSpace(rule.Mode)); m {
	case "hosts_optimize", "sni_guard", "combined":
		return m
	default:
		return config.EffectiveMode(cfg.Modes)
	}
}

// effectiveRuleSNIMode returns the rule's explicit SNIMode override or falls back to global proxy.sniMode.
func effectiveRuleSNIMode(rule v1.Rule, cfg v1.Config) string {
	switch m := strings.ToLower(strings.TrimSpace(rule.SNIMode)); m {
	case "auto", "real", "random", "empty", "fragment", "passthrough", "ech":
		return m
	}
	gm := strings.ToLower(strings.TrimSpace(cfg.Proxy.SNIMode))
	if gm == "" {
		return "auto"
	}
	return gm
}

// effectiveRulePreferFamily returns the rule's PreferFamily override ("auto" -> "dual") or global config.
func effectiveRulePreferFamily(rule v1.Rule, cfg v1.Config) string {
	switch f := strings.ToLower(strings.TrimSpace(rule.PreferFamily)); f {
	case "auto":
		return "dual"
	case "dual", "ipv4", "ipv6", "ipv4_only", "ipv6_only":
		return f
	default:
		return cfg.Probe.PreferFamily
	}
}

// effectiveRuleTLSCheck returns the rule's TLSCheck pointer override or global probe.tlsCheck.
func effectiveRuleTLSCheck(rule v1.Rule, cfg v1.Config) bool {
	if rule.TLSCheck != nil {
		return *rule.TLSCheck
	}
	return cfg.Probe.TLSCheck
}

// effectiveRuleCDNProvider returns the normalized CDN provider ID forced by the rule
// (preferring rule.CDNProvider over legacy rule.ForceCloudflare), or "" for auto-detection.
func effectiveRuleCDNProvider(rule v1.Rule) string {
	if p := strings.TrimSpace(rule.CDNProvider); p != "" {
		if norm, ok := netprobe.NormalizeConfigurableCDNProviderID(p); ok {
			return norm
		}
	}
	if rule.ForceCloudflare {
		return netprobe.CDNProviderCloudflare
	}
	return ""
}

// effectiveRuleCustomSNI returns the normalized optional decoy SNI hostname for MITM upstream dials.
func effectiveRuleCustomSNI(rule v1.Rule) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rule.CustomSNI)), ".")
}

func ruleNeedsLoopback(rule v1.Rule, cfg v1.Config) bool {
	m := effectiveRuleMode(rule, cfg)
	return m == "sni_guard" || m == "combined"
}

func ruleUsesOptimization(rule v1.Rule, cfg v1.Config) bool {
	m := effectiveRuleMode(rule, cfg)
	return m == "hosts_optimize" || m == "combined"
}

func anyRulesNeedLoopback(rules []v1.Rule, cfg v1.Config) bool {
	if cfg.Modes.SNIGuard {
		return true
	}
	for _, r := range rules {
		if r.Enabled && ruleNeedsLoopback(r, cfg) {
			return true
		}
	}
	return false
}

func anyRulesUseOptimization(rules []v1.Rule, cfg v1.Config) bool {
	if cfg.Modes.HostsOptimize {
		return true
	}
	for _, r := range rules {
		if r.Enabled && ruleUsesOptimization(r, cfg) {
			return true
		}
	}
	return false
}

// anyRuleRequiresMITM reports whether any enabled rule routed through the local proxy
// requires local TLS termination (i.e. effective SNI mode != "passthrough").
func anyRuleRequiresMITM(rules []v1.Rule, cfg v1.Config) bool {
	enabledLoopback := 0
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if ruleNeedsLoopback(r, cfg) {
			enabledLoopback++
			if effectiveRuleSNIMode(r, cfg) != "passthrough" {
				return true
			}
		}
	}
	if enabledLoopback > 0 {
		return false
	}
	return cfg.Modes.SNIGuard && !strings.EqualFold(strings.TrimSpace(cfg.Proxy.SNIMode), "passthrough")
}

func anyEntriesAreLoopback(entries []v1.HostsEntry) bool {
	for _, e := range entries {
		if ip := net.ParseIP(strings.TrimSpace(e.IP)); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return false
}

// probeHostnameForPattern returns a concrete DNS hostname to use for TLS/HTTP verification of pat.
//   - Exact domains are returned as-is.
//   - Prefix wildcards ("*.example.com") prefer a matching entry in resolveDomains, else "www.<base>".
//   - Mid-wildcard globs ("cdn-*.example.com") prefer a matching entry in resolveDomains, then any
//     valid resolveDomain, then a deterministic concrete label sample (or concrete suffix).
//   - RE2 regex patterns ("re:...") prefer a matching entry in resolveDomains, then the first valid
//     resolveDomain, or "" when no concrete probe hostname is available.
func probeHostnameForPattern(pat string, resolveDomains []string) string {
	norm := netguard.NormalizeRuleDomainPattern(pat)
	if norm == "" {
		return ""
	}
	if netguard.IsStaticExactDomain(norm) {
		return norm
	}
	for _, rd := range resolveDomains {
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rd)), ".")
		if clean != "" && catalog.MatchDomainPattern(clean, norm) {
			return clean
		}
	}
	if strings.HasPrefix(norm, "*.") && strings.Count(norm, "*") == 1 {
		return "www." + norm[2:]
	}
	for _, rd := range resolveDomains {
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rd)), ".")
		if netguard.IsStaticExactDomain(clean) {
			return clean
		}
	}
	if strings.HasPrefix(norm, "re:") {
		return ""
	}
	sample := norm
	if strings.HasPrefix(sample, "*.") {
		sample = "www." + strings.ReplaceAll(sample[2:], "*", "1")
	} else {
		sample = strings.ReplaceAll(sample, "*", "1")
	}
	if netguard.IsStaticExactDomain(sample) {
		return sample
	}
	return netguard.GlobConcreteSuffix(norm)
}
