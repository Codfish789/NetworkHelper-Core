package runtime

import (
	"net"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// findMatchingRule finds the best matching enabled rule for domain, honoring ExcludeDomains.
// Exact matches take precedence over wildcard matches; among wildcards, longer (more specific)
// suffixes win; ties break by rule slice order.
func findMatchingRule(rules []v1.Rule, domain string) (v1.Rule, string, bool) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" {
		return v1.Rule{}, "", false
	}
	var (
		bestRule  v1.Rule
		bestPat   string
		bestExact bool
		bestLen   int
		found     bool
	)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if !catalog.RuleMatchesDomain(r, dom) {
			continue
		}
		for _, rawPat := range r.Domains {
			pat := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawPat)), ".")
			if !catalog.MatchDomainPattern(dom, pat) {
				continue
			}
			isExact := !catalog.IsWildcardDomain(pat)
			patLen := len(pat)
			if !found || (isExact && !bestExact) || (isExact == bestExact && patLen > bestLen) {
				bestRule = r
				bestPat = pat
				bestExact = isExact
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
// Exact domains are returned as-is; wildcards ("*.example.com") prefer a matching entry from
// resolveDomains if present, falling back to "www.<base>".
func probeHostnameForPattern(pat string, resolveDomains []string) string {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pat)), ".")
	if !catalog.IsWildcardDomain(norm) {
		return norm
	}
	for _, rd := range resolveDomains {
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rd)), ".")
		if clean != "" && catalog.MatchDomainPattern(clean, norm) {
			return clean
		}
	}
	return "www." + norm[2:]
}
