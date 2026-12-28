package runtime

import (
	"net"
	"slices"
	"sort"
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

// Compiled matching state is immutable and belongs to one catalog version.
// Each rule is copied once by Store.Snapshot, never once per DNS/proxy request.
type indexedRule struct {
	rule      v1.Rule
	signature string
	excludes  []*netguard.CompiledPattern
}

func (r *indexedRule) excludesHost(host string) bool {
	for _, p := range r.excludes {
		if p.MatchNormalizedHost(host) {
			return true
		}
	}
	return false
}

type dynamicTarget struct {
	rule    *indexedRule
	pattern *netguard.CompiledPattern
}

type ruleIndex struct {
	version        int64
	byID           map[string]*indexedRule
	exact          map[string]*indexedRule
	dynamic        []dynamicTarget
	primaryDynamic map[string]*indexedRule
}

func buildRuleIndex(rules []v1.Rule, version int64) *ruleIndex {
	idx := &ruleIndex{
		version:        version,
		byID:           make(map[string]*indexedRule, len(rules)),
		exact:          make(map[string]*indexedRule),
		primaryDynamic: make(map[string]*indexedRule),
	}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		r := &indexedRule{rule: rule, signature: catalog.Signature(rule)}
		idx.byID[rule.ID] = r
		for _, raw := range rule.ExcludeDomains {
			if cp, err := netguard.CompileRuleDomainPattern(raw); err == nil {
				r.excludes = append(r.excludes, cp)
			}
		}
		for _, raw := range rule.Domains {
			p, err := netguard.CompileRuleDomainPattern(raw)
			if err != nil {
				continue
			}
			if p.Kind == netguard.PatternExact {
				if idx.exact[p.Canonical] == nil && !r.excludesHost(p.Canonical) {
					idx.exact[p.Canonical] = r
				}
			} else {
				if idx.primaryDynamic[p.Canonical] == nil {
					idx.primaryDynamic[p.Canonical] = r
				}
				idx.dynamic = append(idx.dynamic, dynamicTarget{rule: r, pattern: p})
			}
		}
	}
	// Preserve catalog order for identical rank and length.
	sort.SliceStable(idx.dynamic, func(i, j int) bool {
		a, b := idx.dynamic[i].pattern, idx.dynamic[j].pattern
		if a.Kind != b.Kind {
			return patternMatchRank(a.Kind) > patternMatchRank(b.Kind)
		}
		return len(a.Canonical) > len(b.Canonical)
	})
	return idx
}

func (d *Daemon) currentRuleIndex() *ruleIndex {
	if idx := d.matchIndex.Load(); idx != nil && idx.version == d.ruleStore.Version() {
		return idx
	}
	d.matchMu.Lock()
	defer d.matchMu.Unlock()
	if idx := d.matchIndex.Load(); idx != nil && idx.version == d.ruleStore.Version() {
		return idx
	}
	rules, _, version := d.ruleStore.Snapshot()
	idx := buildRuleIndex(rules, version)
	d.matchIndex.Store(idx)
	return idx
}

func (idx *ruleIndex) match(domain string) (v1.Rule, string, bool) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if r := idx.exact[dom]; r != nil {
		return r.rule, dom, true
	}
	if !netguard.IsValidDNSName(dom) {
		return v1.Rule{}, "", false
	}
	for _, item := range idx.dynamic {
		if item.pattern.MatchNormalizedHost(dom) && !item.rule.excludesHost(dom) {
			return item.rule.rule, item.pattern.Canonical, true
		}
	}
	return v1.Rule{}, "", false
}

// Domains and selections are canonical at the catalog boundary. When two
// rules target the same exact host, use the DNS/proxy winner even for subset
// requests whose IDs arrived in a different order. Copy only on overlap.
func (idx *ruleIndex) ownsTarget(id, domain string) bool {
	if first := idx.primaryDynamic[domain]; first != nil {
		return first.rule.ID == id || len(first.excludes) > 0
	}
	r := idx.exact[domain]
	return r == nil || r.rule.ID == id
}

func (idx *ruleIndex) ownedRules(rules []v1.Rule) []v1.Rule {
	out := rules
	cloned := false
	for i, r := range rules {
		loses := func(domain string) bool { return !idx.ownsTarget(r.ID, domain) }
		if slices.ContainsFunc(r.Domains, loses) {
			if !cloned {
				out = slices.Clone(rules)
				cloned = true
			}
			out[i].Domains = slices.DeleteFunc(slices.Clone(r.Domains), loses)
		}
	}
	return out
}

func (idx *ruleIndex) ownedResults(results []v1.RuleProbeResult) []v1.RuleProbeResult {
	out := results
	cloned := false
	for i, res := range results {
		loses := func(sel v1.DomainSelection) bool { return !idx.ownsTarget(res.RuleID, sel.Domain) }
		if slices.ContainsFunc(res.Selections, loses) {
			if !cloned {
				out = slices.Clone(results)
				cloned = true
			}
			out[i].Selections = slices.DeleteFunc(slices.Clone(res.Selections), loses)
		}
	}
	return out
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
	for _, r := range rules {
		if r.Enabled && ruleNeedsLoopback(r, cfg) {
			return true
		}
	}
	return len(rules) == 0 && cfg.Modes.SNIGuard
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
