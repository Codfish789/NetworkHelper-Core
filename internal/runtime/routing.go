package runtime

import (
	"context"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func entryOwners(entries []v1.HostsEntry) map[string]string {
	owners := make(map[string]string, len(entries))
	for _, e := range entries {
		owners[strings.ToLower(strings.TrimSpace(e.Domain))] = e.RuleID
	}
	return owners
}

func familyAllows(family, ip string) bool {
	if family != "ipv4_only" && family != "ipv6_only" {
		return true
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Unmap().Is4() == (family == "ipv4_only")
}

// Identical globs can have different exclusions, ports and upstreams.
// Keep the normal public key for the first rule. Internal fallback records
// also carry the rule ID, separated by a byte forbidden in both inputs.
func (idx *ruleIndex) routingKey(id, pattern string) string {
	if idx != nil {
		if first := idx.primaryDynamic[pattern]; first != nil && first.rule.ID != id {
			return pattern + "\x00" + id
		}
	}
	return pattern
}

// routeFor returns the result of a completed apply, not merely a catalog match.
// Both keys and rule identities must agree. A newly enabled, more specific rule
// must not inherit IPs belonging to an older wildcard or a different rule.
func (d *Daemon) routeFor(idx *ruleIndex, rule v1.Rule, pattern string, cfg v1.Config) (bool, []string) {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	pattern = idx.routingKey(rule.ID, pattern)
	owner, active := d.activeStaticDomains[pattern]
	if !active {
		owner, active = d.activeDynamicDomains[pattern]
	}
	if active && owner != "" && owner != rule.ID {
		return false, nil
	}
	if sig := d.optimizedRuleSignatures[rule.ID]; sig != "" {
		if r := idx.byID[rule.ID]; r == nil || r.signature != sig {
			return false, nil
		}
	}
	if d.optimizedInterface != cfg.OutboundInterface {
		return active, nil
	}
	ips := d.optimizedUpstreams[pattern]
	if len(ips) == 0 {
		return active, nil
	}
	family := effectiveRulePreferFamily(rule, cfg)
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if familyAllows(family, ip) {
			out = append(out, ip)
		}
	}
	return active, out
}

func (d *Daemon) hasDynamicRoutes() bool {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return len(d.activeDynamicDomains) != 0
}

func (d *Daemon) appliedOptimizationIDs(rules []v1.Rule, cfg v1.Config) []string {
	d.snapMu.RLock()
	applied := make(map[string]bool)
	for _, owners := range []map[string]string{d.activeStaticDomains, d.activeDynamicDomains} {
		for _, id := range owners {
			applied[id] = true
		}
	}
	d.snapMu.RUnlock()
	var ids []string
	for _, r := range rules {
		if applied[r.ID] && r.Enabled && ruleUsesOptimization(r, cfg) {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

func (d *Daemon) dynamicEntryCount(cfg v1.Config, proxyRunning bool) int {
	idx := d.currentRuleIndex()
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	n := 0
	for pat, id := range d.activeDynamicDomains {
		r := idx.byID[id]
		if r == nil {
			continue
		}
		if sig := d.optimizedRuleSignatures[id]; sig != "" && sig != r.signature {
			continue
		}
		mode := effectiveRuleMode(r.rule, cfg)
		if mode == "disabled" || (ruleNeedsLoopback(r.rule, cfg) && !proxyRunning) {
			continue
		}
		if ruleNeedsLoopback(r.rule, cfg) {
			n++
			continue
		}
		if d.optimizedInterface == cfg.OutboundInterface {
			family := effectiveRulePreferFamily(r.rule, cfg)
			for _, ip := range d.optimizedUpstreams[pat] {
				if familyAllows(family, ip) {
					n++
					break
				}
			}
		}
	}
	return n
}

// applyRouting publishes the static and dynamic parts of the same selection in
// one swap. SNI-only patterns have no probe result and still need an activation
// record. Subset commits retain unrelated dynamic targets.
func (d *Daemon) applyRouting(cfg v1.Config, all []v1.Rule, req v1.ProbeJobRequest, entries []v1.HostsEntry, results []v1.RuleProbeResult) {
	rules := rulesByIDMap(all)
	selected := make(map[string]bool)
	for _, r := range filterRules(all, req.RuleIDs) {
		selected[r.ID] = true
	}
	owners := entryOwners(entries)
	signatures := make(map[string]string)
	for _, r := range all {
		if !r.Enabled {
			continue
		}
		signatures[r.ID] = catalog.Signature(r)
		r.Mode = effectiveRuleMode(r, cfg)
		r.PreferFamily = effectiveRulePreferFamily(r, cfg)
		rules[r.ID] = r
	}
	idx := d.currentRuleIndex()
	fresh := idx.optimizedUpstreams(idx.ownedResults(results), cfg.Probe.TLSCheck, rules)
	active := make(map[string]string)
	merged := make(map[string][]string, len(owners)+len(fresh))
	nextSignatures := make(map[string]string)
	d.snapMu.Lock()
	for _, r := range all {
		if !r.Enabled {
			continue
		}
		sig := signatures[r.ID]
		prevSig := d.optimizedRuleSignatures[r.ID]
		prevValid := (prevSig == "" || prevSig == sig) && d.optimizedInterface == cfg.OutboundInterface
		for _, raw := range r.Domains {
			pat := netguard.NormalizeRuleDomainPattern(raw)
			isStatic := netguard.IsStaticExactDomain(pat)
			if isStatic {
				if owners[pat] != r.ID {
					continue
				}
			} else {
				if !idx.ownsTarget(r.ID, pat) {
					continue
				}
				pat = idx.routingKey(r.ID, pat)
				if _, exists := active[pat]; exists {
					continue
				}
			}
			oldOwner := d.activeDynamicDomains[pat]
			if isStatic {
				oldOwner = d.activeStaticDomains[pat]
			}
			if effectiveRuleMode(r, cfg) == "sni_guard" {
				if !selected[r.ID] && (!prevValid || oldOwner != r.ID) {
					continue
				}
			} else {
				ips := fresh[pat]
				if !selected[r.ID] {
					ips = nil
				}
				if len(ips) == 0 && prevValid && oldOwner == r.ID && (!req.Force || !selected[r.ID]) {
					ips = d.optimizedUpstreams[pat]
				}
				if len(ips) == 0 {
					continue
				}
				merged[pat] = ips
			}
			if !isStatic {
				active[pat] = r.ID
			}
			nextSignatures[r.ID] = sig
		}
	}
	changed := !upstreamsMapsEqual(d.optimizedUpstreams, merged) || !maps.Equal(d.activeDynamicDomains, active)
	d.activeStaticDomains = owners
	d.activeDynamicDomains = active
	d.optimizedUpstreams = merged
	d.optimizedInterface = cfg.OutboundInterface
	d.optimizedRuleSignatures = nextSignatures
	d.snapMu.Unlock()
	if changed && d.proxySrv != nil {
		d.proxySrv.CloseIdleUpstreams()
	}
}

// After a manual edit or proxy stop, retire only routes whose targets were
// removed. Keep unrelated direct and dynamic mappings in mixed mode.
func (d *Daemon) keepAppliedRoutes(entries []v1.HostsEntry, cfg v1.Config, proxyStopped bool) {
	idx := d.currentRuleIndex()
	owners := entryOwners(entries)
	d.snapMu.Lock()
	before := len(d.optimizedUpstreams)
	d.activeStaticDomains = owners
	for pat, id := range d.activeDynamicDomains {
		r := idx.byID[id]
		if r == nil || (proxyStopped && ruleNeedsLoopback(r.rule, cfg)) {
			delete(d.activeDynamicDomains, pat)
		}
	}
	for pat := range d.optimizedUpstreams {
		if _, ok := owners[pat]; !ok && d.activeDynamicDomains[pat] == "" {
			delete(d.optimizedUpstreams, pat)
		}
	}
	changed := len(d.optimizedUpstreams) != before
	d.snapMu.Unlock()
	if changed && d.proxySrv != nil {
		d.proxySrv.CloseIdleUpstreams()
	}
}

// A persisted empty table with still-active domains can mean that the daemon
// stopped between an adapter change and the debounced re-probe.
func (d *Daemon) routingNeedsRefresh(cfg v1.Config) bool {
	idx := d.currentRuleIndex()
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	for _, entries := range []map[string]string{d.activeStaticDomains, d.activeDynamicDomains} {
		for pat, id := range entries {
			if r := idx.byID[id]; r != nil && ruleUsesOptimization(r.rule, cfg) &&
				d.optimizedRuleSignatures[id] == r.signature && len(d.optimizedUpstreams[pat]) == 0 {
				return true
			}
		}
	}
	return false
}

// On upgrade, old state files have optimized dynamic keys but no activation
// records. Only recover keys still belonging to an enabled rule.
func (d *Daemon) loadRoutingState(cfg v1.Config) {
	if d.activeDynamicDomains == nil && len(d.optimizedUpstreams) > 0 {
		d.activeDynamicDomains = make(map[string]string)
		for _, item := range d.currentRuleIndex().dynamic {
			pat := item.pattern.Canonical
			if len(d.optimizedUpstreams[pat]) > 0 && d.activeDynamicDomains[pat] == "" {
				d.activeDynamicDomains[pat] = item.rule.rule.ID
			}
		}
	}
	if d.optimizedInterface != cfg.OutboundInterface {
		d.optimizedUpstreams = make(map[string][]string)
		d.optimizedInterface = cfg.OutboundInterface
		d.lastResults = nil
	}
}

func (d *Daemon) invalidateInterfaceRoutes(ctx context.Context, iface string) {
	d.snapMu.Lock()
	wasApplied := len(d.optimizedUpstreams) > 0 || len(d.activeDynamicDomains) > 0 || len(d.activeEntries) > 0
	hadResults := len(d.lastResults) > 0
	d.lastResults = nil
	d.optimizedUpstreams = make(map[string][]string)
	d.optimizedInterface = iface
	d.snapMu.Unlock()
	if !wasApplied && !hadResults {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := d.persistState(saveCtx, false, false, nil); err != nil {
		d.logs.Warn("state", "Could not save outbound interface change", map[string]any{"error": err.Error()})
	}
	if wasApplied {
		d.netWatch.scheduleReprobe("outbound_interface")
	}
}
