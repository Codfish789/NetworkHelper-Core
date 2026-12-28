package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxConcurrentRuleProbes = 8
	maxConcurrentICMPProbes = 16
)

type candSeed struct {
	ip      string
	source  string
	domains []string
}

// EvaluateRules probes selected rules concurrently (bounded by Limiter), applying
// incremental reuse cache, Cloudflare anycast edge expansion, per-domain TLS verification,
// SNI-blocking diagnosis & rescue, optional throughput testing, and deterministic scoring.
func (d *Daemon) EvaluateRules(
	ctx context.Context,
	ruleIDs []string,
	fresh bool,
	withSpeed bool,
	rep JobReporter,
) ([]v1.RuleProbeResult, error) {
	return d.evaluateRulesInternal(ctx, ruleIDs, fresh, withSpeed, false, rep)
}

func (d *Daemon) evaluateRulesBackground(
	ctx context.Context,
	ruleIDs []string,
	fresh bool,
	withSpeed bool,
	rep JobReporter,
) ([]v1.RuleProbeResult, error) {
	return d.evaluateRulesInternal(ctx, ruleIDs, fresh, withSpeed, true, rep)
}

func (d *Daemon) evaluateRulesInternal(
	ctx context.Context,
	ruleIDs []string,
	fresh bool,
	withSpeed bool,
	background bool,
	rep JobReporter,
) ([]v1.RuleProbeResult, error) {
	// Serialize concurrent full probes so overlapping callers (e.g. scheduler + manual apply)
	// do not starve the global concurrency limiter; once the first completes, a non-fresh waiter
	// immediately snapshots and reuses the freshly persisted results.
	if len(ruleIDs) == 0 && d.fullProbeSem != nil {
		select {
		case d.fullProbeSem <- struct{}{}:
		default:
			if rep != nil {
				rep.Progress("probe", 0, 0, "Waiting for active probe to finish")
			}
			select {
			case d.fullProbeSem <- struct{}{}:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		defer func() { <-d.fullProbeSem }()
	}

	cfg, cfgVer := d.cfgStore.Snapshot()
	ctx = netguard.WithOutboundInterface(ctx, cfg.OutboundInterface)
	allRules, _, rulesVer := d.ruleStore.Snapshot()
	selected := filterRules(allRules, ruleIDs)
	if len(selected) == 0 {
		return nil, v1.NewAPIError(v1.ErrCodeValidationFailed, "no enabled rules matched selection", false, nil)
	}

	if fresh {
		d.currentResolver().ClearCache()
	}

	probeStart := time.Now()
	prevByID := d.cachedResultsByRuleID()
	reuseWindow := time.Duration(cfg.Probe.ReuseWithinMinutes) * time.Minute
	speedEnabled := withSpeed || cfg.Speed.Enabled

	results := make([]v1.RuleProbeResult, len(selected))
	var doneCount atomic.Int32
	total := len(selected)
	d.logs.Info("probe", fmt.Sprintf("Starting probe for %d rules", total), map[string]any{
		"total":     total,
		"fresh":     fresh,
		"withSpeed": speedEnabled,
		"mode":      config.EffectiveMode(cfg.Modes),
	})
	if rep != nil {
		rep.Progress("probe", 0, total, fmt.Sprintf("Probing %d rules", total))
	}

	ruleSem := make(chan struct{}, maxConcurrentRuleProbes)
	var wg sync.WaitGroup
ruleLoop:
	for i, r := range selected {
		select {
		case ruleSem <- struct{}{}:
		case <-ctx.Done():
			break ruleLoop
		}
		wg.Add(1)
		go func(idx int, rule v1.Rule) {
			defer func() {
				<-ruleSem
				wg.Done()
			}()
			if ctx.Err() != nil {
				return
			}
			res := d.evaluateSingleRule(ctx, cfg, rule, prevByID, reuseWindow, fresh, speedEnabled)
			if ctx.Err() != nil {
				return
			}
			results[idx] = res
			done := int(doneCount.Add(1))
			d.logs.Debug("probe", fmt.Sprintf("Probed rule %s (%s)", rule.ID, res.Status), map[string]any{
				"ruleId":     res.RuleID,
				"status":     res.Status,
				"selectedIp": res.SelectedIP,
				"latencyMs":  res.BestLatencyMs,
				"speedKBps":  res.SpeedKBps,
				"reused":     res.Reused,
				"sniBlocked": res.SNIBlocked,
				"sniRescued": res.SNIRescued,
				"reason":     res.Reason,
				"durationMs": res.DurationMs,
			})
			if rep != nil {
				rep.Progress("probe", done, total, fmt.Sprintf("%s (%s)", rule.Name, res.Status))
			}
			d.bus.Publish("rule.probed", "", res)
		}(i, r)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		d.logs.Warn("probe", fmt.Sprintf("Probe canceled after %d/%d rules", doneCount.Load(), total), map[string]any{
			"done":       int(doneCount.Load()),
			"total":      total,
			"durationMs": time.Since(probeStart).Milliseconds(),
		})
		return nil, err
	}

	okCount, reusedCount, rescuedCount, blockedCount := 0, 0, 0, 0
	for _, r := range results {
		if r.Status == "ok" || r.Status == "reused" {
			okCount++
		}
		if r.Reused {
			reusedCount++
		}
		if r.SNIRescued {
			rescuedCount++
		}
		if r.SNIBlocked {
			blockedCount++
		}
	}
	d.logs.Info("probe", fmt.Sprintf("Completed probe for %d rules", total), map[string]any{
		"total":      total,
		"ok":         okCount,
		"reused":     reusedCount,
		"rescued":    rescuedCount,
		"sniBlocked": blockedCount,
		"durationMs": time.Since(probeStart).Milliseconds(),
	})

	// Update in-memory last results, probe history ring, and persist to state.json (best-effort), preserving ActiveEntries.
	// Reject an older network generation before publishing even a preview or probe-only job.
	d.configPatchMu.Lock()
	defer d.configPatchMu.Unlock()
	if _, current := d.cfgStore.Snapshot(); current != cfgVer || d.ruleStore.Version() != rulesVer {
		return nil, v1.NewAPIError(v1.ErrCodePlanConflict, "configuration or rules changed during probe; retry", true, nil)
	}
	d.mergeLastResults(results, speedEnabled, background)
	if d.history != nil {
		histKind := "probe"
		if speedEnabled {
			histKind = "speedtest"
		}
		d.history.Add(historyPointFromResults(histKind, results, 0))
	}
	if serr := d.persistState(ctx, false, false, nil); serr != nil {
		d.logs.Warn("state", fmt.Sprintf("Failed to persist probe results to state.json: %v", serr), map[string]any{"error": serr.Error()})
	}
	return results, nil
}

func probeConfigDigest(cfg v1.Config) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "cfOpt=%v\nsniRescue=%v\nscore=%s,%s\nspeedURL=%s\ncfSrc=%s\noutboundIface=%s\n",
		cfg.Probe.CloudflareOptimize,
		cfg.Probe.SNIRescue,
		strconv.FormatFloat(cfg.Score.LatencyWeight, 'g', -1, 64),
		strconv.FormatFloat(cfg.Score.SpeedWeight, 'g', -1, 64),
		strings.TrimSpace(cfg.Speed.ProbeURL),
		strings.TrimSpace(cfg.Probe.CloudflareSource),
		strings.TrimSpace(cfg.OutboundInterface),
	)
	if len(cfg.Probe.CDNSources) > 0 {
		srcKeys := make([]string, 0, len(cfg.Probe.CDNSources))
		for k := range cfg.Probe.CDNSources {
			srcKeys = append(srcKeys, k)
		}
		sort.Strings(srcKeys)
		for _, k := range srcKeys {
			_, _ = fmt.Fprintf(h, "cdnSrc:%s=%s\n", k, strings.TrimSpace(cfg.Probe.CDNSources[k]))
		}
	}
	seenPID := make(map[string]bool)
	var allPIDs []string
	for _, pid := range netprobe.CDNProviderOrder() {
		seenPID[pid] = true
		allPIDs = append(allPIDs, pid)
	}
	var customPIDs []string
	for k := range cfg.Probe.CDNCustomIPs {
		if pid, ok := netprobe.NormalizeConfigurableCDNProviderID(k); ok && !seenPID[pid] {
			seenPID[pid] = true
			customPIDs = append(customPIDs, pid)
		}
	}
	sort.Strings(customPIDs)
	allPIDs = append(allPIDs, customPIDs...)
	for _, pid := range allPIDs {
		ips := netprobe.CDNProviderCustomIPs(cfg.Probe, pid)
		_, _ = h.Write([]byte(pid + ":"))
		for _, ip := range ips {
			_, _ = h.Write([]byte(ip))
			_, _ = h.Write([]byte{','})
		}
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func ruleProbeSignature(rule v1.Rule, cfg v1.Config) string {
	return fmt.Sprintf("%s|mode=%s|fam=%s|tls=%v|sni=%s|csni=%s|cdn=%s|cfg=%s|v=3",
		catalog.Signature(rule),
		effectiveRuleMode(rule, cfg),
		effectiveRulePreferFamily(rule, cfg),
		effectiveRuleTLSCheck(rule, cfg),
		effectiveRuleSNIMode(rule, cfg),
		effectiveRuleCustomSNI(rule),
		effectiveRuleCDNProvider(rule),
		probeConfigDigest(cfg),
	)
}

func (d *Daemon) ruleProbeSignature(rule v1.Rule, cfg v1.Config) string {
	return d.ruleProbeSignatureForProviders(rule, cfg, nil)
}

func (d *Daemon) ruleProbeSignatureForProviders(rule v1.Rule, cfg v1.Config, providers []string) string {
	base := ruleProbeSignature(rule, cfg)
	if !cfg.Probe.CloudflareOptimize || d == nil || d.cfPool == nil {
		return base
	}
	provs := append([]string(nil), providers...)
	if forcedCDN := effectiveRuleCDNProvider(rule); forcedCDN != "" && !slices.Contains(provs, forcedCDN) {
		provs = append(provs, forcedCDN)
	}
	if len(provs) == 0 {
		return base
	}
	sort.Strings(provs)
	provs = slices.Compact(provs)
	snap := d.cfPool.DigestSnapshot()
	h := sha256.New()
	hasCF := false
	for _, pid := range provs {
		if pid == netprobe.CDNProviderCloudflare {
			hasCF = true
		}
		_, _ = h.Write([]byte(pid + "=" + snap.Providers[pid] + ";"))
	}
	if hasCF && snap.Dynamic != "" {
		_, _ = h.Write([]byte("dyn=" + snap.Dynamic))
	}
	return fmt.Sprintf("%s|pool=%s", base, hex.EncodeToString(h.Sum(nil))[:16])
}

func (d *Daemon) evaluateSingleRule(
	ctx context.Context,
	cfg v1.Config,
	rule v1.Rule,
	prevByID map[string]v1.RuleProbeResult,
	reuseWindow time.Duration,
	fresh bool,
	speedEnabled bool,
) v1.RuleProbeResult {
	start := time.Now()
	var prevProviders []string
	if prev, ok := prevByID[rule.ID]; ok {
		prevProviders = append([]string(nil), prev.CDNProviders...)
		if len(prevProviders) == 0 && prev.CloudflareActive {
			prevProviders = []string{netprobe.CDNProviderCloudflare}
		}
	}
	sig := d.ruleProbeSignatureForProviders(rule, cfg, prevProviders)

	// Incremental reuse window check (skip entire pipeline if signature & TTL match and speed requirements are satisfied).
	if !fresh && reuseWindow > 0 {
		if prev, ok := prevByID[rule.ID]; ok && prev.Signature == sig && time.Since(prev.MeasuredAt) <= reuseWindow {
			hasClearOutcome := prev.Status == "ok" || prev.Status == "reused" || prev.SNIBlocked
			speedSatisfied := !speedEnabled || prev.SpeedKBps > 0
			if hasClearOutcome && speedSatisfied {
				prev.Reused = true
				prev.Status = "reused"
				if prev.SNIBlocked {
					prev.Status = "sni_blocked"
				}
				return prev
			}
		}
	}

	res := v1.RuleProbeResult{
		RuleID:     rule.ID,
		RuleName:   rule.Name,
		Group:      rule.Group,
		Signature:  sig,
		MeasuredAt: time.Now().UTC(),
	}

	// 1. Gather candidate IPs: staticIPs + DNS resolveDomains + optional Cloudflare anycast pool.
	effFamily := effectiveRulePreferFamily(rule, cfg)
	seedIdx := map[string]int{}
	var seeds []candSeed
	addSeed := func(ip, src, resolvedDomain string) {
		norm, ok := netguard.ParseRoutablePublicIP(ip)
		if !ok || !familyAllows(effFamily, norm) {
			return
		}
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(resolvedDomain)), ".")
		if idx, exists := seedIdx[norm]; exists {
			if dom != "" && !slices.Contains(seeds[idx].domains, dom) {
				seeds[idx].domains = append(seeds[idx].domains, dom)
			}
			return
		}
		seedIdx[norm] = len(seeds)
		var doms []string
		if dom != "" {
			doms = []string{dom}
		}
		seeds = append(seeds, candSeed{ip: norm, source: src, domains: doms})
	}
	for _, ip := range rule.StaticIPs {
		addSeed(ip, "static", "")
	}

	port := catalog.EffectivePort(rule)
	timeout := time.Duration(cfg.Probe.TimeoutMs) * time.Millisecond
	icmpTimeout := time.Duration(cfg.Probe.ICMPTimeoutMs) * time.Millisecond
	lim := d.currentLimiter()
	effMode := effectiveRuleMode(rule, cfg)
	effSNIMode := effectiveRuleSNIMode(rule, cfg)
	ctx = resolver.WithPreferFamily(ctx, effFamily)
	effTLSCheck := effectiveRuleTLSCheck(rule, cfg)
	effCDN := effectiveRuleCDNProvider(rule)
	effCustomSNI := effectiveRuleCustomSNI(rule)
	useSNIEvasion := effMode == "sni_guard" || effMode == "combined"

	var (
		metrics    []v1.CandidateMetric
		affinity   *domainAffinity
		staticDone bool
		preStatic  []v1.CandidateMetric
	)
	// Fast path: when explicit staticIPs are pinned (without resolveDomains or forced CDN),
	// probe them first and skip DNS/CDN expansion if they satisfy every domain in the rule.
	if len(seeds) > 0 && len(rule.ResolveDomains) == 0 && effCDN == "" && len(rule.Domains) > 0 {
		staticMetrics := d.measureSeedBatch(ctx, lim, seeds, port, cfg.Probe, timeout, icmpTimeout)
		if ctx.Err() != nil {
			res.Status = "failed"
			res.Reason = "canceled"
			return res
		}
		sort.SliceStable(staticMetrics, func(i, j int) bool {
			if staticMetrics[i].TCPReachable != staticMetrics[j].TCPReachable {
				return staticMetrics[i].TCPReachable
			}
			return staticMetrics[i].TCPLatencyMs < staticMetrics[j].TCPLatencyMs
		})
		if effTLSCheck {
			d.verifyTLSBatchForDomainsCustom(ctx, lim, staticMetrics, rule.Domains, rule.ResolveDomains, nil, port, len(staticMetrics), timeout, useSNIEvasion, effSNIMode, effCustomSNI)
			if ctx.Err() != nil {
				res.Status = "failed"
				res.Reason = "canceled"
				return res
			}
			sort.SliceStable(staticMetrics, func(i, j int) bool {
				if staticMetrics[i].TCPReachable != staticMetrics[j].TCPReachable {
					return staticMetrics[i].TCPReachable
				}
				if staticMetrics[i].TLSValid != staticMetrics[j].TLSValid {
					return staticMetrics[i].TLSValid
				}
				return netprobe.EffectiveLatencyMs(staticMetrics[i]) < netprobe.EffectiveLatencyMs(staticMetrics[j])
			})
		}
		allCovered := true
		needV6 := effFamily == "ipv6" || effFamily == "ipv6_only"
		for _, dom := range rule.Domains {
			sel := netprobe.SelectBestForDomain(dom, staticMetrics, effFamily, effTLSCheck)
			if sel.IPv4 == "" && sel.IPv6 == "" {
				allCovered = false
				break
			}
			if needV6 && sel.IPv6 == "" {
				allCovered = false
				break
			}
		}
		if allCovered {
			metrics = staticMetrics
			staticDone = true
		} else {
			preStatic = staticMetrics
		}
	}

	if !staticDone {
		cas := d.currentResolver()
		detectedProviders := map[string]bool{}
		if effCDN != "" {
			detectedProviders[effCDN] = true
		}
		resolveDoms := catalog.EffectiveResolveDomains(rule)
		type domOutcome struct {
			ips            []string
			stats          []v1.ResolverNodeResult
			systemFallback bool
			ok             bool
		}
		domResults := make([]domOutcome, len(resolveDoms))
		var domWG sync.WaitGroup
		for i, dom := range resolveDoms {
			domWG.Add(1)
			go func(idx int, domain string) {
				defer domWG.Done()
				if ctx.Err() != nil {
					return
				}
				rRes, err := cas.Resolve(ctx, domain)
				domResults[idx] = domOutcome{
					ips:            rRes.IPs,
					stats:          rRes.Stats,
					systemFallback: rRes.SystemFallback,
					ok:             err == nil,
				}
			}(i, dom)
		}
		domWG.Wait()
		if ctx.Err() != nil {
			res.Status = "failed"
			res.Reason = "canceled"
			return res
		}
		var resolverStats []v1.ResolverNodeResult
		domainHasOwnDNS := map[string]bool{}
		domainCDNs := map[string]map[string]bool{}
		for i, out := range domResults {
			resolverStats = append(resolverStats, out.stats...)
			if out.ok {
				if out.systemFallback {
					res.SystemFallback = true
				}
				dom := resolveDoms[i]
				normDom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
				for _, ip := range out.ips {
					if _, ok := netguard.ParseRoutablePublicIP(ip); !ok {
						continue
					}
					if normDom != "" {
						domainHasOwnDNS[normDom] = true
					}
					if pid := d.cfPool.DetectCDNProvider(ip); pid != "" {
						detectedProviders[pid] = true
						if normDom != "" {
							if domainCDNs[normDom] == nil {
								domainCDNs[normDom] = map[string]bool{}
							}
							domainCDNs[normDom][pid] = true
						}
					}
					addSeed(ip, "dns", dom)
				}
			}
		}
		res.ResolverStats = resolverStats

		if cfg.Probe.CloudflareOptimize && len(detectedProviders) > 0 {
			if detectedProviders[netprobe.CDNProviderCloudflare] {
				res.CloudflareActive = true
			}
			type providerBatch struct {
				pid string
				ips []string
			}
			var batches []providerBatch
			var usedProviders []string
			maxBatchLen := 0
			orderedDetected := make([]string, 0, len(detectedProviders))
			seenOrdered := make(map[string]bool, len(detectedProviders))
			for _, pid := range netprobe.CDNProviderOrder() {
				if detectedProviders[pid] {
					seenOrdered[pid] = true
					orderedDetected = append(orderedDetected, pid)
				}
			}
			var customDetected []string
			for pid := range detectedProviders {
				if !seenOrdered[pid] {
					customDetected = append(customDetected, pid)
				}
			}
			sort.Strings(customDetected)
			orderedDetected = append(orderedDetected, customDetected...)
			for _, pid := range orderedDetected {
				// Akamai is customer-slot routed rather than global Anycast and ships no public
				// edge IP list; skip injecting synthetic builtin .1 guesses during automatic rule
				// probing unless the user explicitly configured custom Akamai IPs or a source URL.
				if pid == netprobe.CDNProviderAkamai &&
					len(netprobe.CDNProviderCustomIPs(cfg.Probe, pid)) == 0 &&
					netprobe.EffectiveProviderSource(pid, cfg.Probe) == "" {
					continue
				}
				usedProviders = append(usedProviders, pid)
				cdnIPs := d.cfPool.CandidatesForProvider(ctx, pid, cfg.Probe, false)
				if len(cdnIPs) > 0 {
					batches = append(batches, providerBatch{pid: pid, ips: cdnIPs})
					if len(cdnIPs) > maxBatchLen {
						maxBatchLen = len(cdnIPs)
					}
				}
			}
			if len(usedProviders) > 0 {
				sort.Strings(usedProviders)
				res.CDNProviders = usedProviders
			}
			// Round-robin interleave candidate seeds across all detected CDN providers so no single
			// provider starves secondary CDNs before maxCandidatesPerRule truncation.
			for idx := 0; idx < maxBatchLen; idx++ {
				for _, b := range batches {
					if idx < len(b.ips) {
						addSeed(b.ips[idx], b.pid, "")
					}
				}
			}
		}

		ipDomains := make(map[string][]string, len(seeds))
		for _, s := range seeds {
			if len(s.domains) > 0 {
				ipDomains[s.ip] = s.domains
			}
		}
		affinity = &domainAffinity{
			restrictByDomain:  len(rule.ResolveDomains) == 0 && len(rule.Domains) > 1,
			forceCloudflare:   rule.ForceCloudflare,
			forcedCDNProvider: effCDN,
			ipDomains:         ipDomains,
			domainHasOwnDNS:   domainHasOwnDNS,
			domainCDNs:        domainCDNs,
		}

		if len(preStatic) > 0 {
			// Static seeds were already measured and TLS-verified above; probe only newly discovered DNS/CDN seeds.
			filtered := make([]candSeed, 0, len(seeds))
			for _, s := range seeds {
				if s.source != "static" {
					filtered = append(filtered, s)
				}
			}
			seeds = filtered
		}

		if len(seeds) == 0 && len(preStatic) == 0 {
			res.Status = "no_candidate"
			res.Reason = "no candidate IPs resolved"
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}

		maxCands := cfg.Probe.MaxCandidatesPerRule
		if maxCands <= 0 {
			maxCands = 24
		}
		initialSeeds, reserveSeeds := partitionSeedsByDomainCoverage(seeds, rule.Domains, maxCands)

		// 2. Concurrent multi-round TCP + optional ICMP measurement.
		if len(initialSeeds) > 0 {
			metrics = d.measureSeedBatch(ctx, lim, initialSeeds, port, cfg.Probe, timeout, icmpTimeout)
		}
		if ctx.Err() != nil {
			res.Status = "failed"
			res.Reason = "canceled"
			return res
		}

		// Sort reachable candidates by TCP latency before TLS phase.
		sort.SliceStable(metrics, func(i, j int) bool {
			if metrics[i].TCPReachable != metrics[j].TCPReachable {
				return metrics[i].TCPReachable
			}
			return metrics[i].TCPLatencyMs < metrics[j].TCPLatencyMs
		})

		// 3. Per-domain TLS verification phase.
		// When SNI Guard is also enabled (Combined mode), verify certificates using anti-SNI evasion
		// so SNI-blocked targets still discover their fastest legitimate edge IPs for accelerated proxying.
		// When the TCP batch exhibits synthetic local TUN SYN-ACKs, expand TLS verification across all
		// TCP-reachable candidates in metrics (bounded by global Limiter) so blackholed IPs cannot starve live edges.
		if effTLSCheck {
			if len(metrics) > 0 {
				tlsBudget := effectiveTLSProbeLimit(metrics, cfg.Probe.MaxTLSProbes)
				d.verifyTLSBatchForDomainsCustom(ctx, lim, metrics, rule.Domains, rule.ResolveDomains, affinity, port, tlsBudget, timeout, useSNIEvasion, effSNIMode, effCustomSNI)
			}
			if ctx.Err() != nil {
				res.Status = "failed"
				res.Reason = "canceled"
				return res
			}
			if len(preStatic) > 0 {
				metrics = append(metrics, preStatic...)
			}

			// 4. SNI-blocking diagnosis & rescue expansion (when running Hosts Optimize without SNI Guard).
			if !useSNIEvasion && netprobe.DetectSNIBlocking(metrics) {
				if cfg.Probe.SNIRescue && len(reserveSeeds) > 0 {
					rescueCap := cfg.Probe.MaxRescueTLSProbes
					if rescueCap > len(reserveSeeds) {
						rescueCap = len(reserveSeeds)
					}
					extra := d.measureSeedBatch(ctx, lim, reserveSeeds[:rescueCap], port, cfg.Probe, timeout, icmpTimeout)
					if ctx.Err() != nil {
						res.Status = "failed"
						res.Reason = "canceled"
						return res
					}
					d.verifyTLSBatchForDomainsCustom(ctx, lim, extra, rule.Domains, rule.ResolveDomains, affinity, port, rescueCap, timeout, false, effSNIMode, effCustomSNI)
					if ctx.Err() != nil {
						res.Status = "failed"
						res.Reason = "canceled"
						return res
					}
					metrics = append(metrics, extra...)
					for _, m := range extra {
						if m.TLSValid {
							res.SNIRescued = true
							break
						}
					}
				}

				if !res.SNIRescued && netprobe.DetectSNIBlocking(metrics) {
					// Confirm with a no-SNI TLS probe against the fastest TCP-reachable candidate.
					noSNIOK := false
					for _, m := range metrics {
						if m.TCPReachable {
							pRes := netprobe.ProbeTLSWithoutSNI(ctx, lim, m.IP, port, timeout)
							if pRes.OK {
								noSNIOK = true
							}
							break
						}
					}
					res.SNIBlocked = true
					res.Status = "sni_blocked"
					if noSNIOK {
						res.Reason = "Confirmed SNI DPI blocking (TCP & no-SNI TLS succeed, real-SNI TLS reset/timeout). Enable SNI Guard mode."
					} else {
						res.Reason = "Suspected SNI/TLS blocking across candidates. Hosts rewrite skipped to avoid broken entries."
					}
					for i := range metrics {
						netprobe.SanitizeCandidateMetric(&metrics[i])
					}
					res.Signature = d.ruleProbeSignatureForProviders(rule, cfg, res.CDNProviders)
					res.Candidates = metrics
					res.DurationMs = time.Since(start).Milliseconds()
					return res
				}
			}

			// Re-rank reachable candidates by effective latency (incorporating remote TLS RTT when
			// local TUN / synthetic TCP SYN-ACKs are detected) before optional throughput probing.
			sort.SliceStable(metrics, func(i, j int) bool {
				if metrics[i].TCPReachable != metrics[j].TCPReachable {
					return metrics[i].TCPReachable
				}
				if metrics[i].TLSValid != metrics[j].TLSValid {
					return metrics[i].TLSValid
				}
				return netprobe.EffectiveLatencyMs(metrics[i]) < netprobe.EffectiveLatencyMs(metrics[j])
			})
		} else if len(preStatic) > 0 {
			metrics = append(metrics, preStatic...)
			sort.SliceStable(metrics, func(i, j int) bool {
				if metrics[i].TCPReachable != metrics[j].TCPReachable {
					return metrics[i].TCPReachable
				}
				return metrics[i].TCPLatencyMs < metrics[j].TCPLatencyMs
			})
		}
	}

	if ctx.Err() != nil {
		res.Status = "failed"
		res.Reason = "canceled"
		return res
	}
	res.Signature = d.ruleProbeSignatureForProviders(rule, cfg, res.CDNProviders)

	// 5. Optional concurrent HTTP download throughput measurement on top TLS-valid candidates,
	// honoring anti-SNI evasion when combined mode is active, with multi-domain fallback:
	// if rule.Domains[0] yields 0 bytes/sec, try up to 2 additional domains from rule.Domains[1:].
	if speedEnabled && len(rule.Domains) > 0 {
		probeURL := rule.ProbeURL
		if probeURL == "" {
			probeURL = cfg.Speed.ProbeURL
		}
		budget := time.Duration(cfg.Speed.Seconds) * time.Second
		type speedTarget struct {
			ruleDomain string
			probeHost  string
		}
		var speedTargets []speedTarget
		seenSpeedHost := make(map[string]bool, 3)
		for _, rd := range rule.Domains {
			if len(speedTargets) >= 3 {
				break
			}
			ph := probeHostnameForPattern(rd, rule.ResolveDomains)
			if ph == "" || seenSpeedHost[ph] {
				continue
			}
			seenSpeedHost[ph] = true
			speedTargets = append(speedTargets, speedTarget{ruleDomain: rd, probeHost: ph})
		}

		var speedIdxs []int
		for i := range metrics {
			if len(speedIdxs) >= 3 {
				break
			}
			if !metrics[i].TCPReachable {
				continue
			}
			if effTLSCheck {
				if !metrics[i].TLSValid {
					continue
				}
				if len(metrics[i].DomainTLSValid) > 0 {
					anyMatched := false
					for _, st := range speedTargets {
						if metrics[i].DomainTLSValid[st.ruleDomain] {
							anyMatched = true
							break
						}
					}
					if !anyMatched {
						continue
					}
				}
			}
			speedIdxs = append(speedIdxs, i)
		}
		var speedWG sync.WaitGroup
		for _, i := range speedIdxs {
			speedWG.Add(1)
			go func(idx int) {
				defer speedWG.Done()
				for _, st := range speedTargets {
					if ctx.Err() != nil {
						return
					}
					if effTLSCheck && len(metrics[idx].DomainTLSValid) > 0 && !metrics[idx].DomainTLSValid[st.ruleDomain] {
						continue
					}
					var bps float64
					if d.measureThroughputFn != nil {
						bps = d.measureThroughputFn(ctx, metrics[idx].IP, port, st.probeHost, probeURL, budget)
					} else {
						bps = netprobe.MeasureThroughputWithSNIECH(
							ctx, lim, metrics[idx].IP, port, st.probeHost, probeURL, budget, cfg.Speed.MaxBytes,
							useSNIEvasion, effSNIMode, effCustomSNI, d.echProbeOptions(), nil,
						)
					}
					if bps > 0 {
						metrics[idx].SpeedBytesSec = bps
						return
					}
				}
			}(i)
		}
		speedWG.Wait()
	}

	// 6. Deterministic composite scoring & per-domain dual-stack selection.
	for i := range metrics {
		metrics[i].Score = netprobe.ScoreCandidate(metrics[i], cfg.Score, speedEnabled)
		netprobe.SanitizeCandidateMetric(&metrics[i])
	}

	var selections []v1.DomainSelection
	for _, dom := range rule.Domains {
		domMetrics := filterMetricsForDomain(metrics, dom, affinity)
		sel := netprobe.SelectBestForDomain(dom, domMetrics, effFamily, effTLSCheck)
		if sel.IPv4 != "" || sel.IPv6 != "" {
			selections = append(selections, sel)
		}
	}

	res.Candidates = metrics
	res.Selections = selections
	res.DurationMs = time.Since(start).Milliseconds()

	if len(selections) == 0 {
		res.Status = "no_candidate"
		res.Reason = "no candidate passed reachability and TLS certificate verification"
		return res
	}

	res.Status = "ok"
	res.SelectedIP = selections[0].IPv4
	res.SelectedIPv6 = selections[0].IPv6
	if res.SelectedIP == "" {
		res.SelectedIP = selections[0].IPv6
	}
	res.BestLatencyMs = selections[0].LatencyMs
	res.JitterMs = selections[0].JitterMs
	res.SpeedKBps = selections[0].SpeedKBps
	return res
}

func (d *Daemon) measureSeedBatch(
	ctx context.Context,
	lim *netprobe.Limiter,
	seeds []candSeed,
	port int,
	pCfg v1.ProbeConfig,
	timeout, icmpTimeout time.Duration,
) []v1.CandidateMetric {
	if d != nil && d.measureSeedBatchFn != nil {
		return d.measureSeedBatchFn(ctx, seeds, port)
	}
	out := make([]v1.CandidateMetric, len(seeds))
	icmpSem := d.icmpSem
	if icmpSem == nil {
		icmpSem = make(chan struct{}, maxConcurrentICMPProbes)
	}
	var wg sync.WaitGroup
	for i, s := range seeds {
		wg.Add(1)
		resolvedDoms := append([]string(nil), s.domains...)
		sort.Strings(resolvedDoms)
		go func(idx int, ip, src string, doms []string) {
			defer wg.Done()
			m := v1.CandidateMetric{
				IP:              ip,
				Family:          netprobe.IPFamily(ip),
				Source:          src,
				ResolvedDomains: doms,
			}
			tcpRes := netprobe.MeasureTCP(ctx, lim, ip, port, pCfg.Samples, pCfg.Rounds, timeout)
			m.TCPReachable = tcpRes.Reachable
			m.TCPLatencyMs = tcpRes.MedianMs
			m.JitterMs = tcpRes.JitterMs
			m.TCPSuccesses = tcpRes.Successes
			m.TCPAttempts = tcpRes.Attempts
			if tcpRes.Attempts > 0 {
				loss := float64(tcpRes.Attempts-tcpRes.Successes) / float64(tcpRes.Attempts)
				if loss < 0 {
					loss = 0
				} else if loss > 1 {
					loss = 1
				}
				m.PacketLoss = loss
			}
			// Run optional ICMP only for TCP-reachable candidates under the daemon-wide ICMP cap,
			// preventing dead IPs across many rules from spawning OS ping storms.
			// The OS echo APIs do not honor our socket binding. Never mix
			// default-route ICMP timing into scores for a pinned interface.
			if pCfg.ICMP && m.TCPReachable && ctx.Err() == nil && netguard.EffectiveOutboundInterface(ctx, "") == "" {
				select {
				case icmpSem <- struct{}{}:
					if ms, ok := netprobe.MeasureICMP(ctx, ip, icmpTimeout); ok {
						m.ICMPLatencyMs = ms
					}
					<-icmpSem
				case <-ctx.Done():
				}
			}
			out[idx] = m
		}(i, s.ip, s.source, resolvedDoms)
	}
	wg.Wait()
	return out
}

// looksLikeSyntheticLocalTCPBatch reports whether a TCP probe batch resembles
// synthetic local TUN SYN-ACKs: either >= 4 TCP-reachable candidates with median latency < 8ms,
// or >= 3 candidates with ICMP RTT >= 40ms where median TCP latency is < 25% of median ICMP RTT
// (e.g., 10-15ms local TUN SYN-ACKs against 250-350ms remote edges).
func looksLikeSyntheticLocalTCPBatch(metrics []v1.CandidateMetric) bool {
	var rtts []float64
	var icmpRtts []float64
	for _, m := range metrics {
		if m.TCPReachable && m.TCPLatencyMs > 0 {
			rtts = append(rtts, m.TCPLatencyMs)
			if m.ICMPLatencyMs > 0 {
				icmpRtts = append(icmpRtts, m.ICMPLatencyMs)
			}
		}
	}
	if len(rtts) < 4 {
		return false
	}
	medianOf := func(xs []float64) float64 {
		sort.Float64s(xs)
		mid := len(xs) / 2
		if len(xs)%2 == 0 {
			return (xs[mid-1] + xs[mid]) / 2.0
		}
		return xs[mid]
	}
	medianTCP := medianOf(rtts)
	if medianTCP < 8.0 {
		return true
	}
	if len(icmpRtts) >= 3 {
		medianICMP := medianOf(icmpRtts)
		if medianICMP >= 40.0 && medianTCP < medianICMP*0.25 {
			return true
		}
	}
	return false
}

func effectiveTLSProbeLimit(metrics []v1.CandidateMetric, maxTLSProbes int) int {
	if maxTLSProbes <= 0 {
		maxTLSProbes = 8
	}
	if !looksLikeSyntheticLocalTCPBatch(metrics) {
		return maxTLSProbes
	}
	reachable := 0
	for _, m := range metrics {
		if m.TCPReachable {
			reachable++
		}
	}
	if reachable > maxTLSProbes {
		return reachable
	}
	return maxTLSProbes
}

// partitionSeedsByDomainCoverage splits seeds into initial (bounded by maxCands plus up to
// 2 reserved DNS seeds per resolved rule domain) and reserve seeds so secondary domains in
// multi-domain rules are never truncated out before TCP/TLS probing.
func partitionSeedsByDomainCoverage(seeds []candSeed, ruleDomains []string, maxCands int) (initial, reserve []candSeed) {
	if len(seeds) <= maxCands {
		return seeds, nil
	}
	chosen := make([]bool, len(seeds))
	initial = make([]candSeed, 0, maxCands)
	for i := 0; i < maxCands; i++ {
		chosen[i] = true
		initial = append(initial, seeds[i])
	}
	// Guarantee at least 2 seeds per resolved rule domain appear in initial.
	for _, rawDom := range ruleDomains {
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDom)), ".")
		if dom == "" {
			continue
		}
		covered := 0
		for i, s := range seeds {
			if chosen[i] && slices.Contains(s.domains, dom) {
				covered++
			}
		}
		for i := maxCands; i < len(seeds) && covered < 2; i++ {
			if !chosen[i] && slices.Contains(seeds[i].domains, dom) {
				chosen[i] = true
				initial = append(initial, seeds[i])
				covered++
			}
		}
	}
	for i := maxCands; i < len(seeds); i++ {
		if !chosen[i] {
			reserve = append(reserve, seeds[i])
		}
	}
	return initial, reserve
}

// selectTLSProbeIndices selects up to maxProbes fastest TCP-reachable candidates, then reserves
// at least 2 TCP-reachable DNS-resolved candidates per rule domain so secondary domains in
// multi-domain rules (e.g., checkout.steampowered.com, help.steampowered.com) are never starved
// of TLS verification, followed by up to 4 additional direct static/DNS candidates.
func selectTLSProbeIndices(metrics []v1.CandidateMetric, domains []string, ipDomains map[string][]string, maxProbes int) []int {
	if maxProbes <= 0 {
		maxProbes = 8
	}
	var idxs []int
	selected := make(map[int]bool, maxProbes+8)
	for i := range metrics {
		if metrics[i].TCPReachable {
			idxs = append(idxs, i)
			selected[i] = true
			if len(idxs) >= maxProbes {
				break
			}
		}
	}
	if len(ipDomains) > 0 {
		for _, rawDom := range domains {
			dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDom)), ".")
			if dom == "" {
				continue
			}
			covered := 0
			for _, idx := range idxs {
				if slices.Contains(ipDomains[metrics[idx].IP], dom) {
					covered++
				}
			}
			for i := range metrics {
				if covered >= 2 {
					break
				}
				if selected[i] || !metrics[i].TCPReachable {
					continue
				}
				if slices.Contains(ipDomains[metrics[i].IP], dom) {
					idxs = append(idxs, i)
					selected[i] = true
					covered++
				}
			}
		}
	}
	// Never allow synthetic CDN pool seeds to completely starve real static/DNS candidates:
	// include up to 4 additional TCP-reachable static/dns candidates if any were pushed past maxProbes.
	extraDirect := 0
	for i := range metrics {
		if extraDirect >= 4 {
			break
		}
		if selected[i] || !metrics[i].TCPReachable {
			continue
		}
		if metrics[i].Source == "static" || metrics[i].Source == "dns" {
			idxs = append(idxs, i)
			selected[i] = true
			extraDirect++
		}
	}
	return idxs
}

type domainAffinity struct {
	restrictByDomain  bool
	forceCloudflare   bool
	forcedCDNProvider string
	ipDomains         map[string][]string
	domainHasOwnDNS   map[string]bool
	domainCDNs        map[string]map[string]bool
}

func matchesResolvedDomain(resolved []string, pattern string) bool {
	if netguard.IsStaticExactDomain(pattern) {
		return slices.Contains(resolved, pattern)
	}
	suffix := netguard.GlobConcreteSuffix(pattern)
	for _, rd := range resolved {
		if (suffix != "" && rd == suffix) || catalog.MatchDomainPattern(rd, pattern) {
			return true
		}
	}
	return false
}

func (a *domainAffinity) eligible(m v1.CandidateMetric, dom string) bool {
	if a == nil || !a.restrictByDomain {
		return true
	}
	if m.Source == "static" {
		return true
	}
	normDom := netguard.NormalizeRuleDomainPattern(dom)
	if m.Source == "dns" {
		// Never let a sibling domain's wildcard-cert DNS VIP hijack another domain
		// in a multi-domain rule, even if the target domain had a transient DNS timeout
		// (e.g., codeload.github.com or github.com VIP serving *.github.com returns
		// HTTP 400 Bad Request for Host: api.github.com).
		return matchesResolvedDomain(a.ipDomains[m.IP], normDom)
	}
	if a.forcedCDNProvider != "" && m.Source == a.forcedCDNProvider {
		return true
	}
	if m.Source == netprobe.CDNProviderCloudflare && a.forceCloudflare {
		return true
	}
	if a.domainCDNs[normDom][m.Source] {
		return true
	}
	return !a.domainHasOwnDNS[normDom]
}

func filterMetricsForDomain(metrics []v1.CandidateMetric, dom string, affinity *domainAffinity) []v1.CandidateMetric {
	if affinity == nil || !affinity.restrictByDomain {
		return metrics
	}
	out := make([]v1.CandidateMetric, 0, len(metrics))
	for _, m := range metrics {
		if affinity.eligible(m, dom) {
			out = append(out, m)
		}
	}
	return out
}

func (d *Daemon) verifyTLSBatch(
	ctx context.Context,
	lim *netprobe.Limiter,
	metrics []v1.CandidateMetric,
	domains []string,
	port, maxProbes int,
	timeout time.Duration,
	useSNIEvasion bool,
	sniMode string,
) {
	d.verifyTLSBatchForDomains(ctx, lim, metrics, domains, nil, port, maxProbes, timeout, useSNIEvasion, sniMode)
}

func (d *Daemon) verifyTLSBatchForDomains(
	ctx context.Context,
	lim *netprobe.Limiter,
	metrics []v1.CandidateMetric,
	domains []string,
	affinity *domainAffinity,
	port, maxProbes int,
	timeout time.Duration,
	useSNIEvasion bool,
	sniMode string,
) {
	d.verifyTLSBatchForDomainsCustom(ctx, lim, metrics, domains, nil, affinity, port, maxProbes, timeout, useSNIEvasion, sniMode, "")
}

func (d *Daemon) verifyTLSBatchForDomainsCustom(
	ctx context.Context,
	lim *netprobe.Limiter,
	metrics []v1.CandidateMetric,
	domains []string,
	resolveDomains []string,
	affinity *domainAffinity,
	port, maxProbes int,
	timeout time.Duration,
	useSNIEvasion bool,
	sniMode string,
	customSNI string,
) {
	var ipDomains map[string][]string
	if affinity != nil {
		ipDomains = affinity.ipDomains
	}
	idxs := selectTLSProbeIndices(metrics, domains, ipDomains, maxProbes)
	var wg sync.WaitGroup
	for _, i := range idxs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			m := &metrics[idx]
			m.TLSChecked = true
			m.DomainTLSValid = make(map[string]bool, len(domains))
			domResults := make([]netprobe.TLSResult, len(domains))
			probed := make([]bool, len(domains))
			if useSNIEvasion || customSNI != "" {
				eligibleIdxs := make([]int, 0, len(domains))
				eligibleHosts := make([]string, 0, len(domains))
				for j, dom := range domains {
					if !affinity.eligible(*m, dom) {
						continue
					}
					probeHost := probeHostnameForPattern(dom, resolveDomains)
					if probeHost == "" {
						continue
					}
					probed[j] = true
					eligibleIdxs = append(eligibleIdxs, j)
					eligibleHosts = append(eligibleHosts, probeHost)
				}
				if len(eligibleHosts) > 0 && ctx.Err() == nil {
					modeForProbe := sniMode
					if !useSNIEvasion {
						modeForProbe = "real"
					}
					batchRes := netprobe.VerifyTLSBatchWithSNIEvasionECH(ctx, lim, m.IP, port, eligibleHosts, modeForProbe, customSNI, d.echProbeOptions(), timeout, nil)
					for k, dIdx := range eligibleIdxs {
						if k < len(batchRes) {
							domResults[dIdx] = batchRes[k]
						}
					}
				}
			} else {
				var domWG sync.WaitGroup
				for j, dom := range domains {
					if !affinity.eligible(*m, dom) {
						continue
					}
					probeHost := probeHostnameForPattern(dom, resolveDomains)
					if probeHost == "" {
						continue
					}
					probed[j] = true
					domWG.Add(1)
					go func(dIdx int, host string) {
						defer domWG.Done()
						if ctx.Err() != nil {
							return
						}
						domResults[dIdx] = netprobe.VerifyTLS(ctx, lim, m.IP, port, host, timeout, nil)
					}(j, probeHost)
				}
				domWG.Wait()
			}
			anyValid := false
			bestTLSLatency := 0.0
			for j, dom := range domains {
				if !probed[j] {
					m.DomainTLSValid[dom] = false
					continue
				}
				tr := domResults[j]
				m.DomainTLSValid[dom] = tr.OK
				if tr.HTTPStatus > 0 && (m.HTTPStatus == 0 || !tr.OK) {
					m.HTTPStatus = tr.HTTPStatus
				}
				if tr.OK {
					anyValid = true
					if tr.LatencyMs > 0 && (bestTLSLatency == 0 || tr.LatencyMs < bestTLSLatency) {
						bestTLSLatency = tr.LatencyMs
					}
				} else if m.TLSErrorKind == "" && (tr.Kind != "" || tr.Error != "") {
					m.TLSErrorKind = string(tr.Kind)
					m.TLSError = tr.Error
				}
			}
			m.TLSValid = anyValid
			m.TLSLatencyMs = bestTLSLatency
		}(i)
	}
	wg.Wait()
}

func filterRules(all []v1.Rule, ruleIDs []string) []v1.Rule {
	if len(ruleIDs) == 0 {
		var out []v1.Rule
		for _, r := range all {
			if r.Enabled {
				out = append(out, r)
			}
		}
		return out
	}
	byID := make(map[string]v1.Rule, len(all))
	for _, r := range all {
		byID[r.ID] = r
	}
	seen := map[string]bool{}
	var out []v1.Rule
	for _, id := range ruleIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if r, ok := byID[id]; ok && r.Enabled {
			seen[id] = true
			out = append(out, r)
		}
	}
	return out
}
