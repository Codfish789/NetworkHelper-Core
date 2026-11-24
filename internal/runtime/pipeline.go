package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

type candSeed struct {
	ip     string
	source string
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
	cfg, _ := d.cfgStore.Snapshot()
	allRules, _, _ := d.ruleStore.Snapshot()
	selected := filterRules(allRules, ruleIDs)
	if len(selected) == 0 {
		return nil, v1.NewAPIError(v1.ErrCodeValidationFailed, "no enabled rules matched selection", false, nil)
	}

	if fresh {
		d.currentResolver().ClearCache()
	}

	prevByID := d.cachedResultsByRuleID()
	reuseWindow := time.Duration(cfg.Probe.ReuseWithinMinutes) * time.Minute
	speedEnabled := withSpeed || cfg.Speed.Enabled

	results := make([]v1.RuleProbeResult, len(selected))
	var doneCount atomic.Int32
	total := len(selected)
	if rep != nil {
		rep.Progress("probe", 0, total, fmt.Sprintf("Probing %d rules", total))
	}

	var wg sync.WaitGroup
	for i, r := range selected {
		wg.Add(1)
		go func(idx int, rule v1.Rule) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			res := d.evaluateSingleRule(ctx, cfg, rule, prevByID, reuseWindow, fresh, speedEnabled)
			results[idx] = res
			done := int(doneCount.Add(1))
			if rep != nil {
				rep.Progress("probe", done, total, fmt.Sprintf("%s (%s)", rule.Name, res.Status))
			}
			d.bus.Publish("rule.probed", "", res)
		}(i, r)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Update in-memory last results and persist to state.json (best-effort).
	d.mergeLastResults(results)
	_ = d.persistState(ctx, false, nil)
	return results, nil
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
	sig := fmt.Sprintf("%s|mode=%s|fam=%s|tls=%v|sni=%s",
		catalog.Signature(rule),
		config.EffectiveMode(cfg.Modes),
		cfg.Probe.PreferFamily,
		cfg.Probe.TLSCheck,
		cfg.Proxy.SNIMode,
	)

	// Incremental reuse window check (skip entire pipeline if signature & TTL match and speed requirements are satisfied).
	if !fresh && reuseWindow > 0 {
		if prev, ok := prevByID[rule.ID]; ok && prev.Signature == sig && time.Since(prev.MeasuredAt) <= reuseWindow {
			hasClearOutcome := prev.Status == "ok" || prev.SNIBlocked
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
	seen := map[string]bool{}
	var seeds []candSeed
	addSeed := func(ip, src string) {
		norm, ok := netguard.ParseRoutablePublicIP(ip)
		if !ok || seen[norm] {
			return
		}
		seen[norm] = true
		seeds = append(seeds, candSeed{ip: norm, source: src})
	}
	for _, ip := range rule.StaticIPs {
		addSeed(ip, "static")
	}

	cas := d.currentResolver()
	cfDetected := rule.ForceCloudflare
	var resolverStats []v1.ResolverNodeResult
	for _, dom := range catalog.EffectiveResolveDomains(rule) {
		if ctx.Err() != nil {
			res.Status = "failed"
			res.Reason = "canceled"
			return res
		}
		rRes, err := cas.Resolve(ctx, dom)
		resolverStats = append(resolverStats, rRes.Stats...)
		if err == nil {
			if rRes.SystemFallback {
				res.SystemFallback = true
			}
			for _, ip := range rRes.IPs {
				if netprobe.IsCloudflareIP(ip) {
					cfDetected = true
				}
				addSeed(ip, "dns")
			}
		}
	}
	res.ResolverStats = resolverStats

	if cfDetected && cfg.Probe.CloudflareOptimize {
		res.CloudflareActive = true
		cfIPs := d.cfPool.Candidates(ctx, cfg.Probe, false)
		for _, ip := range cfIPs {
			addSeed(ip, "cloudflare")
		}
	}

	if len(seeds) == 0 {
		res.Status = "no_candidate"
		res.Reason = "no candidate IPs resolved"
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	maxCands := cfg.Probe.MaxCandidatesPerRule
	if maxCands <= 0 {
		maxCands = 24
	}
	initialSeeds := seeds
	var reserveSeeds []candSeed
	if len(initialSeeds) > maxCands {
		reserveSeeds = initialSeeds[maxCands:]
		initialSeeds = initialSeeds[:maxCands]
	}

	port := catalog.EffectivePort(rule)
	timeout := time.Duration(cfg.Probe.TimeoutMs) * time.Millisecond
	icmpTimeout := time.Duration(cfg.Probe.ICMPTimeoutMs) * time.Millisecond
	lim := d.currentLimiter()

	// 2. Concurrent multi-round TCP + optional ICMP measurement.
	metrics := d.measureSeedBatch(ctx, lim, initialSeeds, port, cfg.Probe, timeout, icmpTimeout)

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
	useSNIEvasion := cfg.Modes.SNIGuard
	if cfg.Probe.TLSCheck {
		d.verifyTLSBatch(ctx, lim, metrics, rule.Domains, port, cfg.Probe.MaxTLSProbes, timeout, useSNIEvasion, cfg.Proxy.SNIMode)

		// 4. SNI-blocking diagnosis & rescue expansion (when running Hosts Optimize without SNI Guard).
		if !useSNIEvasion && netprobe.DetectSNIBlocking(metrics) {
			if cfg.Probe.SNIRescue && len(reserveSeeds) > 0 {
				rescueCap := cfg.Probe.MaxRescueTLSProbes
				if rescueCap > len(reserveSeeds) {
					rescueCap = len(reserveSeeds)
				}
				extra := d.measureSeedBatch(ctx, lim, reserveSeeds[:rescueCap], port, cfg.Probe, timeout, icmpTimeout)
				d.verifyTLSBatch(ctx, lim, extra, rule.Domains, port, rescueCap, timeout, false, cfg.Proxy.SNIMode)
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
				res.Candidates = metrics
				res.DurationMs = time.Since(start).Milliseconds()
				return res
			}
		}
	}

	// 5. Optional HTTP download throughput measurement on top TLS-valid candidates.
	if speedEnabled {
		probeURL := rule.ProbeURL
		if probeURL == "" {
			probeURL = cfg.Speed.ProbeURL
		}
		budget := time.Duration(cfg.Speed.Seconds) * time.Second
		tested := 0
		for i := range metrics {
			if tested >= 3 || ctx.Err() != nil {
				break
			}
			if !metrics[i].TCPReachable || (cfg.Probe.TLSCheck && !metrics[i].TLSValid) {
				continue
			}
			tested++
			metrics[i].SpeedBytesSec = netprobe.MeasureThroughput(ctx, lim, metrics[i].IP, port, rule.Domains[0], probeURL, budget, cfg.Speed.MaxBytes)
		}
	}

	// 6. Deterministic composite scoring & per-domain dual-stack selection.
	for i := range metrics {
		metrics[i].Score = netprobe.ScoreCandidate(metrics[i], cfg.Score, speedEnabled)
	}

	var selections []v1.DomainSelection
	for _, dom := range rule.Domains {
		sel := netprobe.SelectBestForDomain(dom, metrics, cfg.Probe.PreferFamily, cfg.Probe.TLSCheck)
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
	out := make([]v1.CandidateMetric, len(seeds))
	icmpSem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, s := range seeds {
		wg.Add(1)
		go func(idx int, ip, src string) {
			defer wg.Done()
			m := v1.CandidateMetric{
				IP:     ip,
				Family: netprobe.IPFamily(ip),
				Source: src,
			}
			var subWG sync.WaitGroup
			subWG.Add(1)
			go func() {
				defer subWG.Done()
				tcpRes := netprobe.MeasureTCP(ctx, lim, ip, port, pCfg.Samples, pCfg.Rounds, timeout)
				m.TCPReachable = tcpRes.Reachable
				m.TCPLatencyMs = tcpRes.MedianMs
				m.JitterMs = tcpRes.JitterMs
			}()
			if pCfg.ICMP {
				subWG.Add(1)
				go func() {
					defer subWG.Done()
					select {
					case icmpSem <- struct{}{}:
						defer func() { <-icmpSem }()
					case <-ctx.Done():
						return
					}
					if ms, ok := netprobe.MeasureICMP(ctx, ip, icmpTimeout); ok {
						m.ICMPLatencyMs = ms
					}
				}()
			}
			subWG.Wait()
			out[idx] = m
		}(i, s.ip, s.source)
	}
	wg.Wait()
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
	if maxProbes <= 0 {
		maxProbes = 8
	}
	var idxs []int
	for i := range metrics {
		if metrics[i].TCPReachable {
			idxs = append(idxs, i)
			if len(idxs) >= maxProbes {
				break
			}
		}
	}
	var wg sync.WaitGroup
	for _, i := range idxs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			m := &metrics[idx]
			m.TLSChecked = true
			m.DomainTLSValid = make(map[string]bool, len(domains))
			anyValid := false
			for _, dom := range domains {
				if ctx.Err() != nil {
					return
				}
				var tr netprobe.TLSResult
				if useSNIEvasion {
					tr = netprobe.VerifyTLSWithSNIEvasion(ctx, lim, m.IP, port, dom, sniMode, timeout, nil)
				} else {
					tr = netprobe.VerifyTLS(ctx, lim, m.IP, port, dom, timeout, nil)
				}
				m.DomainTLSValid[dom] = tr.OK
				if tr.OK {
					anyValid = true
				} else if m.TLSErrorKind == "" {
					m.TLSErrorKind = string(tr.Kind)
					m.TLSError = tr.Error
				}
			}
			m.TLSValid = anyValid
		}(i)
	}
	wg.Wait()
}

// BuildApplyPreview builds a single-use 5m ApplyPlan honoring the active operating modes:
//   - Hosts Optimize only: probes rules and writes fastest direct IPs to hosts.
//   - SNI Guard only: skips latency probing and routes enabled domains to loopback proxy.
//   - Combined (both enabled): probes optimal upstream IPs with SNI evasion AND routes hosts to loopback proxy.
func (d *Daemon) BuildApplyPreview(ctx context.Context, req v1.ProbeJobRequest, rep JobReporter) (v1.ApplyPlan, error) {
	cfg, cfgVer := d.cfgStore.Snapshot()
	allRules, _, rulesVer := d.ruleStore.Snapshot()
	hostsStatus := d.hostsMgr.Inspect(cfg.Hosts)
	modeStatus := config.ModeStatus(cfg.Modes)

	if modeStatus.EffectiveMode == "disabled" {
		return v1.ApplyPlan{}, v1.NewAPIError(v1.ErrCodeValidationFailed, "enable at least one mode: Hosts Optimize or SNI Guard", false, nil)
	}

	selectedRules := filterRules(allRules, req.RuleIDs)
	var entries []v1.HostsEntry
	var results []v1.RuleProbeResult

	switch modeStatus.EffectiveMode {
	case "sni_guard":
		// Anti-SNI blocking ONLY — no latency probing, no speed optimization.
		if err := d.ensureProxyReadyForLoopback(); err != nil {
			return v1.ApplyPlan{}, err
		}
		entries = loopbackEntriesForRules(selectedRules, cfg.Hosts.LoopbackIP)

	case "combined":
		// BOTH acceleration AND anti-SNI blocking:
		// 1. Verify local proxy is ready for loopback routing.
		// 2. Run full optimization pipeline (with SNI evasion) to pick fastest upstream edge IPs.
		// 3. Route enabled domains to loopbackIP so proxy uses the optimized IPs with anti-SNI protection.
		if err := d.ensureProxyReadyForLoopback(); err != nil {
			return v1.ApplyPlan{}, err
		}
		var err error
		results, err = d.EvaluateRules(ctx, req.RuleIDs, req.Fresh, req.WithSpeed, rep)
		if err != nil {
			return v1.ApplyPlan{}, err
		}
		entries = loopbackEntriesForRules(selectedRules, cfg.Hosts.LoopbackIP)

	default: // "hosts_optimize"
		// Hosts Optimize ONLY — writes fastest verified IPs directly to hosts.
		var err error
		results, err = d.EvaluateRules(ctx, req.RuleIDs, req.Fresh, req.WithSpeed, rep)
		if err != nil {
			return v1.ApplyPlan{}, err
		}
		entries = entriesFromResults(results)
	}

	// Preserve existing managed entries belonging to unselected rules during subset ruleIds apply.
	if len(req.RuleIDs) > 0 && len(hostsStatus.Entries) > 0 {
		entries = mergeSubsetEntries(hostsStatus.Entries, selectedRules, entries)
	}

	diff, summary := hosts.ComputeDiff(hostsStatus.Entries, entries)
	plan := d.planner.Store(v1.ApplyPlan{
		Mode:          cfg.Hosts.Mode,
		Modes:         modeStatus,
		ConfigVersion: cfgVer,
		RulesVersion:  rulesVer,
		HostsDigest:   hostsStatus.Digest,
		Entries:       entries,
		Changes:       diff,
		Results:       results,
		Summary:       summary,
	})
	return plan, nil
}

// CommitPreviewPlan commits a previously generated ApplyPlan atomically inside MutationCoordinator + OS hosts lock.
func (d *Daemon) CommitPreviewPlan(ctx context.Context, planID string) (v1.ApplyOutcome, error) {
	var out v1.ApplyOutcome
	err := d.coordinator.Do(ctx, "commit:"+planID, func() error {
		var cerr error
		out, cerr = d.commitPreviewPlanLocked(ctx, planID, "api")
		return cerr
	})
	return out, err
}

func (d *Daemon) commitPreviewPlanLocked(ctx context.Context, planID, actor string) (v1.ApplyOutcome, error) {
	cfg, cfgVer := d.cfgStore.Snapshot()
	_, _, rulesVer := d.ruleStore.Snapshot()

	if cfg.Modes.SNIGuard {
		if err := d.ensureProxyReadyForLoopback(); err != nil {
			return v1.ApplyOutcome{}, err
		}
	}

	plan, err := d.planner.ValidateForCommit(planID, cfgVer, rulesVer)
	if err != nil {
		return v1.ApplyOutcome{}, err
	}

	onHostsCommitted := func() {
		d.planner.MarkConsumed(planID)
		if cfg.Modes.HostsOptimize && cfg.Modes.SNIGuard {
			d.mergeOptimizedUpstreams(plan.Entries, optimizedUpstreamsFromResults(plan.Results))
		} else if !cfg.Modes.HostsOptimize && cfg.Modes.SNIGuard {
			// SNI Guard only: explicitly clear optimized acceleration routing.
			d.setOptimizedUpstreams(nil)
		}
	}

	return d.commitEntries(ctx, cfg, plan.Entries, plan.HostsDigest, plan.PlanID, plan.Results, actor, onHostsCommitted)
}

// DirectApply probes outside the mutation lock, then commits entries to hosts serialized via MutationCoordinator.
func (d *Daemon) DirectApply(ctx context.Context, req v1.ProbeJobRequest, rep JobReporter) (v1.ApplyOutcome, error) {
	src := req.Source
	if src == "" {
		src = "direct-apply"
	}
	plan, perr := d.BuildApplyPreview(ctx, req, rep)
	if perr != nil {
		return v1.ApplyOutcome{}, perr
	}
	var out v1.ApplyOutcome
	err := d.coordinator.Do(ctx, src, func() error {
		var cerr error
		out, cerr = d.commitPreviewPlanLocked(ctx, plan.PlanID, src)
		return cerr
	})
	return out, err
}

func (d *Daemon) commitEntries(
	ctx context.Context,
	cfg v1.Config,
	entries []v1.HostsEntry,
	expectedDigest string,
	planID string,
	results []v1.RuleProbeResult,
	actor string,
	onCommitted func(),
) (v1.ApplyOutcome, error) {
	outcome := v1.ApplyOutcome{
		Action:     "apply",
		PlanID:     planID,
		EntryCount: len(entries),
		Results:    results,
		AppliedAt:  time.Now().UTC(),
	}

	if err := d.hostsMgr.CanWrite(); err != nil {
		d.auditLog.Record("hosts.apply", actor, "error", err.Error(), nil)
		return outcome, v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, fmt.Sprintf("hosts file not writable: %v", err), false, nil)
	}

	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, entries, expectedDigest, cfg.Hosts.Backup); err != nil {
		d.auditLog.Record("hosts.apply", actor, "error", err.Error(), nil)
		if errors.Is(err, hosts.ErrDigestMismatch) {
			return outcome, v1.NewAPIError(v1.ErrCodePlanConflict, "hosts file changed externally since preview; generate a fresh preview", true, nil)
		}
		return outcome, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	outcome.HostsCommitted = true
	if onCommitted != nil {
		onCommitted()
	}
	d.planner.InvalidateAll()

	outcome.Flush = hosts.FlushDNS(ctx, cfg.Hosts)
	if outcome.Flush.Status == "failed" {
		outcome.PartialSuccess = true
		outcome.Warnings = append(outcome.Warnings, "DNS cache flush failed: "+outcome.Flush.Error)
	}

	if err := d.persistState(ctx, true, entries); err != nil {
		outcome.StateUpdated = false
		outcome.StateError = err.Error()
		outcome.PartialSuccess = true
		outcome.Warnings = append(outcome.Warnings, "state.json update failed: "+err.Error())
	} else {
		outcome.StateUpdated = true
	}

	outcome.Success = outcome.HostsCommitted && !outcome.PartialSuccess
	d.auditLog.Record("hosts.apply", actor, "ok", fmt.Sprintf("entries=%d flush=%s", len(entries), outcome.Flush.Status), map[string]any{"planId": planID, "entries": len(entries)})
	d.logs.Info("pipeline", fmt.Sprintf("Applied %d hosts entries (flush=%s, partial=%v)", len(entries), outcome.Flush.Status, outcome.PartialSuccess), nil)
	d.bus.Publish("hosts.applied", "", outcome)
	return outcome, nil
}

// RestoreHosts removes the managed block or restores the latest backup, serialized via MutationCoordinator.
func (d *Daemon) RestoreHosts(ctx context.Context, fromBackup bool) (v1.ApplyOutcome, error) {
	return d.restoreHostsInternal(ctx, fromBackup, "")
}

// RestoreHostsBackupByID restores a specific timestamped hosts backup by its safe filename ID.
func (d *Daemon) RestoreHostsBackupByID(ctx context.Context, backupID string) (v1.ApplyOutcome, error) {
	return d.restoreHostsInternal(ctx, true, backupID)
}

func (d *Daemon) restoreHostsInternal(ctx context.Context, fromBackup bool, backupID string) (v1.ApplyOutcome, error) {
	var outcome v1.ApplyOutcome
	err := d.coordinator.Do(ctx, "restore", func() error {
		cfg, _ := d.cfgStore.Snapshot()
		outcome = v1.ApplyOutcome{
			Action:    "restore",
			AppliedAt: time.Now().UTC(),
		}

		if err := d.hostsMgr.CanWrite(); err != nil {
			d.auditLog.Record("hosts.restore", "api", "error", err.Error(), nil)
			return v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, fmt.Sprintf("hosts file not writable: %v", err), false, nil)
		}

		var err error
		if backupID != "" {
			err = d.hostsMgr.RestoreBackupByID(ctx, backupID)
			if errors.Is(err, hosts.ErrNoBackup) {
				return v1.NewAPIError(v1.ErrCodeNotFound, "hosts backup not found: "+backupID, false, nil)
			}
			if err != nil {
				return v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
			}
		} else if fromBackup {
			err = d.hostsMgr.RestoreLatestBackup(ctx)
			if errors.Is(err, hosts.ErrNoBackup) {
				return v1.NewAPIError(v1.ErrCodeNotFound, "no hosts backup available", false, nil)
			}
		} else {
			err = d.hostsMgr.RemoveBlock(ctx, cfg.Hosts.Tag)
		}
		if err != nil {
			d.auditLog.Record("hosts.restore", "api", "error", err.Error(), nil)
			return v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
		}
		outcome.HostsCommitted = true
		d.setOptimizedUpstreams(nil)
		d.planner.InvalidateAll()

		outcome.Flush = hosts.FlushDNS(ctx, cfg.Hosts)
		if outcome.Flush.Status == "failed" {
			outcome.PartialSuccess = true
			outcome.Warnings = append(outcome.Warnings, "DNS cache flush failed: "+outcome.Flush.Error)
		}

		if err := d.persistState(ctx, true, nil); err != nil {
			outcome.StateError = err.Error()
			outcome.PartialSuccess = true
			outcome.Warnings = append(outcome.Warnings, "state.json update failed: "+err.Error())
		} else {
			outcome.StateUpdated = true
		}
		outcome.Success = outcome.HostsCommitted && !outcome.PartialSuccess
		d.auditLog.Record("hosts.restore", "api", "ok", fmt.Sprintf("fromBackup=%v backupId=%s flush=%s", fromBackup, backupID, outcome.Flush.Status), nil)
		d.logs.Info("pipeline", fmt.Sprintf("Restored hosts (fromBackup=%v, backupId=%s, flush=%s)", fromBackup, backupID, outcome.Flush.Status), nil)
		d.bus.Publish("hosts.restored", "", outcome)
		return nil
	})
	return outcome, err
}

// RunHealthCheck probes every currently active managed hosts entry per-(domain, ip, port).
func (d *Daemon) RunHealthCheck(ctx context.Context, rep JobReporter) (v1.HealthReport, error) {
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)

	portByRule := make(map[string]int, len(rules))
	for _, r := range rules {
		portByRule[r.ID] = catalog.EffectivePort(r)
	}

	entries := hStatus.Entries
	report := v1.HealthReport{
		CheckedAt: time.Now().UTC(),
		Total:     len(entries),
		Items:     make([]v1.HealthCheckItem, len(entries)),
	}
	if len(entries) == 0 {
		return report, nil
	}

	lim := d.currentLimiter()
	timeout := time.Duration(cfg.Probe.TimeoutMs) * time.Millisecond
	var done atomic.Int32
	var wg sync.WaitGroup

	for i, e := range entries {
		wg.Add(1)
		go func(idx int, ent v1.HostsEntry) {
			defer wg.Done()
			port := portByRule[ent.RuleID]
			if port <= 0 {
				port = 443
			}
			ipParsed := net.ParseIP(ent.IP)
			isLoopback := ipParsed != nil && ipParsed.IsLoopback()

			item := v1.HealthCheckItem{
				Domain:       ent.Domain,
				IP:           ent.IP,
				Port:         port,
				LoopbackOnly: isLoopback,
			}

			if !isLoopback {
				if _, pubOK := netguard.ParseRoutablePublicIP(ent.IP); !pubOK {
					item.Healthy = false
					item.Error = "non-public or unroutable IP rejected"
					report.Items[idx] = item
					c := int(done.Add(1))
					if rep != nil {
						rep.Progress("health", c, len(entries), fmt.Sprintf("Skipped %s (%s)", ent.Domain, ent.IP))
					}
					return
				}
			}

			tcpRes := netprobe.MeasureTCP(ctx, lim, ent.IP, port, 1, 1, timeout)
			item.TCPReachable = tcpRes.Reachable
			item.LatencyMs = tcpRes.MedianMs

			if !tcpRes.Reachable {
				item.Healthy = false
				item.Error = "TCP connection failed"
			} else if isLoopback {
				// Loopback entries reflect local proxy listener health, not direct upstream TLS.
				item.Healthy = d.proxySrv.Status().Running
				if !item.Healthy {
					item.Error = "local reverse proxy is stopped"
				}
			} else if cfg.Probe.TLSCheck {
				tlsRes := netprobe.VerifyTLS(ctx, lim, ent.IP, port, ent.Domain, timeout, nil)
				item.TLSValid = tlsRes.OK
				item.Healthy = tlsRes.OK
				if !tlsRes.OK {
					item.Error = tlsRes.Error
				}
			} else {
				item.Healthy = true
			}

			report.Items[idx] = item
			c := int(done.Add(1))
			if rep != nil {
				rep.Progress("health", c, len(entries), fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
			}
		}(i, e)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return report, err
	}
	for _, it := range report.Items {
		if it.Healthy {
			report.Healthy++
		} else {
			report.Unhealthy++
		}
	}
	return report, nil
}

func (d *Daemon) ensureProxyReadyForLoopback() error {
	st := d.proxySrv.Status()
	if !st.Running {
		return v1.NewAPIError(v1.ErrCodeProxyNotReady, "hosts.mode=loopback requires local reverse proxy to be running", false, nil)
	}
	if st.RestartRequired {
		return v1.NewAPIError(v1.ErrCodeProxyRestartRequired, "proxy config changed; restart proxy before writing loopback hosts", false, nil)
	}
	return nil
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
		if r, ok := byID[id]; ok {
			seen[id] = true
			out = append(out, r)
		}
	}
	return out
}

func loopbackEntriesForRules(selected []v1.Rule, loopbackIP string) []v1.HostsEntry {
	var entries []v1.HostsEntry
	seenDom := map[string]bool{}
	for _, r := range selected {
		for _, dom := range r.Domains {
			if !seenDom[dom] {
				seenDom[dom] = true
				entries = append(entries, v1.HostsEntry{
					Domain: dom,
					IP:     loopbackIP,
					RuleID: r.ID,
				})
			}
		}
	}
	return entries
}

func optimizedUpstreamsFromResults(results []v1.RuleProbeResult) map[string][]string {
	out := make(map[string][]string)
	for _, r := range results {
		for _, sel := range r.Selections {
			var ips []string
			if sel.IPv4 != "" {
				ips = append(ips, sel.IPv4)
			}
			if sel.IPv6 != "" {
				ips = append(ips, sel.IPv6)
			}
			if len(ips) > 0 {
				out[strings.ToLower(sel.Domain)] = ips
			}
		}
	}
	return out
}

func entriesFromResults(results []v1.RuleProbeResult) []v1.HostsEntry {
	var out []v1.HostsEntry
	seen := map[string]bool{}
	for _, r := range results {
		if r.SNIBlocked {
			continue
		}
		for _, sel := range r.Selections {
			if sel.IPv4 != "" {
				k := sel.Domain + "|v4"
				if !seen[k] {
					seen[k] = true
					out = append(out, v1.HostsEntry{Domain: sel.Domain, IP: sel.IPv4, RuleID: r.RuleID})
				}
			}
			if sel.IPv6 != "" {
				k := sel.Domain + "|v6"
				if !seen[k] {
					seen[k] = true
					out = append(out, v1.HostsEntry{Domain: sel.Domain, IP: sel.IPv6, RuleID: r.RuleID})
				}
			}
		}
	}
	return out
}

func (d *Daemon) mergeOptimizedUpstreams(activeEntries []v1.HostsEntry, fresh map[string][]string) {
	activeDomains := make(map[string]bool, len(activeEntries))
	for _, e := range activeEntries {
		activeDomains[strings.ToLower(strings.TrimSpace(e.Domain))] = true
	}
	d.snapMu.Lock()
	merged := make(map[string][]string, len(activeDomains))
	for dom, ips := range d.optimizedUpstreams {
		if activeDomains[dom] {
			merged[dom] = append([]string(nil), ips...)
		}
	}
	for dom, ips := range fresh {
		if len(ips) > 0 {
			merged[strings.ToLower(strings.TrimSpace(dom))] = append([]string(nil), ips...)
		}
	}
	d.optimizedUpstreams = merged
	d.snapMu.Unlock()
}

func mergeSubsetEntries(existing []v1.HostsEntry, selected []v1.Rule, fresh []v1.HostsEntry) []v1.HostsEntry {
	selRules := make(map[string]bool, len(selected))
	selDomains := make(map[string]bool)
	for _, r := range selected {
		selRules[r.ID] = true
		for _, dom := range r.Domains {
			selDomains[strings.ToLower(strings.TrimSpace(dom))] = true
		}
	}
	out := make([]v1.HostsEntry, 0, len(existing)+len(fresh))
	for _, e := range existing {
		if selRules[e.RuleID] || selDomains[strings.ToLower(strings.TrimSpace(e.Domain))] {
			continue
		}
		out = append(out, e)
	}
	out = append(out, fresh...)
	return out
}
