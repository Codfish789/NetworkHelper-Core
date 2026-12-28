package runtime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

type applyOptions struct {
	manualHostsVersion uint64
	background         bool
	preserveHealthy    bool
	unhealthyDomains   map[string]bool
}

func isBackgroundApplySource(src string) bool {
	return src == "scheduler" || src == "speed-scheduler" || src == "ip-auto-update" ||
		src == "startup-restore" || src == "netwatch" || strings.HasPrefix(src, "subscription:")
}

const drasticDropMinExistingEntries = 10

type computedPlan struct {
	plan       v1.ApplyPlan
	rulesVer   int64
	loopbackIP string
}

// computeApplyPlan probes (when needed) and builds an unstored ApplyPlan honoring active modes.
func (d *Daemon) computeApplyPlan(ctx context.Context, req v1.ProbeJobRequest, rep JobReporter) (computedPlan, error) {
	return d.computeApplyPlanWithOptions(ctx, req, applyOptions{background: isBackgroundApplySource(req.Source)}, rep)
}

func (d *Daemon) computeApplyPlanWithOptions(ctx context.Context, req v1.ProbeJobRequest, opts applyOptions, rep JobReporter) (computedPlan, error) {
	cfg, cfgVer := d.cfgStore.Snapshot()
	allRules, _, rulesVer := d.ruleStore.Snapshot()
	hostsStatus := d.hostsMgr.Inspect(cfg.Hosts)
	modeStatus := config.ModeStatus(cfg.Modes)

	if modeStatus.EffectiveMode == "disabled" {
		return computedPlan{}, v1.NewAPIError(v1.ErrCodeValidationFailed, "enable at least one mode: Hosts Optimize or SNI Guard", false, nil)
	}

	selectedRules := filterRules(allRules, req.RuleIDs)
	ruleByID := rulesByIDMap(allRules)
	var probeRules []v1.Rule
	anyLoopback := len(selectedRules) == 0 && cfg.Modes.SNIGuard
	for _, r := range selectedRules {
		switch effectiveRuleMode(r, cfg) {
		case "sni_guard":
			anyLoopback = true
		case "combined":
			probeRules = append(probeRules, r)
			anyLoopback = true
		default: // "hosts_optimize"
			probeRules = append(probeRules, r)
		}
	}

	if anyLoopback {
		if err := d.ensureProxyReadyForLoopback(); err != nil {
			return computedPlan{}, err
		}
	}

	var results []v1.RuleProbeResult

	if len(probeRules) > 0 {
		var probeIDs []string
		if len(req.RuleIDs) > 0 || len(probeRules) != len(selectedRules) {
			probeIDs = make([]string, len(probeRules))
			for i, r := range probeRules {
				probeIDs[i] = r.ID
			}
		}
		var err error
		results, err = d.evaluateRulesInternal(ctx, probeIDs, req.Fresh, req.WithSpeed, opts.background, rep)
		if err != nil {
			return computedPlan{}, err
		}
	}
	entries, planWarnings, err := d.selectionEntries(cfg, selectedRules, results, req, opts, hostsStatus.Entries)
	if err != nil {
		return computedPlan{}, err
	}

	skippedRules := skippedCandidateRulesForRules(cfg, ruleByID, results)
	diff, summary := hosts.ComputeDiff(hostsStatus.Entries, entries)
	plan := v1.ApplyPlan{
		SelectedRuleIDs:    slices.Clone(req.RuleIDs),
		Force:              req.Force,
		Mode:               cfg.Hosts.Mode,
		Modes:              modeStatus,
		ConfigVersion:      cfgVer,
		RulesVersion:       rulesVer,
		HostsDigest:        hostsStatus.Digest,
		Entries:            entries,
		Changes:            diff,
		Results:            results,
		Summary:            summary,
		SkippedNoCandidate: len(skippedRules),
		SkippedRules:       skippedRules,
		Warnings:           planWarnings,
	}
	return computedPlan{
		plan:       plan,
		rulesVer:   rulesVer,
		loopbackIP: cfg.Hosts.LoopbackIP,
	}, nil
}

// BuildApplyPreview builds and registers a single-use 5m ApplyPlan in the shared user PlanRegistry.
func (d *Daemon) BuildApplyPreview(ctx context.Context, req v1.ProbeJobRequest, rep JobReporter) (v1.ApplyPlan, error) {
	start := time.Now()
	cp, err := d.computeApplyPlan(ctx, req, rep)
	if err != nil {
		return v1.ApplyPlan{}, err
	}
	stored := d.planner.Store(cp.plan)
	d.logs.Info("pipeline", fmt.Sprintf("Generated apply preview %s", stored.PlanID), map[string]any{
		"planId":     stored.PlanID,
		"mode":       stored.Modes.EffectiveMode,
		"entries":    len(stored.Entries),
		"added":      stored.Summary.Added,
		"replaced":   stored.Summary.Replaced,
		"removed":    stored.Summary.Removed,
		"unchanged":  stored.Summary.Unchanged,
		"durationMs": time.Since(start).Milliseconds(),
	})
	return stored, nil
}

// CommitPreviewPlan commits a previously generated ApplyPlan atomically inside MutationCoordinator + OS hosts lock.
func (d *Daemon) CommitPreviewPlan(ctx context.Context, planID string) (v1.ApplyOutcome, error) {
	d.cancelStartupRestore()
	d.configPatchMu.Lock()
	defer d.configPatchMu.Unlock()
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
	allRules, _, rulesVer := d.ruleStore.Snapshot()

	plan, err := d.planner.ValidateForCommit(planID, cfgVer, rulesVer)
	if err != nil {
		return v1.ApplyOutcome{}, err
	}
	selected := filterRules(allRules, plan.SelectedRuleIDs)
	if anyRulesNeedLoopback(selected, cfg) {
		d.proxyOpMu.Lock()
		defer d.proxyOpMu.Unlock()
		if err := d.ensureProxyReadyForLoopback(); err != nil {
			return v1.ApplyOutcome{}, err
		}
	}
	liveHosts := d.hostsMgr.Inspect(cfg.Hosts)
	if plan.HostsDigest != "" && liveHosts.Digest != plan.HostsDigest {
		d.auditLog.Record("hosts.apply", actor, "error", hosts.ErrDigestMismatch.Error(), nil)
		return v1.ApplyOutcome{}, v1.NewAPIError(v1.ErrCodePlanConflict, "hosts file changed externally since preview; generate a fresh preview", true, nil)
	}
	req := v1.ProbeJobRequest{RuleIDs: plan.SelectedRuleIDs, Force: plan.Force}
	if len(plan.Results) > 0 {
		check, _, err := d.selectionEntries(cfg, selected, plan.Results, req, applyOptions{}, liveHosts.Entries)
		if err != nil {
			return v1.ApplyOutcome{}, err
		}
		if !slices.Equal(check, plan.Entries) {
			return v1.ApplyOutcome{}, v1.NewAPIError(v1.ErrCodePlanConflict, "hosts selection changed since preview; generate a new preview", true, nil)
		}
	}
	onHostsCommitted := func() {
		d.planner.MarkConsumed(planID)
		d.applyRouting(cfg, allRules, req, plan.Entries, plan.Results)
	}
	out, err := d.commitEntries(ctx, cfg, allRules, plan.Entries, plan.HostsDigest, plan.PlanID, plan.Results, actor, onHostsCommitted)
	out.Warnings = append(out.Warnings, plan.Warnings...)
	return out, err
}

// DirectApply probes outside the mutation lock without storing an intermediate entry in the
// shared user PlanRegistry, then commits atomically inside MutationCoordinator. This prevents
// concurrent PlanRegistry.InvalidateAll() calls (from background schedulers, IP updates, or
// subscription syncs) from wiping an in-flight direct apply after probing completes.
func (d *Daemon) DirectApply(ctx context.Context, req v1.ProbeJobRequest, rep JobReporter) (v1.ApplyOutcome, error) {
	return d.directApplyWithOptions(ctx, req, applyOptions{background: isBackgroundApplySource(req.Source)}, rep)
}

func (d *Daemon) directApplyWithOptions(ctx context.Context, req v1.ProbeJobRequest, opts applyOptions, rep JobReporter) (v1.ApplyOutcome, error) {
	opts.manualHostsVersion = d.manualHostsVersion.Load()
	src := req.Source
	if src == "" {
		src = "direct-apply"
	}
	if src != "startup-restore" {
		d.cancelStartupRestore()
	}
	cp, perr := d.computeApplyPlanWithOptions(ctx, req, opts, rep)
	if perr != nil {
		return v1.ApplyOutcome{}, perr
	}
	return d.commitSelection(ctx, req, opts, cp.plan.Results, cp.plan.Modes.EffectiveMode, cp.rulesVer, cp.loopbackIP, cp.plan.ConfigVersion)
}

// selectionEntries is shared by previews and the locked direct/speed paths. Re-run it
// against the current hosts block when committing a direct apply: unrelated entries may
// have changed while probing. A dynamic result cannot stand in for a hosts mapping.
func (d *Daemon) selectionEntries(cfg v1.Config, selected []v1.Rule, results []v1.RuleProbeResult,
	req v1.ProbeJobRequest, opts applyOptions, existing []v1.HostsEntry,
) ([]v1.HostsEntry, []string, error) {
	idx := d.currentRuleIndex()
	selected = idx.ownedRules(selected)
	results = idx.ownedResults(results)
	var sniOnly []v1.Rule
	verified := make(map[string]bool)
	probedIDs := make(map[string]bool, len(results))
	for _, res := range results {
		probedIDs[res.RuleID] = true
	}
	for _, r := range selected {
		if effectiveRuleMode(r, cfg) == "sni_guard" {
			sniOnly = append(sniOnly, r)
			continue
		}
		if !probedIDs[r.ID] {
			continue
		}
		for _, raw := range r.Domains {
			if dom := writableDomain(r, raw); dom != "" {
				verified[dom] = true
			}
		}
	}
	probed := entriesForResultsByRuleMode(results, rulesByIDMap(selected), cfg)
	var warnings []string
	if !req.Force && len(probed) == 0 && len(verified) > 0 {
		for _, e := range existing {
			if verified[strings.ToLower(strings.TrimSpace(e.Domain))] {
				probed = append(probed, e)
			}
		}
		if len(probed) > 0 {
			if !anyResultHasSelections(results) && len(sniOnly) == 0 {
				return nil, nil, zeroCandidatesPreserveError(len(probed))
			}
			warnings = append(warnings, fmt.Sprintf("no verified exact domains; preserved %d existing hosts entries", len(probed)))
		}
	}
	fresh := appendUniqueHostsEntries(probed, loopbackEntriesForRulesWithConfig(sniOnly, cfg.Hosts))
	if req.Source == "startup-restore" && len(req.RuleIDs) == 0 && len(results) > 0 {
		// Shutdown retains direct mappings. A successful direct probe must
		// not mask a failed loopback restore and clear the pending flag.
		var loopback []v1.Rule
		for _, r := range selected {
			if ruleNeedsLoopback(r, cfg) {
				loopback = append(loopback, r)
			}
		}
		restored := make(map[string]bool)
		for _, e := range fresh {
			if addr, err := netip.ParseAddr(e.IP); err == nil && addr.IsLoopback() {
				restored[e.Domain] = true
			}
		}
		expected := d.expectedStartupRestoreCount(loopback)
		if expected > 0 && len(restored) == 0 {
			return nil, nil, zeroCandidatesPreserveError(expected)
		}
		if !req.Force && expected >= drasticDropMinExistingEntries && len(restored)*2 < expected {
			return nil, nil, partialStartupRestoreError(len(restored), expected)
		}
	}
	if len(req.RuleIDs) > 0 {
		if opts.preserveHealthy {
			return mergeRecoverySubsetEntries(existing, selected, fresh, opts.unhealthyDomains), warnings, nil
		}
		return mergeSubsetEntries(existing, selected, fresh), warnings, nil
	}
	if !req.Force && len(results) > 0 {
		if protected, kept, n := applyDrasticDropProtection(existing, selected, fresh); kept > 0 {
			warnings = append(warnings, fmt.Sprintf("full apply yielded %d/%d entries (>50%% drop); preserved %d existing entries for transient no_candidate rules (pass force=true to shrink)", len(fresh), n, kept))
			return protected, warnings, nil
		}
	}
	return fresh, warnings, nil
}

func (d *Daemon) commitSelection(ctx context.Context, req v1.ProbeJobRequest, opts applyOptions,
	results []v1.RuleProbeResult, expectedMode string, expectedRulesVer int64, expectedLoopbackIP string, expectedCfgVer int64,
) (v1.ApplyOutcome, error) {
	actor := req.Source
	if actor == "" {
		actor = "direct-apply"
	}
	// Configuration changes can themselves stop the proxy via the coordinator.
	// Keep the same lock order and never hold either lock while probing.
	d.configPatchMu.Lock()
	defer d.configPatchMu.Unlock()
	var out v1.ApplyOutcome
	err := d.coordinator.Do(ctx, actor, func() error {
		// A restore or raw hosts edit wins over jobs that were already in
		// flight, including dynamic-only jobs with an unchanged file digest.
		if d.manualHostsVersion.Load() != opts.manualHostsVersion {
			return v1.NewAPIError(v1.ErrCodePlanConflict, "hosts were restored or edited during apply; retry", true, nil)
		}
		cfg, cfgVer := d.cfgStore.Snapshot()
		allRules, _, rulesVer := d.ruleStore.Snapshot()
		mode := config.EffectiveMode(cfg.Modes)
		if mode == "disabled" {
			return v1.NewAPIError(v1.ErrCodeValidationFailed, "enable at least one mode: Hosts Optimize or SNI Guard", false, nil)
		}
		if mode != expectedMode {
			return v1.NewAPIError(v1.ErrCodePlanConflict, "operating mode changed during apply; retry", true, map[string]any{
				"planMode": expectedMode, "currentMode": mode,
			})
		}
		if rulesVer != expectedRulesVer {
			return v1.NewAPIError(v1.ErrCodePlanConflict, "rules changed during apply; retry", true, map[string]any{
				"planRulesVersion": expectedRulesVer, "currentRulesVersion": rulesVer,
			})
		}
		if cfg.Hosts.LoopbackIP != expectedLoopbackIP {
			return v1.NewAPIError(v1.ErrCodePlanConflict, "loopbackIP changed during apply; retry", true, map[string]any{
				"planLoopbackIP": expectedLoopbackIP, "currentLoopbackIP": cfg.Hosts.LoopbackIP,
			})
		}
		if cfgVer != expectedCfgVer {
			return v1.NewAPIError(v1.ErrCodePlanConflict, "configuration changed during apply; retry", true, map[string]any{
				"planConfigVersion": expectedCfgVer, "currentConfigVersion": cfgVer,
			})
		}
		selected := filterRules(allRules, req.RuleIDs)
		if anyRulesNeedLoopback(selected, cfg) {
			d.proxyOpMu.Lock()
			defer d.proxyOpMu.Unlock()
			if err := d.ensureProxyReadyForLoopback(); err != nil {
				return err
			}
		}
		live := d.hostsMgr.Inspect(cfg.Hosts)
		entries, warnings, err := d.selectionEntries(cfg, selected, results, req, opts, live.Entries)
		if err != nil {
			return err
		}
		onCommitted := func() {
			d.applyRouting(cfg, allRules, req, entries, results)
		}
		out, err = d.commitEntries(ctx, cfg, allRules, entries, live.Digest, "", results, actor, onCommitted)
		for _, msg := range warnings {
			d.logs.Warn("pipeline", msg, map[string]any{"actor": actor})
		}
		out.Warnings = append(out.Warnings, warnings...)
		return err
	})
	return out, err
}

func (d *Daemon) commitEntries(
	ctx context.Context,
	cfg v1.Config,
	allRules []v1.Rule,
	entries []v1.HostsEntry,
	expectedDigest string,
	planID string,
	results []v1.RuleProbeResult,
	actor string,
	onCommitted func(),
) (v1.ApplyOutcome, error) {
	start := time.Now()
	beforeHosts := d.hostsMgr.Inspect(cfg.Hosts)
	_, diffSummary := hosts.ComputeDiff(beforeHosts.Entries, entries)
	skippedRules := skippedCandidateRulesForRules(cfg, rulesByIDMap(allRules), results)
	outcome := v1.ApplyOutcome{
		Action:             "apply",
		PlanID:             planID,
		EntryCount:         len(entries),
		SkippedNoCandidate: len(skippedRules),
		SkippedRules:       skippedRules,
		Results:            results,
		AppliedAt:          time.Now().UTC(),
	}

	var caWarning string
	if (cfg.Modes.SNIGuard || anyEntriesAreLoopback(entries)) && anyRuleRequiresMITM(allRules, cfg) {
		ca := d.CAStatus(ctx)
		if ca.SystemUntrusted {
			msg := "local Root CA is explicitly distrusted in the OS trust store; refusing to commit loopback hosts"
			if ca.SystemTrustDetail != "" {
				msg += " (" + ca.SystemTrustDetail + ")"
			}
			d.auditLog.Record("hosts.apply", actor, "error", msg, nil)
			return outcome, v1.NewAPIError(v1.ErrCodeProxyNotReady, msg, false, nil)
		}
		if !ca.SystemTrusted {
			caWarning = "Local Root CA is not installed in the OS trust store; HTTPS connections routed through SNI Guard will fail certificate verification until the CA is trusted."
		}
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
	if caWarning != "" {
		outcome.Warnings = append(outcome.Warnings, caWarning)
	}
	if onCommitted != nil {
		onCommitted()
	}
	outcome.DynamicEntryCount = d.dynamicEntryCount(cfg, d.proxySrv.Status().Running)
	d.planner.InvalidateAll()

	outcome.Flush = hosts.FlushDNS(ctx, cfg.Hosts)
	if outcome.Flush.Status == "failed" {
		outcome.PartialSuccess = true
		outcome.Warnings = append(outcome.Warnings, "DNS cache flush failed: "+outcome.Flush.Error)
	}

	d.setRestoreOnStartup(false)
	if d.history != nil {
		d.history.Add(historyPointFromResults("apply", results, len(entries)))
	}
	if err := d.persistState(ctx, true, true, entries); err != nil {
		outcome.StateUpdated = false
		outcome.StateError = err.Error()
		outcome.PartialSuccess = true
		outcome.Warnings = append(outcome.Warnings, "state.json update failed: "+err.Error())
	} else {
		outcome.StateUpdated = true
	}

	outcome.Success = outcome.HostsCommitted && !outcome.PartialSuccess
	d.auditLog.Record("hosts.apply", actor, "ok", fmt.Sprintf("entries=%d flush=%s", len(entries), outcome.Flush.Status), map[string]any{"planId": planID, "entries": len(entries)})
	logFields := map[string]any{
		"actor":        actor,
		"planId":       planID,
		"entries":      len(entries),
		"added":        diffSummary.Added,
		"replaced":     diffSummary.Replaced,
		"removed":      diffSummary.Removed,
		"flushStatus":  outcome.Flush.Status,
		"flushSuccess": outcome.Flush.Status == "ok",
		"partial":      outcome.PartialSuccess,
		"durationMs":   time.Since(start).Milliseconds(),
	}
	if len(skippedRules) > 0 {
		logFields["skippedNoCandidate"] = len(skippedRules)
		shown := skippedRules
		if len(shown) > 10 {
			shown = shown[:10]
		}
		logFields["skippedRules"] = strings.Join(shown, ",")
	}
	d.logs.Info("pipeline", fmt.Sprintf("Applied %d hosts entries", len(entries)), logFields)
	d.bus.Publish("hosts.applied", "", outcome)
	return outcome, nil
}

// RestoreHosts removes the managed block or restores the latest backup, serialized via MutationCoordinator.
func (d *Daemon) RestoreHosts(ctx context.Context, fromBackup bool) (v1.ApplyOutcome, error) {
	return d.restoreHostsInternal(ctx, fromBackup, "", false)
}

// RestoreHostsWithOptions removes the managed block or restores the latest or initial backup.
func (d *Daemon) RestoreHostsWithOptions(ctx context.Context, fromBackup, restoreInitial bool) (v1.ApplyOutcome, error) {
	return d.restoreHostsInternal(ctx, fromBackup, "", restoreInitial)
}

// RestoreHostsBackupByID restores a specific timestamped hosts backup by its safe filename ID.
func (d *Daemon) RestoreHostsBackupByID(ctx context.Context, backupID string) (v1.ApplyOutcome, error) {
	return d.restoreHostsInternal(ctx, true, backupID, false)
}

// ReadHostsRaw returns the raw system hosts file content and metadata for manual inspection/editing.
func (d *Daemon) ReadHostsRaw() (v1.HostsRawDocument, error) {
	raw, err := d.hostsMgr.Read()
	if err != nil {
		if os.IsPermission(err) {
			return v1.HostsRawDocument{}, v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, fmt.Sprintf("hosts file not readable: %v", err), false, nil)
		}
		return v1.HostsRawDocument{}, v1.NewAPIError(v1.ErrCodeInternalError, fmt.Sprintf("read hosts file: %v", err), false, nil)
	}
	return v1.HostsRawDocument{
		Path:      d.hostsMgr.Path(),
		Writable:  d.hostsMgr.CanWrite() == nil,
		Digest:    hosts.Digest(raw),
		SizeBytes: int64(len(raw)),
		Content:   string(raw),
	}, nil
}

// WriteHostsRaw validates and atomically writes raw hosts content, serialized via MutationCoordinator.
func (d *Daemon) WriteHostsRaw(ctx context.Context, req v1.HostsRawWriteRequest) (v1.ApplyOutcome, error) {
	d.cancelStartupRestore()
	if err := hosts.ValidateRawHosts(req.Content); err != nil {
		d.auditLog.Record("hosts.manual_write", "api", "error", err.Error(), nil)
		return v1.ApplyOutcome{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}
	cfgPre, _ := d.cfgStore.Snapshot()
	if _, err := hosts.ParseManaged([]byte(req.Content), cfgPre.Hosts.Tag); err != nil {
		d.auditLog.Record("hosts.manual_write", "api", "error", err.Error(), nil)
		return v1.ApplyOutcome{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}

	start := time.Now()
	var outcome v1.ApplyOutcome
	err := d.coordinator.Do(ctx, "hosts:manual_write", func() error {
		cfg, _ := d.cfgStore.Snapshot()
		outcome = v1.ApplyOutcome{
			Action:    "manual",
			AppliedAt: time.Now().UTC(),
		}

		if _, err := hosts.ParseManaged([]byte(req.Content), cfg.Hosts.Tag); err != nil {
			d.auditLog.Record("hosts.manual_write", "api", "error", err.Error(), nil)
			return v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
		}

		expectedDigest := strings.TrimSpace(req.ExpectedDigest)
		if _, serr := os.Lstat(d.hostsMgr.Path()); serr == nil {
			if expectedDigest == "" {
				msg := "expectedDigest is required when updating an existing hosts file"
				d.auditLog.Record("hosts.manual_write", "api", "error", msg, nil)
				return v1.NewAPIError(v1.ErrCodeValidationFailed, msg, false, nil)
			}
		} else if os.IsNotExist(serr) {
			msg := fmt.Sprintf("hosts file not found: %v", serr)
			d.auditLog.Record("hosts.manual_write", "api", "error", msg, nil)
			return v1.NewAPIError(v1.ErrCodeNotFound, msg, false, nil)
		} else {
			d.auditLog.Record("hosts.manual_write", "api", "error", serr.Error(), nil)
			return v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, fmt.Sprintf("hosts file not accessible: %v", serr), false, nil)
		}

		if err := d.hostsMgr.CanWrite(); err != nil {
			d.auditLog.Record("hosts.manual_write", "api", "error", err.Error(), nil)
			return v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, fmt.Sprintf("hosts file not writable: %v", err), false, nil)
		}

		createBackup := cfg.Hosts.Backup
		if req.CreateBackup != nil {
			createBackup = *req.CreateBackup
		}
		flushDNS := cfg.Hosts.FlushDNS
		if req.FlushDNS != nil {
			flushDNS = *req.FlushDNS
		}

		newDigest, werr := d.hostsMgr.WriteRaw(ctx, req.Content, expectedDigest, createBackup)
		if werr != nil {
			d.auditLog.Record("hosts.manual_write", "api", "error", werr.Error(), nil)
			if errors.Is(werr, hosts.ErrDigestMismatch) {
				return v1.NewAPIError(v1.ErrCodeVersionConflict, "hosts file modified externally since last read; reload and retry", true, nil)
			}
			return v1.NewAPIError(v1.ErrCodeInternalError, werr.Error(), false, nil)
		}

		outcome.HostsCommitted = true
		d.manualHostsVersion.Add(1)
		d.planner.InvalidateAll()

		inspected := d.hostsMgr.Inspect(cfg.Hosts)
		outcome.EntryCount = inspected.EntryCount
		d.keepAppliedRoutes(inspected.Entries, cfg, false)
		outcome.DynamicEntryCount = d.dynamicEntryCount(cfg, d.proxySrv.Status().Running)

		if flushDNS {
			flushCfg := cfg.Hosts
			flushCfg.FlushDNS = true
			outcome.Flush = hosts.FlushDNS(ctx, flushCfg)
			if outcome.Flush.Status == "failed" {
				outcome.PartialSuccess = true
				outcome.Warnings = append(outcome.Warnings, "DNS cache flush failed: "+outcome.Flush.Error)
			}
		} else {
			outcome.Flush = v1.FlushResult{Status: "skipped"}
		}

		d.setRestoreOnStartup(false)
		if serr := d.persistState(ctx, true, true, inspected.Entries); serr != nil {
			outcome.StateUpdated = false
			outcome.StateError = serr.Error()
			outcome.PartialSuccess = true
			outcome.Warnings = append(outcome.Warnings, "state.json update failed: "+serr.Error())
		} else {
			outcome.StateUpdated = true
		}

		outcome.Success = outcome.HostsCommitted && !outcome.PartialSuccess
		d.auditLog.Record(
			"hosts.manual_write",
			"api",
			"ok",
			fmt.Sprintf("digest=%s entries=%d backup=%v flush=%s", newDigest, inspected.EntryCount, createBackup, outcome.Flush.Status),
			map[string]any{"digest": newDigest, "entries": inspected.EntryCount, "backup": createBackup},
		)
		d.logs.Info("pipeline", "Manual hosts write committed", map[string]any{
			"entries":      inspected.EntryCount,
			"backup":       createBackup,
			"flushStatus":  outcome.Flush.Status,
			"flushSuccess": outcome.Flush.Status == "ok",
			"partial":      outcome.PartialSuccess,
			"durationMs":   time.Since(start).Milliseconds(),
		})
		d.bus.Publish("hosts.applied", "", outcome)
		return nil
	})
	return outcome, err
}

func (d *Daemon) restoreHostsInternal(ctx context.Context, fromBackup bool, backupID string, restoreInitial bool) (v1.ApplyOutcome, error) {
	var outcome v1.ApplyOutcome
	err := d.coordinator.Do(ctx, "restore", func() error {
		var rerr error
		if restoreInitial {
			outcome, rerr = d.restoreHostsInitialLocked(ctx, "api")
			return rerr
		}
		outcome, rerr = d.restoreHostsLocked(ctx, fromBackup, backupID, "api", false)
		return rerr
	})
	return outcome, err
}

func (d *Daemon) restoreHostsInitialLocked(ctx context.Context, actor string) (v1.ApplyOutcome, error) {
	return d.restoreHostsLocked(ctx, true, "__initial__", actor, false)
}

// restoreHostsLocked performs hosts restoration while the caller already holds d.coordinator.
// When preserveForRestart is true (graceful shutdown cleanup), optimizedUpstreams and lastAppliedAt
// are kept and RestoreOnStartup is persisted so the next startup automatically restores loopback
// entries once the local proxy is running.
func (d *Daemon) restoreHostsLocked(ctx context.Context, fromBackup bool, backupID, actor string, preserveForRestart bool) (v1.ApplyOutcome, error) {
	if actor == "" {
		actor = "api"
	}
	start := time.Now()
	cfg, _ := d.cfgStore.Snapshot()
	outcome := v1.ApplyOutcome{
		Action:    "restore",
		AppliedAt: time.Now().UTC(),
	}

	if err := d.hostsMgr.CanWrite(); err != nil {
		d.auditLog.Record("hosts.restore", actor, "error", err.Error(), nil)
		return outcome, v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, fmt.Sprintf("hosts file not writable: %v", err), false, nil)
	}

	var err error
	var retained []v1.HostsEntry
	stoppingProxy := actor == "proxy"
	if preserveForRestart || stoppingProxy {
		// Keep direct mappings in mixed mode. Compare the digest under the OS
		// lock so a concurrent manual edit cannot be overwritten by cleanup.
		current := d.hostsMgr.Inspect(cfg.Hosts)
		for _, e := range current.Entries {
			ip, parseErr := netip.ParseAddr(strings.TrimSpace(e.IP))
			if parseErr == nil && !ip.IsLoopback() {
				retained = append(retained, e)
			}
		}
		err = d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, retained, current.Digest, false)
		outcome.EntryCount = len(retained)
	} else if backupID == "__initial__" {
		err = d.hostsMgr.RestoreInitialBackup(ctx)
		if errors.Is(err, hosts.ErrNoBackup) {
			return outcome, v1.NewAPIError(v1.ErrCodeNotFound, "no initial hosts backup available", false, nil)
		}
	} else if backupID != "" {
		err = d.hostsMgr.RestoreBackupByID(ctx, backupID)
		if errors.Is(err, hosts.ErrNoBackup) {
			return outcome, v1.NewAPIError(v1.ErrCodeNotFound, "hosts backup not found: "+backupID, false, nil)
		}
		if err != nil {
			return outcome, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
		}
	} else if fromBackup {
		err = d.hostsMgr.RestoreLatestBackup(ctx)
		if errors.Is(err, hosts.ErrNoBackup) {
			return outcome, v1.NewAPIError(v1.ErrCodeNotFound, "no hosts backup available", false, nil)
		}
	} else {
		err = d.hostsMgr.RemoveBlock(ctx, cfg.Hosts.Tag)
	}
	if err != nil {
		d.auditLog.Record("hosts.restore", actor, "error", err.Error(), nil)
		return outcome, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	outcome.HostsCommitted = true
	if !preserveForRestart {
		d.cancelStartupRestore()
		d.manualHostsVersion.Add(1)
		if stoppingProxy {
			d.keepAppliedRoutes(retained, cfg, true)
		} else {
			d.setOptimizedUpstreams(nil)
		}
	}
	d.setRestoreOnStartup(preserveForRestart)
	outcome.DynamicEntryCount = d.dynamicEntryCount(cfg, d.proxySrv.Status().Running)
	d.planner.InvalidateAll()

	outcome.Flush = hosts.FlushDNS(ctx, cfg.Hosts)
	if outcome.Flush.Status == "failed" {
		outcome.PartialSuccess = true
		outcome.Warnings = append(outcome.Warnings, "DNS cache flush failed: "+outcome.Flush.Error)
	}

	if err := d.persistState(ctx, !preserveForRestart, true, retained); err != nil {
		outcome.StateError = err.Error()
		outcome.PartialSuccess = true
		outcome.Warnings = append(outcome.Warnings, "state.json update failed: "+err.Error())
	} else {
		outcome.StateUpdated = true
	}
	outcome.Success = outcome.HostsCommitted && !outcome.PartialSuccess
	d.auditLog.Record("hosts.restore", actor, "ok", fmt.Sprintf("fromBackup=%v backupId=%s preserveForRestart=%v flush=%s", fromBackup, backupID, preserveForRestart, outcome.Flush.Status), nil)
	d.logs.Info("pipeline", "Restored hosts", map[string]any{
		"actor":              actor,
		"fromBackup":         fromBackup,
		"backupId":           backupID,
		"preserveForRestart": preserveForRestart,
		"flushStatus":        outcome.Flush.Status,
		"flushSuccess":       outcome.Flush.Status == "ok",
		"partial":            outcome.PartialSuccess,
		"durationMs":         time.Since(start).Milliseconds(),
	})
	d.bus.Publish("hosts.restored", "", outcome)
	return outcome, nil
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

func modeRequiresVerifiedCandidates(mode string) bool {
	return mode == "hosts_optimize" || mode == "combined"
}

func verifiedEntriesFromResults(mode string, results []v1.RuleProbeResult, loopbackIP string) []v1.HostsEntry {
	if mode == "combined" {
		return loopbackEntriesFromResults(results, loopbackIP)
	}
	return entriesFromResults(results)
}

// writableDomain is the only policy for whether a rule target can appear in
// hosts. A negative match is local to this rule, so other rules can still own it.
func writableDomain(rule v1.Rule, raw string) string {
	dom := netguard.NormalizeRuleDomainPattern(raw)
	if !netguard.IsStaticExactDomain(dom) {
		return ""
	}
	for _, ex := range rule.ExcludeDomains {
		if netguard.MatchRuleDomain(ex, dom) {
			return ""
		}
	}
	return dom
}

func entriesForResultsByRuleMode(results []v1.RuleProbeResult, ruleByID map[string]v1.Rule, cfg v1.Config) []v1.HostsEntry {
	type key struct {
		domain string
		v6     bool
	}
	seen := make(map[key]bool, len(results))
	out := make([]v1.HostsEntry, 0, len(results))
	for _, r := range results {
		if r.SNIBlocked || (r.Status != "" && r.Status != "ok" && r.Status != "reused") {
			continue
		}
		rule := ruleByID[r.RuleID]
		mode := effectiveRuleMode(rule, cfg)
		// SNI-only rules are generated from the rule, independently of probes.
		if mode == "sni_guard" {
			continue
		}
		for _, sel := range r.Selections {
			dom := writableDomain(rule, sel.Domain)
			if dom == "" || (sel.IPv4 == "" && sel.IPv6 == "") {
				continue
			}
			add := func(ip string) {
				if ip == "" {
					return
				}
				k := key{dom, strings.Contains(ip, ":")}
				if !seen[k] {
					seen[k] = true
					out = append(out, v1.HostsEntry{Domain: sel.Domain, IP: ip, RuleID: r.RuleID})
				}
			}
			if mode == "combined" {
				add(cfg.Hosts.LoopbackIP)
				if cfg.Hosts.DualStackLoopback {
					add("::1")
				}
			} else {
				add(sel.IPv4)
				add(sel.IPv6)
			}
		}
	}
	return out
}

func loopbackEntriesForRulesWithConfig(selected []v1.Rule, hCfg v1.HostsConfig) []v1.HostsEntry {
	entries := loopbackEntriesForRules(selected, hCfg.LoopbackIP)
	if hCfg.DualStackLoopback {
		return hosts.ExpandDualStackLoopback(entries, hCfg.LoopbackIP)
	}
	return entries
}

func appendUniqueHostsEntries(dst, extra []v1.HostsEntry) []v1.HostsEntry {
	if len(extra) == 0 {
		return dst
	}
	seen := make(map[string]bool, len(dst)+len(extra))
	for _, e := range dst {
		key := strings.ToLower(strings.TrimSpace(e.Domain)) + "|" + netprobe.IPFamily(e.IP)
		seen[key] = true
	}
	for _, e := range extra {
		if !netguard.IsStaticExactDomain(e.Domain) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(e.Domain)) + "|" + netprobe.IPFamily(e.IP)
		if !seen[key] {
			seen[key] = true
			dst = append(dst, e)
		}
	}
	return dst
}

func anyResultHasSelections(results []v1.RuleProbeResult) bool {
	for _, r := range results {
		if r.SNIBlocked || (r.Status != "" && r.Status != "ok" && r.Status != "reused") {
			continue
		}
		for _, sel := range r.Selections {
			if sel.IPv4 != "" || sel.IPv6 != "" {
				return true
			}
		}
	}
	return false
}

func loopbackEntriesFromResults(results []v1.RuleProbeResult, loopbackIP string) []v1.HostsEntry {
	var out []v1.HostsEntry
	seen := map[string]bool{}
	for _, r := range results {
		if r.SNIBlocked || (r.Status != "" && r.Status != "ok" && r.Status != "reused") {
			continue
		}
		for _, sel := range r.Selections {
			if sel.IPv4 == "" && sel.IPv6 == "" {
				continue
			}
			norm := strings.ToLower(strings.TrimSpace(sel.Domain))
			if norm == "" || !netguard.IsStaticExactDomain(norm) || seen[norm] {
				continue
			}
			seen[norm] = true
			out = append(out, v1.HostsEntry{
				Domain: sel.Domain,
				IP:     loopbackIP,
				RuleID: r.RuleID,
			})
		}
	}
	return out
}

func skippedCandidateRulesFromResults(mode string, results []v1.RuleProbeResult) []string {
	if !modeRequiresVerifiedCandidates(mode) || len(results) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range results {
		if r.Status != "no_candidate" && r.Status != "sni_blocked" {
			continue
		}
		if r.RuleID == "" || seen[r.RuleID] {
			continue
		}
		seen[r.RuleID] = true
		out = append(out, r.RuleID)
	}
	sort.Strings(out)
	return out
}

func skippedCandidateRulesForRules(cfg v1.Config, ruleByID map[string]v1.Rule, results []v1.RuleProbeResult) []string {
	if len(results) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range results {
		if !modeRequiresVerifiedCandidates(effectiveRuleMode(ruleByID[r.RuleID], cfg)) {
			continue
		}
		if r.Status != "no_candidate" && r.Status != "sni_blocked" {
			continue
		}
		if r.RuleID == "" || seen[r.RuleID] {
			continue
		}
		seen[r.RuleID] = true
		out = append(out, r.RuleID)
	}
	sort.Strings(out)
	return out
}

func loopbackEntriesForRules(selected []v1.Rule, loopbackIP string) []v1.HostsEntry {
	var entries []v1.HostsEntry
	seenDom := map[string]bool{}
	for _, r := range selected {
		for _, dom := range r.Domains {
			norm := writableDomain(r, dom)
			if norm != "" && !seenDom[norm] {
				seenDom[norm] = true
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

const maxOptimizedUpstreamsPerDomain = 4

func rulesByIDMap(rules []v1.Rule) map[string]v1.Rule {
	if len(rules) == 0 {
		return nil
	}
	m := make(map[string]v1.Rule, len(rules))
	for _, r := range rules {
		m[r.ID] = r
	}
	return m
}

func optimizedUpstreamsFromResults(results []v1.RuleProbeResult, tlsCheck bool, rulesByID map[string]v1.Rule) map[string][]string {
	return (*ruleIndex)(nil).optimizedUpstreams(results, tlsCheck, rulesByID)
}

func (idx *ruleIndex) optimizedUpstreams(results []v1.RuleProbeResult, tlsCheck bool, rulesByID map[string]v1.Rule) map[string][]string {
	out := make(map[string][]string)
	for _, r := range results {
		rule := rulesByID[r.RuleID]
		if rule.Mode == "sni_guard" || r.SNIBlocked || (r.Status != "" && r.Status != "ok" && r.Status != "reused") {
			continue
		}
		ruleTLSCheck := tlsCheck
		if rule.TLSCheck != nil {
			ruleTLSCheck = *rule.TLSCheck
		}
		restrictAffinity := rule.ID != "" && len(rule.ResolveDomains) == 0 && len(rule.Domains) > 1
		for _, sel := range r.Selections {
			dom := netguard.NormalizeRuleDomainPattern(sel.Domain)
			key := idx.routingKey(r.RuleID, dom)
			if dom == "" || len(out[key]) > 0 || (netguard.IsStaticExactDomain(dom) && writableDomain(rule, dom) == "") {
				continue
			}
			seen := make(map[string]bool, maxOptimizedUpstreamsPerDomain)
			ips := make([]string, 0, maxOptimizedUpstreamsPerDomain)
			addIP := func(ip string) {
				ip = strings.TrimSpace(ip)
				if ip == "" || seen[ip] || len(ips) >= maxOptimizedUpstreamsPerDomain || !familyAllows(rule.PreferFamily, ip) {
					return
				}
				seen[ip] = true
				ips = append(ips, ip)
			}
			addIP(sel.IPv4)
			addIP(sel.IPv6)

			// Retain up to 4 verified candidate IPs per domain (sorted by composite Score / effective
			// latency) so both the proxy and health checks have healthy backups. When tlsCheck is true,
			// NEVER admit candidates whose TLS certificate was not explicitly verified for this domain.
			if len(ips) < maxOptimizedUpstreamsPerDomain && len(r.Candidates) > 0 {
				var extras []v1.CandidateMetric
				for _, c := range r.Candidates {
					if !c.TCPReachable || seen[c.IP] {
						continue
					}
					if ruleTLSCheck {
						if c.DomainTLSValid != nil {
							if !c.DomainTLSValid[sel.Domain] && !c.DomainTLSValid[dom] {
								continue
							}
						} else if !c.TLSChecked || !c.TLSValid {
							continue
						}
					} else {
						if c.DomainTLSValid != nil {
							if ok, has := c.DomainTLSValid[sel.Domain]; has && !ok {
								continue
							}
							if ok, has := c.DomainTLSValid[dom]; has && !ok {
								continue
							}
						} else if c.TLSChecked && !c.TLSValid {
							continue
						}
					}
					if restrictAffinity && c.Source == "dns" && len(c.ResolvedDomains) > 0 {
						if !matchesResolvedDomain(c.ResolvedDomains, dom) {
							continue
						}
					}
					extras = append(extras, c)
				}
				sort.SliceStable(extras, func(i, j int) bool {
					si, sj := extras[i].Score, extras[j].Score
					validScoreI := si > 0 && !math.IsNaN(si) && !math.IsInf(si, 0)
					validScoreJ := sj > 0 && !math.IsNaN(sj) && !math.IsInf(sj, 0)
					if validScoreI && validScoreJ && si != sj {
						return si < sj
					}
					li, lj := netprobe.EffectiveLatencyMs(extras[i]), netprobe.EffectiveLatencyMs(extras[j])
					if li != lj {
						return li < lj
					}
					return extras[i].IP < extras[j].IP
				})
				for _, c := range extras {
					addIP(c.IP)
					if len(ips) >= maxOptimizedUpstreamsPerDomain {
						break
					}
				}
			}

			if len(ips) > 0 {
				out[key] = ips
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
			norm := strings.ToLower(strings.TrimSpace(sel.Domain))
			if norm == "" || !netguard.IsStaticExactDomain(norm) {
				continue
			}
			if sel.IPv4 != "" {
				k := norm + "|v4"
				if !seen[k] {
					seen[k] = true
					out = append(out, v1.HostsEntry{Domain: sel.Domain, IP: sel.IPv4, RuleID: r.RuleID})
				}
			}
			if sel.IPv6 != "" {
				k := norm + "|v6"
				if !seen[k] {
					seen[k] = true
					out = append(out, v1.HostsEntry{Domain: sel.Domain, IP: sel.IPv6, RuleID: r.RuleID})
				}
			}
		}
	}
	return out
}

func zeroCandidatesPreserveError(preserved int) error {
	return v1.NewAPIError(
		v1.ErrCodeInternalError,
		"all probed rules yielded zero valid candidates; preserving existing hosts entries",
		true,
		map[string]any{"preservedEntries": preserved},
	)
}

func partialStartupRestoreError(freshCount, expectedCount int) error {
	return v1.NewAPIError(
		v1.ErrCodeInternalError,
		fmt.Sprintf("startup restore yielded only %d/%d expected entries (>50%% drop); preserving saved state and retrying", freshCount, expectedCount),
		true,
		map[string]any{
			"freshEntries":    freshCount,
			"expectedEntries": expectedCount,
		},
	)
}

// expectedStartupRestoreCount estimates how many managed domains should be restored for selectedRules
// based on persisted optimizedUpstreams and lastResults saved prior to shutdown.
func (d *Daemon) expectedStartupRestoreCount(selected []v1.Rule) int {
	if len(selected) == 0 {
		return 0
	}
	selDomains := make(map[string]bool)
	selRuleIDs := make(map[string]bool, len(selected))
	for _, r := range selected {
		selRuleIDs[r.ID] = true
		for _, dom := range r.Domains {
			if norm := writableDomain(r, dom); norm != "" {
				selDomains[norm] = true
			}
		}
	}
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	matched := make(map[string]bool)
	for dom, ips := range d.optimizedUpstreams {
		norm := strings.ToLower(strings.TrimSpace(dom))
		if len(ips) > 0 && selDomains[norm] {
			matched[norm] = true
		}
	}
	for _, res := range d.lastResults {
		if !selRuleIDs[res.RuleID] || res.SNIBlocked || (res.Status != "ok" && res.Status != "reused") {
			continue
		}
		for _, sel := range res.Selections {
			if sel.IPv4 == "" && sel.IPv6 == "" {
				continue
			}
			norm := strings.ToLower(strings.TrimSpace(sel.Domain))
			if selDomains[norm] {
				matched[norm] = true
			}
		}
	}
	return len(matched)
}

func mergeSubsetEntries(existing []v1.HostsEntry, selected []v1.Rule, fresh []v1.HostsEntry) []v1.HostsEntry {
	selRules := make(map[string]bool, len(selected))
	selDomains := make(map[string]bool)
	for _, r := range selected {
		selRules[r.ID] = true
		for _, dom := range r.Domains {
			if norm := writableDomain(r, dom); norm != "" {
				selDomains[norm] = true
			}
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

// mergeRecoverySubsetEntries updates targeted rules during health recovery or backfill without
// ratcheting away healthy sibling domains (or entire rules that transiently returned no_candidate
// in a multi-rule recovery batch).
//   - If a targeted rule produced at least one fresh entry, fresh domains replace old entries and
//     remaining domains explicitly listed in unhealthyDomains are pruned — UNLESS pruning would
//     wipe >50% of a multi-domain rule's existing active entries (>=4 domains), which indicates
//     a transient probe dip rather than a dead subdomain.
//   - If a targeted rule produced ZERO fresh entries (transient rule-wide no_candidate), its
//     existing entries are preserved so multi-rule recovery behaves consistently with single-rule
//     zero-candidate protection and does not permanently evict the rule from hosts/health checks.
func mergeRecoverySubsetEntries(existing []v1.HostsEntry, selected []v1.Rule, fresh []v1.HostsEntry, unhealthyDomains map[string]bool) []v1.HostsEntry {
	selRules := make(map[string]bool, len(selected))
	selDomainRule := make(map[string]string)
	for _, r := range selected {
		selRules[r.ID] = true
		for _, dom := range r.Domains {
			if norm := writableDomain(r, dom); norm != "" {
				selDomainRule[norm] = r.ID
			}
		}
	}
	freshDomains := make(map[string]bool, len(fresh))
	freshRules := make(map[string]bool)
	freshCountByRule := make(map[string]int)
	for _, e := range fresh {
		norm := strings.ToLower(strings.TrimSpace(e.Domain))
		freshDomains[norm] = true
		rid := e.RuleID
		if !selRules[rid] {
			rid = selDomainRule[norm]
		}
		if rid != "" {
			freshRules[rid] = true
			freshCountByRule[rid]++
		}
	}

	// Detect rule-level drastic drop (>50% loss on a rule with >=4 existing entries) so transient
	// probe timeouts during recovery cannot erode multi-domain rules (e.g. docker-hub 7->1).
	existingCountByRule := make(map[string]int)
	survivingOldByRule := make(map[string]int)
	for _, e := range existing {
		norm := strings.ToLower(strings.TrimSpace(e.Domain))
		rid := e.RuleID
		if !selRules[rid] {
			rid = selDomainRule[norm]
		}
		if !selRules[rid] {
			continue
		}
		existingCountByRule[rid]++
		if !freshDomains[norm] && !(unhealthyDomains[norm] && freshRules[rid]) {
			survivingOldByRule[rid]++
		}
	}
	suppressPruneRule := make(map[string]bool)
	for rid, existCnt := range existingCountByRule {
		if existCnt >= 4 && freshRules[rid] {
			keptCnt := survivingOldByRule[rid] + freshCountByRule[rid]
			if keptCnt*2 < existCnt {
				suppressPruneRule[rid] = true
			}
		}
	}

	out := make([]v1.HostsEntry, 0, len(existing)+len(fresh))
	for _, e := range existing {
		norm := strings.ToLower(strings.TrimSpace(e.Domain))
		rid := e.RuleID
		if !selRules[rid] {
			rid = selDomainRule[norm]
		}
		if selRules[rid] || selDomainRule[norm] != "" {
			if selDomainRule[norm] == "" || freshDomains[norm] {
				continue
			}
			if unhealthyDomains[norm] && freshRules[rid] && !suppressPruneRule[rid] {
				continue
			}
		}
		out = append(out, e)
	}
	out = append(out, fresh...)
	return out
}

// applyDrasticDropProtection guards non-forced full applies against transient network dips that
// wipe more than half of currently active managed entries for still-enabled rules.
func applyDrasticDropProtection(existing []v1.HostsEntry, enabledRules []v1.Rule, fresh []v1.HostsEntry) (merged []v1.HostsEntry, preservedCount int, existingEnabled int) {
	enabledDomains := make(map[string]bool)
	for _, r := range enabledRules {
		for _, dom := range r.Domains {
			if norm := writableDomain(r, dom); norm != "" {
				enabledDomains[norm] = true
			}
		}
	}
	var eligibleExisting []v1.HostsEntry
	for _, e := range existing {
		norm := strings.ToLower(strings.TrimSpace(e.Domain))
		if enabledDomains[norm] {
			eligibleExisting = append(eligibleExisting, e)
		}
	}
	existingEnabled = len(eligibleExisting)
	if existingEnabled < drasticDropMinExistingEntries || len(fresh)*2 >= existingEnabled {
		return fresh, 0, existingEnabled
	}
	freshDomains := make(map[string]bool, len(fresh))
	for _, e := range fresh {
		freshDomains[strings.ToLower(strings.TrimSpace(e.Domain))] = true
	}
	merged = append([]v1.HostsEntry(nil), fresh...)
	for _, e := range eligibleExisting {
		norm := strings.ToLower(strings.TrimSpace(e.Domain))
		if !freshDomains[norm] {
			merged = append(merged, e)
			preservedCount++
		}
	}
	return merged, preservedCount, existingEnabled
}
