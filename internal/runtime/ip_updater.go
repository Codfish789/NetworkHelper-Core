package runtime

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxIPUpdateEvents      = 50
	minIPUpdateIntervalSec = 60
	maxIPUpdateIntervalSec = 604800
	maxIPUpdateBackoffSec  = 3600
	maxIPUpdateAttemptsCap = 120
)

// minIPUpdateAttemptSpacing bounds automatic IP-update cadence (overridable in package tests).
var minIPUpdateAttemptSpacing = 30 * time.Second

// IPUpdater executes scheduled updates and probe attempts for the acceleration source IP list,
// evenly distributing AttemptsPerInterval attempts across each configured IntervalSec window.
type IPUpdater struct {
	daemon *Daemon

	opMu             sync.Mutex
	bg               bgLoop
	attemptRunning   atomic.Bool
	mu               sync.Mutex
	windowStart      time.Time
	attemptsInWindow int
	totalAttempts    int64
	lastAttemptAt    time.Time
	nextAttemptAt    time.Time
	lastSuccessAt    time.Time
	lastPoolSize     int
	lastError        string
	events           []v1.IPAutoUpdateEvent
}

// NewIPUpdater constructs a stopped IPUpdater bound to daemon.
func NewIPUpdater(d *Daemon) *IPUpdater {
	return &IPUpdater{daemon: d}
}

func computeAttemptSpacing(cfg v1.IPAutoUpdateConfig) (spacing time.Duration, spacingSec int) {
	intervalSec := cfg.IntervalSec
	if intervalSec <= 0 {
		intervalSec = 21600
	} else if intervalSec < minIPUpdateIntervalSec {
		intervalSec = minIPUpdateIntervalSec
	} else if intervalSec > maxIPUpdateIntervalSec {
		intervalSec = maxIPUpdateIntervalSec
	}
	attempts := cfg.AttemptsPerInterval
	if attempts <= 0 {
		attempts = 1
	} else if attempts > maxIPUpdateAttemptsCap {
		attempts = maxIPUpdateAttemptsCap
	}
	minSpacing := minIPUpdateAttemptSpacing
	if minSpacing <= 0 {
		minSpacing = 30 * time.Second
	}
	spacing = (time.Duration(intervalSec) * time.Second) / time.Duration(attempts)
	if spacing < minSpacing {
		spacing = minSpacing
	}
	spacingSec = int(spacing / time.Second)
	if spacingSec < 1 {
		spacingSec = 1
	}
	return spacing, spacingSec
}

// Start activates the periodic IP-list update & probe scheduler using current config.
func (u *IPUpdater) Start() v1.IPAutoUpdateStatus {
	u.opMu.Lock()
	defer u.opMu.Unlock()
	return u.startLocked()
}

func (u *IPUpdater) startLocked() v1.IPAutoUpdateStatus {
	cfg, _ := u.daemon.cfgStore.Snapshot()
	ipCfg := cfg.IPAutoUpdate
	spacing, spacingSec := computeAttemptSpacing(ipCfg)

	var st v1.IPAutoUpdateStatus
	started := u.bg.start(func() {
		now := time.Now().UTC()
		u.mu.Lock()
		u.windowStart = time.Time{}
		u.attemptsInWindow = 0
		u.nextAttemptAt = now.Add(spacing)
		u.recordLocked("started", 0, u.lastPoolSize, fmt.Sprintf("IP auto-update started (%d attempts / %ds, spacing=%ds)", ipCfg.AttemptsPerInterval, ipCfg.IntervalSec, spacingSec))
		st = u.statusLocked(ipCfg, true)
		u.mu.Unlock()
	}, func(ctx context.Context) {
		u.runLoop(ctx, spacing)
	})
	if !started {
		return u.Status()
	}

	u.daemon.bus.Publish("ip_update.started", "", st)
	return st
}

// Stop cleanly halts the IP auto-update background scheduler without allowing overlapping restarts.
func (u *IPUpdater) Stop() v1.IPAutoUpdateStatus {
	u.opMu.Lock()
	defer u.opMu.Unlock()
	return u.stopLocked()
}

func (u *IPUpdater) stopLocked() v1.IPAutoUpdateStatus {
	cfg, _ := u.daemon.cfgStore.Snapshot()
	var st v1.IPAutoUpdateStatus
	stopped := u.bg.stop(defaultLoopStopTimeout, func() {
		u.mu.Lock()
		u.nextAttemptAt = time.Time{}
		u.recordLocked("stopped", 0, u.lastPoolSize, "IP auto-update stopped")
		st = u.statusLocked(cfg.IPAutoUpdate, false)
		u.mu.Unlock()
	})
	if !stopped {
		return u.Status()
	}

	u.daemon.bus.Publish("ip_update.stopped", "", st)
	return st
}

// Reconfigure applies updated IPAutoUpdateConfig dynamically (restarting or stopping the loop).
func (u *IPUpdater) Reconfigure(ipCfg v1.IPAutoUpdateConfig) {
	u.opMu.Lock()
	defer u.opMu.Unlock()

	wasRunning := u.bg.isRunning()
	if !ipCfg.Enabled {
		if wasRunning {
			u.stopLocked()
		}
		return
	}
	if wasRunning {
		u.stopLocked()
	}
	u.startLocked()
}

// RunNow executes one immediate IP-list refresh and optional probe/apply attempt synchronously.
func (u *IPUpdater) RunNow(ctx context.Context) v1.IPAutoUpdateStatus {
	st, _ := u.TriggerNow(ctx)
	return st
}

// TriggerNow executes one immediate IP-list refresh attempt synchronously and returns
// HTTP 409 JOB_BUSY (with details.skipped=true) if another attempt is already active.
func (u *IPUpdater) TriggerNow(ctx context.Context) (v1.IPAutoUpdateStatus, error) {
	cfg, _ := u.daemon.cfgStore.Snapshot()
	spacing, _ := computeAttemptSpacing(cfg.IPAutoUpdate)
	if !u.executeAttempt(ctx, "manual", spacing) {
		return u.Status(), v1.NewAPIError(
			v1.ErrCodeJobBusy,
			"IP auto-update attempt is already in progress; manual run skipped",
			true,
			map[string]any{"skipped": true},
		)
	}
	return u.Status(), nil
}

// Status returns a consistent telemetry snapshot of automatic IP-list updating.
func (u *IPUpdater) Status() v1.IPAutoUpdateStatus {
	cfg, _ := u.daemon.cfgStore.Snapshot()
	running := u.bg.isRunning()
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.statusLocked(cfg.IPAutoUpdate, running)
}

func (u *IPUpdater) statusLocked(ipCfg v1.IPAutoUpdateConfig, running bool) v1.IPAutoUpdateStatus {
	_, spacingSec := computeAttemptSpacing(ipCfg)
	nextAttempt := u.nextAttemptAt
	if !running {
		nextAttempt = time.Time{}
	}
	return v1.IPAutoUpdateStatus{
		Running:               running,
		Enabled:               ipCfg.Enabled,
		IntervalSec:           ipCfg.IntervalSec,
		AttemptsPerInterval:   ipCfg.AttemptsPerInterval,
		AttemptSpacingSec:     spacingSec,
		RetryBackoffSec:       ipCfg.RetryBackoffSec,
		RefreshCloudflarePool: ipCfg.RefreshCloudflarePool,
		ProbeOnUpdate:         ipCfg.ProbeOnUpdate,
		ApplyOnUpdate:         ipCfg.ApplyOnUpdate,
		CustomFeedURLs:        append([]string(nil), ipCfg.CustomFeedURLs...),
		AttemptsInWindow:      u.attemptsInWindow,
		TotalAttempts:         u.totalAttempts,
		LastAttemptAt:         u.lastAttemptAt,
		NextAttemptAt:         nextAttempt,
		LastSuccessAt:         u.lastSuccessAt,
		LastPoolSize:          u.lastPoolSize,
		LastError:             u.lastError,
		RecentEvents:          append([]v1.IPAutoUpdateEvent(nil), u.events...),
	}
}

func (u *IPUpdater) recordLocked(kind string, attemptNum, poolSize int, msg string) {
	ev := v1.IPAutoUpdateEvent{
		Timestamp:  time.Now().UTC(),
		Kind:       kind,
		AttemptNum: attemptNum,
		PoolSize:   poolSize,
		Message:    msg,
	}
	u.events = append(u.events, ev)
	if len(u.events) > maxIPUpdateEvents {
		u.events = u.events[len(u.events)-maxIPUpdateEvents:]
	}
}

func (u *IPUpdater) runLoop(ctx context.Context, spacing time.Duration) {
	if spacing <= 0 {
		spacing = minIPUpdateAttemptSpacing
		if spacing <= 0 {
			spacing = 30 * time.Second
		}
	}
	ticker := time.NewTicker(spacing)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			u.executeAttempt(ctx, "scheduled", spacing)
			if ctx.Err() == nil && u.bg.isRunning() {
				ticker.Reset(spacing)
				u.mu.Lock()
				if ctx.Err() == nil && u.bg.isRunning() {
					u.nextAttemptAt = time.Now().UTC().Add(spacing)
				}
				u.mu.Unlock()
			}
		}
	}
}

func (u *IPUpdater) refreshPoolAndFeeds(ctx context.Context, cfg v1.Config, forceRefresh bool) (int, []string, error) {
	ipCfg := cfg.IPAutoUpdate
	var warnings []string
	var mainErr error
	if ipCfg.RefreshCloudflarePool {
		st := u.daemon.cfPool.RefreshAllProvidersWithOptions(ctx, cfg.Probe, forceRefresh)
		if st.LastError != "" {
			mainErr = fmt.Errorf("primary pool refresh: %s", st.LastError)
			warnings = append(warnings, mainErr.Error())
		}
		for _, prov := range st.Providers {
			if prov.ID != netprobe.CDNProviderCloudflare && prov.LastError != "" {
				warnings = append(warnings, fmt.Sprintf("%s: %s", prov.ID, prov.LastError))
			}
		}
	}
	poolSize, feedWarns, feedErr := u.daemon.cfPool.RefreshWithFeeds(ctx, cfg.Probe, ipCfg.CustomFeedURLs, false)
	if len(feedWarns) > 0 {
		warnings = append(warnings, feedWarns...)
	}
	subCount, subOK, subWarns := u.daemon.cfPool.RefreshRegisteredSubscriptionFeeds(ctx)
	if len(subWarns) > 0 {
		warnings = append(warnings, subWarns...)
	}
	if subCount > 0 {
		poolSize = u.daemon.cfPool.Status(cfg.Probe).PoolSize
	}
	var refreshErr error
	if mainErr != nil {
		customSucceeded := len(ipCfg.CustomFeedURLs) > 0 && feedErr == nil
		if !customSucceeded && subOK == 0 {
			refreshErr = mainErr
		}
	} else if feedErr != nil {
		if subOK == 0 {
			refreshErr = feedErr
		}
	} else if !ipCfg.RefreshCloudflarePool && len(ipCfg.CustomFeedURLs) == 0 && subCount > 0 && subOK == 0 && len(subWarns) > 0 {
		refreshErr = fmt.Errorf("all %d subscription IP feeds failed: %s", subCount, strings.Join(subWarns, "; "))
	}
	if ipCfg.RefreshCloudflarePool || len(ipCfg.CustomFeedURLs) > 0 || subCount > 0 {
		u.daemon.bus.Publish("cloudflare.updated", "", u.daemon.cfPool.Status(cfg.Probe))
	}
	return poolSize, warnings, refreshErr
}

func (u *IPUpdater) executeAttempt(ctx context.Context, reason string, spacing time.Duration) bool {
	if !u.attemptRunning.CompareAndSwap(false, true) {
		return false
	}
	defer u.attemptRunning.Store(false)
	start := time.Now()

	cfg, _ := u.daemon.cfgStore.Snapshot()
	ipCfg := cfg.IPAutoUpdate
	intervalSec := ipCfg.IntervalSec
	if intervalSec <= 0 {
		intervalSec = 21600
	} else if intervalSec > maxIPUpdateIntervalSec {
		intervalSec = maxIPUpdateIntervalSec
	}
	interval := time.Duration(intervalSec) * time.Second

	maxAttempts := ipCfg.AttemptsPerInterval
	if maxAttempts <= 0 {
		maxAttempts = 1
	} else if maxAttempts > maxIPUpdateAttemptsCap {
		maxAttempts = maxIPUpdateAttemptsCap
	}

	now := time.Now().UTC()
	u.mu.Lock()
	if u.windowStart.IsZero() || u.attemptsInWindow >= maxAttempts || now.Sub(u.windowStart) >= interval {
		u.windowStart = now
		u.attemptsInWindow = 0
	}
	u.attemptsInWindow++
	attemptNum := u.attemptsInWindow
	u.totalAttempts++
	u.lastAttemptAt = now
	u.mu.Unlock()

	// 1. Refresh primary Cloudflare pool, configured custom IP feeds (extraFeedIPs), and
	// registered subscription IP feeds (isolated per-subscription in subFeedIPs[subID]).
	// Scheduled runs honor CloudflareCacheDays TTL to avoid hammering remote CDN JSON endpoints,
	// while manual refreshes force an immediate remote pull.
	forceRefresh := reason != "scheduled"
	digestsBefore := u.daemon.cfPool.DigestSnapshot()
	poolSize, warnings, refreshErr := u.refreshPoolAndFeeds(ctx, cfg, forceRefresh)
	if refreshErr != nil && ipCfg.RetryBackoffSec > 0 && ctx.Err() == nil {
		backoffSec := ipCfg.RetryBackoffSec
		if backoffSec > maxIPUpdateBackoffSec {
			backoffSec = maxIPUpdateBackoffSec
		}
		backoff := time.Duration(backoffSec) * time.Second
		if maxBackoff := spacing / 2; maxBackoff > 0 && backoff > maxBackoff {
			backoff = maxBackoff
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return true
		case <-timer.C:
			poolSize, warnings, refreshErr = u.refreshPoolAndFeeds(ctx, cfg, forceRefresh)
		}
	}
	digestsAfter := u.daemon.cfPool.DigestSnapshot()
	changedProviders := digestsBefore.ChangedProviders(digestsAfter)
	dynamicChanged := digestsBefore.Dynamic != digestsAfter.Dynamic
	poolChanged := digestsBefore.Combined == "" || len(changedProviders) > 0 || dynamicChanged

	// 2. Clear DNS resolver cache when the pool changed or a manual/apply run is requested.
	if poolChanged || reason != "scheduled" || (ipCfg.ApplyOnUpdate && len(u.daemon.cachedResultsByRuleID()) == 0) {
		u.daemon.currentResolver().ClearCache()
	}

	// 3. Optionally probe or apply optimal IPs using the refreshed pool.
	// On scheduled runs, only re-probe rules that actually reference changed CDN providers
	// (or lack cached results) so single-provider churn never triggers a full re-probe storm.
	var opErr error
	var detailParts []string
	detailParts = append(detailParts, fmt.Sprintf("%s attempt #%d/%d (pool=%d)", reason, attemptNum, ipCfg.AttemptsPerInterval, poolSize))
	if len(warnings) > 0 {
		detailParts = append(detailParts, "warnings="+strings.Join(warnings, "; "))
	}

	selectAffectedRules := func(cached map[string]v1.RuleProbeResult) ([]string, bool) {
		allRules, _, _ := u.daemon.ruleStore.Snapshot()
		enabled := filterRules(allRules, nil)
		if len(enabled) == 0 {
			return nil, false
		}
		if reason != "scheduled" || len(cached) == 0 || digestsBefore.Combined == "" {
			return nil, true // full probe/apply
		}
		if !poolChanged {
			return []string{}, false
		}
		changedSet := make(map[string]bool, len(changedProviders)+1)
		for _, pid := range changedProviders {
			changedSet[pid] = true
		}
		if dynamicChanged {
			changedSet[netprobe.CDNProviderCloudflare] = true
		}
		var affected []string
		for _, r := range enabled {
			prev, ok := cached[r.ID]
			if !ok {
				affected = append(affected, r.ID)
				continue
			}
			if pid := effectiveRuleCDNProvider(r); pid != "" && changedSet[pid] {
				affected = append(affected, r.ID)
				continue
			}
			provs := prev.CDNProviders
			if len(provs) == 0 && prev.CloudflareActive {
				provs = []string{netprobe.CDNProviderCloudflare}
			}
			matched := false
			for _, pid := range provs {
				if changedSet[pid] {
					matched = true
					break
				}
			}
			if matched {
				affected = append(affected, r.ID)
			}
		}
		sort.Strings(affected)
		return affected, len(affected) > 0
	}

	if ipCfg.ApplyOnUpdate {
		cached := u.daemon.cachedResultsByRuleID()
		targetIDs, shouldRun := selectAffectedRules(cached)
		if !shouldRun && reason == "scheduled" && len(cached) > 0 {
			if !poolChanged {
				detailParts = append(detailParts, "apply skipped (pool unchanged)")
			} else {
				detailParts = append(detailParts, fmt.Sprintf("apply skipped (changed=%s, 0 affected rules)", strings.Join(changedProviders, ",")))
			}
		} else {
			outcome, aerr := u.daemon.directApplyWithOptions(ctx, v1.ProbeJobRequest{
				RuleIDs: targetIDs,
				Fresh:   true,
				Source:  "ip-auto-update",
			}, applyOptions{background: true, preserveHealthy: len(targetIDs) > 0}, nil)
			if aerr != nil {
				opErr = aerr
				detailParts = append(detailParts, "apply failed: "+aerr.Error())
			} else {
				detailParts = append(detailParts, fmt.Sprintf("applied=%d", outcome.EntryCount))
			}
		}
	} else if ipCfg.ProbeOnUpdate {
		cached := u.daemon.cachedResultsByRuleID()
		targetIDs, shouldRun := selectAffectedRules(cached)
		if !shouldRun {
			allRules, _, _ := u.daemon.ruleStore.Snapshot()
			if len(filterRules(allRules, nil)) == 0 {
				detailParts = append(detailParts, "no enabled rules to probe")
			} else if !poolChanged {
				detailParts = append(detailParts, "probe skipped (pool unchanged)")
			} else {
				detailParts = append(detailParts, fmt.Sprintf("probe skipped (changed=%s, 0 affected rules)", strings.Join(changedProviders, ",")))
			}
		} else {
			results, perr := u.daemon.evaluateRulesBackground(ctx, targetIDs, true, false, nil)
			if perr != nil {
				opErr = perr
				detailParts = append(detailParts, "probe failed: "+perr.Error())
			} else {
				okCount := 0
				for _, r := range results {
					if r.Status == "ok" || r.Status == "reused" {
						okCount++
					}
				}
				detailParts = append(detailParts, fmt.Sprintf("probed=%d/%d ok", okCount, len(results)))
			}
		}
	}

	finalErr := refreshErr
	if opErr != nil {
		finalErr = opErr
	}

	running := u.bg.isRunning()
	u.mu.Lock()
	u.lastPoolSize = poolSize
	msg := strings.Join(detailParts, " | ")
	if finalErr != nil {
		u.lastError = finalErr.Error()
		u.recordLocked("error", attemptNum, poolSize, msg)
	} else {
		u.lastError = ""
		u.lastSuccessAt = time.Now().UTC()
		u.recordLocked("updated", attemptNum, poolSize, msg)
	}
	st := u.statusLocked(ipCfg, running)
	u.mu.Unlock()

	fields := map[string]any{
		"reason":              reason,
		"attempt":             attemptNum,
		"attemptsPerInterval": ipCfg.AttemptsPerInterval,
		"poolSize":            poolSize,
		"durationMs":          time.Since(start).Milliseconds(),
	}
	if finalErr != nil {
		fields["error"] = finalErr.Error()
		u.daemon.logs.Warn("ip-auto-update", msg, fields)
		if u.daemon.alerts != nil {
			u.daemon.alerts.Notify(
				"ip_update_fail",
				reason,
				"IP Auto-Update Failed",
				fmt.Sprintf("IP pool refresh failed (%s): %v", reason, finalErr),
				fields,
			)
		}
	} else {
		u.daemon.logs.Info("ip-auto-update", msg, fields)
	}
	u.daemon.bus.Publish("ip_update.event", "", st)
	return true
}
