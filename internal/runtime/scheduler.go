package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxSchedulerEvents                = 50
	minSchedulerInterval              = config.MinSchedulerIntervalSec
	maxSchedulerInterval              = config.MaxSchedulerIntervalSec
	initialRecoveryCooldown           = 5 * time.Minute
	maxRecoveryCooldown               = 4 * time.Hour
	singleStaticIPRecoveryMinCooldown = 1 * time.Hour
	initialBackfillCooldown           = 30 * time.Minute
	maxBackfillCooldown               = 6 * time.Hour
	defaultHealthFailureThreshold     = 2
	defaultRecoveryHealthyReset       = 3
	backfillEveryHealthChecks         = 6
)

type recoveryBackoffState struct {
	failures  int
	nextAfter time.Time
}

// Scheduler runs independent periodic full-refresh and health-check recovery cycles.
type Scheduler struct {
	daemon *Daemon

	opMu                sync.Mutex
	bg                  bgLoop
	mu                  sync.Mutex
	refreshSec          int
	healthSec           int
	refreshOnStartup    bool
	runCount            int64
	healthCount         int64
	lastRefreshAt       time.Time
	nextRefreshAt       time.Time
	lastHealthAt        time.Time
	lastError           string
	events              []v1.SchedulerEvent
	recoveryBackoff     map[string]recoveryBackoffState
	consecutiveFailures map[string]int
	consecutiveHealthy  map[string]int
	backfillBackoff     map[string]recoveryBackoffState

	// Injectable hooks for deterministic unit tests (nil in production).
	tickIntervalFn            func(sec int) time.Duration
	refreshFn                 func(ctx context.Context, reason string) (v1.ApplyOutcome, error)
	refreshRulesFn            func(ctx context.Context, reason string, ruleIDs []string) (v1.ApplyOutcome, error)
	healthFn                  func(ctx context.Context) (v1.HealthReport, error)
	nowFn                     func() time.Time
	recoveryBaseCooldown      time.Duration
	recoveryMaxCooldown       time.Duration
	healthFailureThreshold    int
	recoveryHealthyReset      int
	beforeNextRefreshUpdateFn func()
	onLoopLifecycleFn         func() func()
}

// NewScheduler constructs a stopped Scheduler attached to daemon.
func NewScheduler(d *Daemon) *Scheduler {
	return &Scheduler{
		daemon:                 d,
		healthFailureThreshold: defaultHealthFailureThreshold,
		recoveryHealthyReset:   defaultRecoveryHealthyReset,
	}
}

// Start begins dual-cycle background scheduling using cfg (with optional overrides).
func (s *Scheduler) Start(req v1.SchedulerStartRequest) (v1.SchedulerStatus, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	cfg, _ := s.daemon.cfgStore.Snapshot()
	refreshSec := cfg.Scheduler.RefreshIntervalSec
	healthSec := cfg.Scheduler.HealthCheckSec
	onStartup := cfg.Scheduler.RefreshOnStartup

	if req.RefreshIntervalSec != nil {
		refreshSec = *req.RefreshIntervalSec
	}
	if req.HealthCheckSec != nil {
		healthSec = *req.HealthCheckSec
	}
	if req.RefreshOnStartup != nil {
		onStartup = *req.RefreshOnStartup
	}
	effective := v1.SchedulerConfig{
		RefreshIntervalSec: refreshSec,
		HealthCheckSec:     healthSec,
		RefreshOnStartup:   onStartup,
		AutoStart:          cfg.Scheduler.AutoStart,
	}
	if err := config.ValidateSchedulerConfig(effective, true); err != nil {
		return s.Status(), v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}

	if s.bg.isRunning() {
		s.mu.Lock()
		same := s.refreshSec == refreshSec && s.healthSec == healthSec && s.refreshOnStartup == onStartup
		s.mu.Unlock()
		hasOverride := req.RefreshIntervalSec != nil || req.HealthCheckSec != nil || req.RefreshOnStartup != nil
		if !hasOverride || same {
			return s.Status(), nil
		}
		s.stopLocked()
	}
	return s.startLocked(refreshSec, healthSec, onStartup, onStartup), nil
}

func (s *Scheduler) startLocked(refreshSec, healthSec int, onStartup, runStartupNow bool) v1.SchedulerStatus {
	var st v1.SchedulerStatus
	started := s.bg.start(func() {
		s.mu.Lock()
		s.refreshSec = refreshSec
		s.healthSec = healthSec
		s.refreshOnStartup = onStartup
		s.recoveryBackoff = nil
		s.consecutiveFailures = nil
		s.consecutiveHealthy = nil
		s.backfillBackoff = nil
		if refreshSec > 0 {
			s.nextRefreshAt = s.nowUTC().Add(time.Duration(refreshSec) * time.Second)
		} else {
			s.nextRefreshAt = time.Time{}
		}
		s.recordLocked("started", fmt.Sprintf("Scheduler started (refresh=%ds, health=%ds)", refreshSec, healthSec))
		st = s.statusLocked(true)
		s.mu.Unlock()
	}, func(ctx context.Context) {
		s.runLoop(ctx, refreshSec, healthSec, runStartupNow)
	})
	if !started {
		return s.Status()
	}

	s.daemon.bus.Publish("scheduler.started", "", st)
	s.daemon.logs.Info("scheduler", "Scheduler started", map[string]any{
		"refreshIntervalSec": st.RefreshIntervalSec,
		"healthCheckSec":     st.HealthCheckSec,
		"refreshOnStartup":   st.RefreshOnStartup,
	})
	return st
}

// Reconfigure applies updated SchedulerConfig live without triggering an extra startup refresh.
func (s *Scheduler) Reconfigure(sc v1.SchedulerConfig) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	wasRunning := s.bg.isRunning()
	canRun := sc.RefreshIntervalSec > 0 || sc.HealthCheckSec > 0
	if !wasRunning {
		if sc.AutoStart && canRun {
			s.startLocked(sc.RefreshIntervalSec, sc.HealthCheckSec, sc.RefreshOnStartup, false)
		}
		return
	}
	if !canRun {
		s.stopLocked()
		return
	}
	s.mu.Lock()
	changed := s.refreshSec != sc.RefreshIntervalSec || s.healthSec != sc.HealthCheckSec || s.refreshOnStartup != sc.RefreshOnStartup
	s.mu.Unlock()
	if !changed {
		return
	}
	s.stopLocked()
	s.startLocked(sc.RefreshIntervalSec, sc.HealthCheckSec, sc.RefreshOnStartup, false)
}

// Stop halts the background scheduler cleanly without permitting overlapping restarts.
func (s *Scheduler) Stop() v1.SchedulerStatus {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.stopLocked()
}

func (s *Scheduler) stopLocked() v1.SchedulerStatus {
	var st v1.SchedulerStatus
	stopped := s.bg.stop(defaultLoopStopTimeout, func() {
		s.mu.Lock()
		s.nextRefreshAt = time.Time{}
		s.recordLocked("stopped", "Scheduler stopped")
		st = s.statusLocked(false)
		s.mu.Unlock()
	})
	if !stopped {
		return s.Status()
	}

	s.daemon.bus.Publish("scheduler.stopped", "", st)
	s.daemon.logs.Info("scheduler", "Scheduler stopped", nil)
	return st
}

// Status returns a consistent scheduler state snapshot.
func (s *Scheduler) Status() v1.SchedulerStatus {
	running := s.bg.isRunning()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked(running)
}

func (s *Scheduler) statusLocked(running bool) v1.SchedulerStatus {
	refSec := s.refreshSec
	hSec := s.healthSec
	onStart := s.refreshOnStartup
	nextRefresh := s.nextRefreshAt
	if !running {
		cfg, _ := s.daemon.cfgStore.Snapshot()
		refSec = cfg.Scheduler.RefreshIntervalSec
		hSec = cfg.Scheduler.HealthCheckSec
		onStart = cfg.Scheduler.RefreshOnStartup
		nextRefresh = time.Time{}
	}
	return v1.SchedulerStatus{
		Running:            running,
		RefreshIntervalSec: refSec,
		HealthCheckSec:     hSec,
		RefreshOnStartup:   onStart,
		RunCount:           s.runCount,
		HealthCount:        s.healthCount,
		LastRefreshAt:      s.lastRefreshAt,
		NextRefreshAt:      nextRefresh,
		LastHealthAt:       s.lastHealthAt,
		LastError:          s.lastError,
		RecentEvents:       append([]v1.SchedulerEvent(nil), s.events...),
	}
}

func (s *Scheduler) recordLocked(kind, msg string) {
	ev := v1.SchedulerEvent{Timestamp: s.nowUTC(), Kind: kind, Message: msg}
	s.events = append(s.events, ev)
	if len(s.events) > maxSchedulerEvents {
		s.events = s.events[len(s.events)-maxSchedulerEvents:]
	}
}

func clampSchedulerDuration(sec int) time.Duration {
	if sec <= 0 {
		return 0
	}
	if sec < minSchedulerInterval {
		sec = minSchedulerInterval
	} else if sec > maxSchedulerInterval {
		sec = maxSchedulerInterval
	}
	return time.Duration(sec) * time.Second
}

func (s *Scheduler) effectiveTickDuration(sec int) time.Duration {
	if s.tickIntervalFn != nil {
		return s.tickIntervalFn(sec)
	}
	return clampSchedulerDuration(sec)
}

func (s *Scheduler) runLoop(ctx context.Context, refreshSec, healthSec int, onStartup bool) {
	if s.onLoopLifecycleFn != nil {
		if onExit := s.onLoopLifecycleFn(); onExit != nil {
			defer onExit()
		}
	}
	if onStartup {
		s.executeRefresh(ctx, "startup refresh", nil)
	}

	refreshDur := s.effectiveTickDuration(refreshSec)
	var refreshTicker *time.Ticker
	var refreshCh <-chan time.Time
	if refreshDur > 0 {
		refreshTicker = time.NewTicker(refreshDur)
		refreshCh = refreshTicker.C
		defer refreshTicker.Stop()
	}

	healthDur := s.effectiveTickDuration(healthSec)
	var healthTicker *time.Ticker
	var healthCh <-chan time.Time
	if healthDur > 0 {
		healthTicker = time.NewTicker(healthDur)
		healthCh = healthTicker.C
		defer healthTicker.Stop()
	}

	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-refreshCh:
			if ctx.Err() != nil {
				return
			}
			s.executeRefresh(ctx, "scheduled refresh", nil)
			if refreshTicker != nil && refreshDur > 0 && ctx.Err() == nil && s.bg.isRunning() {
				refreshTicker.Reset(refreshDur)
				s.mu.Lock()
				if s.beforeNextRefreshUpdateFn != nil {
					s.beforeNextRefreshUpdateFn()
				}
				if ctx.Err() == nil && s.bg.isRunning() {
					s.nextRefreshAt = s.nowUTC().Add(refreshDur)
				}
				s.mu.Unlock()
			}
		case <-healthCh:
			if ctx.Err() != nil {
				return
			}
			s.executeHealth(ctx, refreshDur, refreshTicker)
			if healthTicker != nil && healthDur > 0 && ctx.Err() == nil && s.bg.isRunning() {
				healthTicker.Reset(healthDur)
			}
		}
	}
}

func (s *Scheduler) nowUTC() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *Scheduler) computeRecoveryCooldownLocked(failures int) time.Duration {
	base := s.recoveryBaseCooldown
	if base <= 0 {
		base = initialRecoveryCooldown
	}
	maxD := s.recoveryMaxCooldown
	if maxD <= 0 {
		maxD = maxRecoveryCooldown
	}
	if maxD < base {
		maxD = base
	}
	d := base
	for i := 1; i < failures; i++ {
		if d >= maxD/2 {
			return maxD
		}
		d *= 2
	}
	return d
}

func (s *Scheduler) healthyResetThresholdLocked() int {
	if s.recoveryHealthyReset > 0 {
		return s.recoveryHealthyReset
	}
	return defaultRecoveryHealthyReset
}

func (s *Scheduler) recordHealthyKeyLocked(k string) {
	delete(s.consecutiveFailures, k)
	if _, hasBackoff := s.recoveryBackoff[k]; !hasBackoff {
		delete(s.consecutiveHealthy, k)
		return
	}
	if s.consecutiveHealthy == nil {
		s.consecutiveHealthy = make(map[string]int)
	}
	s.consecutiveHealthy[k]++
	if s.consecutiveHealthy[k] >= s.healthyResetThresholdLocked() {
		delete(s.recoveryBackoff, k)
		delete(s.consecutiveHealthy, k)
	}
}

func (s *Scheduler) singleStaticIPRuleSet() map[string]bool {
	if s.daemon == nil || s.daemon.ruleStore == nil {
		return nil
	}
	rules, _, _ := s.daemon.ruleStore.Snapshot()
	out := make(map[string]bool)
	for _, r := range rules {
		if r.Enabled && len(r.StaticIPs) == 1 && len(r.ResolveDomains) == 0 && !r.ForceCloudflare {
			out[r.ID] = true
		}
	}
	return out
}

func computeBackfillCooldown(failures int) time.Duration {
	d := initialBackfillCooldown
	for i := 1; i < failures; i++ {
		if d >= maxBackfillCooldown/2 {
			return maxBackfillCooldown
		}
		d *= 2
	}
	return d
}

func (s *Scheduler) domainRuleMap() map[string]string {
	m := map[string]string{}
	if s.daemon == nil {
		return m
	}
	if s.daemon.ruleStore != nil {
		rules, _, _ := s.daemon.ruleStore.Snapshot()
		for _, r := range rules {
			if !r.Enabled || r.ID == "" {
				continue
			}
			for _, dom := range r.Domains {
				if norm := writableDomain(r, dom); norm != "" {
					if _, exists := m[norm]; !exists {
						m[norm] = r.ID
					}
				}
			}
		}
	}
	if s.daemon.hostsMgr != nil && s.daemon.cfgStore != nil {
		cfg, _ := s.daemon.cfgStore.Snapshot()
		hs := s.daemon.hostsMgr.Inspect(cfg.Hosts)
		for _, ent := range hs.Entries {
			if ent.RuleID == "" {
				continue
			}
			if norm := strings.ToLower(strings.TrimSpace(ent.Domain)); norm != "" {
				m[norm] = ent.RuleID
			}
		}
	}
	return m
}

func (s *Scheduler) executeRefresh(ctx context.Context, reason string, ruleIDs []string) {
	s.executeRefreshWithOptions(ctx, reason, ruleIDs, nil)
}

func (s *Scheduler) executeRefreshWithOptions(ctx context.Context, reason string, ruleIDs []string, unhealthyDomains map[string]bool) {
	start := time.Now()
	var (
		outcome v1.ApplyOutcome
		err     error
	)
	if s.refreshRulesFn != nil {
		outcome, err = s.refreshRulesFn(ctx, reason, append([]string(nil), ruleIDs...))
	} else if s.refreshFn != nil {
		outcome, err = s.refreshFn(ctx, reason)
	} else {
		fresh := true
		source := "scheduler"
		if reason == "startup refresh" && s.daemon.isRestoreOnStartup() {
			fresh = false
			source = "startup-restore"
		}
		opts := applyOptions{
			background:       true,
			preserveHealthy:  reason == "health recovery" || reason == "missing-rule backfill",
			unhealthyDomains: unhealthyDomains,
		}
		if reason == "missing-rule backfill" {
			fresh = false
		}
		outcome, err = s.daemon.directApplyWithOptions(ctx, v1.ProbeJobRequest{
			RuleIDs: append([]string(nil), ruleIDs...),
			Fresh:   fresh,
			Source:  source,
		}, opts, nil)
		if err != nil && source == "startup-restore" && ctx.Err() == nil {
			s.daemon.KickStartupRestore()
		}
	}
	if err != nil && errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return
	}
	label := reason
	if len(ruleIDs) > 0 {
		label = fmt.Sprintf("%s (%d rules)", reason, len(ruleIDs))
	}
	running := s.bg.isRunning()
	s.mu.Lock()
	now := s.nowUTC()
	s.lastRefreshAt = now
	s.runCount++
	if err != nil {
		s.lastError = err.Error()
		s.recordLocked("error", fmt.Sprintf("%s failed: %v", label, err))
	} else {
		s.lastError = ""
		if len(ruleIDs) == 0 && outcome.Success && reason != "health recovery" {
			s.recoveryBackoff = nil
			s.consecutiveFailures = nil
			s.consecutiveHealthy = nil
			s.backfillBackoff = nil
		}
		s.recordLocked("refresh", fmt.Sprintf("%s applied %d entries (flush=%s)", label, outcome.EntryCount, outcome.Flush.Status))
	}
	st := s.statusLocked(running)
	s.mu.Unlock()
	s.daemon.bus.Publish("scheduler.event", "", st)
	fields := map[string]any{
		"reason":     reason,
		"entries":    outcome.EntryCount,
		"flush":      outcome.Flush.Status,
		"durationMs": time.Since(start).Milliseconds(),
	}
	if len(ruleIDs) > 0 {
		fields["ruleIds"] = strings.Join(ruleIDs, ",")
	}
	if outcome.SkippedNoCandidate > 0 {
		fields["skippedNoCandidate"] = outcome.SkippedNoCandidate
	}
	if err != nil {
		fields["error"] = err.Error()
		s.daemon.logs.Warn("scheduler", fmt.Sprintf("%s failed", label), fields)
		if reason == "health recovery" && s.daemon.alerts != nil {
			s.daemon.alerts.Notify(
				"health_fail",
				strings.Join(ruleIDs, ","),
				"Health Recovery Failed",
				fmt.Sprintf("%s failed: %v", label, err),
				fields,
			)
		}
	} else {
		s.daemon.logs.Info("scheduler", fmt.Sprintf("%s completed", label), fields)
	}
}

func (s *Scheduler) executeHealth(ctx context.Context, refreshDur time.Duration, refreshTicker *time.Ticker) {
	var (
		rep v1.HealthReport
		err error
	)
	if s.healthFn != nil {
		rep, err = s.healthFn(ctx)
	} else {
		rep, err = s.daemon.RunHealthCheck(ctx, nil)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return
		}
		running := s.bg.isRunning()
		s.mu.Lock()
		s.lastHealthAt = s.nowUTC()
		s.healthCount++
		s.lastError = err.Error()
		s.recordLocked("error", fmt.Sprintf("health check failed: %v", err))
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		return
	}
	if rep.Total == 0 || rep.Unhealthy == 0 {
		running := s.bg.isRunning()
		s.mu.Lock()
		s.lastHealthAt = s.nowUTC()
		s.healthCount++
		hCount := s.healthCount
		s.consecutiveFailures = nil
		for k := range s.recoveryBackoff {
			s.recordHealthyKeyLocked(k)
		}
		s.recordLocked("healthy", fmt.Sprintf("health check ok (%d/%d healthy)", rep.Healthy, rep.Total))
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		s.daemon.checkCAExpiryAlert(ctx)
		s.maybeBackfillMissingRules(ctx, hCount)
		return
	}

	// Resolve owning rule IDs outside s.mu only when any report item omits RuleID.
	needLookup := false
	for _, it := range rep.Items {
		if strings.TrimSpace(it.RuleID) == "" {
			needLookup = true
			break
		}
	}
	var domToRule map[string]string
	if needLookup {
		domToRule = s.domainRuleMap()
	}

	healthyKeys := map[string]bool{}
	unhealthyKeys := map[string]bool{}
	unhealthyDomsByKey := map[string][]string{}
	ignoredAllowlist := 0
	var failSummaries []string
	for _, it := range rep.Items {
		rid := strings.TrimSpace(it.RuleID)
		normDom := strings.ToLower(strings.TrimSpace(it.Domain))
		if rid == "" && normDom != "" {
			rid = domToRule[normDom]
		}
		key := rid
		if key == "" {
			key = "dom:" + normDom
		}
		if it.Healthy {
			healthyKeys[key] = true
			continue
		}
		if strings.TrimSpace(it.Error) == "domain not in active proxy allowlist" {
			ignoredAllowlist++
			continue
		}
		unhealthyKeys[key] = true
		if normDom != "" {
			unhealthyDomsByKey[key] = append(unhealthyDomsByKey[key], normDom)
		}
		if len(failSummaries) < 5 {
			errMsg := strings.TrimSpace(it.Error)
			if errMsg == "" {
				errMsg = "unhealthy"
			}
			failSummaries = append(failSummaries, fmt.Sprintf("%s(%s): %s", it.Domain, it.IP, errMsg))
		}
	}
	// If rep.Unhealthy > 0 with an empty Items slice (synthetic report), treat as unmapped full recovery.
	if len(unhealthyKeys) == 0 && len(rep.Items) == 0 {
		unhealthyKeys["dom:*"] = true
	}
	if len(unhealthyKeys) == 0 {
		running := s.bg.isRunning()
		s.mu.Lock()
		s.lastHealthAt = s.nowUTC()
		s.healthCount++
		hCount := s.healthCount
		for k := range healthyKeys {
			s.recordHealthyKeyLocked(k)
		}
		s.recordLocked("healthy", fmt.Sprintf("health check ok (%d/%d healthy, %d outside allowlist)", rep.Healthy, rep.Total, ignoredAllowlist))
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		s.daemon.checkCAExpiryAlert(ctx)
		s.maybeBackfillMissingRules(ctx, hCount)
		return
	}

	sortedUnhealthy := make([]string, 0, len(unhealthyKeys))
	for k := range unhealthyKeys {
		sortedUnhealthy = append(sortedUnhealthy, k)
	}
	sort.Strings(sortedUnhealthy)

	singleStaticRules := s.singleStaticIPRuleSet()

	running := s.bg.isRunning()
	s.mu.Lock()
	now := s.nowUTC()
	s.lastHealthAt = now
	s.healthCount++
	hCount := s.healthCount
	for k := range healthyKeys {
		if !unhealthyKeys[k] {
			s.recordHealthyKeyLocked(k)
		}
	}
	if s.consecutiveFailures == nil {
		s.consecutiveFailures = make(map[string]int, len(sortedUnhealthy))
	}
	threshold := s.healthFailureThreshold
	if threshold <= 0 {
		threshold = defaultHealthFailureThreshold
	}

	var (
		dueKeys        []string
		dueRuleIDs     []string
		dueHasUnmapped bool
		cooledDown     int
		belowThreshold int
	)
	for _, k := range sortedUnhealthy {
		delete(s.consecutiveHealthy, k)
		if st, ok := s.recoveryBackoff[k]; ok && now.Before(st.nextAfter) {
			cooledDown++
			continue
		}
		s.consecutiveFailures[k]++
		if s.consecutiveFailures[k] < threshold {
			belowThreshold++
			continue
		}
		s.consecutiveFailures[k] = 0
		dueKeys = append(dueKeys, k)
		if strings.HasPrefix(k, "dom:") {
			dueHasUnmapped = true
		} else {
			dueRuleIDs = append(dueRuleIDs, k)
		}
	}

	if len(dueKeys) == 0 {
		var skipMsg string
		if belowThreshold > 0 && cooledDown == 0 {
			skipMsg = fmt.Sprintf("health check detected %d/%d unhealthy entries (%d awaiting consecutive-failure threshold=%d; deferring recovery)", rep.Unhealthy, rep.Total, belowThreshold, threshold)
		} else if belowThreshold > 0 {
			skipMsg = fmt.Sprintf("health check detected %d/%d unhealthy entries (%d in recovery cooldown, %d awaiting threshold=%d; skipping)", rep.Unhealthy, rep.Total, cooledDown, belowThreshold, threshold)
		} else {
			skipMsg = fmt.Sprintf("health check detected %d/%d unhealthy entries (all %d in recovery cooldown; skipping)", rep.Unhealthy, rep.Total, cooledDown)
		}
		if len(s.events) == 0 || s.events[len(s.events)-1].Message != skipMsg {
			s.recordLocked("unhealthy", skipMsg)
		}
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		s.daemon.logs.Debug("scheduler", skipMsg, map[string]any{
			"unhealthy":      rep.Unhealthy,
			"total":          rep.Total,
			"cooledDown":     cooledDown,
			"belowThreshold": belowThreshold,
		})
		s.maybeBackfillMissingRules(ctx, hCount)
		return
	}

	if s.recoveryBackoff == nil {
		s.recoveryBackoff = make(map[string]recoveryBackoffState, len(dueKeys))
	}
	for _, k := range dueKeys {
		prev := s.recoveryBackoff[k]
		nextFailures := prev.failures + 1
		cooldown := s.computeRecoveryCooldownLocked(nextFailures)
		// Single-fixed-static-IP rules (no resolveDomains or CDN expansion) cannot switch to a new
		// edge IP on transient timeouts; enforce a longer minimum cooldown to avoid recovery churn.
		if singleStaticRules[k] && s.recoveryBaseCooldown <= 0 && cooldown < singleStaticIPRecoveryMinCooldown {
			cooldown = singleStaticIPRecoveryMinCooldown
		}
		s.recoveryBackoff[k] = recoveryBackoffState{
			failures:  nextFailures,
			nextAfter: now.Add(cooldown),
		}
	}

	var targetRuleIDs []string
	if !dueHasUnmapped {
		targetRuleIDs = dueRuleIDs
	}

	var triggerMsg string
	if len(targetRuleIDs) > 0 {
		triggerMsg = fmt.Sprintf("detected %d/%d unhealthy entries; triggering targeted recovery for %d rule(s)", rep.Unhealthy, rep.Total, len(targetRuleIDs))
	} else {
		triggerMsg = fmt.Sprintf("detected %d/%d unhealthy entries; triggering recovery", rep.Unhealthy, rep.Total)
	}
	if cooledDown > 0 {
		triggerMsg += fmt.Sprintf(" (%d in cooldown)", cooledDown)
	}
	s.recordLocked("unhealthy", triggerMsg)
	s.mu.Unlock()

	warnFields := map[string]any{
		"unhealthy": rep.Unhealthy,
		"total":     rep.Total,
		"failures":  strings.Join(failSummaries, "; "),
	}
	if len(targetRuleIDs) > 0 {
		warnFields["targetRules"] = strings.Join(targetRuleIDs, ",")
	}
	if cooledDown > 0 {
		warnFields["cooledDown"] = cooledDown
	}
	s.daemon.logs.Warn("scheduler", fmt.Sprintf("Health check %s", triggerMsg), warnFields)

	dueUnhealthyDomains := make(map[string]bool)
	for _, k := range dueKeys {
		for _, dom := range unhealthyDomsByKey[k] {
			dueUnhealthyDomains[dom] = true
		}
	}
	s.executeRefreshWithOptions(ctx, "health recovery", targetRuleIDs, dueUnhealthyDomains)
	// Only reset the full periodic refresh schedule when a full recovery ran; targeted subset
	// recoveries must not indefinitely postpone daily full re-probing of remaining/no_candidate rules.
	if len(targetRuleIDs) == 0 && refreshTicker != nil && refreshDur > 0 && ctx.Err() == nil && s.bg.isRunning() {
		refreshTicker.Reset(refreshDur)
		s.mu.Lock()
		if s.beforeNextRefreshUpdateFn != nil {
			s.beforeNextRefreshUpdateFn()
		}
		if ctx.Err() == nil && s.bg.isRunning() {
			s.nextRefreshAt = s.nowUTC().Add(refreshDur)
		}
		s.mu.Unlock()
	}
	s.maybeBackfillMissingRules(ctx, hCount)
}

func (s *Scheduler) maybeBackfillMissingRules(ctx context.Context, healthCount int64) {
	if healthCount <= 0 || healthCount%backfillEveryHealthChecks != 0 || ctx.Err() != nil {
		return
	}
	if s.healthFn != nil || s.refreshFn != nil || s.refreshRulesFn != nil || s.daemon == nil {
		return
	}
	cfg, _ := s.daemon.cfgStore.Snapshot()
	mode := config.EffectiveMode(cfg.Modes)
	if mode == "disabled" {
		return
	}
	if cfg.Modes.SNIGuard && !s.daemon.proxySrv.Status().Running {
		return
	}
	hs := s.daemon.hostsMgr.Inspect(cfg.Hosts)
	if hs.EntryCount == 0 {
		return
	}
	activeDomains := make(map[string]bool, len(hs.Entries))
	for _, e := range hs.Entries {
		activeDomains[strings.ToLower(strings.TrimSpace(e.Domain))] = true
	}
	allRules, _, _ := s.daemon.ruleStore.Snapshot()
	cached := s.daemon.cachedResultsByRuleID()
	now := s.nowUTC()
	var missingIDs []string
	activeBefore := make(map[string]int)
	s.mu.Lock()
	for _, r := range allRules {
		if !r.Enabled || len(r.Domains) == 0 {
			continue
		}
		if st, ok := s.recoveryBackoff[r.ID]; ok && now.Before(st.nextAfter) {
			continue
		}
		if st, ok := s.backfillBackoff[r.ID]; ok && now.Before(st.nextAfter) {
			continue
		}
		prev, hasPrev := cached[r.ID]
		if hasPrev && prev.SNIBlocked {
			continue
		}
		activeCnt := 0
		hasMissing := false
		for _, dom := range r.Domains {
			norm := writableDomain(r, dom)
			if norm == "" {
				continue
			}
			if activeDomains[norm] {
				activeCnt++
			} else {
				hasMissing = true
			}
		}
		// Backfill rules that previously succeeded (ok/reused) OR currently have partial coverage
		// in hosts so transiently dropped subdomains are restored even after partial recovery.
		eligible := activeCnt > 0 || (hasPrev && (prev.Status == "ok" || prev.Status == "reused"))
		if eligible && hasMissing {
			missingIDs = append(missingIDs, r.ID)
			activeBefore[r.ID] = activeCnt
		}
	}
	s.mu.Unlock()
	if len(missingIDs) == 0 {
		return
	}
	sort.Strings(missingIDs)
	s.daemon.logs.Info("scheduler", fmt.Sprintf("Backfilling %d enabled rule(s) missing from active hosts", len(missingIDs)), map[string]any{
		"ruleIds": strings.Join(missingIDs, ","),
	})
	s.executeRefreshWithOptions(ctx, "missing-rule backfill", missingIDs, nil)

	// Apply exponential backfill backoff to rules whose active domain count did not improve,
	// preventing permanently unreachable subdomains from triggering backfill every 6 checks.
	if ctx.Err() != nil {
		return
	}
	hsAfter := s.daemon.hostsMgr.Inspect(cfg.Hosts)
	activeAfterDomains := make(map[string]bool, len(hsAfter.Entries))
	for _, e := range hsAfter.Entries {
		activeAfterDomains[strings.ToLower(strings.TrimSpace(e.Domain))] = true
	}
	rulesByID := rulesByIDMap(allRules)
	afterNow := s.nowUTC()
	s.mu.Lock()
	if s.backfillBackoff == nil {
		s.backfillBackoff = make(map[string]recoveryBackoffState)
	}
	for _, rid := range missingIDs {
		r, ok := rulesByID[rid]
		if !ok {
			continue
		}
		afterCnt := 0
		for _, dom := range r.Domains {
			if norm := writableDomain(r, dom); norm != "" && activeAfterDomains[norm] {
				afterCnt++
			}
		}
		if afterCnt > activeBefore[rid] {
			delete(s.backfillBackoff, rid)
		} else {
			prev := s.backfillBackoff[rid]
			nextFails := prev.failures + 1
			s.backfillBackoff[rid] = recoveryBackoffState{
				failures:  nextFails,
				nextAfter: afterNow.Add(computeBackfillCooldown(nextFails)),
			}
		}
	}
	s.mu.Unlock()
}
