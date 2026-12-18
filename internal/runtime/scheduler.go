package runtime

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxSchedulerEvents      = 50
	minSchedulerInterval    = config.MinSchedulerIntervalSec
	maxSchedulerInterval    = config.MaxSchedulerIntervalSec
	initialRecoveryCooldown = 5 * time.Minute
	maxRecoveryCooldown     = 2 * time.Hour
)

type recoveryBackoffState struct {
	failures  int
	nextAfter time.Time
}

// Scheduler runs independent periodic full-refresh and health-check recovery cycles.
type Scheduler struct {
	daemon *Daemon

	opMu             sync.Mutex
	bg               bgLoop
	mu               sync.Mutex
	refreshSec       int
	healthSec        int
	refreshOnStartup bool
	runCount         int64
	healthCount      int64
	lastRefreshAt    time.Time
	nextRefreshAt    time.Time
	lastHealthAt     time.Time
	lastError        string
	events           []v1.SchedulerEvent
	recoveryBackoff  map[string]recoveryBackoffState

	// Injectable hooks for deterministic unit tests (nil in production).
	tickIntervalFn            func(sec int) time.Duration
	refreshFn                 func(ctx context.Context, reason string) (v1.ApplyOutcome, error)
	refreshRulesFn            func(ctx context.Context, reason string, ruleIDs []string) (v1.ApplyOutcome, error)
	healthFn                  func(ctx context.Context) (v1.HealthReport, error)
	nowFn                     func() time.Time
	recoveryBaseCooldown      time.Duration
	recoveryMaxCooldown       time.Duration
	beforeNextRefreshUpdateFn func()
	onLoopLifecycleFn         func() func()
}

// NewScheduler constructs a stopped Scheduler attached to daemon.
func NewScheduler(d *Daemon) *Scheduler {
	return &Scheduler{daemon: d}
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

	var st v1.SchedulerStatus
	started := s.bg.start(func() {
		s.mu.Lock()
		s.refreshSec = refreshSec
		s.healthSec = healthSec
		s.refreshOnStartup = onStartup
		s.recoveryBackoff = nil
		if refreshSec > 0 {
			s.nextRefreshAt = time.Now().UTC().Add(time.Duration(refreshSec) * time.Second)
		} else {
			s.nextRefreshAt = time.Time{}
		}
		s.recordLocked("started", fmt.Sprintf("Scheduler started (refresh=%ds, health=%ds)", refreshSec, healthSec))
		st = s.statusLocked(true)
		s.mu.Unlock()
	}, func(ctx context.Context) {
		s.runLoop(ctx, refreshSec, healthSec, onStartup)
	})
	if !started {
		return s.Status(), nil
	}

	s.daemon.bus.Publish("scheduler.started", "", st)
	s.daemon.logs.Info("scheduler", "Scheduler started", map[string]any{
		"refreshIntervalSec": st.RefreshIntervalSec,
		"healthCheckSec":     st.HealthCheckSec,
		"refreshOnStartup":   st.RefreshOnStartup,
	})
	return st, nil
}

// Stop halts the background scheduler cleanly without permitting overlapping restarts.
func (s *Scheduler) Stop() v1.SchedulerStatus {
	s.opMu.Lock()
	defer s.opMu.Unlock()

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
	ev := v1.SchedulerEvent{Timestamp: time.Now().UTC(), Kind: kind, Message: msg}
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
				s.mu.Lock()
				if s.beforeNextRefreshUpdateFn != nil {
					s.beforeNextRefreshUpdateFn()
				}
				if ctx.Err() == nil && s.bg.isRunning() {
					s.nextRefreshAt = time.Now().UTC().Add(refreshDur)
				}
				s.mu.Unlock()
			}
		case <-healthCh:
			if ctx.Err() != nil {
				return
			}
			s.executeHealth(ctx, refreshDur, refreshTicker)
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
				if norm := strings.ToLower(strings.TrimSpace(dom)); norm != "" {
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
		outcome, err = s.daemon.DirectApply(ctx, v1.ProbeJobRequest{
			RuleIDs: append([]string(nil), ruleIDs...),
			Fresh:   true,
			Source:  "scheduler",
		}, nil)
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
		s.recoveryBackoff = nil
		s.recordLocked("healthy", fmt.Sprintf("health check ok (%d/%d healthy)", rep.Healthy, rep.Total))
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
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
		unhealthyKeys[key] = true
		if len(failSummaries) < 5 {
			errMsg := strings.TrimSpace(it.Error)
			if errMsg == "" {
				errMsg = "unhealthy"
			}
			failSummaries = append(failSummaries, fmt.Sprintf("%s(%s): %s", it.Domain, it.IP, errMsg))
		}
	}
	// If rep.Unhealthy > 0 with an empty Items slice (synthetic report), treat as unmapped full recovery.
	if len(unhealthyKeys) == 0 {
		unhealthyKeys["dom:*"] = true
	}

	sortedUnhealthy := make([]string, 0, len(unhealthyKeys))
	for k := range unhealthyKeys {
		sortedUnhealthy = append(sortedUnhealthy, k)
	}
	sort.Strings(sortedUnhealthy)

	running := s.bg.isRunning()
	s.mu.Lock()
	now := s.nowUTC()
	s.lastHealthAt = now
	s.healthCount++
	for k := range healthyKeys {
		if !unhealthyKeys[k] {
			delete(s.recoveryBackoff, k)
		}
	}

	var (
		dueKeys        []string
		dueRuleIDs     []string
		dueHasUnmapped bool
		cooledDown     int
	)
	for _, k := range sortedUnhealthy {
		if st, ok := s.recoveryBackoff[k]; ok && now.Before(st.nextAfter) {
			cooledDown++
			continue
		}
		dueKeys = append(dueKeys, k)
		if strings.HasPrefix(k, "dom:") {
			dueHasUnmapped = true
		} else {
			dueRuleIDs = append(dueRuleIDs, k)
		}
	}

	if len(dueKeys) == 0 {
		cooldownMsg := fmt.Sprintf("health check detected %d/%d unhealthy entries (all %d in recovery cooldown; skipping)", rep.Unhealthy, rep.Total, cooledDown)
		if len(s.events) == 0 || s.events[len(s.events)-1].Message != cooldownMsg {
			s.recordLocked("unhealthy", cooldownMsg)
		}
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		s.daemon.logs.Debug("scheduler", cooldownMsg, map[string]any{
			"unhealthy":  rep.Unhealthy,
			"total":      rep.Total,
			"cooledDown": cooledDown,
		})
		return
	}

	if s.recoveryBackoff == nil {
		s.recoveryBackoff = make(map[string]recoveryBackoffState, len(dueKeys))
	}
	for _, k := range dueKeys {
		prev := s.recoveryBackoff[k]
		nextFailures := prev.failures + 1
		cooldown := s.computeRecoveryCooldownLocked(nextFailures)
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

	s.executeRefresh(ctx, "health recovery", targetRuleIDs)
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
}
