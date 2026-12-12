package runtime

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxSchedulerEvents   = 50
	minSchedulerInterval = config.MinSchedulerIntervalSec
	maxSchedulerInterval = config.MaxSchedulerIntervalSec
)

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

	// Injectable hooks for deterministic unit tests (nil in production).
	tickIntervalFn            func(sec int) time.Duration
	refreshFn                 func(ctx context.Context, reason string) (v1.ApplyOutcome, error)
	healthFn                  func(ctx context.Context) (v1.HealthReport, error)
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
		s.executeRefresh(ctx, "startup refresh")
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
			s.executeRefresh(ctx, "scheduled refresh")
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

func (s *Scheduler) executeRefresh(ctx context.Context, reason string) {
	start := time.Now()
	var (
		outcome v1.ApplyOutcome
		err     error
	)
	if s.refreshFn != nil {
		outcome, err = s.refreshFn(ctx, reason)
	} else {
		outcome, err = s.daemon.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "scheduler"}, nil)
	}
	running := s.bg.isRunning()
	s.mu.Lock()
	now := time.Now().UTC()
	s.lastRefreshAt = now
	s.runCount++
	if err != nil {
		s.lastError = err.Error()
		s.recordLocked("error", fmt.Sprintf("%s failed: %v", reason, err))
	} else {
		s.lastError = ""
		s.recordLocked("refresh", fmt.Sprintf("%s applied %d entries (flush=%s)", reason, outcome.EntryCount, outcome.Flush.Status))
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
	if err != nil {
		fields["error"] = err.Error()
		s.daemon.logs.Warn("scheduler", fmt.Sprintf("%s failed", reason), fields)
	} else {
		s.daemon.logs.Info("scheduler", fmt.Sprintf("%s completed", reason), fields)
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
	running := s.bg.isRunning()
	s.mu.Lock()
	s.lastHealthAt = time.Now().UTC()
	s.healthCount++
	if err != nil {
		s.lastError = err.Error()
		s.recordLocked("error", fmt.Sprintf("health check failed: %v", err))
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		return
	}
	if rep.Total == 0 || rep.Unhealthy == 0 {
		s.recordLocked("healthy", fmt.Sprintf("health check ok (%d/%d healthy)", rep.Healthy, rep.Total))
		st := s.statusLocked(running)
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		return
	}
	var failSummaries []string
	for _, it := range rep.Items {
		if !it.Healthy {
			errMsg := strings.TrimSpace(it.Error)
			if errMsg == "" {
				errMsg = "unhealthy"
			}
			failSummaries = append(failSummaries, fmt.Sprintf("%s(%s): %s", it.Domain, it.IP, errMsg))
			if len(failSummaries) >= 5 {
				break
			}
		}
	}
	s.recordLocked("unhealthy", fmt.Sprintf("detected %d/%d unhealthy entries; triggering recovery", rep.Unhealthy, rep.Total))
	s.mu.Unlock()
	s.daemon.logs.Warn("scheduler", fmt.Sprintf("Health check detected %d/%d unhealthy entries; triggering recovery", rep.Unhealthy, rep.Total), map[string]any{
		"unhealthy": rep.Unhealthy,
		"total":     rep.Total,
		"failures":  strings.Join(failSummaries, "; "),
	})

	s.executeRefresh(ctx, "health recovery")
	if refreshTicker != nil && refreshDur > 0 && ctx.Err() == nil && s.bg.isRunning() {
		refreshTicker.Reset(refreshDur)
		s.mu.Lock()
		if s.beforeNextRefreshUpdateFn != nil {
			s.beforeNextRefreshUpdateFn()
		}
		if ctx.Err() == nil && s.bg.isRunning() {
			s.nextRefreshAt = time.Now().UTC().Add(refreshDur)
		}
		s.mu.Unlock()
	}
}
