package runtime

import (
	"context"
	"fmt"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const maxSchedulerEvents = 50

// Scheduler runs independent periodic full-refresh and health-check recovery cycles.
type Scheduler struct {
	daemon *Daemon

	opMu             sync.Mutex
	mu               sync.Mutex
	running          bool
	cancel           context.CancelFunc
	doneCh           chan struct{}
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
	if refreshSec < 0 || healthSec < 0 {
		return s.Status(), v1.NewAPIError(v1.ErrCodeValidationFailed, "scheduler intervals cannot be negative", false, nil)
	}
	if refreshSec == 0 && healthSec == 0 {
		return s.Status(), v1.NewAPIError(v1.ErrCodeValidationFailed, "refreshIntervalSec and healthCheckSec cannot both be 0", false, nil)
	}

	s.mu.Lock()
	if s.running {
		st := s.statusLocked()
		s.mu.Unlock()
		return st, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	myDone := make(chan struct{})
	s.running = true
	s.cancel = cancel
	s.doneCh = myDone
	s.refreshSec = refreshSec
	s.healthSec = healthSec
	s.refreshOnStartup = onStartup
	if refreshSec > 0 {
		s.nextRefreshAt = time.Now().UTC().Add(time.Duration(refreshSec) * time.Second)
	} else {
		s.nextRefreshAt = time.Time{}
	}
	s.recordLocked("started", fmt.Sprintf("Scheduler started (refresh=%ds, health=%ds)", refreshSec, healthSec))
	st := s.statusLocked()
	s.mu.Unlock()

	s.daemon.bus.Publish("scheduler.started", "", st)
	go s.loop(ctx, myDone, refreshSec, healthSec, onStartup)
	return st, nil
}

// Stop halts the background scheduler cleanly.
func (s *Scheduler) Stop() v1.SchedulerStatus {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.Lock()
	if !s.running {
		st := s.statusLocked()
		s.mu.Unlock()
		return st
	}
	cancel := s.cancel
	doneCh := s.doneCh
	s.running = false
	s.cancel = nil
	s.doneCh = nil
	s.nextRefreshAt = time.Time{}
	s.recordLocked("stopped", "Scheduler stopped")
	st := s.statusLocked()
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
		}
	}

	s.daemon.bus.Publish("scheduler.stopped", "", st)
	return st
}

// Status returns a consistent scheduler state snapshot.
func (s *Scheduler) Status() v1.SchedulerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *Scheduler) statusLocked() v1.SchedulerStatus {
	cfg, _ := s.daemon.cfgStore.Snapshot()
	refSec := s.refreshSec
	hSec := s.healthSec
	onStart := s.refreshOnStartup
	if !s.running && refSec == 0 && hSec == 0 {
		refSec = cfg.Scheduler.RefreshIntervalSec
		hSec = cfg.Scheduler.HealthCheckSec
		onStart = cfg.Scheduler.RefreshOnStartup
	}
	return v1.SchedulerStatus{
		Running:            s.running,
		RefreshIntervalSec: refSec,
		HealthCheckSec:     hSec,
		RefreshOnStartup:   onStart,
		RunCount:           s.runCount,
		HealthCount:        s.healthCount,
		LastRefreshAt:      s.lastRefreshAt,
		NextRefreshAt:      s.nextRefreshAt,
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

func (s *Scheduler) loop(ctx context.Context, myDone chan struct{}, refreshSec, healthSec int, onStartup bool) {
	defer func() {
		s.mu.Lock()
		if s.doneCh == myDone {
			s.running = false
			s.cancel = nil
			s.doneCh = nil
		}
		s.mu.Unlock()
		close(myDone)
	}()

	if onStartup {
		s.executeRefresh(ctx, "startup refresh")
	}

	var refreshTicker *time.Ticker
	var refreshCh <-chan time.Time
	if refreshSec > 0 {
		refreshTicker = time.NewTicker(time.Duration(refreshSec) * time.Second)
		refreshCh = refreshTicker.C
		defer refreshTicker.Stop()
	}

	var healthTicker *time.Ticker
	var healthCh <-chan time.Time
	if healthSec > 0 {
		healthTicker = time.NewTicker(time.Duration(healthSec) * time.Second)
		healthCh = healthTicker.C
		defer healthTicker.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-refreshCh:
			s.executeRefresh(ctx, "scheduled refresh")
			if refreshTicker != nil {
				s.mu.Lock()
				s.nextRefreshAt = time.Now().UTC().Add(time.Duration(refreshSec) * time.Second)
				s.mu.Unlock()
			}
		case <-healthCh:
			s.executeHealth(ctx, refreshSec, refreshTicker)
		}
	}
}

func (s *Scheduler) executeRefresh(ctx context.Context, reason string) {
	outcome, err := s.daemon.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "scheduler"}, nil)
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
	st := s.statusLocked()
	s.mu.Unlock()
	s.daemon.bus.Publish("scheduler.event", "", st)
}

func (s *Scheduler) executeHealth(ctx context.Context, refreshSec int, refreshTicker *time.Ticker) {
	rep, err := s.daemon.RunHealthCheck(ctx, nil)
	s.mu.Lock()
	s.lastHealthAt = time.Now().UTC()
	s.healthCount++
	if err != nil {
		s.lastError = err.Error()
		s.recordLocked("error", fmt.Sprintf("health check failed: %v", err))
		s.mu.Unlock()
		return
	}
	if rep.Total == 0 || rep.Unhealthy == 0 {
		s.recordLocked("healthy", fmt.Sprintf("health check ok (%d/%d healthy)", rep.Healthy, rep.Total))
		st := s.statusLocked()
		s.mu.Unlock()
		s.daemon.bus.Publish("scheduler.event", "", st)
		return
	}
	s.recordLocked("unhealthy", fmt.Sprintf("detected %d/%d unhealthy entries; triggering recovery", rep.Unhealthy, rep.Total))
	s.mu.Unlock()

	s.executeRefresh(ctx, "health recovery")
	if refreshTicker != nil && refreshSec > 0 {
		refreshTicker.Reset(time.Duration(refreshSec) * time.Second)
		s.mu.Lock()
		s.nextRefreshAt = time.Now().UTC().Add(time.Duration(refreshSec) * time.Second)
		s.mu.Unlock()
	}
}
