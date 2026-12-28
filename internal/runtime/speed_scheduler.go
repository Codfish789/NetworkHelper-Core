package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const maxSpeedTestEvents = 50

// SpeedTestScheduler runs periodic background download throughput tests and exposes
// on-demand speed benchmark jobs with live telemetry and SSE notifications.
type SpeedTestScheduler struct {
	daemon *Daemon

	opMu        sync.Mutex
	bg          bgLoop
	runActive   atomic.Bool
	mu          sync.Mutex
	runCount    int64
	lastRunAt   time.Time
	nextRunAt   time.Time
	lastAvgKBps float64
	lastMaxKBps float64
	lastError   string
	events      []v1.SpeedTestEvent
}

// NewSpeedTestScheduler constructs a stopped SpeedTestScheduler bound to daemon.
func NewSpeedTestScheduler(d *Daemon) *SpeedTestScheduler {
	return &SpeedTestScheduler{daemon: d}
}

func effectiveSpeedTestInterval(sc v1.SpeedTestScheduleConfig) (time.Duration, int) {
	sec := sc.IntervalSec
	if sec <= 0 {
		sec = 3600
	} else if sec < 60 {
		sec = 60
	} else if sec > 86400 {
		sec = 86400
	}
	return time.Duration(sec) * time.Second, sec
}

// Start activates the periodic speed test scheduler using current config.
func (s *SpeedTestScheduler) Start() v1.SpeedTestScheduleStatus {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.startLocked()
}

func (s *SpeedTestScheduler) startLocked() v1.SpeedTestScheduleStatus {
	cfg, _ := s.daemon.cfgStore.Snapshot()
	sc := cfg.SpeedTestSchedule
	interval, intervalSec := effectiveSpeedTestInterval(sc)

	var st v1.SpeedTestScheduleStatus
	started := s.bg.start(func() {
		now := time.Now().UTC()
		s.mu.Lock()
		s.nextRunAt = now.Add(interval)
		s.recordLocked("started", 0, 0, 0, fmt.Sprintf("Speed test scheduler started (interval=%ds, applyOnSuccess=%v)", intervalSec, sc.ApplyOnSuccess))
		st = s.statusLocked(sc, true)
		s.mu.Unlock()
	}, func(ctx context.Context) {
		s.runLoop(ctx, interval)
	})
	if !started {
		return s.Status()
	}

	s.daemon.bus.Publish("speedtest.event", "", st)
	return st
}

// Stop cleanly halts the speed test scheduler without permitting overlapping restarts.
func (s *SpeedTestScheduler) Stop() v1.SpeedTestScheduleStatus {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.stopLocked()
}

func (s *SpeedTestScheduler) stopLocked() v1.SpeedTestScheduleStatus {
	cfg, _ := s.daemon.cfgStore.Snapshot()
	var st v1.SpeedTestScheduleStatus
	stopped := s.bg.stop(defaultLoopStopTimeout, func() {
		s.mu.Lock()
		s.nextRunAt = time.Time{}
		s.recordLocked("stopped", 0, 0, 0, "Speed test scheduler stopped")
		st = s.statusLocked(cfg.SpeedTestSchedule, false)
		s.mu.Unlock()
	})
	if !stopped {
		return s.Status()
	}

	s.daemon.bus.Publish("speedtest.event", "", st)
	return st
}

// Reconfigure applies updated SpeedTestScheduleConfig dynamically (starting, restarting, or stopping).
func (s *SpeedTestScheduler) Reconfigure(sc v1.SpeedTestScheduleConfig) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	wasRunning := s.bg.isRunning()
	if !sc.Enabled {
		if wasRunning {
			s.stopLocked()
		}
		return
	}
	if wasRunning {
		s.stopLocked()
	}
	s.startLocked()
}

// Status returns a consistent telemetry snapshot of scheduled speed testing.
func (s *SpeedTestScheduler) Status() v1.SpeedTestScheduleStatus {
	cfg, _ := s.daemon.cfgStore.Snapshot()
	running := s.bg.isRunning()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked(cfg.SpeedTestSchedule, running)
}

func (s *SpeedTestScheduler) statusLocked(sc v1.SpeedTestScheduleConfig, running bool) v1.SpeedTestScheduleStatus {
	_, intervalSec := effectiveSpeedTestInterval(sc)
	nextRun := s.nextRunAt
	if !running {
		nextRun = time.Time{}
	}
	return v1.SpeedTestScheduleStatus{
		Running:        running,
		Enabled:        sc.Enabled,
		IntervalSec:    intervalSec,
		ApplyOnSuccess: sc.ApplyOnSuccess,
		RunCount:       s.runCount,
		LastRunAt:      s.lastRunAt,
		NextRunAt:      nextRun,
		LastAvgKBps:    s.lastAvgKBps,
		LastMaxKBps:    s.lastMaxKBps,
		LastError:      s.lastError,
		RecentEvents:   append([]v1.SpeedTestEvent(nil), s.events...),
	}
}

func (s *SpeedTestScheduler) recordLocked(kind string, avgKBps, maxKBps float64, tested int, msg string) {
	ev := v1.SpeedTestEvent{
		Timestamp: time.Now().UTC(),
		Kind:      kind,
		AvgKBps:   avgKBps,
		MaxKBps:   maxKBps,
		Tested:    tested,
		Message:   msg,
	}
	s.events = append(s.events, ev)
	if len(s.events) > maxSpeedTestEvents {
		s.events = s.events[len(s.events)-maxSpeedTestEvents:]
	}
}

func computeSpeedStats(results []v1.RuleProbeResult) (avgKBps, maxKBps float64, tested int) {
	var sum float64
	for _, r := range results {
		if r.SpeedKBps > 0 {
			sum += r.SpeedKBps
			tested++
			if r.SpeedKBps > maxKBps {
				maxKBps = r.SpeedKBps
			}
		}
	}
	if tested > 0 {
		avgKBps = sum / float64(tested)
	}
	return avgKBps, maxKBps, tested
}

func (s *SpeedTestScheduler) recordOutcome(reason string, results []v1.RuleProbeResult, appliedEntries int, applied bool, err error) {
	cfg, _ := s.daemon.cfgStore.Snapshot()
	avgKBps, maxKBps, tested := computeSpeedStats(results)
	running := s.bg.isRunning()

	var msg string
	s.mu.Lock()
	s.runCount++
	s.lastRunAt = time.Now().UTC()
	if err != nil {
		s.lastError = err.Error()
		msg = fmt.Sprintf("%s speed test failed: %v", reason, err)
		s.recordLocked("error", 0, 0, 0, msg)
	} else {
		s.lastError = ""
		s.lastAvgKBps = avgKBps
		s.lastMaxKBps = maxKBps
		msg = fmt.Sprintf("%s speed test completed (tested=%d, avg=%.1f KB/s, max=%.1f KB/s)", reason, tested, avgKBps, maxKBps)
		if applied {
			msg = fmt.Sprintf("%s, applied=%d", msg, appliedEntries)
		}
		s.recordLocked("completed", avgKBps, maxKBps, tested, msg)
	}
	st := s.statusLocked(cfg.SpeedTestSchedule, running)
	s.mu.Unlock()

	fields := map[string]any{
		"reason":         reason,
		"avgKBps":        avgKBps,
		"peakKBps":       maxKBps,
		"rulesTested":    tested,
		"applied":        applied,
		"appliedEntries": appliedEntries,
	}
	if err != nil {
		fields["error"] = err.Error()
		s.daemon.logs.Warn("speed-scheduler", msg, fields)
	} else {
		s.daemon.logs.Info("speed-scheduler", msg, fields)
	}
	s.daemon.bus.Publish("speedtest.event", "", st)
}

func (s *SpeedTestScheduler) runLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.executeScheduled(ctx)
			if ctx.Err() == nil && s.bg.isRunning() {
				ticker.Reset(interval)
				s.mu.Lock()
				if ctx.Err() == nil && s.bg.isRunning() {
					s.nextRunAt = time.Now().UTC().Add(interval)
				}
				s.mu.Unlock()
			}
		}
	}
}

func (s *SpeedTestScheduler) runCycle(ctx context.Context, reason string, ruleIDs []string, applyOnSuccess bool, rep JobReporter) (any, error) {
	opts := applyOptions{manualHostsVersion: s.daemon.manualHostsVersion.Load()}
	preCfg, preCfgVer := s.daemon.cfgStore.Snapshot()
	preRulesVer := s.daemon.ruleStore.Version()
	preMode := config.EffectiveMode(preCfg.Modes)
	preLoopbackIP := preCfg.Hosts.LoopbackIP
	if applyOnSuccess && preMode == "disabled" {
		err := v1.NewAPIError(v1.ErrCodeValidationFailed, "enable at least one mode: Hosts Optimize or SNI Guard", false, nil)
		s.recordOutcome(reason, nil, 0, false, err)
		return nil, err
	}

	results, err := s.daemon.evaluateRulesInternal(ctx, ruleIDs, true, true, reason == "scheduled", rep)
	if err != nil {
		s.recordOutcome(reason, results, 0, false, err)
		return nil, err
	}
	if !applyOnSuccess {
		s.recordOutcome(reason, results, 0, false, nil)
		return results, nil
	}

	_, _, tested := computeSpeedStats(results)
	okCount := 0
	for _, r := range results {
		if r.Status == "ok" || r.Status == "reused" {
			okCount++
		}
	}
	if okCount == 0 || tested == 0 {
		skipErr := v1.NewAPIError(
			v1.ErrCodeInternalError,
			"speed test yielded zero valid throughput measurements; skipping apply to preserve existing hosts",
			true,
			map[string]any{"tested": tested, "okCount": okCount},
		)
		s.recordOutcome(reason, results, 0, false, skipErr)
		return nil, skipErr
	}

	out, aerr := s.daemon.commitSelection(ctx, v1.ProbeJobRequest{Source: "speed-scheduler", RuleIDs: ruleIDs},
		opts, results, preMode, preRulesVer, preLoopbackIP, preCfgVer)
	s.recordOutcome(reason, results, out.EntryCount, aerr == nil && out.HostsCommitted, aerr)
	return out, aerr
}

func (s *SpeedTestScheduler) executeScheduled(ctx context.Context) {
	if !s.runActive.CompareAndSwap(false, true) {
		return
	}
	defer s.runActive.Store(false)

	cfg, _ := s.daemon.cfgStore.Snapshot()
	_, _ = s.runCycle(ctx, "scheduled", nil, cfg.SpeedTestSchedule.ApplyOnSuccess, nil)
}

// RunNow starts an async speed-test probe (or direct-apply when applyOnSuccess is enabled) job
// via JobManager, updating SpeedTestScheduler telemetry and emitting a speedtest.event upon completion.
// Returns 409 JOB_BUSY if another speed test or control-plane job is already running.
func (s *SpeedTestScheduler) RunNow(ctx context.Context) (v1.JobSnapshot, error) {
	return s.RunNowWithRequest(ctx, v1.SpeedTestRunRequest{})
}

// RunNowWithRequest starts an async speed-test job honoring optional ruleIds and applyOnSuccess overrides.
func (s *SpeedTestScheduler) RunNowWithRequest(ctx context.Context, req v1.SpeedTestRunRequest) (v1.JobSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return v1.JobSnapshot{}, err
	}
	cfg, _ := s.daemon.cfgStore.Snapshot()
	applyOnSuccess := cfg.SpeedTestSchedule.ApplyOnSuccess
	if req.ApplyOnSuccess != nil {
		applyOnSuccess = *req.ApplyOnSuccess
	}
	kind := "probe"
	if applyOnSuccess {
		kind = "apply"
	}
	src := req.Source
	if src == "" {
		src = "speed-scheduler"
	}
	ruleIDs := append([]string(nil), req.RuleIDs...)
	// Fingerprint the request itself. A changed default must not invalidate a retry
	// that originally omitted applyOnSuccess.
	requestID := req.RequestID
	req.RequestID = ""
	req.Source = src
	payload, _ := json.Marshal(req)
	admit := func() error {
		if applyOnSuccess && config.EffectiveMode(cfg.Modes) == "disabled" {
			return v1.NewAPIError(v1.ErrCodeValidationFailed, "enable at least one mode: Hosts Optimize or SNI Guard", false, nil)
		}
		if !s.runActive.CompareAndSwap(false, true) {
			return v1.NewAPIError(v1.ErrCodeJobBusy, "speed test run already in progress", true, nil)
		}
		return nil
	}
	return s.daemon.jobs.startWithAdmission(kind, src, requestID, "speed-scheduler|"+string(payload), admit, func(jobCtx context.Context, rep JobReporter) (any, error) {
		defer s.runActive.Store(false)
		return s.runCycle(jobCtx, "manual", ruleIDs, applyOnSuccess, rep)
	})
}
