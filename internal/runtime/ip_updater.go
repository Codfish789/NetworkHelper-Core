package runtime

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const maxIPUpdateEvents = 50

// IPUpdater executes scheduled updates and probe attempts for the acceleration source IP list,
// evenly distributing AttemptsPerInterval attempts across each configured IntervalSec window.
type IPUpdater struct {
	daemon *Daemon

	opMu             sync.Mutex
	attemptRunning   atomic.Bool
	mu               sync.Mutex
	running          bool
	cancel           context.CancelFunc
	doneCh           chan struct{}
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
		intervalSec = 3600
	}
	attempts := cfg.AttemptsPerInterval
	if attempts <= 0 {
		attempts = 1
	}
	spacing = (time.Duration(intervalSec) * time.Second) / time.Duration(attempts)
	if spacing < 200*time.Millisecond {
		spacing = 200 * time.Millisecond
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

	u.mu.Lock()
	if u.running {
		st := u.statusLocked(ipCfg)
		u.mu.Unlock()
		return st
	}
	ctx, cancel := context.WithCancel(context.Background())
	myDone := make(chan struct{})
	now := time.Now().UTC()
	u.running = true
	u.cancel = cancel
	u.doneCh = myDone
	u.windowStart = now
	u.attemptsInWindow = 0
	u.nextAttemptAt = now.Add(spacing)
	u.recordLocked("started", 0, u.lastPoolSize, fmt.Sprintf("IP auto-update started (%d attempts / %ds, spacing=%ds)", ipCfg.AttemptsPerInterval, ipCfg.IntervalSec, spacingSec))
	st := u.statusLocked(ipCfg)
	u.mu.Unlock()

	u.daemon.bus.Publish("ip_update.started", "", st)
	go u.loop(ctx, myDone, spacing)
	return st
}

// Stop cleanly halts the IP auto-update background scheduler.
func (u *IPUpdater) Stop() v1.IPAutoUpdateStatus {
	u.opMu.Lock()
	defer u.opMu.Unlock()
	return u.stopLocked()
}

func (u *IPUpdater) stopLocked() v1.IPAutoUpdateStatus {
	cfg, _ := u.daemon.cfgStore.Snapshot()
	u.mu.Lock()
	if !u.running {
		st := u.statusLocked(cfg.IPAutoUpdate)
		u.mu.Unlock()
		return st
	}
	cancel := u.cancel
	doneCh := u.doneCh
	u.running = false
	u.cancel = nil
	u.doneCh = nil
	u.nextAttemptAt = time.Time{}
	u.recordLocked("stopped", 0, u.lastPoolSize, "IP auto-update stopped")
	st := u.statusLocked(cfg.IPAutoUpdate)
	u.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
		}
	}

	u.daemon.bus.Publish("ip_update.stopped", "", st)
	return st
}

// Reconfigure applies updated IPAutoUpdateConfig dynamically (restarting or stopping the loop).
func (u *IPUpdater) Reconfigure(ipCfg v1.IPAutoUpdateConfig) {
	u.opMu.Lock()
	defer u.opMu.Unlock()

	u.mu.Lock()
	wasRunning := u.running
	u.mu.Unlock()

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
	cfg, _ := u.daemon.cfgStore.Snapshot()
	spacing, _ := computeAttemptSpacing(cfg.IPAutoUpdate)
	u.executeAttempt(ctx, "manual", spacing)
	return u.Status()
}

// Status returns a consistent telemetry snapshot of automatic IP-list updating.
func (u *IPUpdater) Status() v1.IPAutoUpdateStatus {
	cfg, _ := u.daemon.cfgStore.Snapshot()
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.statusLocked(cfg.IPAutoUpdate)
}

func (u *IPUpdater) statusLocked(ipCfg v1.IPAutoUpdateConfig) v1.IPAutoUpdateStatus {
	_, spacingSec := computeAttemptSpacing(ipCfg)
	return v1.IPAutoUpdateStatus{
		Running:               u.running,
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
		NextAttemptAt:         u.nextAttemptAt,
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

func (u *IPUpdater) loop(ctx context.Context, myDone chan struct{}, spacing time.Duration) {
	defer func() {
		u.mu.Lock()
		if u.doneCh == myDone {
			u.running = false
			u.cancel = nil
			u.doneCh = nil
		}
		u.mu.Unlock()
		close(myDone)
	}()

	ticker := time.NewTicker(spacing)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			u.executeAttempt(ctx, "scheduled", spacing)
			u.mu.Lock()
			if u.running {
				u.nextAttemptAt = time.Now().UTC().Add(spacing)
			}
			u.mu.Unlock()
		}
	}
}

func (u *IPUpdater) executeAttempt(ctx context.Context, reason string, spacing time.Duration) {
	if !u.attemptRunning.CompareAndSwap(false, true) {
		return
	}
	defer u.attemptRunning.Store(false)

	cfg, _ := u.daemon.cfgStore.Snapshot()
	ipCfg := cfg.IPAutoUpdate
	interval := time.Duration(ipCfg.IntervalSec) * time.Second
	if interval <= 0 {
		interval = time.Hour
	}

	now := time.Now().UTC()
	u.mu.Lock()
	if u.windowStart.IsZero() || now.Sub(u.windowStart) >= interval {
		u.windowStart = now
		u.attemptsInWindow = 0
	}
	u.attemptsInWindow++
	attemptNum := u.attemptsInWindow
	u.totalAttempts++
	u.lastAttemptAt = now
	u.mu.Unlock()

	// 1. Refresh primary Cloudflare pool and/or custom IP feeds (with bounded retry on transient error).
	poolSize, warnings, refreshErr := u.daemon.cfPool.RefreshWithFeeds(ctx, cfg.Probe, ipCfg.CustomFeedURLs, ipCfg.RefreshCloudflarePool)
	if refreshErr != nil && ipCfg.RetryBackoffSec > 0 && ctx.Err() == nil {
		backoff := time.Duration(ipCfg.RetryBackoffSec) * time.Second
		if maxBackoff := spacing / 2; maxBackoff > 0 && backoff > maxBackoff {
			backoff = maxBackoff
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			poolSize, warnings, refreshErr = u.daemon.cfPool.RefreshWithFeeds(ctx, cfg.Probe, ipCfg.CustomFeedURLs, ipCfg.RefreshCloudflarePool)
		}
	}

	// 2. Clear DNS resolver cache so subsequent probes evaluate fresh records.
	u.daemon.currentResolver().ClearCache()

	// 3. Optionally probe or apply optimal IPs using the refreshed pool.
	var opErr error
	var detailParts []string
	detailParts = append(detailParts, fmt.Sprintf("%s attempt #%d/%d (pool=%d)", reason, attemptNum, ipCfg.AttemptsPerInterval, poolSize))
	if len(warnings) > 0 {
		detailParts = append(detailParts, "warnings="+strings.Join(warnings, "; "))
	}

	if ipCfg.ApplyOnUpdate {
		outcome, aerr := u.daemon.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "ip-auto-update"}, nil)
		if aerr != nil {
			opErr = aerr
			detailParts = append(detailParts, "apply failed: "+aerr.Error())
		} else {
			detailParts = append(detailParts, fmt.Sprintf("applied=%d", outcome.EntryCount))
		}
	} else if ipCfg.ProbeOnUpdate {
		allRules, _, _ := u.daemon.ruleStore.Snapshot()
		if len(filterRules(allRules, nil)) > 0 {
			results, perr := u.daemon.EvaluateRules(ctx, nil, true, false, nil)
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
		} else {
			detailParts = append(detailParts, "no enabled rules to probe")
		}
	}

	finalErr := refreshErr
	if opErr != nil {
		finalErr = opErr
	}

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
	st := u.statusLocked(ipCfg)
	u.mu.Unlock()

	if finalErr != nil {
		u.daemon.logs.Warn("ip-auto-update", msg, nil)
	} else {
		u.daemon.logs.Info("ip-auto-update", msg, nil)
	}
	u.daemon.bus.Publish("ip_update.event", "", st)
}
