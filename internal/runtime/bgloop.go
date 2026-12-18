package runtime

import (
	"context"
	"sync"
	"time"
)

const (
	defaultLoopStopTimeout       = 3 * time.Second
	defaultLoopStartDrainTimeout = 5 * time.Second
)

// bgLoop coordinates single-instance background goroutine lifecycles across Scheduler,
// IPUpdater, and SubscriptionManager so Stop()+Start()/Reconfigure() can NEVER spawn
// overlapping concurrent loop goroutines even if a previous iteration exceeds the Stop wait timeout.
type bgLoop struct {
	mu       sync.Mutex
	running  bool
	cancel   context.CancelFunc
	doneCh   chan struct{}
	draining chan struct{} // non-nil when a previous Stop timed out while old goroutine was still finishing
}

// start ensures any previously canceled draining goroutine has completely exited before launching fn.
// Callers MUST hold their own opMu around start/stop transitions.
// Returns (started=false) if the loop is already running or a draining goroutine fails to stop in time.
func (l *bgLoop) start(beforeLaunch func(), fn func(ctx context.Context)) bool {
	return l.startWithTimeout(defaultLoopStartDrainTimeout, beforeLaunch, fn)
}

func (l *bgLoop) startWithTimeout(drainTimeout time.Duration, beforeLaunch func(), fn func(ctx context.Context)) bool {
	l.mu.Lock()
	if l.running {
		l.mu.Unlock()
		return false
	}
	prevDraining := l.draining
	l.mu.Unlock()

	// Wait up to drainTimeout for any previously canceled goroutine to terminate so two loops never overlap.
	if prevDraining != nil {
		if drainTimeout <= 0 {
			drainTimeout = defaultLoopStartDrainTimeout
		}
		timer := time.NewTimer(drainTimeout)
		select {
		case <-prevDraining:
			timer.Stop()
		case <-timer.C:
			return false
		}
	}

	l.mu.Lock()
	if l.running {
		l.mu.Unlock()
		return false
	}
	if l.draining == prevDraining {
		l.draining = nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	myDone := make(chan struct{})
	l.running = true
	l.cancel = cancel
	l.doneCh = myDone
	l.mu.Unlock()

	// Keep l.mu a strict leaf lock: run beforeLaunch outside l.mu (callers hold opMu).
	if beforeLaunch != nil {
		beforeLaunch()
	}

	go func() {
		defer func() {
			l.mu.Lock()
			if l.doneCh == myDone {
				l.running = false
				l.cancel = nil
				l.doneCh = nil
			}
			if l.draining == myDone {
				l.draining = nil
			}
			l.mu.Unlock()
			close(myDone)
		}()
		fn(ctx)
	}()
	return true
}

// stop cancels the running loop and waits up to waitTimeout for exit.
// If the goroutine takes longer than waitTimeout, its done channel is tracked in draining
// so any subsequent start() waits for full exit instead of spawning an overlapping loop.
// Callers MUST hold their own opMu around start/stop transitions.
func (l *bgLoop) stop(waitTimeout time.Duration, onStopped func()) bool {
	if waitTimeout <= 0 {
		waitTimeout = defaultLoopStopTimeout
	}
	l.mu.Lock()
	if !l.running {
		l.mu.Unlock()
		return false
	}
	cancel := l.cancel
	doneCh := l.doneCh
	l.running = false
	l.cancel = nil
	l.doneCh = nil
	l.draining = doneCh
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		timer := time.NewTimer(waitTimeout)
		select {
		case <-doneCh:
			timer.Stop()
			l.mu.Lock()
			if l.draining == doneCh {
				l.draining = nil
			}
			l.mu.Unlock()
		case <-timer.C:
			// Keep l.draining = doneCh so a subsequent start() waits for clean termination.
		}
	}
	// Keep l.mu a strict leaf lock: invoke onStopped outside l.mu after cancellation/drain.
	if onStopped != nil {
		onStopped()
	}
	return true
}

func (l *bgLoop) isRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}
