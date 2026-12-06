package runtime

import (
	"context"
	"sync"
	"time"
)

const defaultLoopStopTimeout = 3 * time.Second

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
// Returns (started=false) if the loop is already running.
func (l *bgLoop) start(beforeLaunch func(), fn func(ctx context.Context)) bool {
	l.mu.Lock()
	if l.running {
		l.mu.Unlock()
		return false
	}
	prevDraining := l.draining
	l.mu.Unlock()

	// Wait for any previously canceled goroutine to fully terminate so two loops never overlap.
	if prevDraining != nil {
		<-prevDraining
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
	if beforeLaunch != nil {
		beforeLaunch()
	}
	l.mu.Unlock()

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
	if onStopped != nil {
		onStopped()
	}
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
			l.mu.Lock()
			if l.draining == doneCh {
				l.draining = nil
			}
			l.mu.Unlock()
		case <-time.After(waitTimeout):
			// Keep l.draining = doneCh so a subsequent start() waits for clean termination.
		}
	}
	return true
}

func (l *bgLoop) isRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}
