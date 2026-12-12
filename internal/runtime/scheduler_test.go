package runtime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func intPtr(v int) *int { return &v }

func TestSchedulerStopDuringRefreshAndHealthRecoveryNoDeadlock(t *testing.T) {
	t.Run("stop during scheduled refresh completion", func(t *testing.T) {
		d, _ := newRuntimeTestDaemon(t)
		s := d.Scheduler()

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once

		s.tickIntervalFn = func(sec int) time.Duration {
			if sec <= 0 {
				return 0
			}
			return 10 * time.Millisecond
		}
		s.refreshFn = func(ctx context.Context, reason string) (v1.ApplyOutcome, error) {
			return v1.ApplyOutcome{Action: "apply", Success: true, HostsCommitted: true, EntryCount: 1}, nil
		}
		s.beforeNextRefreshUpdateFn = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		if _, err := s.Start(v1.SchedulerStartRequest{
			RefreshIntervalSec: intPtr(30),
			HealthCheckSec:     intPtr(0),
			RefreshOnStartup:   boolPtr(false),
		}); err != nil {
			t.Fatalf("Scheduler.Start: %v", err)
		}

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for refresh completion synchronization point")
		}

		stopDone := make(chan v1.SchedulerStatus, 1)
		stopStart := time.Now()
		go func() {
			stopDone <- s.Stop()
		}()

		// Give Stop() time to enter bgLoop.stop while runLoop holds s.mu.
		time.Sleep(40 * time.Millisecond)
		close(release)

		select {
		case st := <-stopDone:
			if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
				t.Fatalf("Scheduler.Stop exceeded deadline: %v", elapsed)
			}
			if st.Running {
				t.Fatalf("expected stopped status, got Running=true")
			}
			if !st.NextRefreshAt.IsZero() {
				t.Fatalf("expected zero NextRefreshAt after Stop, got %v", st.NextRefreshAt)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Scheduler.Stop deadlocked during scheduled refresh completion")
		}

		if cur := s.Status(); cur.Running || !cur.NextRefreshAt.IsZero() {
			t.Fatalf("expected stopped status with zero NextRefreshAt, got %+v", cur)
		}
	})

	t.Run("stop during health recovery completion", func(t *testing.T) {
		d, _ := newRuntimeTestDaemon(t)
		s := d.Scheduler()

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once

		s.tickIntervalFn = func(sec int) time.Duration {
			switch sec {
			case 0:
				return 0
			case 15:
				return 10 * time.Millisecond // fast health check tick
			default:
				return time.Hour // keep refresh ticker idle while health tick triggers recovery
			}
		}
		s.healthFn = func(ctx context.Context) (v1.HealthReport, error) {
			return v1.HealthReport{
				CheckedAt: time.Now().UTC(),
				Total:     1,
				Healthy:   0,
				Unhealthy: 1,
				Items:     []v1.HealthCheckItem{{Domain: "recover.invalid", IP: "104.16.1.1", Healthy: false, Error: "timeout"}},
			}, nil
		}
		s.refreshFn = func(ctx context.Context, reason string) (v1.ApplyOutcome, error) {
			return v1.ApplyOutcome{Action: "apply", Success: true, HostsCommitted: true, EntryCount: 1}, nil
		}
		s.beforeNextRefreshUpdateFn = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		if _, err := s.Start(v1.SchedulerStartRequest{
			RefreshIntervalSec: intPtr(600),
			HealthCheckSec:     intPtr(15),
			RefreshOnStartup:   boolPtr(false),
		}); err != nil {
			t.Fatalf("Scheduler.Start: %v", err)
		}

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for health recovery synchronization point")
		}

		stopDone := make(chan v1.SchedulerStatus, 1)
		stopStart := time.Now()
		go func() {
			stopDone <- s.Stop()
		}()

		time.Sleep(40 * time.Millisecond)
		close(release)

		select {
		case st := <-stopDone:
			if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
				t.Fatalf("Scheduler.Stop exceeded deadline: %v", elapsed)
			}
			if st.Running || !st.NextRefreshAt.IsZero() {
				t.Fatalf("expected stopped status with zero NextRefreshAt, got %+v", st)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Scheduler.Stop deadlocked during health recovery completion")
		}
	})

	t.Run("daemon close during scheduler refresh and single loop after restart", func(t *testing.T) {
		dir := t.TempDir()
		hostsFile := filepath.Join(dir, "hosts")
		if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
			t.Fatalf("seed hosts: %v", err)
		}
		d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
		if err != nil {
			t.Fatalf("NewDaemon: %v", err)
		}
		d.IPUpdater().Stop()

		s := d.Scheduler()
		var activeLoops atomic.Int32
		var maxActiveLoops atomic.Int32
		var totalStarts atomic.Int32

		s.onLoopLifecycleFn = func() func() {
			totalStarts.Add(1)
			cur := activeLoops.Add(1)
			for {
				prev := maxActiveLoops.Load()
				if cur <= prev || maxActiveLoops.CompareAndSwap(prev, cur) {
					break
				}
			}
			return func() {
				activeLoops.Add(-1)
			}
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once

		s.tickIntervalFn = func(sec int) time.Duration {
			if sec <= 0 {
				return 0
			}
			return 10 * time.Millisecond
		}
		s.refreshFn = func(ctx context.Context, reason string) (v1.ApplyOutcome, error) {
			return v1.ApplyOutcome{Action: "apply", Success: true}, nil
		}
		s.beforeNextRefreshUpdateFn = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		// Start, stop, and restart to verify only one active loop ever runs concurrently.
		if _, err := s.Start(v1.SchedulerStartRequest{RefreshIntervalSec: intPtr(30), HealthCheckSec: intPtr(0)}); err != nil {
			t.Fatalf("initial Start: %v", err)
		}
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first loop tick")
		}
		stopCh := make(chan v1.SchedulerStatus, 1)
		go func() { stopCh <- s.Stop() }()
		time.Sleep(40 * time.Millisecond)
		close(release)
		select {
		case st := <-stopCh:
			if st.Running || !st.NextRefreshAt.IsZero() {
				t.Fatalf("expected clean stop before restart, got %+v", st)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out stopping scheduler before restart")
		}

		// Restart scheduler and trigger concurrent Daemon.Close during an active tick.
		entered2 := make(chan struct{})
		release2 := make(chan struct{})
		var once2 sync.Once
		s.beforeNextRefreshUpdateFn = func() {
			once2.Do(func() {
				close(entered2)
				<-release2
			})
		}

		if _, err := s.Start(v1.SchedulerStartRequest{RefreshIntervalSec: intPtr(30), HealthCheckSec: intPtr(0)}); err != nil {
			t.Fatalf("restart Start: %v", err)
		}
		select {
		case <-entered2:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for restarted loop tick")
		}

		closeDone := make(chan error, 1)
		closeStart := time.Now()
		go func() {
			closeDone <- d.Close(context.Background())
		}()
		time.Sleep(40 * time.Millisecond)
		close(release2)

		select {
		case cerr := <-closeDone:
			if cerr != nil {
				t.Fatalf("Daemon.Close error: %v", cerr)
			}
			if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
				t.Fatalf("Daemon.Close exceeded deadline: %v", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Daemon.Close deadlocked while stopping scheduler")
		}

		if maxActiveLoops.Load() != 1 {
			t.Fatalf("expected at most 1 active scheduler loop across restart, got max=%d", maxActiveLoops.Load())
		}
		if activeLoops.Load() != 0 {
			t.Fatalf("expected 0 active loops after Close, got %d", activeLoops.Load())
		}
		if totalStarts.Load() != 2 {
			t.Fatalf("expected exactly 2 sequential loop starts, got %d", totalStarts.Load())
		}
		if st := s.Status(); st.Running || !st.NextRefreshAt.IsZero() {
			t.Fatalf("expected stopped scheduler with zero NextRefreshAt after Close, got %+v", st)
		}
	})
}

func TestUpdateConfigRejectsAutoStartWithZeroIntervalsAndPreservesState(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	// Start the scheduler so we can verify rejected config updates do not disturb it.
	if _, err := d.Scheduler().Start(v1.SchedulerStartRequest{
		RefreshIntervalSec: intPtr(300),
		HealthCheckSec:     intPtr(60),
	}); err != nil {
		t.Fatalf("Scheduler.Start: %v", err)
	}
	defer d.Scheduler().Stop()

	cfgPath := d.ConfigStore().Path()
	beforeYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	_, beforeVer := d.ConfigStore().Snapshot()

	// 1. Reject single patch enabling autoStart with both intervals set to 0.
	_, err = d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		RefreshSec: intPtr(0),
		HealthSec:  intPtr(0),
		AutoStart:  boolPtr(true),
	})
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
		t.Fatalf("expected VALIDATION_FAILED for autoStart=true with 0/0 intervals, got %v", err)
	}

	afterYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.yaml after rejection: %v", err)
	}
	if !bytes.Equal(beforeYAML, afterYAML) {
		t.Fatal("rejected UpdateConfig mutated config.yaml on disk")
	}
	_, afterVer := d.ConfigStore().Snapshot()
	if afterVer != beforeVer {
		t.Fatalf("rejected UpdateConfig bumped ConfigVersion from %d to %d", beforeVer, afterVer)
	}
	if st := d.Scheduler().Status(); !st.Running || st.RefreshIntervalSec != 300 || st.HealthCheckSec != 60 {
		t.Fatalf("rejected UpdateConfig altered running scheduler state: %+v", st)
	}

	// 2. Allow both intervals set to 0 when autoStart=false.
	resp, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		RefreshSec: intPtr(0),
		HealthSec:  intPtr(0),
		AutoStart:  boolPtr(false),
	})
	if err != nil {
		t.Fatalf("expected 0/0 with autoStart=false to succeed, got %v", err)
	}
	if resp.Config.Scheduler.RefreshIntervalSec != 0 || resp.Config.Scheduler.HealthCheckSec != 0 || resp.Config.Scheduler.AutoStart {
		t.Fatalf("unexpected saved scheduler config: %+v", resp.Config.Scheduler)
	}

	// 3. Subsequently flipping autoStart=true while saved intervals are 0/0 must be rejected.
	verAfterZero := resp.Version
	yamlAfterZero, _ := os.ReadFile(cfgPath)
	_, err = d.UpdateConfig(ctx, v1.ConfigPatchRequest{AutoStart: boolPtr(true)})
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
		t.Fatalf("expected VALIDATION_FAILED enabling autoStart over saved 0/0 intervals, got %v", err)
	}
	if _, curVer := d.ConfigStore().Snapshot(); curVer != verAfterZero {
		t.Fatalf("expected version %d preserved after failed autoStart toggle, got %d", verAfterZero, curVer)
	}
	if curYAML, _ := os.ReadFile(cfgPath); !bytes.Equal(yamlAfterZero, curYAML) {
		t.Fatal("failed autoStart toggle altered config.yaml")
	}

	// 4. Starting scheduler directly against saved 0/0 config with empty overrides must be rejected.
	d.Scheduler().Stop()
	if _, err := d.Scheduler().Start(v1.SchedulerStartRequest{}); !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
		t.Fatalf("expected Scheduler.Start to reject saved 0/0 intervals, got %v", err)
	}
}

func TestSchedulerStatusReportsCurrentConfigIntervalsWhenStopped(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	s := d.Scheduler()
	s.refreshFn = func(ctx context.Context, reason string) (v1.ApplyOutcome, error) {
		return v1.ApplyOutcome{Action: "apply", Success: true}, nil
	}

	// 1. Start with runtime override refreshIntervalSec=123.
	stStart, err := s.Start(v1.SchedulerStartRequest{RefreshIntervalSec: intPtr(123)})
	if err != nil {
		t.Fatalf("Scheduler.Start(123): %v", err)
	}
	if !stStart.Running || stStart.RefreshIntervalSec != 123 {
		t.Fatalf("expected running override 123, got %+v", stStart)
	}

	// 2. Stop scheduler.
	stStop := s.Stop()
	if stStop.Running || !stStop.NextRefreshAt.IsZero() {
		t.Fatalf("expected stopped scheduler with zero NextRefreshAt, got %+v", stStop)
	}

	// 3. Patch saved config to refreshIntervalSec=567, healthCheckSec=321, refreshOnStartup=true.
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		RefreshSec:     intPtr(567),
		HealthSec:      intPtr(321),
		RefreshStartup: boolPtr(true),
	}); err != nil {
		t.Fatalf("UpdateConfig(567/321): %v", err)
	}

	// 4. Stopped status and snapshot must report the updated config values (not stale 123).
	stStopped := s.Status()
	if stStopped.Running {
		t.Fatalf("expected scheduler stopped, got %+v", stStopped)
	}
	if stStopped.RefreshIntervalSec != 567 || stStopped.HealthCheckSec != 321 || !stStopped.RefreshOnStartup {
		t.Fatalf("expected stopped status to reflect current config (567/321/true), got %+v", stStopped)
	}
	snap := d.Snapshot(ctx)
	if snap.Scheduler.RefreshIntervalSec != 567 || snap.Scheduler.HealthCheckSec != 321 || !snap.Scheduler.RefreshOnStartup {
		t.Fatalf("expected Snapshot.Scheduler to reflect current config (567/321/true), got %+v", snap.Scheduler)
	}

	// 5. Restart with empty overrides -> running status must use 567/321/true.
	stRestart, err := s.Start(v1.SchedulerStartRequest{})
	if err != nil {
		t.Fatalf("Scheduler.Start({}): %v", err)
	}
	defer s.Stop()
	if !stRestart.Running || stRestart.RefreshIntervalSec != 567 || stRestart.HealthCheckSec != 321 || !stRestart.RefreshOnStartup {
		t.Fatalf("expected restarted scheduler to report 567/321/true, got %+v", stRestart)
	}
}
