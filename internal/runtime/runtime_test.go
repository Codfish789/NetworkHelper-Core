package runtime

import (
	"context"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestEventBusBacklogAndGapDetection(t *testing.T) {
	bus := NewEventBus()
	for i := 0; i < 10; i++ {
		bus.Publish("test.tick", "", i)
	}
	backlog, gap, _, cancel, err := bus.Subscribe(7)
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	defer cancel()
	if gap || len(backlog) != 3 || backlog[0].Seq != 8 || backlog[2].Seq != 10 {
		t.Fatalf("unexpected backlog: gap=%v len=%d", gap, len(backlog))
	}

	// Overflow ring buffer to trigger gap detection
	for i := 0; i < defaultEventRingCap+20; i++ {
		bus.Publish("test.fill", "", i)
	}
	_, gap2, _, cancel2, err := bus.Subscribe(1)
	if err != nil {
		t.Fatalf("Subscribe 2 failed: %v", err)
	}
	defer cancel2()
	if !gap2 {
		t.Fatalf("expected resync gap=true when cursor fell behind ring buffer")
	}
}

func TestJobManagerIdempotencyAndCancel(t *testing.T) {
	bus := NewEventBus()
	jm := NewJobManager(bus)

	started := make(chan struct{})
	j1, err := jm.Start("probe", "test", "req-abc", "fp-1", func(ctx context.Context, rep JobReporter) (any, error) {
		close(started)
		rep.Progress("probe", 1, 2, "working")
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatalf("start job: %v", err)
	}
	<-started

	// Same requestId + same fingerprint returns existing job idempotently
	jDup, err := jm.Start("probe", "test", "req-abc", "fp-1", func(ctx context.Context, _ JobReporter) (any, error) {
		return nil, nil
	})
	if err != nil || jDup.JobID != j1.JobID {
		t.Fatalf("expected idempotent return of %s, got %+v err=%v", j1.JobID, jDup, err)
	}

	// Same requestId + different fingerprint fails with conflict
	if _, err := jm.Start("probe", "test", "req-abc", "fp-DIFFERENT", nil); err == nil {
		t.Fatalf("expected conflict on mismatched requestId fingerprint")
	}

	// Different requestId while active fails with JOB_BUSY
	if _, err := jm.Start("probe", "test", "req-other", "fp-2", nil); err == nil {
		t.Fatalf("expected JOB_BUSY when another job is active")
	}

	// Cancel transitions cleanly to canceled
	if _, err := jm.Cancel(j1.JobID); err != nil {
		t.Fatalf("cancel failed: %v", err)
	}
	jm.WaitAll(2 * time.Second)

	final, ok := jm.Get(j1.JobID)
	if !ok || final.Status != v1.JobCanceled {
		t.Fatalf("expected JobCanceled, got %+v", final)
	}
}

func TestPlanRegistrySingleUseAndExpiry(t *testing.T) {
	pr := NewPlanRegistry(80 * time.Millisecond)
	pl := pr.Store(v1.ApplyPlan{ConfigVersion: 2, RulesVersion: 3})

	// Version conflict rejected
	if _, err := pr.Consume(pl.PlanID, 99, 3); err == nil {
		t.Fatalf("expected version conflict rejection")
	}

	// Valid single-use consume succeeds once
	if _, err := pr.Consume(pl.PlanID, 2, 3); err != nil {
		t.Fatalf("valid consume failed: %v", err)
	}
	// Second consume must fail
	if _, err := pr.Consume(pl.PlanID, 2, 3); err == nil {
		t.Fatalf("expected double-commit rejection")
	}

	// Expiry check
	pl2 := pr.Store(v1.ApplyPlan{ConfigVersion: 2, RulesVersion: 3})
	time.Sleep(110 * time.Millisecond)
	if _, err := pr.Consume(pl2.PlanID, 2, 3); err == nil {
		t.Fatalf("expected expired plan rejection")
	}
}
