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
	sub, err := bus.Subscribe(7)
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	defer sub.Close()
	if sub.Gap || sub.Cursor != 10 || len(sub.Backlog) != 3 || sub.Backlog[0].Seq != 8 || sub.Backlog[2].Seq != 10 {
		t.Fatalf("unexpected backlog: gap=%v cursor=%d len=%d", sub.Gap, sub.Cursor, len(sub.Backlog))
	}

	// Overflow ring buffer to trigger gap detection
	for i := 0; i < defaultEventRingCap+20; i++ {
		bus.Publish("test.fill", "", i)
	}
	sub2, err := bus.Subscribe(1)
	if err != nil {
		t.Fatalf("Subscribe 2 failed: %v", err)
	}
	defer sub2.Close()
	if !sub2.Gap || sub2.Cursor != bus.Cursor() {
		t.Fatalf("expected resync gap=true with atomic cursor when cursor fell behind ring buffer: gap=%v cursor=%d", sub2.Gap, sub2.Cursor)
	}

	// Fresh empty EventBus (e.g. after daemon restart, seq == 0): stale afterSeq > 0 must signal Gap=true.
	fresh := NewEventBus()
	subStale, err := fresh.Subscribe(42)
	if err != nil {
		t.Fatalf("Subscribe stale on empty bus failed: %v", err)
	}
	defer subStale.Close()
	if !subStale.Gap || subStale.Cursor != 0 || len(subStale.Backlog) != 0 {
		t.Fatalf("expected gap=true cursor=0 on fresh empty bus with afterSeq=42, got gap=%v cursor=%d backlog=%d",
			subStale.Gap, subStale.Cursor, len(subStale.Backlog))
	}

	subZero, err := fresh.Subscribe(0)
	if err != nil {
		t.Fatalf("Subscribe zero on empty bus failed: %v", err)
	}
	defer subZero.Close()
	if subZero.Gap || subZero.Cursor != 0 {
		t.Fatalf("expected gap=false cursor=0 on fresh empty bus with afterSeq=0, got gap=%v cursor=%d",
			subZero.Gap, subZero.Cursor)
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
