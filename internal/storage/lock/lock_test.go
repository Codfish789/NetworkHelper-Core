package lock

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireAndTimeout(t *testing.T) {
	dir := t.TempDir()
	lp := filepath.Join(dir, "resource.lock")

	h1, err := Acquire(context.Background(), lp, Options{Timeout: time.Second, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	defer h1.Release()

	if holder := InspectHolder(lp); holder == "" {
		t.Fatalf("expected non-empty lock holder metadata")
	}

	_, err = Acquire(context.Background(), lp, Options{Timeout: 120 * time.Millisecond, PollInterval: 15 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout on contested lock, got: %v", err)
	}

	if err := h1.Release(); err != nil {
		t.Fatalf("release failed: %v", err)
	}
	if holder := InspectHolder(lp); holder != "" {
		t.Fatalf("expected lock holder metadata cleared after release, got %q", holder)
	}

	h2, err := Acquire(context.Background(), lp, Options{Timeout: time.Second, PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("re-acquire after release failed: %v", err)
	}
	_ = h2.Release()
}
