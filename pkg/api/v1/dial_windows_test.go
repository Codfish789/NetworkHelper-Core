//go:build windows

package v1

import (
	"strings"
	"testing"
	"time"
)

func TestWinPipeClientConnPreservesMonotonicDeadline(t *testing.T) {
	rB, err := newClientDeadlineBroadcaster()
	if err != nil {
		t.Fatalf("newClientDeadlineBroadcaster read: %v", err)
	}
	defer rB.close()
	wB, err := newClientDeadlineBroadcaster()
	if err != nil {
		t.Fatalf("newClientDeadlineBroadcaster write: %v", err)
	}
	defer wB.close()

	c := &winPipeClientConn{readDeadlineB: rB, writeDeadlB: wB}

	rd := time.Now().Add(5 * time.Second)
	if !strings.Contains(rd.String(), "m=") {
		t.Fatalf("expected time.Now().Add to carry monotonic clock reading, got %q", rd.String())
	}
	if err := c.SetReadDeadline(rd); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	storedR := c.readDeadline.Load()
	if storedR == nil || !strings.Contains(storedR.String(), "m=") || storedR.Sub(rd) != 0 {
		t.Fatalf("expected readDeadline to preserve monotonic clock reading: got %v want %v", storedR, rd)
	}

	wd := time.Now().Add(10 * time.Second)
	if err := c.SetWriteDeadline(wd); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	storedW := c.writeDeadline.Load()
	if storedW == nil || !strings.Contains(storedW.String(), "m=") || storedW.Sub(wd) != 0 {
		t.Fatalf("expected writeDeadline to preserve monotonic clock reading: got %v want %v", storedW, wd)
	}

	// Pre-epoch non-zero deadline stays stored and expired.
	preEpoch := time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC)
	_ = c.SetWriteDeadline(preEpoch)
	if got := c.writeDeadline.Load(); got == nil || time.Until(*got) > 0 {
		t.Fatalf("expected pre-epoch deadline to remain non-nil and expired, got %v", got)
	}

	// Zero time clears both deadlines to nil.
	_ = c.SetDeadline(time.Time{})
	if c.readDeadline.Load() != nil || c.writeDeadline.Load() != nil {
		t.Fatalf("expected zero SetDeadline to clear both deadlines to nil, got r=%v w=%v", c.readDeadline.Load(), c.writeDeadline.Load())
	}
}
