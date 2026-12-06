package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	defaultEventRingCap = 512
	maxSubscribers      = 32
)

// ErrTooManySubscribers indicates the EventBus concurrent SSE subscriber cap was reached.
var ErrTooManySubscribers = v1.NewAPIError(v1.ErrCodeJobBusy, "maximum concurrent SSE subscribers reached", true, nil)

// ErrEventBusClosed indicates the EventBus is shutting down and no longer accepts subscriptions.
var ErrEventBusClosed = v1.NewAPIError(v1.ErrCodeInternalError, "event bus closed for shutdown", true, nil)

// EventBus distributes versioned, monotonically sequenced runtime events to SSE subscribers
// without ever blocking producers on slow consumers.
type EventBus struct {
	instanceID string
	generation int64

	mu      sync.Mutex
	closed  bool
	seq     int64
	ring    []v1.EventEnvelope
	ringCap int
	subs    map[uint64]chan v1.EventEnvelope
	nextSub uint64
}

// NewEventBus constructs a new EventBus with a unique instance identifier.
func NewEventBus() *EventBus {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failure generating instance id: %v", err))
	}
	return &EventBus{
		instanceID: "nhc-" + hex.EncodeToString(b[:]),
		generation: 1,
		ringCap:    defaultEventRingCap,
		ring:       make([]v1.EventEnvelope, 0, defaultEventRingCap),
		subs:       make(map[uint64]chan v1.EventEnvelope),
	}
}

func (b *EventBus) InstanceID() string { return b.instanceID }
func (b *EventBus) Generation() int64  { return b.generation }

// Cursor returns the latest published sequence number.
func (b *EventBus) Cursor() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seq
}

// Close closes all active subscriber channels immediately so SSE streams terminate
// instantaneously during graceful shutdown instead of stalling until HTTP shutdown timeout.
func (b *EventBus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	for id, ch := range b.subs {
		delete(b.subs, id)
		close(ch)
	}
	b.mu.Unlock()
}

// Publish appends an event to the ring buffer and fans it out non-blockingly to subscribers.
func (b *EventBus) Publish(eventType, jobID string, payload any) v1.EventEnvelope {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return v1.EventEnvelope{}
	}
	b.seq++
	ev := v1.EventEnvelope{
		InstanceID: b.instanceID,
		Generation: b.generation,
		Seq:        b.seq,
		Type:       eventType,
		JobID:      jobID,
		Timestamp:  time.Now().UTC(),
		Payload:    payload,
	}
	if len(b.ring) >= b.ringCap {
		copy(b.ring, b.ring[1:])
		b.ring[len(b.ring)-1] = ev
	} else {
		b.ring = append(b.ring, ev)
	}
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Slow subscriber drops event; client detects sequence gap and resyncs snapshot.
		}
	}
	b.mu.Unlock()
	return ev
}

// Subscribe registers an SSE consumer starting after afterSeq.
// Returns ErrTooManySubscribers instead of evicting existing active subscribers when full.
func (b *EventBus) Subscribe(afterSeq int64) (backlog []v1.EventEnvelope, gap bool, ch <-chan v1.EventEnvelope, cancel func(), err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil, false, nil, nil, ErrEventBusClosed
	}
	if len(b.subs) >= maxSubscribers {
		return nil, false, nil, nil, ErrTooManySubscribers
	}

	if afterSeq > 0 {
		if len(b.ring) == 0 {
			if afterSeq < b.seq {
				gap = true
			}
		} else {
			oldest := b.ring[0].Seq
			if afterSeq < oldest-1 || afterSeq > b.seq {
				gap = true
			} else {
				for _, ev := range b.ring {
					if ev.Seq > afterSeq {
						backlog = append(backlog, ev)
					}
				}
			}
		}
	}

	b.nextSub++
	id := b.nextSub
	subCh := make(chan v1.EventEnvelope, 128)
	b.subs[id] = subCh

	unsub := func() {
		b.mu.Lock()
		if c, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(c)
		}
		b.mu.Unlock()
	}
	return backlog, gap, subCh, unsub, nil
}
