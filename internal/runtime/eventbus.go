package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const defaultEventRingCap = 512

// EventBus distributes versioned, monotonically sequenced runtime events to SSE subscribers
// without ever blocking producers on slow consumers.
type EventBus struct {
	instanceID string
	generation int64

	mu      sync.Mutex
	seq     int64
	ring    []v1.EventEnvelope
	ringCap int
	subs    map[uint64]chan v1.EventEnvelope
	nextSub uint64
}

// NewEventBus constructs a new EventBus with a unique instance identifier.
func NewEventBus() *EventBus {
	var b [6]byte
	_, _ = rand.Read(b[:])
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

// Publish appends an event to the ring buffer and fans it out non-blockingly to subscribers.
func (b *EventBus) Publish(eventType, jobID string, payload any) v1.EventEnvelope {
	b.mu.Lock()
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
// Returns backlog events (if still in ring), a gap flag indicating whether a full snapshot resync
// is needed, the live channel, and an unsubscribe closure.
func (b *EventBus) Subscribe(afterSeq int64) (backlog []v1.EventEnvelope, gap bool, ch <-chan v1.EventEnvelope, cancel func()) {
	b.mu.Lock()
	defer b.mu.Unlock()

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
	return backlog, gap, subCh, unsub
}
