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
	subscriberBufSize   = 128
)

// ErrTooManySubscribers indicates the EventBus concurrent SSE subscriber cap was reached.
var ErrTooManySubscribers = v1.NewAPIError(v1.ErrCodeJobBusy, "maximum concurrent SSE subscribers reached", true, nil)

// ErrEventBusClosed indicates the EventBus is shutting down and no longer accepts subscriptions.
var ErrEventBusClosed = v1.NewAPIError(v1.ErrCodeInternalError, "event bus closed for shutdown", true, nil)

type eventSubState struct {
	ch          chan v1.EventEnvelope
	resyncCh    chan struct{}
	includeLogs bool
	dropped     bool
	droppedSeq  int64
	closed      bool
}

// EventSubscription represents an active EventBus subscription with an atomic snapshot cursor,
// replay backlog, event channel, and coalesced slow-consumer resync notification.
type EventSubscription struct {
	Backlog []v1.EventEnvelope
	Gap     bool
	Cursor  int64
	Events  <-chan v1.EventEnvelope
	Resync  <-chan struct{}

	bus   *EventBus
	id    uint64
	state *eventSubState
}

// ConsumeResync atomically drains any stale buffered events behind a slow-consumer drop,
// clears the dropped flag, and returns the exact sequence number for emitting resync_required.
// Returns (0, false) if no drop is pending or the subscription/bus has closed.
func (s *EventSubscription) ConsumeResync() (int64, bool) {
	if s == nil || s.bus == nil || s.state == nil {
		return 0, false
	}
	b := s.bus
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || s.state.closed || !s.state.dropped {
		return 0, false
	}
	// Drain stale buffered events so resync_required is never followed by older sequence IDs.
drainCh:
	for {
		select {
		case <-s.state.ch:
		default:
			break drainCh
		}
	}
	select {
	case <-s.state.resyncCh:
	default:
	}
	seq := s.state.droppedSeq
	s.state.dropped = false
	s.state.droppedSeq = 0
	return seq, true
}

// IsClosed reports whether the subscription or underlying EventBus has been closed.
func (s *EventSubscription) IsClosed() bool {
	if s == nil || s.bus == nil || s.state == nil {
		return true
	}
	s.bus.mu.Lock()
	closed := s.bus.closed || s.state.closed
	s.bus.mu.Unlock()
	return closed
}

// Close unsubscribes and closes the subscription event channel cleanly.
func (s *EventSubscription) Close() {
	if s == nil || s.bus == nil {
		return
	}
	b := s.bus
	b.mu.Lock()
	if st, ok := b.subs[s.id]; ok {
		delete(b.subs, s.id)
		if !st.closed {
			st.closed = true
			close(st.ch)
		}
	}
	b.mu.Unlock()
}

// EventBus distributes versioned, monotonically sequenced runtime events to SSE subscribers
// without ever blocking producers on slow consumers.
type EventBus struct {
	instanceID string
	generation int64

	mu      sync.Mutex
	closed  bool
	seq     int64
	ring    []v1.EventEnvelope
	ringPos int
	ringLen int
	ringCap int
	subs    map[uint64]*eventSubState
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
		ring:       make([]v1.EventEnvelope, defaultEventRingCap),
		subs:       make(map[uint64]*eventSubState),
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
	for id, st := range b.subs {
		delete(b.subs, id)
		if !st.closed {
			st.closed = true
			close(st.ch)
		}
	}
	b.mu.Unlock()
}

// Publish appends an event to the ring buffer and fans it out non-blockingly to subscribers.
// If a slow subscriber's buffer overflows, its dropped flag and coalesced resync signal are set
// under b.mu so the SSE handler emits resync_required even if no further events arrive.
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
	if len(b.ring) != b.ringCap {
		b.ring = make([]v1.EventEnvelope, b.ringCap)
		b.ringPos = 0
		b.ringLen = 0
	}
	b.ring[b.ringPos] = ev
	b.ringPos = (b.ringPos + 1) % b.ringCap
	if b.ringLen < b.ringCap {
		b.ringLen++
	}
	isDebugLog := false
	if eventType == "log.entry" {
		if le, ok := payload.(v1.LogEntry); ok && le.Level == "debug" {
			isDebugLog = true
		}
	}
	for _, st := range b.subs {
		if eventType == "log.entry" && !st.includeLogs {
			continue
		}
		if st.dropped {
			st.droppedSeq = ev.Seq
			select {
			case st.resyncCh <- struct{}{}:
			default:
			}
			continue
		}
		// Shed verbose debug log events before a subscriber's buffer fills so debug logging
		// never triggers spurious resync_required storms for state/job events.
		if isDebugLog && len(st.ch) >= (subscriberBufSize*3)/4 {
			continue
		}
		select {
		case st.ch <- ev:
		default:
			st.dropped = true
			st.droppedSeq = ev.Seq
			select {
			case st.resyncCh <- struct{}{}:
			default:
			}
		}
	}
	b.mu.Unlock()
	return ev
}

// Subscribe registers an SSE consumer starting after afterSeq and returns an atomic snapshot
// cursor captured under b.mu alongside any replay backlog and gap indicator.
// Returns ErrTooManySubscribers instead of evicting existing active subscribers when full.
func (b *EventBus) Subscribe(afterSeq int64) (*EventSubscription, error) {
	return b.SubscribeWithOptions(afterSeq, true)
}

// SubscribeWithOptions registers an SSE consumer starting after afterSeq, optionally excluding
// high-volume log.entry events from both backlog replay and live fan-out.
func (b *EventBus) SubscribeWithOptions(afterSeq int64, includeLogs bool) (*EventSubscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil, ErrEventBusClosed
	}
	if len(b.subs) >= maxSubscribers {
		return nil, ErrTooManySubscribers
	}

	var backlog []v1.EventEnvelope
	var gap bool
	cursor := b.seq

	if afterSeq > 0 {
		if b.ringLen == 0 {
			if afterSeq != b.seq {
				gap = true
			}
		} else {
			start := (b.ringPos - b.ringLen + b.ringCap) % b.ringCap
			oldest := b.ring[start].Seq
			if afterSeq < oldest-1 || afterSeq > b.seq {
				gap = true
			} else {
				for i := 0; i < b.ringLen; i++ {
					ev := b.ring[(start+i)%b.ringCap]
					if ev.Seq > afterSeq && (includeLogs || ev.Type != "log.entry") {
						backlog = append(backlog, ev)
					}
				}
			}
		}
	}

	b.nextSub++
	id := b.nextSub
	st := &eventSubState{
		ch:          make(chan v1.EventEnvelope, subscriberBufSize),
		resyncCh:    make(chan struct{}, 1),
		includeLogs: includeLogs,
	}
	b.subs[id] = st

	return &EventSubscription{
		Backlog: backlog,
		Gap:     gap,
		Cursor:  cursor,
		Events:  st.ch,
		Resync:  st.resyncCh,
		bus:     b,
		id:      id,
		state:   st,
	}, nil
}
