package runtime

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const defaultLogRingCap = 2000

// LogRing retains bounded structured daemon logs in memory and forwards them to EventBus.
type LogRing struct {
	mu       sync.Mutex
	mirrorMu sync.Mutex
	seq      int64
	entries  []v1.LogEntry
	cap      int
	bus      *EventBus
	mirror   io.Writer
}

// NewLogRing builds a bounded structured logger.
func NewLogRing(bus *EventBus, mirror io.Writer) *LogRing {
	return &LogRing{
		cap:     defaultLogRingCap,
		entries: make([]v1.LogEntry, 0, defaultLogRingCap),
		bus:     bus,
		mirror:  mirror,
	}
}

func (l *LogRing) Info(component, msg string, fields map[string]any) {
	l.log("info", component, msg, fields)
}
func (l *LogRing) Warn(component, msg string, fields map[string]any) {
	l.log("warn", component, msg, fields)
}
func (l *LogRing) Error(component, msg string, fields map[string]any) {
	l.log("error", component, msg, fields)
}
func (l *LogRing) Debug(component, msg string, fields map[string]any) {
	l.log("debug", component, msg, fields)
}

func (l *LogRing) log(level, component, msg string, fields map[string]any) {
	l.mu.Lock()
	l.seq++
	entry := v1.LogEntry{
		Seq:       l.seq,
		Timestamp: time.Now().UTC(),
		Level:     level,
		Component: component,
		Message:   msg,
		Fields:    fields,
	}
	if len(l.entries) >= l.cap {
		copy(l.entries, l.entries[1:])
		l.entries[len(l.entries)-1] = entry
	} else {
		l.entries = append(l.entries, entry)
	}
	w := l.mirror
	l.mu.Unlock()

	if w != nil {
		l.mirrorMu.Lock()
		_, _ = fmt.Fprintf(w, "%s [%s] %s: %s\n", entry.Timestamp.Format(time.RFC3339), strings.ToUpper(level), component, msg)
		l.mirrorMu.Unlock()
	}
	if l.bus != nil {
		l.bus.Publish("log.entry", "", entry)
	}
}

// Query filters recent log entries by level, sequence cursor, and limit.
func (l *LogRing) Query(level string, limit int, sinceSeq int64) []v1.LogEntry {
	level = strings.ToLower(strings.TrimSpace(level))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	var out []v1.LogEntry
	for _, e := range l.entries {
		if e.Seq <= sinceSeq {
			continue
		}
		if level != "" && !strings.EqualFold(e.Level, level) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}
