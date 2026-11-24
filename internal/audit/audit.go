package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxRingEntries = 500
	maxFileBytes   = 4 << 20 // 4 MiB rotation threshold
)

// Logger writes structured JSONL audit records for privileged Core mutations
// with private file permissions and an in-memory ring for fast API inspection.
type Logger struct {
	mu   sync.Mutex
	path string
	ring []v1.AuditEntry
}

// NewLogger opens or initializes an audit log file at path.
func NewLogger(path string) *Logger {
	l := &Logger{
		path: path,
		ring: make([]v1.AuditEntry, 0, 64),
	}
	l.loadExisting()
	return l
}

// Record appends a structured audit entry to memory and disk.
func (l *Logger) Record(action, actor, outcome, detail string, meta map[string]any) {
	if l == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "api"
	}
	if strings.TrimSpace(outcome) == "" {
		outcome = "ok"
	}
	ev := v1.AuditEntry{
		Timestamp: time.Now().UTC(),
		Action:    action,
		Actor:     actor,
		Outcome:   outcome,
		Detail:    detail,
		Meta:      meta,
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.ring) >= maxRingEntries {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = ev
	} else {
		l.ring = append(l.ring, ev)
	}
	l.appendDiskLocked(ev)
}

// Recent returns up to limit recent audit entries (oldest -> newest).
func (l *Logger) Recent(limit int) []v1.AuditEntry {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > len(l.ring) {
		limit = len(l.ring)
	}
	start := len(l.ring) - limit
	out := make([]v1.AuditEntry, limit)
	copy(out, l.ring[start:])
	return out
}

func (l *Logger) loadExisting() {
	if l.path == "" {
		return
	}
	f, err := os.Open(l.path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for sc.Scan() {
		var ev v1.AuditEntry
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Action != "" {
			if len(l.ring) >= maxRingEntries {
				copy(l.ring, l.ring[1:])
				l.ring[len(l.ring)-1] = ev
			} else {
				l.ring = append(l.ring, ev)
			}
		}
	}
}

func (l *Logger) appendDiskLocked(ev v1.AuditEntry) {
	if l.path == "" {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	if info, err := os.Stat(l.path); err == nil && info.Size()+int64(len(line)) > maxFileBytes {
		_ = os.Rename(l.path, l.path+".1")
	}

	if _, err := os.Stat(l.path); os.IsNotExist(err) {
		_ = os.MkdirAll(filepath.Dir(l.path), 0o700)
		_ = atomic.WritePrivateFile(l.path, line)
		return
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_ = f.Close()
}
