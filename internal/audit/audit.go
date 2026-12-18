package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/redact"
	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxRingEntries = 500
	maxFileBytes   = 4 << 20 // 4 MiB rotation threshold
)

// Logger writes structured JSONL audit records for privileged Core mutations
// with private file permissions, symlink checks, cross-process locking, and an in-memory ring.
type Logger struct {
	mu           sync.Mutex
	path         string
	ring         []v1.AuditEntry
	writeErrors  atomic.Int64
	lastWriteErr atomic.Value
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

// WriteErrors returns the count of disk audit persistence failures observed.
func (l *Logger) WriteErrors() int64 {
	if l == nil {
		return 0
	}
	return l.writeErrors.Load()
}

// LastWriteError returns the latest disk persistence error message, if any.
func (l *Logger) LastWriteError() string {
	if l == nil {
		return ""
	}
	s, _ := l.lastWriteErr.Load().(string)
	return s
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
		Detail:    redact.Text(detail),
		Meta:      redact.Map(meta),
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.ring) >= maxRingEntries {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = ev
	} else {
		l.ring = append(l.ring, ev)
	}
	if err := l.appendDiskLocked(ev); err != nil {
		l.writeErrors.Add(1)
		l.lastWriteErr.Store(err.Error())
	}
}

// Recent returns up to limit recent audit entries (oldest -> newest).
func (l *Logger) Recent(limit int) []v1.AuditEntry {
	if l == nil {
		return []v1.AuditEntry{}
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
	f, err := atomicfs.OpenRegularNoFollow(l.path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(io.LimitReader(f, maxFileBytes))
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

func (l *Logger) appendDiskLocked(ev v1.AuditEntry) error {
	if l.path == "" {
		return nil
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	if err := atomicfs.EnsurePrivateDir(filepath.Dir(l.path)); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h, err := lock.Acquire(ctx, lock.LockPath(l.path), lock.Options{
		Timeout:      2 * time.Second,
		PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		return err
	}
	defer h.Release()

	if err := atomicfs.VerifySafeRegularOrAbsent(l.path); err != nil {
		return fmt.Errorf("refusing unsafe audit target %s: %w", l.path, err)
	}
	if info, serr := os.Lstat(l.path); serr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing unsafe audit target %s", l.path)
		}
		if info.Size()+int64(len(line)) > maxFileBytes {
			rotated := l.path + ".1"
			if rverr := atomicfs.VerifySafeRegularOrAbsent(rotated); rverr != nil {
				return fmt.Errorf("refusing unsafe audit backup %s: %w", rotated, rverr)
			}
			var rerr error
			for attempt := 0; attempt < 3; attempt++ {
				if rerr = atomicfs.RenameSafeRegularFile(l.path, rotated); rerr == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if rerr != nil {
				// Preserve existing audit history instead of truncating l.path when rename is blocked.
				overflow := l.path + ".overflow"
				if overErr := atomicfs.VerifySafeRegularOrAbsent(overflow); overErr != nil {
					return fmt.Errorf("rotate audit log failed (%v); unsafe overflow %s: %w", rerr, overflow, overErr)
				}
				of, oerr := atomicfs.OpenPrivateAppendFile(overflow)
				if oerr != nil {
					return fmt.Errorf("rotate audit log failed (%v); open overflow failed: %w", rerr, oerr)
				}
				_, werr := of.Write(line)
				_ = of.Sync()
				cerr := of.Close()
				if werr != nil {
					return fmt.Errorf("rotate audit log failed (%v); write overflow failed: %w", rerr, werr)
				}
				if cerr != nil {
					return fmt.Errorf("rotate audit log failed (%v); close overflow failed: %w", rerr, cerr)
				}
				return nil
			}
		}
	} else if !os.IsNotExist(serr) {
		return serr
	}

	f, err := atomicfs.OpenPrivateAppendFile(l.path)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	return cerr
}
