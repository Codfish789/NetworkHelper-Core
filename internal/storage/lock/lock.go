package lock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

// ErrTimeout is returned when a cross-process file lock cannot be acquired in time.
var ErrTimeout = errors.New("file lock acquisition timed out")

// Metadata records diagnostic info about the active lock holder.
type Metadata struct {
	PID        int       `json:"pid"`
	AcquiredAt time.Time `json:"acquiredAt"`
	Host       string    `json:"host,omitempty"`
}

// Handle represents a held cross-process OS file lock.
type Handle struct {
	path string
	file *os.File
}

// Options customizes lock acquisition behavior.
type Options struct {
	Timeout      time.Duration
	PollInterval time.Duration
}

// DefaultOptions returns enterprise-safe lock acquisition defaults.
func DefaultOptions() Options {
	return Options{
		Timeout:      10 * time.Second,
		PollInterval: 35 * time.Millisecond,
	}
}

// LockPath returns the canonical lock file path adjacent to targetPath.
func LockPath(targetPath string) string {
	return targetPath + ".nh.lock"
}

// Acquire acquires an exclusive OS-level cross-process lock for lockPath.
func Acquire(ctx context.Context, lockPath string, opts Options) (*Handle, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultOptions().Timeout
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = DefaultOptions().PollInterval
	}
	lockDir := filepath.Dir(lockPath)
	if _, serr := os.Lstat(lockDir); os.IsNotExist(serr) {
		if err := atomic.EnsurePrivateDir(lockDir); err != nil {
			return nil, fmt.Errorf("create lock parent dir: %w", err)
		}
	}

	deadline := time.Now().Add(opts.Timeout)
	for {
		f, err := openLockFile(lockPath)
		if err != nil {
			return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
		}
		acquired, err := tryLockFile(f)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock file %s: %w", lockPath, err)
		}
		if acquired {
			writeMetadata(f)
			return &Handle{path: lockPath, file: f}, nil
		}
		_ = f.Close()

		if time.Now().After(deadline) {
			holder := InspectHolder(lockPath)
			if holder != "" {
				return nil, fmt.Errorf("%w (%s, held by %s)", ErrTimeout, lockPath, holder)
			}
			return nil, fmt.Errorf("%w (%s)", ErrTimeout, lockPath)
		}

		timer := time.NewTimer(opts.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// Release truncates lock metadata, unlocks, and closes the OS lock handle.
// Note: We intentionally do not unlink the lock file on Unix to avoid the
// classic inode-swap race where a waiting process locks an unlinked inode.
func (h *Handle) Release() error {
	if h == nil || h.file == nil {
		return nil
	}
	f := h.file
	h.file = nil
	// Clear holder metadata while still holding the exclusive OS lock so InspectHolder
	// never reports a stale PID after a clean release.
	_ = f.Truncate(0)
	unlockErr := unlockFile(f)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

// InspectHolder returns a best-effort human-readable summary of the active lock owner.
// Opens the lock file with no-follow semantics and non-destructively probes whether the OS lock
// is actively held so stale metadata left behind after a crash is not reported as an active lock.
func InspectHolder(lockPath string) string {
	f, err := atomic.OpenRegularNoFollow(lockPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) == 0 || len(data) > 4096 {
		return ""
	}
	var m Metadata
	if json.Unmarshal(data, &m) != nil || m.PID <= 0 {
		return ""
	}
	if held, perr := probeLockHeld(f); perr == nil && !held {
		return ""
	}
	return fmt.Sprintf("pid=%d since=%s", m.PID, m.AcquiredAt.UTC().Format(time.RFC3339))
}

func openLockFile(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink lock path %s", path)
	}
	return openLockFilePlatform(path)
}

func writeMetadata(f *os.File) {
	host, _ := os.Hostname()
	raw, err := json.Marshal(Metadata{
		PID:        os.Getpid(),
		AcquiredAt: time.Now().UTC(),
		Host:       host,
	})
	if err != nil {
		return
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.Write(raw)
	_ = f.Sync()
}
