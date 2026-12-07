package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
)

// InstanceGuard holds an exclusive data-directory lock preventing dual Core instances
// from mutating the same runtime state concurrently.
type InstanceGuard struct {
	handle  *lock.Handle
	pidFile string
}

// AcquireInstanceLock exclusively locks dataDir for this Core instance.
func AcquireInstanceLock(dataDir string) (*InstanceGuard, error) {
	if err := atomic.EnsurePrivateDir(dataDir); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	lockFile := filepath.Join(dataDir, "core.instance.lock")
	h, err := lock.Acquire(context.Background(), lockFile, lock.Options{
		Timeout:      250 * time.Millisecond,
		PollInterval: 25 * time.Millisecond,
	})
	if err != nil {
		return nil, fmt.Errorf("another NetworkHelper-Core instance is already active in %s: %w", dataDir, err)
	}
	pidFile := filepath.Join(dataDir, "networkhelper-core.pid")
	_ = atomic.WriteFile(pidFile, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)
	return &InstanceGuard{handle: h, pidFile: pidFile}, nil
}

// Release frees the instance lock and removes the diagnostic PID file.
func (g *InstanceGuard) Release() error {
	if g == nil {
		return nil
	}
	if g.pidFile != "" {
		_ = os.Remove(g.pidFile)
	}
	if g.handle != nil {
		return g.handle.Release()
	}
	return nil
}
