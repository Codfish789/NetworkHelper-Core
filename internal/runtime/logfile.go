package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	defaultLogFileName        = "core.log"
	maxRotatingBackupsHardCap = 20
	defaultRotateCooldown     = 10 * time.Second
)

// rotatingLogFile writes private, size-rotated daemon logs under <dataDir>/logs/core.log,
// rejecting symlinks and reparse points on the log directory, active log file, and backups.
type rotatingLogFile struct {
	mu               sync.Mutex
	dir              string
	path             string
	enabled          bool
	maxBytes         int64
	maxBackups       int
	file             *os.File
	size             int64
	lastError        string
	rotateRetryAfter time.Time
	rotateCooldown   time.Duration
	nowFn            func() time.Time
}

func newRotatingLogFile(dir string, cfg v1.LoggingConfig) *rotatingLogFile {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	cleanDir := filepath.Clean(dir)
	norm := normalizeLoggingConfig(cfg)
	return &rotatingLogFile{
		dir:            cleanDir,
		path:           filepath.Join(cleanDir, defaultLogFileName),
		enabled:        norm.FileEnabled,
		maxBytes:       int64(norm.MaxFileMB) * 1024 * 1024,
		maxBackups:     norm.MaxBackups,
		rotateCooldown: defaultRotateCooldown,
		nowFn:          time.Now,
	}
}

func (r *rotatingLogFile) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (r *rotatingLogFile) cooldown() time.Duration {
	if r.rotateCooldown > 0 {
		return r.rotateCooldown
	}
	return defaultRotateCooldown
}

func (r *rotatingLogFile) Configure(cfg v1.LoggingConfig) {
	if r == nil {
		return
	}
	norm := normalizeLoggingConfig(cfg)
	r.mu.Lock()
	defer r.mu.Unlock()

	r.enabled = norm.FileEnabled
	r.maxBytes = int64(norm.MaxFileMB) * 1024 * 1024
	r.maxBackups = norm.MaxBackups
	r.rotateRetryAfter = time.Time{}
	if !r.enabled && r.file != nil {
		_ = r.file.Close()
		r.file = nil
		r.lastError = ""
	}
}

// setMaxBytes overrides the byte rotation threshold (used by unit tests).
func (r *rotatingLogFile) setMaxBytes(n int64) {
	if r == nil || n <= 0 {
		return
	}
	r.mu.Lock()
	r.maxBytes = n
	r.mu.Unlock()
}

func (r *rotatingLogFile) WriteLine(line []byte) {
	if r == nil || len(line) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.enabled || r.path == "" {
		return
	}
	if err := r.ensureOpenLocked(); err != nil {
		r.lastError = scrubTextSecrets(err.Error())
		return
	}
	if r.maxBytes > 0 && (r.size >= r.maxBytes || (r.size > 0 && r.size+int64(len(line)) > r.maxBytes)) {
		now := r.now()
		if r.rotateRetryAfter.IsZero() || !now.Before(r.rotateRetryAfter) {
			if err := r.rotateLocked(); err != nil {
				r.lastError = scrubTextSecrets(err.Error())
				r.rotateRetryAfter = now.Add(r.cooldown())
				// Reopen active log file so logging continues appending during cooldown without losing lines.
				if r.file == nil {
					if oerr := r.ensureOpenLocked(); oerr != nil {
						return
					}
				}
			} else {
				r.rotateRetryAfter = time.Time{}
				r.lastError = ""
			}
		}
	}
	if r.file == nil {
		if err := r.ensureOpenLocked(); err != nil {
			r.lastError = scrubTextSecrets(err.Error())
			return
		}
	}
	n, err := r.file.Write(line)
	r.size += int64(n)
	if err != nil {
		r.lastError = scrubTextSecrets(err.Error())
		_ = r.file.Close()
		r.file = nil
		return
	}
	if r.rotateRetryAfter.IsZero() {
		r.lastError = ""
	}
}

func (r *rotatingLogFile) ensureOpenLocked() error {
	if r.file != nil {
		return nil
	}
	f, err := atomicfs.OpenPrivateAppendFile(r.path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.file = f
	r.size = fi.Size()
	return nil
}

func (r *rotatingLogFile) rotateLocked() error {
	if r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
	r.size = 0

	if err := atomicfs.EnsurePrivateDir(r.dir); err != nil {
		return err
	}
	if err := atomicfs.VerifySafeRegularOrAbsent(r.path); err != nil {
		return err
	}
	stagingPath := r.path + ".rotating"
	if err := atomicfs.VerifySafeRegularOrAbsent(stagingPath); err != nil {
		return err
	}

	backups := r.maxBackups
	if backups < 1 {
		backups = 1
	} else if backups > maxRotatingBackupsHardCap {
		backups = maxRotatingBackupsHardCap
	}

	// Recover any leftover staging file from a previously interrupted rotation before staging a new file.
	if _, err := os.Lstat(stagingPath); err == nil {
		if err := r.commitStagedBackupLocked(stagingPath, backups); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// Stage active core.log -> core.log.rotating FIRST (single non-blocking attempt).
	// If Windows AV/editor holds a handle without FILE_SHARE_DELETE, this fails cleanly
	// BEFORE touching or deleting any retained .1..N backups and without sleeping under sinkMu.
	staged := false
	if _, err := os.Lstat(r.path); err == nil {
		if err := atomicfs.RenameSafeRegularFileOnce(r.path, stagingPath); err != nil {
			return err
		}
		staged = true
	} else if !os.IsNotExist(err) {
		return err
	}

	if staged {
		if err := r.commitStagedBackupLocked(stagingPath, backups); err != nil {
			return err
		}
	}

	return r.ensureOpenLocked()
}

func (r *rotatingLogFile) commitStagedBackupLocked(stagingPath string, backups int) error {
	// Remove the oldest retained backup and any stale backups beyond maxBackups.
	for i := backups; i <= maxRotatingBackupsHardCap; i++ {
		p := fmt.Sprintf("%s.%d", r.path, i)
		if err := atomicfs.VerifySafeRegularOrAbsent(p); err != nil {
			return err
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}

	// Shift backups upward: .(N-1) -> .N ... .1 -> .2.
	for i := backups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", r.path, i)
		dst := fmt.Sprintf("%s.%d", r.path, i+1)
		if err := atomicfs.VerifySafeRegularOrAbsent(src); err != nil {
			return err
		}
		if _, err := os.Lstat(src); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := atomicfs.RenameSafeRegularFileOnce(src, dst); err != nil {
			return err
		}
	}

	return atomicfs.RenameSafeRegularFileOnce(stagingPath, r.path+".1")
}

func (r *rotatingLogFile) Status() (path string, size int64, lastErr string) {
	if r == nil {
		return "", 0, ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.file != nil {
		return r.path, r.size, r.lastError
	}
	if r.path != "" {
		if err := atomicfs.VerifySafeRegularOrAbsent(r.path); err == nil {
			if fi, serr := os.Lstat(r.path); serr == nil && fi.Mode().IsRegular() {
				size = fi.Size()
			}
		}
	}
	return r.path, size, r.lastError
}

const maxLogDownloadBytes int64 = 16 << 20

func isValidLogFileName(name string) bool {
	if name == defaultLogFileName {
		return true
	}
	prefix := defaultLogFileName + "."
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	if suffix == "" || strings.ContainsAny(suffix, "+- ") {
		return false
	}
	n, err := strconv.Atoi(suffix)
	return err == nil && n >= 1 && n <= maxRotatingBackupsHardCap && strconv.Itoa(n) == suffix
}

func (r *rotatingLogFile) ReadFile(name string) (string, []byte, error) {
	if r == nil || r.dir == "" {
		return "", nil, os.ErrNotExist
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = defaultLogFileName
	}
	if !isValidLogFileName(name) {
		return "", nil, fmt.Errorf("invalid log file name %q", name)
	}
	r.mu.Lock()
	target := filepath.Join(r.dir, name)
	if r.file != nil && name == defaultLogFileName {
		_ = r.file.Sync()
	}
	r.mu.Unlock()
	raw, err := atomicfs.ReadBoundedRegularFile(target, maxLogDownloadBytes)
	if err != nil {
		return "", nil, err
	}
	return name, raw, nil
}

func (r *rotatingLogFile) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}
