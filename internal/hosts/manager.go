package hosts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// ErrDigestMismatch indicates hosts changed externally between preview and commit.
var ErrDigestMismatch = errors.New("hosts file modified externally since preview")

// ErrNoBackup indicates no backup file is available for restore.
var ErrNoBackup = errors.New("no hosts backup file found")

// DefaultSystemPath returns the OS canonical hosts file path without trusting %SystemRoot%.
func DefaultSystemPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(platform.SystemDirectory(), "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

// Manager performs OS-locked, atomic, auditable operations against a hosts file.
type Manager struct {
	hostsPath string
	backupDir string
}

// NewManager creates a hosts manager. If hostsPath is empty, DefaultSystemPath() is used.
func NewManager(hostsPath, backupDir string) *Manager {
	if hostsPath == "" {
		hostsPath = DefaultSystemPath()
	}
	return &Manager{
		hostsPath: hostsPath,
		backupDir: backupDir,
	}
}

// Path returns the active hosts file path.
func (m *Manager) Path() string { return m.hostsPath }

// CanWrite verifies non-destructively whether the current process has permission to write hosts.
func (m *Manager) CanWrite() error {
	info, err := os.Lstat(m.hostsPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe hosts file target %s", m.hostsPath)
	}
	f, err := os.OpenFile(m.hostsPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

// Read returns the raw hosts file bytes after rejecting symlinks.
func (m *Manager) Read() ([]byte, error) {
	info, err := os.Lstat(m.hostsPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("unsafe hosts file target %s", m.hostsPath)
	}
	return os.ReadFile(m.hostsPath)
}

// Inspect returns a complete read-only hosts status snapshot.
func (m *Manager) Inspect(cfg v1.HostsConfig) v1.HostsStatus {
	st := v1.HostsStatus{
		Path:       m.hostsPath,
		Tag:        cfg.Tag,
		Mode:       cfg.Mode,
		LoopbackIP: cfg.LoopbackIP,
		LockHolder: lock.InspectHolder(m.lockPath()),
	}
	if err := m.CanWrite(); err == nil {
		st.Writable = true
	} else {
		st.WriteError = err.Error()
	}
	if backups := m.listBackups(); len(backups) > 0 {
		st.HasBackup = true
	}
	if raw, err := m.Read(); err == nil {
		st.Digest = Digest(raw)
		if entries, perr := ParseManaged(raw, cfg.Tag); perr == nil {
			st.Entries = entries
			st.EntryCount = len(entries)
		}
	}
	return st
}

// Apply atomically writes entries into the managed block under a cross-process OS lock.
// If expectedDigest is non-empty and differs from the on-disk hosts file, ErrDigestMismatch is returned.
func (m *Manager) Apply(ctx context.Context, tag string, entries []v1.HostsEntry, expectedDigest string, backup bool) error {
	h, err := lock.Acquire(ctx, m.lockPath(), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()

	if err := ctx.Err(); err != nil {
		return err
	}

	raw, err := m.Read()
	if err != nil {
		return fmt.Errorf("read hosts: %w", err)
	}
	if expectedDigest != "" && Digest(raw) != expectedDigest {
		return ErrDigestMismatch
	}

	updated, err := ReplaceManagedBlock(raw, tag, entries)
	if err != nil {
		return err
	}

	if backup {
		if err := m.writeBackup(raw); err != nil {
			return fmt.Errorf("create hosts backup: %w", err)
		}
	}

	return atomic.WriteFile(m.hostsPath, updated, 0)
}

// RemoveBlock removes the managed section from hosts under an OS lock.
func (m *Manager) RemoveBlock(ctx context.Context, tag string) error {
	return m.Apply(ctx, tag, nil, "", false)
}

// RestoreLatestBackup restores the most recent saved hosts backup atomically under an OS lock.
func (m *Manager) RestoreLatestBackup(ctx context.Context) error {
	h, err := lock.Acquire(ctx, m.lockPath(), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()

	backups := m.listBackups()
	if len(backups) == 0 {
		return ErrNoBackup
	}
	latest := backups[len(backups)-1]
	info, err := os.Lstat(latest)
	if err != nil {
		return fmt.Errorf("stat backup %s: %w", latest, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe backup file %s", filepath.Base(latest))
	}
	raw, err := os.ReadFile(latest)
	if err != nil {
		return fmt.Errorf("read backup %s: %w", latest, err)
	}
	return atomic.WriteFile(m.hostsPath, raw, 0)
}

// ListBackups returns metadata for all retained timestamped hosts backups (newest first).
func (m *Manager) ListBackups(tag string) []v1.HostsBackupInfo {
	paths := m.listBackups()
	out := make([]v1.HostsBackupInfo, 0, len(paths))
	for i := len(paths) - 1; i >= 0; i-- {
		p := paths[i]
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 8<<20 {
			continue
		}
		entryCount := 0
		if raw, rerr := os.ReadFile(p); rerr == nil && tag != "" {
			if entries, perr := ParseManaged(raw, tag); perr == nil {
				entryCount = len(entries)
			}
		}
		out = append(out, v1.HostsBackupInfo{
			ID:         filepath.Base(p),
			CreatedAt:  info.ModTime().UTC(),
			SizeBytes:  info.Size(),
			EntryCount: entryCount,
		})
	}
	return out
}

// RestoreBackupByID atomically restores a specific retained hosts backup identified by its safe filename ID.
func (m *Manager) RestoreBackupByID(ctx context.Context, backupID string) error {
	backupID = strings.TrimSpace(backupID)
	if backupID == "" || strings.ContainsAny(backupID, `/\`) || backupID != filepath.Base(backupID) ||
		!strings.HasPrefix(backupID, "hosts.orig-") || !strings.HasSuffix(backupID, ".bak") {
		return fmt.Errorf("invalid backup ID %q", backupID)
	}
	h, err := lock.Acquire(ctx, m.lockPath(), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()

	target := filepath.Join(m.backupDirectory(), backupID)
	info, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return ErrNoBackup
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe backup file %q", backupID)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("read backup %s: %w", backupID, err)
	}
	return atomic.WriteFile(m.hostsPath, raw, 0)
}

func (m *Manager) lockPath() string {
	// Store lock in backupDir if configured to avoid permission/clutter issues inside /etc or System32.
	if m.backupDir != "" {
		return filepath.Join(m.backupDir, "hosts.nh.lock")
	}
	return lock.LockPath(m.hostsPath)
}

func (m *Manager) backupDirectory() string {
	if m.backupDir != "" {
		return filepath.Join(m.backupDir, "backups")
	}
	return filepath.Dir(m.hostsPath)
}

func (m *Manager) writeBackup(raw []byte) error {
	dir := m.backupDirectory()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	name := fmt.Sprintf("hosts.orig-%s-%s.bak", time.Now().UTC().Format("20060102-150405.000"), hex.EncodeToString(rnd[:]))
	if err := atomic.WritePrivateFile(filepath.Join(dir, name), raw); err != nil {
		return err
	}
	// Retain at most 10 historical backups.
	backups := m.listBackups()
	for len(backups) > 10 {
		_ = os.Remove(backups[0])
		backups = backups[1:]
	}
	return nil
}

func (m *Manager) listBackups() []string {
	dir := m.backupDirectory()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "hosts.orig-") && strings.HasSuffix(e.Name(), ".bak") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}
