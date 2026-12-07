package hosts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	// InitialBackupID is the immutable baseline backup captured before the first managed hosts edit.
	InitialBackupID    = "hosts.initial.bak"
	maxHostsFileBytes  = 16 << 20 // 16 MiB strict read cap for hosts file
	maxRawHostsBytes   = 4 << 20  // 4 MiB strict write cap for manual raw hosts editing
	maxBackupFileBytes = 8 << 20  // 8 MiB strict read cap for backup restoration
	maxRollingBackups  = 10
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

// CanWrite verifies non-destructively whether the current process has permission to write hosts
// and create temporary files in its parent directory for atomic replacement.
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
	if err := f.Close(); err != nil {
		return err
	}
	// Verify parent directory writability needed for atomic temp-file creation without leaving files behind.
	var rnd [8]byte
	if _, rerr := rand.Read(rnd[:]); rerr != nil {
		return rerr
	}
	probePath := filepath.Join(filepath.Dir(m.hostsPath), ".nh-write-probe-"+hex.EncodeToString(rnd[:]))
	pf, perr := os.OpenFile(probePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if perr != nil {
		return fmt.Errorf("hosts parent directory not writable: %w", perr)
	}
	_ = pf.Close()
	_ = os.Remove(probePath)
	return nil
}

// Read returns the raw hosts file bytes after rejecting symlinks, non-regular files, and oversized files.
func (m *Manager) Read() ([]byte, error) {
	return atomic.ReadBoundedRegularFile(m.hostsPath, maxHostsFileBytes)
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

// ValidateRawHosts verifies raw hosts file syntax before committing a manual edit.
func ValidateRawHosts(content string) error {
	if !utf8.ValidString(content) {
		return fmt.Errorf("hosts content must be valid UTF-8")
	}
	if strings.IndexByte(content, 0) >= 0 {
		return fmt.Errorf("hosts content must not contain NUL bytes")
	}
	if len(content) > maxRawHostsBytes {
		return fmt.Errorf("hosts content exceeds maximum size of %d bytes", maxRawHostsBytes)
	}

	body := strings.TrimPrefix(content, "\xef\xbb\xbf")
	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")

	for idx, rawLine := range lines {
		lineNum := idx + 1
		if hasDisallowedHostsControlByte(rawLine) {
			return fmt.Errorf("hosts syntax error on line %d: invalid control character", lineNum)
		}
		line := rawLine
		if hashIdx := strings.IndexByte(line, '#'); hashIdx >= 0 {
			line = line[:hashIdx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return fmt.Errorf("hosts syntax error on line %d: expected IP address and at least one hostname", lineNum)
		}
		ipToken := fields[0]
		if _, err := netip.ParseAddr(ipToken); err != nil {
			return fmt.Errorf("hosts syntax error on line %d: invalid IP address %q", lineNum, ipToken)
		}
		for _, hostToken := range fields[1:] {
			if !isValidHostsHostname(hostToken) {
				return fmt.Errorf("hosts syntax error on line %d: invalid hostname %q", lineNum, hostToken)
			}
		}
	}
	return nil
}

func hasDisallowedHostsControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func isValidHostsHostname(h string) bool {
	if len(h) == 0 || len(h) > 255 {
		return false
	}
	if h == "." || strings.Contains(h, "..") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func normalizeRawHostsBytes(content string) []byte {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	eol := "\n"
	if runtime.GOOS == "windows" {
		eol = "\r\n"
		normalized = strings.ReplaceAll(normalized, "\n", "\r\n")
	}
	if normalized != "" && !strings.HasSuffix(normalized, eol) {
		normalized += eol
	}
	return []byte(normalized)
}

// WriteRaw validates and atomically writes raw hosts content under a cross-process OS lock.
// If expectedDigest is non-empty and differs from the on-disk hosts file, ErrDigestMismatch is returned.
func (m *Manager) WriteRaw(ctx context.Context, content, expectedDigest string, backup bool) (newDigest string, err error) {
	if err := ValidateRawHosts(content); err != nil {
		return "", err
	}
	h, err := lock.Acquire(ctx, m.lockPath(), lock.DefaultOptions())
	if err != nil {
		return "", err
	}
	defer h.Release()

	if err := ctx.Err(); err != nil {
		return "", err
	}

	raw, err := m.Read()
	if err != nil {
		return "", fmt.Errorf("read hosts: %w", err)
	}
	if expectedDigest != "" && Digest(raw) != expectedDigest {
		return "", ErrDigestMismatch
	}

	outBytes := normalizeRawHostsBytes(content)
	if backup {
		if err := m.writeBackup(raw); err != nil {
			return "", fmt.Errorf("create hosts backup: %w", err)
		}
	}
	if err := atomic.WriteFile(m.hostsPath, outBytes, 0); err != nil {
		return "", err
	}
	return Digest(outBytes), nil
}

// RemoveBlock removes the managed section from hosts under an OS lock.
func (m *Manager) RemoveBlock(ctx context.Context, tag string) error {
	return m.Apply(ctx, tag, nil, "", false)
}

func readBoundedBackupFile(path string) ([]byte, error) {
	raw, err := atomic.ReadBoundedRegularFile(path, maxBackupFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		if errors.Is(err, atomic.ErrUnsafeTarget) {
			return nil, fmt.Errorf("unsafe backup file %q", filepath.Base(path))
		}
		if errors.Is(err, atomic.ErrFileTooLarge) {
			return nil, fmt.Errorf("backup file %q exceeds maximum size of %d bytes", filepath.Base(path), maxBackupFileBytes)
		}
		return nil, err
	}
	return raw, nil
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
	raw, err := readBoundedBackupFile(latest)
	if err != nil {
		return fmt.Errorf("read backup %s: %w", filepath.Base(latest), err)
	}
	return atomic.WriteFile(m.hostsPath, raw, 0)
}

// ListBackups returns metadata for all retained hosts backups (newest rolling backups first,
// followed by the immutable hosts.initial.bak baseline when present).
func (m *Manager) ListBackups(tag string) []v1.HostsBackupInfo {
	paths := m.listBackups()
	out := make([]v1.HostsBackupInfo, 0, len(paths))
	for i := len(paths) - 1; i >= 0; i-- {
		p := paths[i]
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > maxBackupFileBytes {
			continue
		}
		entryCount := 0
		if raw, rerr := readBoundedBackupFile(p); rerr == nil && tag != "" {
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

var validBackupIDRe = regexp.MustCompile(`^hosts\.orig-[0-9]{8}-[0-9]{6}(?:\.[0-9]{3})?(?:-[0-9a-f]{8})?\.bak$`)

func isValidBackupID(backupID string) bool {
	if backupID == InitialBackupID {
		return true
	}
	return validBackupIDRe.MatchString(backupID)
}

// RestoreBackupByID atomically restores a specific retained hosts backup identified by its safe filename ID.
func (m *Manager) RestoreBackupByID(ctx context.Context, backupID string) error {
	backupID = strings.TrimSpace(backupID)
	if !isValidBackupID(backupID) {
		return fmt.Errorf("invalid backup ID %q", backupID)
	}
	h, err := lock.Acquire(ctx, m.lockPath(), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()

	target := filepath.Join(m.backupDirectory(), backupID)
	raw, err := readBoundedBackupFile(target)
	if err != nil {
		if os.IsNotExist(err) {
			return ErrNoBackup
		}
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
	writeFn := atomic.WritePrivateFile
	if m.backupDir != "" {
		if err := atomic.EnsurePrivateDir(dir); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		// Avoid tightening ACLs/modes of system directories like /etc when backupDir is unset.
		writeFn = func(path string, data []byte) error {
			return atomic.WriteFile(path, data, 0o600)
		}
	}
	// Preserve an immutable initial baseline copy separately from rolling 10-backup rotation.
	initialPath := filepath.Join(dir, InitialBackupID)
	if _, err := os.Lstat(initialPath); os.IsNotExist(err) {
		if werr := writeFn(initialPath, raw); werr != nil {
			return werr
		}
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	name := fmt.Sprintf("hosts.orig-%s-%s.bak", time.Now().UTC().Format("20060102-150405.000"), hex.EncodeToString(rnd[:]))
	if err := writeFn(filepath.Join(dir, name), raw); err != nil {
		return err
	}
	// Retain at most 10 rolling backups while never deleting hosts.initial.bak.
	rolling := m.listRollingBackups()
	for len(rolling) > maxRollingBackups {
		_ = os.Remove(rolling[0])
		rolling = rolling[1:]
	}
	return nil
}

func (m *Manager) listRollingBackups() []string {
	dir := m.backupDirectory()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && validBackupIDRe.MatchString(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// listBackups returns immutable initial baseline first (oldest) followed by sorted rolling backups (oldest -> newest).
func (m *Manager) listBackups() []string {
	var out []string
	initialPath := filepath.Join(m.backupDirectory(), InitialBackupID)
	if info, err := os.Lstat(initialPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		out = append(out, initialPath)
	}
	out = append(out, m.listRollingBackups()...)
	return out
}
