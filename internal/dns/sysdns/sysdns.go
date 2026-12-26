package sysdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	backupFileName   = "sysdns_backup.json"
	maxBackupBytes   = 1 << 20 // 1 MiB cap
	backupSchemaVer  = 1
	commandTimeout   = 15 * time.Second
	resolvBeginMark  = "# BEGIN networkhelper-sysdns"
	resolvEndMark    = "# END networkhelper-sysdns"
	systemdDropInDir = "/etc/systemd/resolved.conf.d"
	systemdDropIn    = "/etc/systemd/resolved.conf.d/99-networkhelper-dns.conf"
)

// ErrUnsupportedPlatform indicates system DNS auto-configuration is unsupported on this OS.
var ErrUnsupportedPlatform = errors.New("system DNS auto-configuration is unsupported on this platform")

// ErrPermissionDenied indicates administrative/root privileges are required to modify OS DNS settings.
var ErrPermissionDenied = errors.New("insufficient privileges to modify system DNS settings")

// InterfaceBackup captures the original DNS configuration of one OS network interface/service.
type InterfaceBackup struct {
	Name    string   `json:"name"`
	DHCP    bool     `json:"dhcp"`
	Servers []string `json:"servers,omitempty"`
}

// BackupState is persisted atomically to <data-dir>/sysdns_backup.json before any OS DNS mutation.
type BackupState struct {
	Version         int               `json:"version"`
	Platform        string            `json:"platform"`
	Backend         string            `json:"backend,omitempty"`
	TargetDNS       string            `json:"targetDns"`
	AppliedAt       time.Time         `json:"appliedAt"`
	Interfaces      []InterfaceBackup `json:"interfaces,omitempty"`
	OriginalServers []string          `json:"originalServers,omitempty"`
	OrigResolvConf  string            `json:"origResolvConf,omitempty"`
	DropInPath      string            `json:"dropInPath,omitempty"`
}

// Backend abstracts OS-specific DNS inspection, application, and rollback for testability.
type Backend interface {
	PlatformName() string
	Capture(ctx context.Context, targetIP string) (BackupState, error)
	Apply(ctx context.Context, targetIP string, backup BackupState) error
	Restore(ctx context.Context, backup BackupState) error
	DiscoverSystemDNS(ctx context.Context) []string
}

// StatusSnapshot represents live read-only status of the system DNS manager.
type StatusSnapshot struct {
	Active          bool
	Interfaces      []string
	OriginalServers []string
	LastError       string
	BackupPath      string
}

// Manager coordinates transactional, idempotent OS DNS switching and guaranteed rollback.
type Manager struct {
	dataDir    string
	backupPath string
	backend    Backend

	mu              sync.Mutex
	active          bool
	interfaces      []string
	originalServers []string
	lastError       string
}

// NewManager creates a Manager backed by <dataDir>/sysdns_backup.json and the host OS backend.
func NewManager(dataDir string) *Manager {
	return NewManagerWithBackend(dataDir, newPlatformBackend())
}

// NewManagerWithBackend creates a Manager with an explicit Backend (used in unit tests).
func NewManagerWithBackend(dataDir string, backend Backend) *Manager {
	m := &Manager{
		dataDir:    strings.TrimSpace(dataDir),
		backupPath: filepath.Join(strings.TrimSpace(dataDir), backupFileName),
		backend:    backend,
	}
	// Hydrate in-memory active state if a valid backup already exists on disk (e.g. after restart).
	if st, err := m.readBackup(); err == nil {
		m.active = true
		m.interfaces = extractInterfaceNames(st.Interfaces)
		m.originalServers = append([]string(nil), st.OriginalServers...)
	}
	return m
}

// BackupPath returns the absolute path to sysdns_backup.json.
func (m *Manager) BackupPath() string {
	if m == nil {
		return ""
	}
	return m.backupPath
}

// HasBackup reports whether sysdns_backup.json currently exists on disk (including symlink/corrupt files).
func (m *Manager) HasBackup() bool {
	if m == nil || m.backupPath == "" {
		return false
	}
	_, err := os.Lstat(m.backupPath)
	return err == nil
}

// Active reports whether Core is currently managing system DNS.
func (m *Manager) Active() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Status returns a consistent status snapshot of system DNS management.
func (m *Manager) Status() StatusSnapshot {
	if m == nil {
		return StatusSnapshot{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return StatusSnapshot{
		Active:          m.active,
		Interfaces:      append([]string(nil), m.interfaces...),
		OriginalServers: append([]string(nil), m.originalServers...),
		LastError:       m.lastError,
		BackupPath:      m.backupPath,
	}
}

// OriginalServers returns deduplicated non-loopback pre-switch OS DNS servers for loop-free
// private/LAN domain forwarding.
func (m *Manager) OriginalServers() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.originalServers...)
}

// DiscoverSystemDNSServers returns non-loopback OS DNS servers from the host OS configuration.
func (m *Manager) DiscoverSystemDNSServers(ctx context.Context) []string {
	if m == nil || m.backend == nil {
		return nil
	}
	return FilterNonLoopbackServers(m.backend.DiscoverSystemDNS(ctx))
}

// ValidateTargetListen enforces that listen binds strictly loopback (127.0.0.1 or ::1) on port 53.
func ValidateTargetListen(listen string) (string, error) {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return "", fmt.Errorf("dnsServer.listen is empty; must be 127.0.0.1:53 or [::1]:53")
	}
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("invalid dnsServer.listen %q: %w", listen, err)
	}
	port, perr := netguard.ParseValidPort(portStr, false)
	if perr != nil || port != 53 {
		return "", fmt.Errorf("system DNS requires dnsServer.listen port 53 (got %q)", listen)
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(cleanHost, "localhost") {
		return "127.0.0.1", nil
	}
	addr, aerr := netip.ParseAddr(cleanHost)
	if aerr != nil || addr.Zone() != "" {
		return "", fmt.Errorf("system DNS requires loopback IP 127.0.0.1 or ::1 (got %q)", host)
	}
	addr = addr.Unmap()
	if addr != netip.MustParseAddr("127.0.0.1") && addr != netip.MustParseAddr("::1") {
		return "", fmt.Errorf("system DNS requires loopback IP 127.0.0.1 or ::1 (got %s)", addr.String())
	}
	return addr.String(), nil
}

// Apply persists the original OS DNS settings atomically to sysdns_backup.json (idempotently:
// never overwriting an existing original backup) and switches OS DNS to the validated loopback target.
func (m *Manager) Apply(ctx context.Context, listen string) (v1.SystemDNSResult, error) {
	if m == nil {
		return v1.SystemDNSResult{Error: "system DNS manager unavailable"}, fmt.Errorf("system DNS manager unavailable")
	}
	targetIP, err := ValidateTargetListen(listen)
	if err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return v1.SystemDNSResult{
			Active:     m.Active(),
			BackupPath: m.backupPath,
			Error:      err.Error(),
		}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.backend == nil {
		m.lastError = ErrUnsupportedPlatform.Error()
		return v1.SystemDNSResult{BackupPath: m.backupPath, Error: ErrUnsupportedPlatform.Error()}, ErrUnsupportedPlatform
	}

	// Refuse symlink/reparse point on backup file before touching anything.
	if verr := atomicfs.VerifySafeRegularOrAbsent(m.backupPath); verr != nil {
		m.lastError = verr.Error()
		return v1.SystemDNSResult{BackupPath: m.backupPath, Error: verr.Error()}, verr
	}

	var backup BackupState
	createdNewBackup := false
	if existing, rerr := m.readBackup(); rerr == nil {
		// Idempotent apply: NEVER overwrite the original backup!
		backup = existing
	} else if !os.IsNotExist(rerr) {
		m.lastError = fmt.Sprintf("read existing system DNS backup: %v", rerr)
		return v1.SystemDNSResult{BackupPath: m.backupPath, Error: m.lastError}, fmt.Errorf("%s", m.lastError)
	} else {
		captured, cerr := m.backend.Capture(ctx, targetIP)
		if cerr != nil {
			m.lastError = cerr.Error()
			return v1.SystemDNSResult{BackupPath: m.backupPath, Error: cerr.Error()}, cerr
		}
		captured.Version = backupSchemaVer
		if captured.Platform == "" {
			captured.Platform = m.backend.PlatformName()
		}
		captured.TargetDNS = targetIP
		captured.AppliedAt = time.Now().UTC()
		captured.OriginalServers = FilterNonLoopbackServers(captured.OriginalServers)
		if werr := m.writeBackup(captured); werr != nil {
			m.lastError = werr.Error()
			return v1.SystemDNSResult{BackupPath: m.backupPath, Error: werr.Error()}, werr
		}
		backup = captured
		createdNewBackup = true
	}

	if aerr := m.backend.Apply(ctx, targetIP, backup); aerr != nil {
		// If we just created a fresh backup and Apply failed, attempt to roll back any partial
		// OS DNS mutation and clean up the backup only if rollback succeeds.
		if createdNewBackup {
			if rbErr := m.backend.Restore(ctx, backup); rbErr == nil {
				_ = os.Remove(m.backupPath)
			}
		}
		m.lastError = aerr.Error()
		return v1.SystemDNSResult{
			Applied:         false,
			Active:          m.active,
			Interfaces:      extractInterfaceNames(backup.Interfaces),
			OriginalServers: append([]string(nil), backup.OriginalServers...),
			BackupPath:      m.backupPath,
			Error:           aerr.Error(),
		}, aerr
	}

	m.active = true
	m.interfaces = extractInterfaceNames(backup.Interfaces)
	m.originalServers = append([]string(nil), backup.OriginalServers...)
	m.lastError = ""
	return v1.SystemDNSResult{
		Applied:         true,
		Restored:        false,
		Active:          true,
		Interfaces:      append([]string(nil), m.interfaces...),
		OriginalServers: append([]string(nil), m.originalServers...),
		BackupPath:      m.backupPath,
		Message:         fmt.Sprintf("System DNS switched to %s (%d interface(s))", targetIP, len(m.interfaces)),
	}, nil
}

// Restore reverts OS DNS to the exact pre-switch configuration recorded in sysdns_backup.json
// and removes the backup file upon successful restoration.
func (m *Manager) Restore(ctx context.Context) (v1.SystemDNSResult, error) {
	if m == nil {
		return v1.SystemDNSResult{}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if verr := atomicfs.VerifySafeRegularOrAbsent(m.backupPath); verr != nil {
		m.lastError = verr.Error()
		return v1.SystemDNSResult{Active: m.active, BackupPath: m.backupPath, Error: verr.Error()}, verr
	}

	backup, rerr := m.readBackup()
	if rerr != nil {
		if os.IsNotExist(rerr) {
			m.active = false
			m.interfaces = nil
			m.originalServers = nil
			m.lastError = ""
			return v1.SystemDNSResult{
				Restored:   false,
				Active:     false,
				BackupPath: m.backupPath,
				Message:    "No active system DNS backup to restore",
			}, nil
		}
		m.lastError = fmt.Sprintf("read system DNS backup: %v", rerr)
		return v1.SystemDNSResult{Active: m.active, BackupPath: m.backupPath, Error: m.lastError}, fmt.Errorf("%s", m.lastError)
	}

	if m.backend == nil {
		m.lastError = ErrUnsupportedPlatform.Error()
		return v1.SystemDNSResult{Active: m.active, BackupPath: m.backupPath, Error: ErrUnsupportedPlatform.Error()}, ErrUnsupportedPlatform
	}

	if err := m.backend.Restore(ctx, backup); err != nil {
		m.lastError = err.Error()
		return v1.SystemDNSResult{
			Restored:        false,
			Active:          m.active,
			Interfaces:      extractInterfaceNames(backup.Interfaces),
			OriginalServers: append([]string(nil), backup.OriginalServers...),
			BackupPath:      m.backupPath,
			Error:           err.Error(),
		}, err
	}

	if err := os.Remove(m.backupPath); err != nil && !os.IsNotExist(err) {
		m.lastError = fmt.Sprintf("remove system DNS backup after restore: %v", err)
		return v1.SystemDNSResult{
			Restored:        true,
			Active:          false,
			Interfaces:      extractInterfaceNames(backup.Interfaces),
			OriginalServers: append([]string(nil), backup.OriginalServers...),
			BackupPath:      m.backupPath,
			Error:           m.lastError,
		}, fmt.Errorf("%s", m.lastError)
	}

	ifaces := extractInterfaceNames(backup.Interfaces)
	orig := append([]string(nil), backup.OriginalServers...)
	m.active = false
	m.interfaces = nil
	m.originalServers = nil
	m.lastError = ""
	return v1.SystemDNSResult{
		Applied:         false,
		Restored:        true,
		Active:          false,
		Interfaces:      ifaces,
		OriginalServers: orig,
		BackupPath:      m.backupPath,
		Message:         fmt.Sprintf("System DNS restored (%d interface(s))", len(ifaces)),
	}, nil
}

func (m *Manager) readBackup() (BackupState, error) {
	raw, err := atomicfs.ReadBoundedPrivateFile(m.backupPath, maxBackupBytes)
	if err != nil {
		return BackupState{}, err
	}
	var st BackupState
	if err := json.Unmarshal(raw, &st); err != nil {
		return BackupState{}, fmt.Errorf("parse %s: %w", backupFileName, err)
	}
	if st.Version <= 0 {
		return BackupState{}, fmt.Errorf("invalid backup schema version %d", st.Version)
	}
	return st, nil
}

func (m *Manager) writeBackup(st BackupState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode system DNS backup: %w", err)
	}
	raw = append(raw, '\n')
	if int64(len(raw)) > maxBackupBytes {
		return fmt.Errorf("system DNS backup exceeds size cap")
	}
	return atomicfs.WritePrivateFile(m.backupPath, raw)
}

func extractInterfaceNames(list []InterfaceBackup) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, ib := range list {
		if ib.Name != "" {
			out = append(out, ib.Name)
		}
	}
	return out
}

// FilterNonLoopbackServers normalizes and deduplicates IP addresses, strictly dropping
// loopback (127.0.0.0/8, ::1), unspecified, link-local multicast, and malformed entries.
func FilterNonLoopbackServers(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
		s = strings.Trim(s, "[]")
		// Strip IPv6 zone if present when checking loopback; preserve valid IP literals.
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		norm := addr.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

// IsVirtualOrLoopbackInterfaceName reports whether a network adapter name corresponds to
// loopback, VPN/TUN, hypervisor, or virtual adapters that should not have OS DNS overwritten.
func IsVirtualOrLoopbackInterfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return true
	}
	skipSubstrings := []string{
		"loopback",
		"pseudo-interface",
		"teredo",
		"isatap",
		"6to4",
		"vethernet",
		"vmware",
		"virtualbox",
		"vbox",
		"hyper-v",
		"docker",
		"wsl",
		"bluetooth",
		"tailscale",
		"wireguard",
		"wintun",
		"clash",
		"mihomo",
		"singbox",
		"sing-box",
		"tap-windows",
		"npcap",
		"utun",
		"vpn",
		"zerotier",
		"hamachi",
		"radmin",
	}
	for _, sub := range skipSubstrings {
		if strings.Contains(low, sub) {
			return true
		}
	}
	return false
}

func isSafeInterfaceArg(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 256 {
		return false
	}
	if strings.HasPrefix(name, "-") || strings.ContainsAny(name, "\r\n\x00") {
		return false
	}
	return true
}

// ParseNetshInterfaces parses output from `netsh interface ipv4|ipv6 show interfaces` across
// English and localized Windows editions, returning connected non-loopback/non-virtual adapter names.
func ParseNetshInterfaces(output string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "---") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// Data rows always start with 3 numeric columns: Idx, Met, MTU.
		idx, err1 := strconv.Atoi(fields[0])
		_, err2 := strconv.Atoi(fields[1])
		_, err3 := strconv.ParseUint(fields[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || idx <= 1 {
			continue
		}
		state := strings.ToLower(fields[3])
		if !isNetshConnectedState(state) {
			continue
		}
		// Extract the exact adapter name (which may contain multiple spaces) starting after the 4th column.
		name := extractFieldTail(line, 4)
		if !isSafeInterfaceArg(name) || IsVirtualOrLoopbackInterfaceName(name) {
			continue
		}
		key := strings.ToLower(name)
		if !seen[key] {
			seen[key] = true
			out = append(out, name)
		}
	}
	return out
}

func isNetshConnectedState(state string) bool {
	state = strings.ToLower(strings.TrimSpace(state))
	switch state {
	case "connected", "已连接", "已連線", "接続済み", "verbunden", "connecté", "conectado", "connesso", "подключено":
		return true
	case "disconnected", "已断开", "已中斷", "切断", "getrennt", "déconnecté", "desconectado", "disconnesso", "отключено":
		return false
	}
	// Fallback: treat states containing "disconnect" / "断开" / "中斷" / "切断" as inactive.
	if strings.Contains(state, "disconnect") || strings.Contains(state, "断开") || strings.Contains(state, "中斷") || strings.Contains(state, "切断") {
		return false
	}
	return false
}

func extractFieldTail(line string, skipFields int) string {
	i := 0
	n := len(line)
	for f := 0; f < skipFields && i < n; f++ {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
	}
	for i < n && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return strings.TrimSpace(line[i:])
}

// ParseNetshDNSServers parses `netsh interface ipv4|ipv6 show dnsservers name=<iface>` output
// across English and localized Windows editions, returning (isDHCP, configuredIPs).
func ParseNetshDNSServers(output string) (dhcp bool, servers []string) {
	lines := strings.Split(output, "\n")
	inSection := false
	seen := make(map[string]bool)

	addIP := func(tok string) {
		tok = strings.TrimSpace(strings.Trim(tok, "[]"))
		if tok == "" {
			return
		}
		if addr, err := netip.ParseAddr(tok); err == nil {
			s := addr.Unmap().String()
			if !seen[s] {
				seen[s] = true
				servers = append(servers, s)
			}
		}
	}

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if inSection {
				inSection = false
			}
			continue
		}
		upper := strings.ToUpper(trimmed)
		// First DNS server configuration line contains a colon (and either "DHCP" or "DNS").
		if !inSection {
			colonIdx := strings.IndexByte(trimmed, ':')
			if colonIdx > 0 && (strings.Contains(upper, "DNS") || strings.Contains(upper, "DHCP")) {
				if strings.Contains(upper, "DHCP") {
					dhcp = true
				}
				inSection = true
				rest := strings.TrimSpace(trimmed[colonIdx+1:])
				for _, tok := range strings.Fields(rest) {
					addIP(tok)
				}
			}
			continue
		}
		// Continuation lines list additional DNS IP addresses; a subsequent key:value label terminates the list.
		if _, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil {
			addIP(trimmed)
			continue
		}
		// If the line starts another labeled property (e.g. "Register with which suffix: Primary only"), stop.
		if strings.Contains(trimmed, ":") && !isOnlyIPTokens(trimmed) {
			inSection = false
			continue
		}
		for _, tok := range strings.Fields(trimmed) {
			addIP(tok)
		}
	}
	return dhcp, servers
}

func isOnlyIPTokens(s string) bool {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if _, err := netip.ParseAddr(strings.Trim(f, "[]")); err != nil {
			return false
		}
	}
	return true
}

// ParseDarwinNetworkServices parses `networksetup -listallnetworkservices` output,
// skipping the header line, disabled (*-prefixed) services, and virtual/VPN services.
func ParseDarwinNetworkServices(output string) []string {
	var out []string
	seen := make(map[string]bool)
	lines := strings.Split(output, "\n")
	for i, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if i == 0 && strings.Contains(strings.ToLower(line), "asterisk") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue
		}
		if !isSafeInterfaceArg(line) || IsVirtualOrLoopbackInterfaceName(line) {
			continue
		}
		key := strings.ToLower(line)
		if !seen[key] {
			seen[key] = true
			out = append(out, line)
		}
	}
	return out
}

// ParseDarwinDNSServers parses `networksetup -getdnsservers <service>` output.
func ParseDarwinDNSServers(output string) (dhcp bool, servers []string) {
	low := strings.ToLower(strings.TrimSpace(output))
	if low == "" || strings.Contains(low, "there aren't any dns servers") {
		return true, nil
	}
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if addr, err := netip.ParseAddr(strings.Trim(line, "[]")); err == nil {
			s := addr.Unmap().String()
			if !seen[s] {
				seen[s] = true
				servers = append(servers, s)
			}
		}
	}
	if len(servers) == 0 {
		return true, nil
	}
	return false, servers
}

// ParseResolvConfNameservers extracts all valid IP addresses from `nameserver` directives in resolv.conf.
func ParseResolvConfNameservers(content string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			if addr, err := netip.ParseAddr(strings.Trim(fields[1], "[]")); err == nil {
				s := addr.Unmap().String()
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// RenderSystemdDropIn renders the systemd-resolved drop-in file directing DNS queries to targetIP.
func RenderSystemdDropIn(targetIP string) string {
	return fmt.Sprintf("# Managed by NetworkHelper-Core (auto-restored on stop)\n[Resolve]\nDNS=%s\nFallbackDNS=\nDomains=~.\n", targetIP)
}

// RenderManagedResolvConf builds a marker-managed resolv.conf directing nameserver to targetIP
// while preserving non-nameserver directives (search, domain, options) from origContent.
func RenderManagedResolvConf(origContent, targetIP string) string {
	var preserved []string
	inBlock := false
	for _, rawLine := range strings.Split(origContent, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == resolvBeginMark {
			inBlock = true
			continue
		}
		if trimmed == resolvEndMark {
			inBlock = false
			continue
		}
		if inBlock {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 1 && strings.EqualFold(fields[0], "nameserver") {
			continue
		}
		if trimmed == "" && len(preserved) == 0 {
			continue
		}
		preserved = append(preserved, line)
	}
	var b strings.Builder
	b.WriteString(resolvBeginMark + "\n")
	b.WriteString("nameserver " + targetIP + "\n")
	b.WriteString(resolvEndMark + "\n")
	for _, line := range preserved {
		b.WriteString(line + "\n")
	}
	return b.String()
}
