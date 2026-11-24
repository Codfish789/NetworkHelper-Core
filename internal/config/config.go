package config

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Codfish789/NetworkHelper-Core/internal/i18n"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

const (
	DefaultHostsTag        = "networkhelper"
	DefaultControlListen   = "127.0.0.1:35566"
	DefaultLoopbackIP      = "127.0.0.1"
	DefaultProxyListen     = "127.0.0.1:443"
	DefaultProxyHTTPListen = "127.0.0.1:80"
	ProxyHTTPOff           = "off"
)

// ErrVersionConflict is returned when an optimistic config update encounters a stale version.
var ErrVersionConflict = errors.New("config version conflict")

// DefaultResolvers returns the tiered default resolver list (DoH/DoT -> UDP -> System).
func DefaultResolvers() []v1.ResolverConfig {
	return []v1.ResolverConfig{
		{Type: "doh", Address: "https://doh.pub/dns-query", Name: "DNSPod DoH"},
		{Type: "doh", Address: "https://dns.alidns.com/dns-query", Name: "AliDNS DoH"},
		{Type: "doh", Address: "https://cloudflare-dns.com/dns-query", Name: "Cloudflare DoH"},
		{Type: "doh", Address: "https://dns.google/dns-query", Name: "Google DoH"},
		{Type: "dot", Address: "223.5.5.5:853", ServerName: "dns.alidns.com", Name: "AliDNS DoT"},
		{Type: "dot", Address: "1.1.1.1:853", ServerName: "cloudflare-dns.com", Name: "Cloudflare DoT"},
		{Type: "dot", Address: "8.8.8.8:853", ServerName: "dns.google", Name: "Google DoT"},
		{Type: "udp", Address: "223.5.5.5:53", Name: "AliDNS UDP"},
		{Type: "udp", Address: "119.29.29.29:53", Name: "DNSPod UDP"},
		{Type: "udp", Address: "114.114.114.114:53", Name: "114DNS UDP"},
		{Type: "system", Address: "system", Name: "System Resolver"},
	}
}

// EffectiveMode returns the derived operating mode label from ModeConfig.
func EffectiveMode(m v1.ModeConfig) string {
	switch {
	case m.HostsOptimize && m.SNIGuard:
		return "combined"
	case m.HostsOptimize:
		return "hosts_optimize"
	case m.SNIGuard:
		return "sni_guard"
	default:
		return "disabled"
	}
}

// ModeStatus builds a v1.ModeStatus snapshot from ModeConfig.
func ModeStatus(m v1.ModeConfig) v1.ModeStatus {
	return v1.ModeStatus{
		HostsOptimize: m.HostsOptimize,
		SNIGuard:      m.SNIGuard,
		EffectiveMode: EffectiveMode(m),
	}
}

// Default returns a safe default configuration for NetworkHelper-Core.
func Default() v1.Config {
	return v1.Config{
		Language: "auto",
		Modes: v1.ModeConfig{
			HostsOptimize: true,
			SNIGuard:      false,
		},
		Control: v1.ControlConfig{
			Listen: DefaultControlListen,
		},
		Probe: v1.ProbeConfig{
			TimeoutMs:            2000,
			Concurrency:          32,
			Samples:              3,
			Rounds:               2,
			ResolveConcurrency:   8,
			ResolveTimeoutMs:     2500,
			ResolveEarlyExitMs:   1200,
			ICMP:                 true,
			ICMPTimeoutMs:        1200,
			TLSCheck:             true,
			MaxCandidatesPerRule: 24,
			MaxTLSProbes:         8,
			SNIRescue:            true,
			MaxRescueTLSProbes:   48,
			PreferFamily:         "dual",
			ReuseWithinMinutes:   30,
			CloudflareOptimize:   true,
			CloudflareSource:     "https://www.cloudflare.com/ips-v4",
			CloudflareCacheDays:  7,
		},
		Speed: v1.SpeedConfig{
			Enabled:  false,
			Seconds:  3,
			MaxBytes: 2 << 20,
			ProbeURL: "https://{domain}/favicon.ico",
		},
		Score: v1.ScoreConfig{
			LatencyWeight: 0.7,
			SpeedWeight:   0.3,
		},
		Hosts: v1.HostsConfig{
			Mode:       "ip",
			LoopbackIP: DefaultLoopbackIP,
			Tag:        DefaultHostsTag,
			FlushDNS:   true,
			FlushTimes: 3,
			Backup:     true,
		},
		Proxy: v1.ProxyConfig{
			Enabled:        false,
			Listen:         DefaultProxyListen,
			HTTPListen:     DefaultProxyHTTPListen,
			SNIMode:        "auto",
			IdleTimeoutSec: 120,
			MaxConnections: 256,
		},
		Scheduler: v1.SchedulerConfig{
			RefreshIntervalSec: 1800,
			HealthCheckSec:     120,
			RefreshOnStartup:   false,
			AutoStart:          false,
		},
		IPAutoUpdate: v1.IPAutoUpdateConfig{
			Enabled:               true,
			IntervalSec:           3600,
			AttemptsPerInterval:   3,
			RetryBackoffSec:       30,
			RefreshCloudflarePool: true,
			ProbeOnUpdate:         true,
			ApplyOnUpdate:         false,
		},
		Resolvers:        DefaultResolvers(),
		FallbackToSystem: true,
	}
}

// Clone deep-copies a v1.Config.
func Clone(c v1.Config) v1.Config {
	c.Probe.CloudflareCustomIPs = append([]string(nil), c.Probe.CloudflareCustomIPs...)
	c.Proxy.AllowedDomains = append([]string(nil), c.Proxy.AllowedDomains...)
	c.IPAutoUpdate.CustomFeedURLs = append([]string(nil), c.IPAutoUpdate.CustomFeedURLs...)
	c.Resolvers = append([]v1.ResolverConfig(nil), c.Resolvers...)
	for i := range c.Resolvers {
		if c.Resolvers[i].Enabled != nil {
			v := *c.Resolvers[i].Enabled
			c.Resolvers[i].Enabled = &v
		}
	}
	return c
}

// IsLoopbackHost returns true when host is localhost or a loopback IP.
func IsLoopbackHost(host string) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Prepare validates raw user values and returns a normalized copy.
func Prepare(in v1.Config) (v1.Config, error) {
	c := Clone(in)
	if err := validateRaw(c); err != nil {
		return v1.Config{}, err
	}
	normalize(&c)
	if err := validateNormalized(c); err != nil {
		return v1.Config{}, err
	}
	return c, nil
}

func validateRaw(c v1.Config) error {
	if _, ok := i18n.NormalizeConfigTag(c.Language); !ok {
		return fmt.Errorf("unsupported language %q: use auto, en-US, zh-CN, zh-TW, or ja-JP", c.Language)
	}
	for _, d := range c.Proxy.AllowedDomains {
		s := strings.TrimSpace(d)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)
		if trimmed := strings.Trim(low, "."); trimmed == "" || trimmed == "*" {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: use *.example.com or set proxy.allowAll=true", d)
		}
		if idx := strings.IndexByte(low, '*'); idx >= 0 && !(idx == 0 && strings.HasPrefix(low, "*.")) {
			return fmt.Errorf("invalid wildcard in proxy.allowedDomains entry %q: must be *.example.com", d)
		}
		if strings.Contains(s, "://") || strings.Contains(s, "/") {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: domain only, no URL or path", d)
		}
		if strings.Contains(s, ":") && !strings.Contains(s, "::") {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: omit port number", d)
		}
	}
	if c.Scheduler.RefreshIntervalSec < 0 || c.Scheduler.HealthCheckSec < 0 {
		return fmt.Errorf("scheduler intervals must not be negative")
	}
	if c.IPAutoUpdate.IntervalSec < 0 || c.IPAutoUpdate.AttemptsPerInterval < 0 || c.IPAutoUpdate.RetryBackoffSec < 0 {
		return fmt.Errorf("ipAutoUpdate intervals and attempt counts must not be negative")
	}
	if c.IPAutoUpdate.AttemptsPerInterval > 120 {
		return fmt.Errorf("ipAutoUpdate.attemptsPerInterval %d exceeds maximum of 120", c.IPAutoUpdate.AttemptsPerInterval)
	}
	for _, rawURL := range c.IPAutoUpdate.CustomFeedURLs {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			continue
		}
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("invalid ipAutoUpdate.customFeedUrls entry %q: must use http:// or https://", rawURL)
		}
	}
	return nil
}

func normalize(c *v1.Config) {
	d := Default()
	if normLang, ok := i18n.NormalizeConfigTag(c.Language); ok {
		c.Language = normLang
	} else {
		c.Language = d.Language
	}
	if strings.TrimSpace(c.Control.Listen) == "" {
		c.Control.Listen = d.Control.Listen
	}
	c.Hosts.Mode = strings.ToLower(strings.TrimSpace(c.Hosts.Mode))
	if c.Modes.SNIGuard {
		c.Hosts.Mode = "loopback"
	} else {
		c.Hosts.Mode = "ip"
	}
	c.Hosts.LoopbackIP = strings.TrimSpace(c.Hosts.LoopbackIP)
	if c.Hosts.LoopbackIP == "" {
		c.Hosts.LoopbackIP = DefaultLoopbackIP
	}
	c.Hosts.Tag = strings.TrimSpace(c.Hosts.Tag)
	if c.Hosts.Tag == "" {
		c.Hosts.Tag = DefaultHostsTag
	}
	if c.Hosts.FlushTimes <= 0 {
		c.Hosts.FlushTimes = d.Hosts.FlushTimes
	}

	if strings.TrimSpace(c.Proxy.Listen) == "" {
		c.Proxy.Listen = d.Proxy.Listen
	}
	switch strings.ToLower(strings.TrimSpace(c.Proxy.HTTPListen)) {
	case "off", "none", "no", "disable", "disabled", "-":
		c.Proxy.HTTPListen = ProxyHTTPOff
	case "":
		c.Proxy.HTTPListen = d.Proxy.HTTPListen
	}
	c.Proxy.SNIMode = strings.ToLower(strings.TrimSpace(c.Proxy.SNIMode))
	switch c.Proxy.SNIMode {
	case "auto", "real", "random", "empty":
	default:
		c.Proxy.SNIMode = "auto"
	}
	if c.Proxy.IdleTimeoutSec <= 0 {
		c.Proxy.IdleTimeoutSec = d.Proxy.IdleTimeoutSec
	}
	if c.Proxy.MaxConnections <= 0 {
		c.Proxy.MaxConnections = d.Proxy.MaxConnections
	}

	seen := map[string]bool{}
	var cleaned []string
	for _, dom := range c.Proxy.AllowedDomains {
		dom = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
		if dom == "" || seen[dom] {
			continue
		}
		seen[dom] = true
		cleaned = append(cleaned, dom)
	}
	c.Proxy.AllowedDomains = cleaned

	p := &c.Probe
	if p.TimeoutMs <= 0 {
		p.TimeoutMs = d.Probe.TimeoutMs
	}
	if p.Concurrency <= 0 {
		p.Concurrency = d.Probe.Concurrency
	}
	if p.Samples <= 0 {
		p.Samples = d.Probe.Samples
	}
	if p.Rounds <= 0 {
		p.Rounds = d.Probe.Rounds
	}
	if p.ResolveConcurrency <= 0 {
		p.ResolveConcurrency = d.Probe.ResolveConcurrency
	}
	if p.ResolveTimeoutMs <= 0 {
		p.ResolveTimeoutMs = d.Probe.ResolveTimeoutMs
	}
	if p.ResolveEarlyExitMs < 0 {
		p.ResolveEarlyExitMs = d.Probe.ResolveEarlyExitMs
	}
	if p.ICMPTimeoutMs <= 0 {
		p.ICMPTimeoutMs = d.Probe.ICMPTimeoutMs
	}
	if p.MaxCandidatesPerRule <= 0 {
		p.MaxCandidatesPerRule = d.Probe.MaxCandidatesPerRule
	}
	if p.MaxTLSProbes <= 0 {
		p.MaxTLSProbes = d.Probe.MaxTLSProbes
	}
	if p.MaxRescueTLSProbes <= 0 {
		p.MaxRescueTLSProbes = d.Probe.MaxRescueTLSProbes
	}
	if p.ReuseWithinMinutes < 0 {
		p.ReuseWithinMinutes = 0
	}
	if p.CloudflareCacheDays <= 0 {
		p.CloudflareCacheDays = d.Probe.CloudflareCacheDays
	}
	if strings.TrimSpace(p.CloudflareSource) == "" {
		p.CloudflareSource = d.Probe.CloudflareSource
	}
	switch strings.ToLower(strings.TrimSpace(p.PreferFamily)) {
	case "ipv4", "v4":
		p.PreferFamily = "ipv4"
	case "ipv6", "v6":
		p.PreferFamily = "ipv6"
	default:
		p.PreferFamily = "dual"
	}

	if c.Speed.Seconds <= 0 {
		c.Speed.Seconds = d.Speed.Seconds
	}
	if c.Speed.MaxBytes <= 0 {
		c.Speed.MaxBytes = d.Speed.MaxBytes
	}
	if strings.TrimSpace(c.Speed.ProbeURL) == "" {
		c.Speed.ProbeURL = d.Speed.ProbeURL
	}

	if c.Score.LatencyWeight < 0 {
		c.Score.LatencyWeight = 0
	}
	if c.Score.SpeedWeight < 0 {
		c.Score.SpeedWeight = 0
	}
	if c.Score.LatencyWeight == 0 && c.Score.SpeedWeight == 0 {
		c.Score = d.Score
	}

	if c.IPAutoUpdate.IntervalSec <= 0 {
		c.IPAutoUpdate.IntervalSec = d.IPAutoUpdate.IntervalSec
	}
	if c.IPAutoUpdate.AttemptsPerInterval <= 0 {
		c.IPAutoUpdate.AttemptsPerInterval = d.IPAutoUpdate.AttemptsPerInterval
	}
	if c.IPAutoUpdate.RetryBackoffSec <= 0 {
		c.IPAutoUpdate.RetryBackoffSec = d.IPAutoUpdate.RetryBackoffSec
	}
	if len(c.IPAutoUpdate.CustomFeedURLs) > 0 {
		seenFeed := map[string]bool{}
		var cleanFeeds []string
		for _, u := range c.IPAutoUpdate.CustomFeedURLs {
			u = strings.TrimSpace(u)
			if u == "" || seenFeed[u] {
				continue
			}
			seenFeed[u] = true
			cleanFeeds = append(cleanFeeds, u)
		}
		c.IPAutoUpdate.CustomFeedURLs = cleanFeeds
	}

	if len(c.Resolvers) == 0 {
		c.Resolvers = d.Resolvers
	}
	for i := range c.Resolvers {
		c.Resolvers[i].Type = strings.ToLower(strings.TrimSpace(c.Resolvers[i].Type))
		c.Resolvers[i].Address = strings.TrimSpace(c.Resolvers[i].Address)
	}
}

func validateNormalized(c v1.Config) error {
	// Validate loopback IP
	lbIP := net.ParseIP(c.Hosts.LoopbackIP)
	if lbIP == nil || !lbIP.IsLoopback() {
		return fmt.Errorf("hosts.loopbackIP %q must be a valid loopback IP", c.Hosts.LoopbackIP)
	}

	// Validate proxy listen (strictly loopback!)
	pHost, pPort, err := net.SplitHostPort(c.Proxy.Listen)
	if err != nil {
		return fmt.Errorf("invalid proxy.listen %q: %w", c.Proxy.Listen, err)
	}
	if !IsLoopbackHost(pHost) {
		return fmt.Errorf("proxy.listen %q must bind a loopback address", c.Proxy.Listen)
	}

	var pHTTPPort string
	if c.Proxy.HTTPListen != ProxyHTTPOff {
		hHost, hPort, err := net.SplitHostPort(c.Proxy.HTTPListen)
		if err != nil {
			return fmt.Errorf("invalid proxy.httpListen %q: %w", c.Proxy.HTTPListen, err)
		}
		if !IsLoopbackHost(hHost) {
			return fmt.Errorf("proxy.httpListen %q must bind a loopback address", c.Proxy.HTTPListen)
		}
		pHTTPPort = hPort
	}

	// Validate control listen
	if c.Control.Listen != "" && c.Control.Listen != "off" {
		cHost, cPort, err := net.SplitHostPort(c.Control.Listen)
		if err != nil {
			return fmt.Errorf("invalid control.listen %q: %w", c.Control.Listen, err)
		}
		if !c.Control.AllowExternal && !IsLoopbackHost(cHost) {
			return fmt.Errorf("control.listen %q must bind loopback unless allowExternal=true", c.Control.Listen)
		}
		if cPort == "443" || cPort == "80" {
			return fmt.Errorf("control.listen port %s is reserved for the local reverse proxy", cPort)
		}
		if cPort == pPort || (pHTTPPort != "" && cPort == pHTTPPort) {
			return fmt.Errorf("control.listen port %s conflicts with proxy listener", cPort)
		}
	}
	return nil
}

// ResolveCADir resolves the effective absolute CA directory strictly contained inside dataDir.
// Absolute paths or parent-directory traversals outside dataDir are rejected and fall back to <dataDir>/ca.
func ResolveCADir(dataDir string, c v1.Config) string {
	baseAbs, err := filepath.Abs(dataDir)
	if err != nil {
		baseAbs = filepath.Clean(dataDir)
	}
	defaultCA := filepath.Join(baseAbs, "ca")
	caDir := strings.TrimSpace(c.Proxy.CADir)
	if caDir == "" || filepath.IsAbs(caDir) || strings.HasPrefix(caDir, "/") || strings.HasPrefix(caDir, `\`) {
		return defaultCA
	}
	joined := filepath.Clean(filepath.Join(baseAbs, caDir))
	rel, err := filepath.Rel(baseAbs, joined)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return defaultCA
	}
	return joined
}

// GenerateSecret returns a cryptographically random 32-byte hex control token.
func GenerateSecret() string {
	var buf [32]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

// Store provides thread-safe, cross-process-locked, optimistic-versioned Config persistence.
type Store struct {
	mu      sync.RWMutex
	path    string
	version int64
	current v1.Config
}

// OpenStore loads config.yaml from path (or initializes defaults if absent).
func OpenStore(path string) (*Store, error) {
	cfg, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	return &Store{
		path:    path,
		version: 1,
		current: cfg,
	}, nil
}

// LoadFile reads and prepares a YAML config file. Missing files return Default().
func LoadFile(path string) (v1.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return v1.Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return Default(), nil
	}
	cfg := Default()
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return v1.Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	return Prepare(cfg)
}

// Snapshot returns the active config copy and its current version.
func (s *Store) Snapshot() (v1.Config, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := Clone(s.current)
	cp.Control.SecretConfigured = strings.TrimSpace(cp.Control.Secret) != ""
	return cp, s.version
}

// Path returns the config.yaml file path.
func (s *Store) Path() string {
	return s.path
}

// Update executes a serialized, locked read-modify-write transaction with optional optimistic version check.
func (s *Store) Update(ctx context.Context, expectedVersion *int64, mutate func(*v1.Config) error) (v1.Config, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if expectedVersion != nil && *expectedVersion != s.version {
		return v1.Config{}, s.version, fmt.Errorf("%w: expected=%d actual=%d", ErrVersionConflict, *expectedVersion, s.version)
	}

	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return v1.Config{}, s.version, err
	}
	defer h.Release()

	candidate := Clone(s.current)
	if err := mutate(&candidate); err != nil {
		return v1.Config{}, s.version, err
	}
	prepared, err := Prepare(candidate)
	if err != nil {
		return v1.Config{}, s.version, err
	}
	if err := writeYAML(s.path, prepared); err != nil {
		return v1.Config{}, s.version, err
	}
	s.current = prepared
	s.version++
	return Clone(s.current), s.version, nil
}

// SaveInitial writes the current configuration if the file does not exist yet.
func (s *Store) SaveInitial(ctx context.Context) error {
	if _, err := os.Stat(s.path); err == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()
	if _, err := os.Stat(s.path); err == nil {
		return nil
	}
	return writeYAML(s.path, s.current)
}

func writeYAML(path string, cfg v1.Config) error {
	body, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config yaml: %w", err)
	}
	header := "# NetworkHelper-Core configuration\n# Managed transactionally by networkhelper-core.\n\n"
	return atomic.WriteFile(path, append([]byte(header), body...), 0o600)
}
