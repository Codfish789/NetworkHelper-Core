package config

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Codfish789/NetworkHelper-Core/internal/i18n"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

const (
	DefaultHostsTag         = "networkhelper"
	DefaultControlListen    = "127.0.0.1:35566"
	DefaultLoopbackIP       = "127.0.0.1"
	DefaultProxyListen      = "127.0.0.1:443"
	DefaultProxyHTTPListen  = "127.0.0.1:80"
	DefaultDNSServerListen  = "127.0.0.1:53"
	ProxyHTTPOff            = "off"
	MinLocalSecretLen       = 16
	MinExternalSecretLen    = 32
	MinSchedulerIntervalSec = 10
	MaxSchedulerIntervalSec = 604800
	MaxProxyExtraPorts      = 8
	DefaultAlertCooldownSec = 1800
	MinAlertCooldownSec     = 60
	MaxAlertCooldownSec     = 86400
	MaxPrivateDomains       = 64
	maxScoreWeight          = 1000.0
)

// DefaultPrivateDomains returns the default LAN/private DNS suffixes forwarded via OS resolvers.
func DefaultPrivateDomains() []string {
	return []string{"local", "lan", "internal", "home.arpa", "localdomain", "corp", "intranet"}
}

// ValidSNIMode reports whether mode is a supported upstream SNI strategy.
func ValidSNIMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "real", "random", "empty", "fragment", "passthrough", "ech":
		return true
	default:
		return false
	}
}

// ValidateSchedulerConfig validates scheduler interval bounds and ensures at least one interval
// is non-zero whenever automatic startup is enabled or an active start is requested.
func ValidateSchedulerConfig(s v1.SchedulerConfig, requireActive bool) error {
	if s.RefreshIntervalSec < 0 || s.HealthCheckSec < 0 {
		return fmt.Errorf("scheduler intervals must not be negative")
	}
	if s.RefreshIntervalSec > 0 && (s.RefreshIntervalSec < MinSchedulerIntervalSec || s.RefreshIntervalSec > MaxSchedulerIntervalSec) {
		return fmt.Errorf("scheduler.refreshIntervalSec must be 0 or between %d and %d seconds", MinSchedulerIntervalSec, MaxSchedulerIntervalSec)
	}
	if s.HealthCheckSec > 0 && (s.HealthCheckSec < MinSchedulerIntervalSec || s.HealthCheckSec > MaxSchedulerIntervalSec) {
		return fmt.Errorf("scheduler.healthCheckSec must be 0 or between %d and %d seconds", MinSchedulerIntervalSec, MaxSchedulerIntervalSec)
	}
	if (requireActive || s.AutoStart) && s.RefreshIntervalSec == 0 && s.HealthCheckSec == 0 {
		return fmt.Errorf("scheduler.refreshIntervalSec and scheduler.healthCheckSec cannot both be 0 when scheduling is enabled")
	}
	return nil
}

var (
	validTagRe           = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	validNSSUserRe       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	validPrivateSuffixRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// ValidatePrivateDomainSuffix verifies a single private/LAN DNS suffix entry.
func ValidatePrivateDomainSuffix(raw string) (string, error) {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid dnsServer.privateDomains entry %q: empty or exceeds 253 characters", raw)
	}
	if !validPrivateSuffixRe.MatchString(s) {
		return "", fmt.Errorf("invalid dnsServer.privateDomains entry %q: must be a lowercase DNS label/suffix", raw)
	}
	for _, lbl := range strings.Split(s, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid dnsServer.privateDomains entry %q: DNS label length out of bounds", raw)
		}
	}
	return s, nil
}

// ValidateSecretStrength verifies that a configured non-empty control secret meets minimum length
// requirements (>= 16 bytes for loopback/IPC only, >= 32 bytes when external access is enabled).
func ValidateSecretStrength(secret string, allowExternal bool) error {
	s := strings.TrimSpace(secret)
	if s == "" {
		return nil
	}
	minLen := MinLocalSecretLen
	scope := "local"
	if allowExternal {
		minLen = MinExternalSecretLen
		scope = "external (control.allowExternal=true)"
	}
	if len(s) < minLen {
		return fmt.Errorf("control secret length %d is too short for %s mode (minimum %d bytes)", len(s), scope, minLen)
	}
	return nil
}

func validateScoreWeight(name string, w float64) error {
	if math.IsNaN(w) || math.IsInf(w, 0) {
		return fmt.Errorf("%s must be a finite number (NaN/Inf are not allowed)", name)
	}
	if w < 0 {
		return fmt.Errorf("%s must not be negative", name)
	}
	if w > maxScoreWeight {
		return fmt.Errorf("%s (%g) exceeds maximum of %g", name, w, maxScoreWeight)
	}
	return nil
}

// ErrVersionConflict is returned when an optimistic config update encounters a stale version.
var ErrVersionConflict = errors.New("config version conflict")

// VersionConflictError carries structured expected/actual config versions for API error details.
type VersionConflictError struct {
	Expected int64
	Actual   int64
}

func (e *VersionConflictError) Error() string {
	return fmt.Sprintf("%v: expected=%d actual=%d", ErrVersionConflict, e.Expected, e.Actual)
}

func (e *VersionConflictError) Unwrap() error {
	return ErrVersionConflict
}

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
		SchemaVersion: CurrentSchemaVersion,
		Language:      "auto",
		Modes: v1.ModeConfig{
			HostsOptimize: true,
			SNIGuard:      false,
		},
		Control: v1.ControlConfig{
			Listen: DefaultControlListen,
		},
		Logging: v1.LoggingConfig{
			Level:       "info",
			FileEnabled: true,
			MaxFileMB:   10,
			MaxBackups:  5,
		},
		Probe: v1.ProbeConfig{
			TimeoutMs:            2000,
			Concurrency:          64,
			Samples:              3,
			Rounds:               2,
			ResolveConcurrency:   16,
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
			FlushTimes: 1,
			Backup:     true,
		},
		Proxy: v1.ProxyConfig{
			Enabled:                  false,
			Listen:                   DefaultProxyListen,
			HTTPListen:               DefaultProxyHTTPListen,
			SNIMode:                  "auto",
			IdleTimeoutSec:           120,
			MaxConnections:           256,
			ResponseHeaderTimeoutSec: 120,
		},
		DNSServer: v1.DNSServerConfig{
			Enabled:                false,
			Listen:                 DefaultDNSServerListen,
			AutoConfigureSystemDNS: false,
			AllowPrivateForward:    true,
			PrivateDomains:         DefaultPrivateDomains(),
		},
		Alerts: v1.AlertsConfig{
			Enabled:     false,
			Provider:    "webhook",
			CooldownSec: DefaultAlertCooldownSec,
		},
		Scheduler: v1.SchedulerConfig{
			RefreshIntervalSec: 1800,
			HealthCheckSec:     300,
			RefreshOnStartup:   false,
			AutoStart:          false,
		},
		IPAutoUpdate: v1.IPAutoUpdateConfig{
			Enabled:               true,
			IntervalSec:           21600,
			AttemptsPerInterval:   1,
			RetryBackoffSec:       30,
			RefreshCloudflarePool: true,
			ProbeOnUpdate:         true,
			ApplyOnUpdate:         false,
		},
		SpeedTestSchedule: v1.SpeedTestScheduleConfig{
			Enabled:        false,
			IntervalSec:    3600,
			ApplyOnSuccess: false,
		},
		Resolvers:        DefaultResolvers(),
		FallbackToSystem: true,
	}
}

// Clone deep-copies a v1.Config.
func Clone(c v1.Config) v1.Config {
	c.Control.AllowedOrigins = append([]string(nil), c.Control.AllowedOrigins...)
	c.Probe.CloudflareCustomIPs = append([]string(nil), c.Probe.CloudflareCustomIPs...)
	if len(c.Probe.CDNCustomIPs) > 0 {
		cloned := make(map[string][]string, len(c.Probe.CDNCustomIPs))
		for k, list := range c.Probe.CDNCustomIPs {
			cloned[k] = append([]string(nil), list...)
		}
		c.Probe.CDNCustomIPs = cloned
	} else {
		c.Probe.CDNCustomIPs = nil
	}
	if len(c.Probe.CDNSources) > 0 {
		cloned := make(map[string]string, len(c.Probe.CDNSources))
		for k, u := range c.Probe.CDNSources {
			cloned[k] = u
		}
		c.Probe.CDNSources = cloned
	} else {
		c.Probe.CDNSources = nil
	}
	c.Proxy.AllowedDomains = append([]string(nil), c.Proxy.AllowedDomains...)
	c.Proxy.ExtraPorts = append([]int(nil), c.Proxy.ExtraPorts...)
	if c.DNSServer.PrivateDomains != nil {
		c.DNSServer.PrivateDomains = append([]string(nil), c.DNSServer.PrivateDomains...)
	}
	c.Alerts.Events = append([]string(nil), c.Alerts.Events...)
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
	if c.SchemaVersion < 0 || c.SchemaVersion > CurrentSchemaVersion {
		return fmt.Errorf("%w: got %d (supported <= %d)", ErrNewerSchemaVersion, c.SchemaVersion, CurrentSchemaVersion)
	}
	if _, ok := i18n.NormalizeConfigTag(c.Language); !ok {
		return fmt.Errorf("unsupported language %q: use auto, en-US, zh-CN, zh-TW, or ja-JP", c.Language)
	}
	if lvl := strings.ToLower(strings.TrimSpace(c.Logging.Level)); lvl != "" {
		switch lvl {
		case "debug", "info", "warn", "error":
		default:
			return fmt.Errorf("unsupported logging.level %q: use debug, info, warn, or error", c.Logging.Level)
		}
	}
	for _, d := range c.Proxy.AllowedDomains {
		s := strings.TrimSpace(d)
		if s == "" {
			continue
		}
		low := strings.TrimSuffix(strings.ToLower(s), ".")
		if low == "" || low == "*" {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: use *.example.com or set proxy.allowAll=true", d)
		}
		if strings.Contains(s, "://") || strings.Contains(s, "/") || strings.ContainsAny(s, " \t\r\n\x00") {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: domain only, no URL, path, or whitespace", d)
		}
		if strings.Contains(s, ":") {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: omit port number or IP literal", d)
		}
		if starCount := strings.Count(low, "*"); starCount > 0 {
			if starCount > 1 || !strings.HasPrefix(low, "*.") || !netguard.IsValidDNSName(low[2:]) {
				return fmt.Errorf("invalid wildcard in proxy.allowedDomains entry %q: must be *.example.com", d)
			}
		} else if !netguard.IsValidDNSName(low) {
			return fmt.Errorf("invalid proxy.allowedDomains entry %q: must be a valid DNS hostname", d)
		}
	}
	if len(c.Probe.CloudflareCustomIPs) > netprobe.MaxCDNCustomIPsPerProvider {
		return fmt.Errorf("probe.cloudflareCustomIPs count %d exceeds maximum of %d", len(c.Probe.CloudflareCustomIPs), netprobe.MaxCDNCustomIPsPerProvider)
	}
	for _, rawIP := range c.Probe.CloudflareCustomIPs {
		if _, ok := netguard.ParseRoutablePublicIP(rawIP); !ok {
			return fmt.Errorf("invalid or non-public IP %q in probe.cloudflareCustomIPs", rawIP)
		}
	}
	if len(c.Probe.CDNCustomIPs) > 0 {
		rawProviders := make([]string, 0, len(c.Probe.CDNCustomIPs))
		for rawProvider := range c.Probe.CDNCustomIPs {
			rawProviders = append(rawProviders, rawProvider)
		}
		sort.Strings(rawProviders)
		seenProvider := make(map[string]string, len(rawProviders))
		for _, rawProvider := range rawProviders {
			pid, ok := netprobe.NormalizeConfigurableCDNProviderID(rawProvider)
			if !ok {
				return fmt.Errorf("invalid CDN provider %q in probe.cdnCustomIPs (use built-in %s or custom ID matching ^[a-z0-9][a-z0-9-]{1,31}$)", rawProvider, strings.Join(netprobe.CDNProviderOrder(), ", "))
			}
			if prev, dup := seenProvider[pid]; dup {
				return fmt.Errorf("duplicate CDN provider key %q conflicts with %q in probe.cdnCustomIPs", rawProvider, prev)
			}
			seenProvider[pid] = rawProvider
			ips := c.Probe.CDNCustomIPs[rawProvider]
			if len(ips) > netprobe.MaxCDNCustomIPsPerProvider {
				return fmt.Errorf("probe.cdnCustomIPs[%q] count %d exceeds maximum of %d", rawProvider, len(ips), netprobe.MaxCDNCustomIPsPerProvider)
			}
			isBuiltin := netprobe.IsBuiltinCDNProviderID(pid)
			for _, rawIP := range ips {
				if isBuiltin {
					if _, ok := netguard.ParseRoutablePublicIP(rawIP); !ok {
						return fmt.Errorf("invalid or non-public IP %q in probe.cdnCustomIPs[%q]", rawIP, rawProvider)
					}
				} else {
					if _, ok := netprobe.ParsePublicIPOrCIDR(rawIP); !ok {
						return fmt.Errorf("invalid or non-public IP/CIDR %q in probe.cdnCustomIPs[%q]", rawIP, rawProvider)
					}
				}
			}
		}
		if cfRawKey, hasCFInMap := seenProvider[netprobe.CDNProviderCloudflare]; hasCFInMap && len(c.Probe.CloudflareCustomIPs) > 0 {
			cfDirect := netprobe.SanitizeCustomIPs(c.Probe.CloudflareCustomIPs)
			cfMap := netprobe.SanitizeCustomIPs(c.Probe.CDNCustomIPs[cfRawKey])
			if !stringSlicesEqual(cfDirect, cfMap) {
				return fmt.Errorf("conflicting probe.cloudflareCustomIPs and probe.cdnCustomIPs[%q] entries", cfRawKey)
			}
		}
	}
	if len(c.Probe.CDNSources) > 0 {
		rawProviders := make([]string, 0, len(c.Probe.CDNSources))
		for rawProvider := range c.Probe.CDNSources {
			rawProviders = append(rawProviders, rawProvider)
		}
		sort.Strings(rawProviders)
		seenProvider := make(map[string]string, len(rawProviders))
		for _, rawProvider := range rawProviders {
			pid, ok := netprobe.NormalizeConfigurableCDNProviderID(rawProvider)
			if !ok {
				return fmt.Errorf("invalid CDN provider %q in probe.cdnSources (use built-in %s or custom ID matching ^[a-z0-9][a-z0-9-]{1,31}$)", rawProvider, strings.Join(netprobe.CDNProviderOrder(), ", "))
			}
			if prev, dup := seenProvider[pid]; dup {
				return fmt.Errorf("duplicate CDN provider key %q conflicts with %q in probe.cdnSources", rawProvider, prev)
			}
			seenProvider[pid] = rawProvider
			u := strings.TrimSpace(c.Probe.CDNSources[rawProvider])
			if u != "" {
				if _, err := netguard.ValidateOutboundURL(u, false); err != nil {
					return fmt.Errorf("invalid probe.cdnSources[%q] URL %q: %w", rawProvider, u, err)
				}
			}
		}
	}
	if sm := strings.TrimSpace(c.Proxy.SNIMode); sm != "" && !ValidSNIMode(sm) {
		return fmt.Errorf("invalid proxy.sniMode %q: use auto, real, random, empty, fragment, passthrough, or ech", c.Proxy.SNIMode)
	}
	if len(c.DNSServer.PrivateDomains) > MaxPrivateDomains {
		return fmt.Errorf("dnsServer.privateDomains count %d exceeds maximum of %d", len(c.DNSServer.PrivateDomains), MaxPrivateDomains)
	}
	for _, rawDom := range c.DNSServer.PrivateDomains {
		if _, err := ValidatePrivateDomainSuffix(rawDom); err != nil {
			return err
		}
	}
	if len(c.Proxy.ExtraPorts) > MaxProxyExtraPorts {
		return fmt.Errorf("proxy.extraPorts count %d exceeds maximum of %d", len(c.Proxy.ExtraPorts), MaxProxyExtraPorts)
	}
	seenExtraPort := make(map[int]bool, len(c.Proxy.ExtraPorts))
	for _, p := range c.Proxy.ExtraPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid proxy.extraPorts entry %d: must be between 1 and 65535", p)
		}
		if seenExtraPort[p] {
			return fmt.Errorf("duplicate port %d in proxy.extraPorts", p)
		}
		seenExtraPort[p] = true
	}
	if err := ValidateAlertsConfig(c.Alerts); err != nil {
		return err
	}
	if c.Probe.ReuseWithinMinutes < 0 || c.Probe.ReuseWithinMinutes > 10080 {
		return fmt.Errorf("probe.reuseWithinMinutes must be between 0 and 10080")
	}
	if c.Probe.CloudflareCacheDays < 0 || c.Probe.CloudflareCacheDays > 365 {
		return fmt.Errorf("probe.cloudflareCacheDays must be 0 (default 7) or between 1 and 365")
	}
	if err := ValidateSchedulerConfig(c.Scheduler, false); err != nil {
		return err
	}
	if c.SpeedTestSchedule.IntervalSec < 0 {
		return fmt.Errorf("speedTestSchedule.intervalSec must not be negative")
	}
	if c.IPAutoUpdate.IntervalSec < 0 || c.IPAutoUpdate.AttemptsPerInterval < 0 || c.IPAutoUpdate.RetryBackoffSec < 0 {
		return fmt.Errorf("ipAutoUpdate intervals and attempt counts must not be negative")
	}
	if c.IPAutoUpdate.IntervalSec > 0 && (c.IPAutoUpdate.IntervalSec < 60 || c.IPAutoUpdate.IntervalSec > 604800) {
		return fmt.Errorf("ipAutoUpdate.intervalSec must be between 60 and 604800 seconds")
	}
	if c.IPAutoUpdate.AttemptsPerInterval > 120 {
		return fmt.Errorf("ipAutoUpdate.attemptsPerInterval %d exceeds maximum of 120", c.IPAutoUpdate.AttemptsPerInterval)
	}
	if c.IPAutoUpdate.RetryBackoffSec > 3600 {
		return fmt.Errorf("ipAutoUpdate.retryBackoffSec %d exceeds maximum of 3600", c.IPAutoUpdate.RetryBackoffSec)
	}
	if len(c.IPAutoUpdate.CustomFeedURLs) > 32 {
		return fmt.Errorf("ipAutoUpdate.customFeedUrls count %d exceeds maximum of 32", len(c.IPAutoUpdate.CustomFeedURLs))
	}
	for _, rawURL := range c.IPAutoUpdate.CustomFeedURLs {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			continue
		}
		if _, err := netguard.ValidateOutboundURL(u, false); err != nil {
			return fmt.Errorf("invalid ipAutoUpdate.customFeedUrls entry %q: %w", rawURL, err)
		}
	}
	if len(c.Control.AllowedOrigins) > 32 {
		return fmt.Errorf("control.allowedOrigins count %d exceeds maximum of 32", len(c.Control.AllowedOrigins))
	}
	for _, rawOrigin := range c.Control.AllowedOrigins {
		o := strings.TrimSpace(rawOrigin)
		if o == "" {
			continue
		}
		if o == "tauri://localhost" || o == "https://tauri.localhost" || o == "http://tauri.localhost" {
			continue
		}
		if strings.ContainsAny(o, "* \t\r\n\x00") {
			return fmt.Errorf("invalid control.allowedOrigins entry %q: wildcards and whitespace are forbidden", rawOrigin)
		}
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid control.allowedOrigins entry %q: expected exact origin scheme://host[:port]", rawOrigin)
		}
	}
	if err := validateScoreWeight("score.latencyWeight", c.Score.LatencyWeight); err != nil {
		return err
	}
	if err := validateScoreWeight("score.speedWeight", c.Score.SpeedWeight); err != nil {
		return err
	}
	if nssUser := strings.TrimSpace(c.Proxy.NSSUser); nssUser != "" {
		if !validNSSUserRe.MatchString(nssUser) || strings.Contains(nssUser, "..") {
			return fmt.Errorf("invalid proxy.nssUser %q", c.Proxy.NSSUser)
		}
	}
	if nss := strings.TrimSpace(c.Proxy.NSSDataHome); nss != "" {
		if strings.ContainsAny(nss, "\r\n\x00") {
			return fmt.Errorf("proxy.nssDataHome must not contain control characters")
		}
		if !filepath.IsAbs(nss) || hasParentPathSegment(nss) {
			return fmt.Errorf("proxy.nssDataHome %q must be an absolute path without parent traversal", nss)
		}
	}
	if caDir := strings.TrimSpace(c.Proxy.CADir); caDir != "" {
		if filepath.IsAbs(caDir) || filepath.VolumeName(caDir) != "" || hasWindowsDrivePrefix(caDir) ||
			strings.HasPrefix(caDir, "/") || strings.HasPrefix(caDir, `\`) || strings.ContainsAny(caDir, "\r\n\x00") {
			return fmt.Errorf("proxy.caDir %q must be a relative path inside dataDir", caDir)
		}
		cleaned := filepath.Clean(caDir)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return fmt.Errorf("proxy.caDir %q must stay strictly within dataDir", caDir)
		}
	}
	return nil
}

func normalize(c *v1.Config) {
	d := Default()
	if c.SchemaVersion <= 0 || c.SchemaVersion < CurrentSchemaVersion {
		c.SchemaVersion = CurrentSchemaVersion
	}
	if normLang, ok := i18n.NormalizeConfigTag(c.Language); ok {
		c.Language = normLang
	} else {
		c.Language = d.Language
	}
	c.Control.Listen = strings.TrimSpace(c.Control.Listen)
	if c.Control.Listen == "" {
		c.Control.Listen = d.Control.Listen
	}
	if len(c.Control.AllowedOrigins) > 0 {
		seenOrigin := map[string]bool{}
		var normOrigins []string
		for _, o := range c.Control.AllowedOrigins {
			o = strings.TrimSpace(o)
			if o == "" || seenOrigin[o] {
				continue
			}
			seenOrigin[o] = true
			normOrigins = append(normOrigins, o)
		}
		c.Control.AllowedOrigins = normOrigins
	}
	c.Logging.Level = strings.ToLower(strings.TrimSpace(c.Logging.Level))
	if c.Logging.Level == "" {
		c.Logging.Level = d.Logging.Level
	}
	if c.Logging.MaxFileMB == 0 {
		c.Logging.MaxFileMB = d.Logging.MaxFileMB
	} else if c.Logging.MaxFileMB < 1 {
		c.Logging.MaxFileMB = 1
	} else if c.Logging.MaxFileMB > 100 {
		c.Logging.MaxFileMB = 100
	}
	if c.Logging.MaxBackups == 0 {
		c.Logging.MaxBackups = d.Logging.MaxBackups
	} else if c.Logging.MaxBackups < 1 {
		c.Logging.MaxBackups = 1
	} else if c.Logging.MaxBackups > 20 {
		c.Logging.MaxBackups = 20
	}
	c.Hosts.Mode = strings.ToLower(strings.TrimSpace(c.Hosts.Mode))
	if c.Modes.SNIGuard {
		c.Hosts.Mode = "loopback"
		c.Proxy.Enabled = true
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
	} else if c.Hosts.FlushTimes > 10 {
		c.Hosts.FlushTimes = 10
	}

	c.Proxy.Listen = strings.TrimSpace(c.Proxy.Listen)
	if c.Proxy.Listen == "" {
		c.Proxy.Listen = d.Proxy.Listen
	}
	c.Proxy.HTTPListen = strings.TrimSpace(c.Proxy.HTTPListen)
	switch strings.ToLower(c.Proxy.HTTPListen) {
	case "off", "none", "no", "disable", "disabled", "-":
		c.Proxy.HTTPListen = ProxyHTTPOff
	case "":
		c.Proxy.HTTPListen = d.Proxy.HTTPListen
	}
	c.Proxy.ForwardListen = strings.TrimSpace(c.Proxy.ForwardListen)
	switch strings.ToLower(c.Proxy.ForwardListen) {
	case "", "off", "none", "no", "disable", "disabled", "-":
		c.Proxy.ForwardListen = ""
	}
	if len(c.Proxy.ExtraPorts) == 0 {
		c.Proxy.ExtraPorts = nil
	}
	c.Proxy.SNIMode = strings.ToLower(strings.TrimSpace(c.Proxy.SNIMode))
	if !ValidSNIMode(c.Proxy.SNIMode) {
		c.Proxy.SNIMode = "auto"
	}
	if c.Modes.SNIGuard && c.Proxy.SNIMode == "real" {
		c.Proxy.SNIMode = "auto"
	}
	if c.Proxy.IdleTimeoutSec <= 0 {
		c.Proxy.IdleTimeoutSec = d.Proxy.IdleTimeoutSec
	} else if c.Proxy.IdleTimeoutSec > 3600 {
		c.Proxy.IdleTimeoutSec = 3600
	}
	if c.Proxy.MaxConnections <= 0 {
		c.Proxy.MaxConnections = d.Proxy.MaxConnections
	} else if c.Proxy.MaxConnections > 4096 {
		c.Proxy.MaxConnections = 4096
	}
	if c.Proxy.ResponseHeaderTimeoutSec < 0 {
		c.Proxy.ResponseHeaderTimeoutSec = d.Proxy.ResponseHeaderTimeoutSec
	} else if c.Proxy.ResponseHeaderTimeoutSec > 3600 {
		c.Proxy.ResponseHeaderTimeoutSec = 3600
	}
	c.DNSServer.Listen = strings.TrimSpace(c.DNSServer.Listen)
	if c.DNSServer.Listen == "" {
		c.DNSServer.Listen = d.DNSServer.Listen
	}
	if c.DNSServer.PrivateDomains == nil {
		c.DNSServer.PrivateDomains = DefaultPrivateDomains()
	} else {
		seenPriv := make(map[string]bool, len(c.DNSServer.PrivateDomains))
		cleanPriv := make([]string, 0, len(c.DNSServer.PrivateDomains))
		for _, rawDom := range c.DNSServer.PrivateDomains {
			if norm, err := ValidatePrivateDomainSuffix(rawDom); err == nil && !seenPriv[norm] {
				seenPriv[norm] = true
				cleanPriv = append(cleanPriv, norm)
			}
		}
		c.DNSServer.PrivateDomains = cleanPriv
	}
	c.Alerts.Provider = strings.ToLower(strings.TrimSpace(c.Alerts.Provider))
	if c.Alerts.Provider == "" {
		c.Alerts.Provider = d.Alerts.Provider
	}
	c.Alerts.URL = strings.TrimSpace(c.Alerts.URL)
	c.Alerts.Token = strings.TrimSpace(c.Alerts.Token)
	c.Alerts.ChatID = strings.TrimSpace(c.Alerts.ChatID)
	if c.Alerts.CooldownSec == 0 {
		c.Alerts.CooldownSec = DefaultAlertCooldownSec
	} else if c.Alerts.CooldownSec < MinAlertCooldownSec {
		c.Alerts.CooldownSec = MinAlertCooldownSec
	} else if c.Alerts.CooldownSec > MaxAlertCooldownSec {
		c.Alerts.CooldownSec = MaxAlertCooldownSec
	}
	if len(c.Alerts.Events) > 0 {
		seenEv := make(map[string]bool, len(c.Alerts.Events))
		var cleanEv []string
		for _, ev := range c.Alerts.Events {
			ev = strings.ToLower(strings.TrimSpace(ev))
			if ev == "" || seenEv[ev] {
				continue
			}
			seenEv[ev] = true
			cleanEv = append(cleanEv, ev)
		}
		c.Alerts.Events = cleanEv
	} else {
		c.Alerts.Events = nil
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
	} else if p.TimeoutMs > 30000 {
		p.TimeoutMs = 30000
	}
	if p.Concurrency <= 0 {
		p.Concurrency = d.Probe.Concurrency
	} else if p.Concurrency > 128 {
		p.Concurrency = 128
	}
	if p.Samples <= 0 {
		p.Samples = d.Probe.Samples
	} else if p.Samples > 16 {
		p.Samples = 16
	}
	if p.Rounds <= 0 {
		p.Rounds = d.Probe.Rounds
	} else if p.Rounds > 10 {
		p.Rounds = 10
	}
	if p.ResolveConcurrency <= 0 {
		p.ResolveConcurrency = d.Probe.ResolveConcurrency
	} else if p.ResolveConcurrency > 32 {
		p.ResolveConcurrency = 32
	}
	if p.ResolveTimeoutMs <= 0 {
		p.ResolveTimeoutMs = d.Probe.ResolveTimeoutMs
	} else if p.ResolveTimeoutMs > 15000 {
		p.ResolveTimeoutMs = 15000
	}
	if p.ResolveEarlyExitMs < 0 {
		p.ResolveEarlyExitMs = d.Probe.ResolveEarlyExitMs
	}
	if p.ICMPTimeoutMs <= 0 {
		p.ICMPTimeoutMs = d.Probe.ICMPTimeoutMs
	} else if p.ICMPTimeoutMs > 10000 {
		p.ICMPTimeoutMs = 10000
	}
	if p.MaxCandidatesPerRule <= 0 {
		p.MaxCandidatesPerRule = d.Probe.MaxCandidatesPerRule
	} else if p.MaxCandidatesPerRule > 128 {
		p.MaxCandidatesPerRule = 128
	}
	if p.MaxTLSProbes <= 0 {
		p.MaxTLSProbes = d.Probe.MaxTLSProbes
	} else if p.MaxTLSProbes > 64 {
		p.MaxTLSProbes = 64
	}
	if p.MaxRescueTLSProbes <= 0 {
		p.MaxRescueTLSProbes = d.Probe.MaxRescueTLSProbes
	} else if p.MaxRescueTLSProbes > 128 {
		p.MaxRescueTLSProbes = 128
	}
	if p.ReuseWithinMinutes < 0 {
		p.ReuseWithinMinutes = 0
	} else if p.ReuseWithinMinutes > 10080 {
		p.ReuseWithinMinutes = 10080
	}
	if p.CloudflareCacheDays <= 0 {
		p.CloudflareCacheDays = d.Probe.CloudflareCacheDays
	} else if p.CloudflareCacheDays > 365 {
		p.CloudflareCacheDays = 365
	}
	if strings.TrimSpace(p.CloudflareSource) == "" {
		p.CloudflareSource = d.Probe.CloudflareSource
	} else if strings.EqualFold(strings.TrimSpace(p.CloudflareSource), "builtin") {
		p.CloudflareSource = "builtin"
	}
	p.CloudflareCustomIPs = netprobe.SanitizeCustomIPs(p.CloudflareCustomIPs)
	p.CDNCustomIPs = netprobe.SanitizeConfigurableCDNCustomIPs(p.CDNCustomIPs)
	if cfFromMap := p.CDNCustomIPs[netprobe.CDNProviderCloudflare]; len(cfFromMap) > 0 {
		p.CloudflareCustomIPs = append([]string(nil), cfFromMap...)
	} else if len(p.CloudflareCustomIPs) > 0 {
		if p.CDNCustomIPs == nil {
			p.CDNCustomIPs = make(map[string][]string, 1)
		}
		p.CDNCustomIPs[netprobe.CDNProviderCloudflare] = append([]string(nil), p.CloudflareCustomIPs...)
	}
	if len(p.CDNSources) > 0 {
		keys := make([]string, 0, len(p.CDNSources))
		for k := range p.CDNSources {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		normSources := make(map[string]string, len(keys))
		for _, k := range keys {
			pid, ok := netprobe.NormalizeConfigurableCDNProviderID(k)
			if !ok {
				continue
			}
			u := strings.TrimSpace(p.CDNSources[k])
			if u == "" {
				continue
			}
			normSources[pid] = u
		}
		if len(normSources) > 0 {
			p.CDNSources = normSources
		} else {
			p.CDNSources = nil
		}
	} else {
		p.CDNSources = nil
	}
	switch strings.ToLower(strings.TrimSpace(p.PreferFamily)) {
	case "ipv4", "v4":
		p.PreferFamily = "ipv4"
	case "ipv6", "v6":
		p.PreferFamily = "ipv6"
	case "ipv4_only", "v4_only":
		p.PreferFamily = "ipv4_only"
	case "ipv6_only", "v6_only":
		p.PreferFamily = "ipv6_only"
	default:
		p.PreferFamily = "dual"
	}

	if c.Speed.Seconds <= 0 {
		c.Speed.Seconds = d.Speed.Seconds
	} else if c.Speed.Seconds > 30 {
		c.Speed.Seconds = 30
	}
	if c.Speed.MaxBytes <= 0 {
		c.Speed.MaxBytes = d.Speed.MaxBytes
	} else if c.Speed.MaxBytes > 32<<20 {
		c.Speed.MaxBytes = 32 << 20
	}
	if strings.TrimSpace(c.Speed.ProbeURL) == "" {
		c.Speed.ProbeURL = d.Speed.ProbeURL
	}

	if math.IsNaN(c.Score.LatencyWeight) || math.IsInf(c.Score.LatencyWeight, 0) || c.Score.LatencyWeight < 0 {
		c.Score.LatencyWeight = 0
	}
	if math.IsNaN(c.Score.SpeedWeight) || math.IsInf(c.Score.SpeedWeight, 0) || c.Score.SpeedWeight < 0 {
		c.Score.SpeedWeight = 0
	}
	if c.Score.LatencyWeight == 0 && c.Score.SpeedWeight == 0 {
		c.Score = d.Score
	}

	if c.IPAutoUpdate.IntervalSec <= 0 {
		c.IPAutoUpdate.IntervalSec = d.IPAutoUpdate.IntervalSec
	} else if c.IPAutoUpdate.IntervalSec < 60 {
		c.IPAutoUpdate.IntervalSec = 60
	} else if c.IPAutoUpdate.IntervalSec > 604800 {
		c.IPAutoUpdate.IntervalSec = 604800
	}
	if c.IPAutoUpdate.AttemptsPerInterval <= 0 {
		c.IPAutoUpdate.AttemptsPerInterval = d.IPAutoUpdate.AttemptsPerInterval
	}
	if c.IPAutoUpdate.RetryBackoffSec < 0 {
		c.IPAutoUpdate.RetryBackoffSec = d.IPAutoUpdate.RetryBackoffSec
	} else if c.IPAutoUpdate.RetryBackoffSec > 3600 {
		c.IPAutoUpdate.RetryBackoffSec = 3600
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

	if c.SpeedTestSchedule.IntervalSec <= 0 {
		c.SpeedTestSchedule.IntervalSec = d.SpeedTestSchedule.IntervalSec
	} else if c.SpeedTestSchedule.IntervalSec < 60 {
		c.SpeedTestSchedule.IntervalSec = 60
	} else if c.SpeedTestSchedule.IntervalSec > 86400 {
		c.SpeedTestSchedule.IntervalSec = 86400
	}

	if len(c.Resolvers) == 0 {
		c.Resolvers = d.Resolvers
	}
	for i := range c.Resolvers {
		c.Resolvers[i].Type = strings.ToLower(strings.TrimSpace(c.Resolvers[i].Type))
		c.Resolvers[i].Address = strings.TrimSpace(c.Resolvers[i].Address)
	}
}

// ValidateControlListen checks loopback constraints, numeric ports, reserved ports, and proxy port conflicts.
func ValidateControlListen(listenAddr string, allowExternal bool, proxyListen, proxyHTTPListen string) error {
	listenAddr = strings.TrimSpace(listenAddr)
	if listenAddr == "" || listenAddr == "off" {
		return nil
	}
	cHost, cPortStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid control.listen %q: %w", listenAddr, err)
	}
	cPort, err := netguard.ParseValidPort(cPortStr, true)
	if err != nil {
		return fmt.Errorf("invalid control.listen %q: %w", listenAddr, err)
	}
	if !allowExternal && !netguard.IsLoopbackHost(cHost) {
		return fmt.Errorf("control.listen %q must bind loopback unless allowExternal=true", listenAddr)
	}
	if cPort == 443 || cPort == 80 {
		return fmt.Errorf("control.listen port %d is reserved for the local reverse proxy", cPort)
	}
	if _, pPortStr, perr := net.SplitHostPort(proxyListen); perr == nil {
		if pPort, pperr := netguard.ParseValidPort(pPortStr, true); pperr == nil && cPort > 0 && pPort > 0 && cPort == pPort {
			return fmt.Errorf("control.listen port %d conflicts with proxy listener", cPort)
		}
	}
	if proxyHTTPListen != "" && proxyHTTPListen != ProxyHTTPOff {
		if _, pHTTPPortStr, herr := net.SplitHostPort(proxyHTTPListen); herr == nil {
			if pHTTPPort, hperr := netguard.ParseValidPort(pHTTPPortStr, true); hperr == nil && cPort > 0 && pHTTPPort > 0 && cPort == pHTTPPort {
				return fmt.Errorf("control.listen port %d conflicts with proxy HTTP listener", cPort)
			}
		}
	}
	return nil
}

func validateResolver(r v1.ResolverConfig) error {
	switch r.Type {
	case "system":
		return nil
	case "doh":
		if _, err := netguard.ValidateOutboundURL(r.Address, false); err != nil {
			return fmt.Errorf("invalid DoH resolver %q: %w", r.Address, err)
		}
		return nil
	case "dot", "udp":
		addr := strings.TrimSpace(r.Address)
		if addr == "" || strings.ContainsAny(addr, " \t\r\n\x00") {
			return fmt.Errorf("invalid %s resolver address %q", r.Type, r.Address)
		}
		host := addr
		if h, portStr, err := net.SplitHostPort(addr); err == nil {
			host = h
			p, perr := strconv.Atoi(portStr)
			if perr != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid %s resolver port %q in %q", r.Type, portStr, r.Address)
			}
		} else if strings.Contains(addr, ":") {
			// Bare IPv6 literal without port is permitted only if it parses cleanly as an IP.
			if _, iperr := netip.ParseAddr(strings.Trim(addr, "[]")); iperr != nil {
				return fmt.Errorf("invalid %s resolver address %q: %w", r.Type, r.Address, err)
			}
		}
		host = strings.Trim(host, "[]")
		if ip, err := netip.ParseAddr(host); err == nil {
			if !netguard.IsRoutablePublicIP(ip) {
				return fmt.Errorf("resolver %s address %q must be a publicly routable IP", r.Type, r.Address)
			}
		} else {
			low := strings.ToLower(strings.TrimSuffix(host, "."))
			if low == "" || low == "localhost" || strings.HasSuffix(low, ".localhost") ||
				strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal") ||
				!netguard.IsValidDNSName(low) {
				return fmt.Errorf("resolver %s host %q is not a valid public DNS hostname", r.Type, host)
			}
		}
		if r.Type == "dot" {
			if sn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.ServerName)), "."); sn != "" {
				if !netguard.IsValidDNSName(sn) {
					return fmt.Errorf("invalid DoT resolver serverName %q", r.ServerName)
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported resolver type %q (use doh, dot, udp, or system)", r.Type)
	}
}

// ValidateAlertURL validates an outbound webhook / push alert URL.
// Permits https:// URLs targeting publicly routable hosts or loopback hosts, and http:// URLs
// strictly targeting loopback hosts; rejects all non-loopback private, link-local, metadata,
// reserved, and malformed destinations.
func ValidateAlertURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	if strings.ContainsAny(rawURL, " \t\r\n\x00") {
		return fmt.Errorf("alerts.url must not contain whitespace or control characters")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid alerts.url: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("alerts.url missing hostname")
	}
	if pStr := u.Port(); pStr != "" {
		if _, perr := netguard.ParseValidPort(pStr, false); perr != nil {
			return fmt.Errorf("invalid alerts.url port: %w", perr)
		}
	}
	isLoopback := netguard.IsLoopbackHost(host)
	switch scheme {
	case "https":
		// HTTPS allowed for public destinations and loopback targets.
	case "http":
		if !isLoopback {
			return fmt.Errorf("alerts.url must use https:// (plain http:// is only allowed for loopback hosts)")
		}
	default:
		return fmt.Errorf("alerts.url scheme %q is not permitted (use https:// or loopback http://)", u.Scheme)
	}
	if isLoopback {
		return nil
	}
	if addr, aerr := netip.ParseAddr(strings.Trim(host, "[]")); aerr == nil {
		if !netguard.IsRoutablePublicIP(addr) {
			return fmt.Errorf("alerts.url destination IP %s is not publicly routable", addr.Unmap())
		}
		return nil
	}
	low := strings.ToLower(strings.TrimSuffix(host, "."))
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".internal") {
		return fmt.Errorf("alerts.url local hostname %q is not permitted", host)
	}
	if !netguard.IsValidDNSName(low) {
		return fmt.Errorf("alerts.url hostname %q is not a valid public DNS name", host)
	}
	return nil
}

// ValidateAlertsConfig validates provider, URL, cooldown bounds, and event subscriptions.
func ValidateAlertsConfig(a v1.AlertsConfig) error {
	prov := strings.ToLower(strings.TrimSpace(a.Provider))
	switch prov {
	case "", "webhook", "telegram", "gotify", "bark":
	default:
		return fmt.Errorf("unsupported alerts.provider %q (use webhook, telegram, gotify, or bark)", a.Provider)
	}
	if a.CooldownSec < 0 {
		return fmt.Errorf("alerts.cooldownSec must not be negative")
	}
	for _, ev := range a.Events {
		switch strings.ToLower(strings.TrimSpace(ev)) {
		case "", "health_fail", "ip_update_fail", "subscription_fail", "ca_expiring":
		default:
			return fmt.Errorf("unsupported alerts.events entry %q (use health_fail, ip_update_fail, subscription_fail, or ca_expiring)", ev)
		}
	}
	if strings.TrimSpace(a.URL) != "" {
		if err := ValidateAlertURL(a.URL); err != nil {
			return err
		}
	}
	return nil
}

func extractNonZeroPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.EqualFold(addr, "off") {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := netguard.ParseValidPort(portStr, true)
	if err != nil {
		return 0
	}
	return p
}

func validateNormalized(c v1.Config) error {
	// Validate hosts tag against line/marker injection
	if !validTagRe.MatchString(c.Hosts.Tag) {
		return fmt.Errorf("hosts.tag %q must match ^[A-Za-z0-9._-]{1,64}$", c.Hosts.Tag)
	}

	// Validate loopback IP
	lbIP := net.ParseIP(c.Hosts.LoopbackIP)
	if lbIP == nil || !lbIP.IsLoopback() {
		return fmt.Errorf("hosts.loopbackIP %q must be a valid loopback IP", c.Hosts.LoopbackIP)
	}

	// Validate outbound URLs against SSRF (HTTPS required by default; "builtin" uses embedded pool only).
	if cfSrc := strings.TrimSpace(c.Probe.CloudflareSource); cfSrc != "" && !strings.EqualFold(cfSrc, "builtin") {
		if _, err := netguard.ValidateOutboundURL(cfSrc, false); err != nil {
			return fmt.Errorf("invalid probe.cloudflareSource %q: %w", c.Probe.CloudflareSource, err)
		}
	}
	if strings.TrimSpace(c.Speed.ProbeURL) != "" {
		sample := strings.ReplaceAll(c.Speed.ProbeURL, "{domain}", "example.com")
		if _, err := netguard.ValidateOutboundURL(sample, false); err != nil {
			return fmt.Errorf("invalid speed.probeUrl %q: %w", c.Speed.ProbeURL, err)
		}
	}

	// Validate DNS resolvers against SSRF
	for _, r := range c.Resolvers {
		if err := validateResolver(r); err != nil {
			return err
		}
	}

	// Validate score weights are finite and bounded.
	if err := validateScoreWeight("score.latencyWeight", c.Score.LatencyWeight); err != nil {
		return err
	}
	if err := validateScoreWeight("score.speedWeight", c.Score.SpeedWeight); err != nil {
		return err
	}

	// Validate configured control secret length.
	if err := ValidateSecretStrength(c.Control.Secret, c.Control.AllowExternal); err != nil {
		return err
	}

	// Validate proxy listen (strictly loopback with valid numeric port!)
	pHost, pPortStr, err := net.SplitHostPort(c.Proxy.Listen)
	if err != nil {
		return fmt.Errorf("invalid proxy.listen %q: %w", c.Proxy.Listen, err)
	}
	if _, err := netguard.ParseValidPort(pPortStr, true); err != nil {
		return fmt.Errorf("invalid proxy.listen %q: %w", c.Proxy.Listen, err)
	}
	if !netguard.IsLoopbackHost(pHost) {
		return fmt.Errorf("proxy.listen %q must bind a loopback address", c.Proxy.Listen)
	}

	if c.Proxy.HTTPListen != ProxyHTTPOff {
		hHost, hPortStr, err := net.SplitHostPort(c.Proxy.HTTPListen)
		if err != nil {
			return fmt.Errorf("invalid proxy.httpListen %q: %w", c.Proxy.HTTPListen, err)
		}
		if _, err := netguard.ParseValidPort(hPortStr, true); err != nil {
			return fmt.Errorf("invalid proxy.httpListen %q: %w", c.Proxy.HTTPListen, err)
		}
		if !netguard.IsLoopbackHost(hHost) {
			return fmt.Errorf("proxy.httpListen %q must bind a loopback address", c.Proxy.HTTPListen)
		}
		if netguard.ListenAddrsCollide(c.Proxy.Listen, c.Proxy.HTTPListen) {
			return fmt.Errorf("proxy.listen %q collides with proxy.httpListen %q", c.Proxy.Listen, c.Proxy.HTTPListen)
		}
	}

	if c.Proxy.ForwardListen != "" {
		fHost, fPortStr, ferr := net.SplitHostPort(c.Proxy.ForwardListen)
		if ferr != nil {
			return fmt.Errorf("invalid proxy.forwardListen %q: %w", c.Proxy.ForwardListen, ferr)
		}
		if _, ferr := netguard.ParseValidPort(fPortStr, true); ferr != nil {
			return fmt.Errorf("invalid proxy.forwardListen %q: %w", c.Proxy.ForwardListen, ferr)
		}
		if !netguard.IsLoopbackHost(fHost) {
			return fmt.Errorf("proxy.forwardListen %q must bind a loopback address", c.Proxy.ForwardListen)
		}
		if netguard.ListenAddrsCollide(c.Proxy.ForwardListen, c.Proxy.Listen) ||
			(c.Proxy.HTTPListen != ProxyHTTPOff && netguard.ListenAddrsCollide(c.Proxy.ForwardListen, c.Proxy.HTTPListen)) ||
			(c.Control.Listen != "" && c.Control.Listen != "off" && netguard.ListenAddrsCollide(c.Proxy.ForwardListen, c.Control.Listen)) ||
			(c.DNSServer.Listen != "" && netguard.ListenAddrsCollide(c.Proxy.ForwardListen, c.DNSServer.Listen)) {
			return fmt.Errorf("proxy.forwardListen %q collides with another configured listener", c.Proxy.ForwardListen)
		}
	}

	if len(c.Proxy.ExtraPorts) > 0 {
		if sm := strings.TrimSpace(c.Proxy.SNIMode); sm != "" && !ValidSNIMode(sm) {
			return fmt.Errorf("invalid proxy.sniMode %q: use auto, real, random, empty, fragment, passthrough, or ech", c.Proxy.SNIMode)
		}
		if len(c.DNSServer.PrivateDomains) > MaxPrivateDomains {
			return fmt.Errorf("dnsServer.privateDomains count %d exceeds maximum of %d", len(c.DNSServer.PrivateDomains), MaxPrivateDomains)
		}
		for _, rawDom := range c.DNSServer.PrivateDomains {
			if _, err := ValidatePrivateDomainSuffix(rawDom); err != nil {
				return err
			}
		}
		if len(c.Proxy.ExtraPorts) > MaxProxyExtraPorts {
			return fmt.Errorf("proxy.extraPorts count %d exceeds maximum of %d", len(c.Proxy.ExtraPorts), MaxProxyExtraPorts)
		}
		reservedPorts := map[int]string{}
		addReserved := func(addr, label string) {
			if p := extractNonZeroPort(addr); p > 0 {
				reservedPorts[p] = label
			}
		}
		addReserved(c.Proxy.Listen, "proxy.listen")
		if c.Proxy.HTTPListen != ProxyHTTPOff {
			addReserved(c.Proxy.HTTPListen, "proxy.httpListen")
		}
		if c.Proxy.ForwardListen != "" {
			addReserved(c.Proxy.ForwardListen, "proxy.forwardListen")
		}
		addReserved(c.Control.Listen, "control.listen")
		addReserved(c.DNSServer.Listen, "dnsServer.listen")

		seenExtra := make(map[int]bool, len(c.Proxy.ExtraPorts))
		for _, ep := range c.Proxy.ExtraPorts {
			if ep < 1 || ep > 65535 {
				return fmt.Errorf("invalid proxy.extraPorts entry %d: must be between 1 and 65535", ep)
			}
			if seenExtra[ep] {
				return fmt.Errorf("duplicate port %d in proxy.extraPorts", ep)
			}
			seenExtra[ep] = true
			if conflictLabel, conflict := reservedPorts[ep]; conflict {
				return fmt.Errorf("proxy.extraPorts port %d conflicts with %s", ep, conflictLabel)
			}
		}
	}

	if err := ValidateAlertsConfig(c.Alerts); err != nil {
		return err
	}

	// Enforce post-sanitization custom edge IP caps per normalized CDN provider.
	if len(c.Probe.CloudflareCustomIPs) > netprobe.MaxCDNCustomIPsPerProvider {
		return fmt.Errorf("probe.cloudflareCustomIPs count %d exceeds maximum of %d", len(c.Probe.CloudflareCustomIPs), netprobe.MaxCDNCustomIPsPerProvider)
	}
	for pid, ips := range c.Probe.CDNCustomIPs {
		if len(ips) > netprobe.MaxCDNCustomIPsPerProvider {
			return fmt.Errorf("probe.cdnCustomIPs[%q] count %d exceeds maximum of %d", pid, len(ips), netprobe.MaxCDNCustomIPsPerProvider)
		}
	}

	// Validate optional loopback DNS server listen address
	if c.DNSServer.Listen != "" {
		dHost, dPortStr, derr := net.SplitHostPort(c.DNSServer.Listen)
		if derr != nil {
			return fmt.Errorf("invalid dnsServer.listen %q: %w", c.DNSServer.Listen, derr)
		}
		if _, derr := netguard.ParseValidPort(dPortStr, true); derr != nil {
			return fmt.Errorf("invalid dnsServer.listen %q: %w", c.DNSServer.Listen, derr)
		}
		if !netguard.IsLoopbackHost(dHost) {
			return fmt.Errorf("dnsServer.listen %q must bind a loopback address", c.DNSServer.Listen)
		}
		if c.DNSServer.Enabled {
			if netguard.ListenAddrsCollide(c.DNSServer.Listen, c.Proxy.Listen) ||
				(c.Proxy.HTTPListen != ProxyHTTPOff && netguard.ListenAddrsCollide(c.DNSServer.Listen, c.Proxy.HTTPListen)) ||
				(c.Control.Listen != "" && c.Control.Listen != "off" && netguard.ListenAddrsCollide(c.DNSServer.Listen, c.Control.Listen)) {
				return fmt.Errorf("dnsServer.listen %q collides with another configured listener", c.DNSServer.Listen)
			}
		}
	}

	// Validate control listen
	if err := ValidateControlListen(c.Control.Listen, c.Control.AllowExternal, c.Proxy.Listen, c.Proxy.HTTPListen); err != nil {
		return err
	}
	return nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasParentPathSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasWindowsDrivePrefix(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// ResolveCADir resolves the effective absolute CA directory strictly contained inside dataDir.
// Absolute paths, Windows drive-relative paths, parent-directory traversals, and symlinked
// subdirectories escaping dataDir all fall back safely to <dataDir>/ca.
func ResolveCADir(dataDir string, c v1.Config) string {
	baseAbs, err := filepath.Abs(dataDir)
	if err != nil {
		baseAbs = filepath.Clean(dataDir)
	}
	defaultCA := filepath.Join(baseAbs, "ca")
	caDir := strings.TrimSpace(c.Proxy.CADir)
	if caDir == "" || filepath.IsAbs(caDir) || filepath.VolumeName(caDir) != "" || hasWindowsDrivePrefix(caDir) ||
		strings.HasPrefix(caDir, "/") || strings.HasPrefix(caDir, `\`) || strings.ContainsAny(caDir, "\r\n\x00") {
		return defaultCA
	}
	joined := filepath.Clean(filepath.Join(baseAbs, caDir))
	rel, err := filepath.Rel(baseAbs, joined)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return defaultCA
	}
	// Resolve real base directory and walk every path component from baseAbs -> joined to reject symlinks/junctions.
	realBase := baseAbs
	if rb, rerr := filepath.EvalSymlinks(baseAbs); rerr == nil {
		realBase = rb
	}
	cur := baseAbs
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				// Remaining components don't exist yet; ancestors up to here are clean and contained.
				break
			}
			return defaultCA
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return defaultCA
		}
		resolved, eerr := filepath.EvalSymlinks(cur)
		if eerr != nil {
			return defaultCA
		}
		rRel, rerr := filepath.Rel(realBase, resolved)
		if rerr != nil || rRel == "." || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
			return defaultCA
		}
	}
	return joined
}

// GenerateSecret returns a cryptographically random 32-byte hex control token.
func GenerateSecret() string {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failure generating control secret: %v", err))
	}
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

const maxConfigFileBytes = 4 << 20 // 4 MiB strict read/write cap

// LoadFile reads and prepares a YAML config file. Missing files return Default().
// Symlinks, non-regular files, untrusted owners, group/world-writable files, oversized files,
// insecure secret-bearing configs, and corrupt YAML fail closed with an error.
func LoadFile(path string) (v1.Config, error) {
	raw, err := atomic.ReadBoundedSafeConfigFile(path, maxConfigFileBytes)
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
	if _, _, merr := MigrateConfig(raw, &cfg); merr != nil {
		return v1.Config{}, fmt.Errorf("migrate config %s: %w", path, merr)
	}
	if strings.TrimSpace(cfg.Control.Secret) != "" {
		if perr := atomic.CheckPrivateFile(path); perr != nil {
			return v1.Config{}, fmt.Errorf("config %s contains control.secret with insecure permissions: %w", path, perr)
		}
	}
	return Prepare(cfg)
}

// Snapshot returns the active config copy and its current version.
func (s *Store) Snapshot() (v1.Config, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := Clone(s.current)
	cp.Control.SecretConfigured = strings.TrimSpace(cp.Control.Secret) != ""
	cp.Alerts.TokenConfigured = strings.TrimSpace(cp.Alerts.Token) != ""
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
		return v1.Config{}, s.version, &VersionConflictError{Expected: *expectedVersion, Actual: s.version}
	}

	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return v1.Config{}, s.version, err
	}
	defer h.Release()

	// Reload from disk under the cross-process lock so concurrent external edits are preserved.
	// Fail closed on corrupt, unreadable, or symlinked config files instead of silently overwriting them.
	base := Clone(s.current)
	if _, lerr := os.Lstat(s.path); lerr == nil {
		diskCfg, rerr := LoadFile(s.path)
		if rerr != nil {
			return v1.Config{}, s.version, fmt.Errorf("reload config before update: %w", rerr)
		}
		base = diskCfg
	} else if !os.IsNotExist(lerr) {
		return v1.Config{}, s.version, fmt.Errorf("stat config before update: %w", lerr)
	}
	if err := mutate(&base); err != nil {
		return v1.Config{}, s.version, err
	}
	prepared, err := Prepare(base)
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
	out := append([]byte(header), body...)
	if int64(len(out)) > maxConfigFileBytes {
		return fmt.Errorf("config file size %d exceeds maximum of %d bytes: %w", len(out), maxConfigFileBytes, atomic.ErrFileTooLarge)
	}
	return atomic.WritePrivateFile(path, out)
}
