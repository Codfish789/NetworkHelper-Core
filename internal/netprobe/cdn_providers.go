package netprobe

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	CDNProviderCloudflare     = "cloudflare"
	CDNProviderFastly         = "fastly"
	CDNProviderCloudFront     = "cloudfront"
	CDNProviderAkamai         = "akamai"
	CDNProviderGcore          = "gcore"
	CDNProviderBunny          = "bunny"
	CDNProviderGoogleGFE      = "google-gfe"
	CDNProviderAzureFrontDoor = "azure-frontdoor"

	// MaxCDNCustomIPsPerProvider caps custom edge IPs retained per CDN provider.
	MaxCDNCustomIPsPerProvider = 512

	maxCDNRefreshConcurrency   = 4
	maxLivePrefixesPerProvider = 4096
)

var customCDNProviderIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)

type cdnProviderSpec struct {
	id                string
	name              string
	defaultSource     string
	defaultIPv6Source string
	acceptHeader      string
	cidrs             []string
	prefixes          []netip.Prefix
	builtinIPs        []string
}

type cdnProviderRuntime struct {
	refreshMu         ctxMutex
	invalidationEpoch atomic.Uint64
	baseIPs           []string
	livePrefixes      []netip.Prefix
	origin            string
	updatedAt         time.Time
	memExpires        time.Time
	lastError         string
	cachePath         string
}

var cdnProviderOrder = []string{
	CDNProviderCloudflare,
	CDNProviderFastly,
	CDNProviderCloudFront,
	CDNProviderAkamai,
	CDNProviderGcore,
	CDNProviderBunny,
	CDNProviderGoogleGFE,
	CDNProviderAzureFrontDoor,
}

var cdnProviders = []*cdnProviderSpec{
	{
		id:                CDNProviderCloudflare,
		name:              "Cloudflare",
		defaultSource:     "https://www.cloudflare.com/ips-v4",
		defaultIPv6Source: "https://www.cloudflare.com/ips-v6",
		cidrs:             cloudflareOfficialCIDRs,
		builtinIPs:        builtinCloudflarePool,
	},
	{
		id:            CDNProviderFastly,
		name:          "Fastly",
		defaultSource: "https://api.fastly.com/public-ip-list",
		acceptHeader:  "application/json",
		cidrs: []string{
			"23.235.32.0/20",
			"43.249.72.0/22",
			"103.244.50.0/24",
			"103.245.222.0/23",
			"103.245.224.0/24",
			"104.156.80.0/20",
			"140.248.64.0/18",
			"140.248.128.0/17",
			"146.75.0.0/17",
			"151.101.0.0/16",
			"157.52.64.0/18",
			"167.82.0.0/17",
			"167.82.128.0/20",
			"167.82.160.0/20",
			"167.82.224.0/20",
			"172.111.64.0/18",
			"185.31.16.0/22",
			"199.27.72.0/21",
			"199.232.0.0/16",
			"2a04:4e40::/32",
			"2a04:4e42::/32",
		},
		builtinIPs: []string{
			"151.101.1.52", "151.101.65.52", "151.101.129.52", "151.101.193.52",
			"151.101.1.69", "151.101.65.69", "151.101.129.69", "151.101.193.69",
			"151.101.1.140", "151.101.65.140", "151.101.129.140", "151.101.193.140",
			"199.232.69.194", "199.232.193.194", "146.75.33.194", "146.75.77.194",
			"2a04:4e42::323", "2a04:4e42:200::323",
		},
	},
	{
		id:                CDNProviderCloudFront,
		name:              "AWS CloudFront",
		defaultSource:     "https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips",
		defaultIPv6Source: "https://ip-ranges.amazonaws.com/ip-ranges.json",
		acceptHeader:      "application/json",
		cidrs: []string{
			"13.32.0.0/15",
			"13.35.0.0/16",
			"13.224.0.0/14",
			"13.249.0.0/16",
			"18.64.0.0/14",
			"18.154.0.0/15",
			"18.160.0.0/15",
			"18.164.0.0/15",
			"18.172.0.0/15",
			"18.238.0.0/15",
			"18.244.0.0/15",
			"52.84.0.0/15",
			"54.182.0.0/16",
			"54.192.0.0/16",
			"54.230.0.0/16",
			"54.239.128.0/18",
			"64.252.64.0/18",
			"65.8.0.0/16",
			"65.9.0.0/17",
			"99.84.0.0/16",
			"99.86.0.0/16",
			"108.138.0.0/15",
			"108.156.0.0/14",
			"116.129.226.0/24",
			"130.176.0.0/16",
			"143.204.0.0/16",
			"144.220.0.0/16",
			"204.246.164.0/22",
			"204.246.168.0/22",
			"204.246.174.0/23",
			"204.246.176.0/20",
			"205.251.192.0/19",
			"205.251.249.0/24",
			"205.251.250.0/23",
			"205.251.252.0/23",
			"205.251.254.0/24",
			"216.137.32.0/19",
			"2600:9000::/28",
		},
		builtinIPs: []string{
			"13.32.121.17", "13.35.93.17", "13.224.161.17", "18.65.25.17",
			"18.160.18.17", "18.238.109.17", "52.84.150.17", "54.192.18.17",
			"65.8.178.17", "99.84.208.17", "108.156.22.17", "143.204.101.17",
			"2600:9000:2000::17",
		},
	},
	{
		id:            CDNProviderAkamai,
		name:          "Akamai",
		defaultSource: "",
		cidrs: []string{
			"2.16.0.0/13",
			"23.0.0.0/12",
			"23.32.0.0/11",
			"23.64.0.0/14",
			"23.192.0.0/11",
			"104.64.0.0/10",
			"184.24.0.0/13",
			"184.50.0.0/15",
			"184.84.0.0/14",
			"2600:1400::/24",
			"2a02:26f0::/32",
		},
		builtinIPs: []string{
			"23.32.240.17", "23.48.200.17", "23.67.253.17", "23.192.228.17",
			"23.212.250.17", "104.64.20.17", "104.86.110.17", "104.100.150.17",
			"104.120.10.17", "184.25.56.17", "184.50.230.17", "184.85.100.17",
		},
	},
	{
		id:            CDNProviderGcore,
		name:          "Gcore",
		defaultSource: "https://api.gcore.com/cdn/public-ip-list",
		acceptHeader:  "application/json",
		cidrs: []string{
			"92.223.64.0/18",
			"92.38.128.0/17",
			"95.85.92.0/22",
			"2a03:90c0::/32",
		},
		builtinIPs: []string{
			"92.223.64.17", "92.223.80.17", "92.223.96.17", "92.223.112.17",
			"92.38.128.17", "92.38.144.17", "92.38.160.17", "92.38.176.17",
			"95.85.92.17", "95.85.94.17", "2a03:90c0:1::17",
		},
	},
	{
		id:            CDNProviderBunny,
		name:          "Bunny CDN",
		defaultSource: "https://api.bunny.net/system/edgeserverlist",
		acceptHeader:  "application/json",
		cidrs: []string{
			"185.93.1.0/24",
			"185.93.2.0/24",
			"185.152.64.0/22",
			"185.172.148.0/22",
			"2400:52e0::/32",
			"2a0b:4d07::/32",
		},
		builtinIPs: []string{
			"185.152.64.17", "185.152.65.17", "185.152.66.17", "185.152.67.17",
			"185.172.148.17", "185.172.149.17", "185.172.150.17", "185.172.151.17",
			"185.93.1.17", "185.93.2.17", "2400:52e0:1::17",
		},
	},
	{
		id:            CDNProviderGoogleGFE,
		name:          "Google GFE",
		defaultSource: "https://www.gstatic.com/ipranges/goog.json",
		acceptHeader:  "application/json",
		cidrs: []string{
			"142.250.0.0/15",
			"172.217.0.0/16",
			"216.58.192.0/19",
			"74.125.0.0/16",
			"2607:f8b0::/32",
			"2404:6800::/32",
			"2a00:1450::/32",
		},
		builtinIPs: []string{
			"142.250.190.46", "142.250.72.14", "142.251.40.14", "142.250.66.14",
			"172.217.160.78", "172.217.163.46", "216.58.200.46", "74.125.24.100",
			"2607:f8b0:4005:80b::200e", "2404:6800:4008:c01::65",
		},
	},
	{
		id:            CDNProviderAzureFrontDoor,
		name:          "Azure Front Door",
		defaultSource: "",
		cidrs: []string{
			"147.243.0.0/16",
			"13.107.246.0/24",
			"13.107.213.0/24",
			"150.171.27.0/24",
			"150.171.28.0/24",
			"2620:1ec:bdf::/48",
			"2620:1ec:46::/48",
		},
		builtinIPs: []string{
			"13.107.246.40", "13.107.246.45", "13.107.213.40", "147.243.1.17",
			"150.171.27.10", "150.171.28.10", "2620:1ec:bdf::40", "2620:1ec:46::40",
		},
	},
}

var cdnProviderByID = map[string]*cdnProviderSpec{}

func init() {
	for _, spec := range cdnProviders {
		for _, cidr := range spec.cidrs {
			if p, err := netip.ParsePrefix(cidr); err == nil {
				spec.prefixes = append(spec.prefixes, p)
			}
		}
		cdnProviderByID[spec.id] = spec
	}
}

// CDNProviderOrder returns the deterministic ordering of built-in CDN provider IDs.
func CDNProviderOrder() []string {
	return append([]string(nil), cdnProviderOrder...)
}

// IsBuiltinCDNProviderID reports whether id matches one of the built-in CDN provider presets.
func IsBuiltinCDNProviderID(id string) bool {
	_, ok := cdnProviderByID[strings.ToLower(strings.TrimSpace(id))]
	return ok
}

// NormalizeCDNProviderID trims and lowercases id, returning ("", false) for non-builtin providers.
func NormalizeCDNProviderID(id string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	_, ok := cdnProviderByID[norm]
	if !ok {
		return "", false
	}
	return norm, true
}

// NormalizeConfigurableCDNProviderID accepts all built-in CDN provider presets as well as
// user-defined custom provider IDs matching ^[a-z0-9][a-z0-9-]{1,31}$.
func NormalizeConfigurableCDNProviderID(id string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	if _, ok := cdnProviderByID[norm]; ok {
		return norm, true
	}
	if customCDNProviderIDRe.MatchString(norm) {
		return norm, true
	}
	return "", false
}

// ParsePublicIPOrCIDR parses either a single publicly routable IP or a publicly routable CIDR
// (/12..32 for IPv4, /24..128 for IPv6) and returns its canonical string representation.
func ParsePublicIPOrCIDR(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "/") {
		pref, ok := parseSafePrefix(s)
		if !ok {
			return "", false
		}
		return pref.String(), true
	}
	return netguard.ParseRoutablePublicIP(s)
}

// SanitizeCustomProviderEntries normalizes and deduplicates public IPs and public CIDRs
// for custom CDN providers.
func SanitizeCustomProviderEntries(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	var out []string
	for _, item := range raw {
		norm, ok := ParsePublicIPOrCIDR(item)
		if !ok || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}

func expandEntriesToIPsAndPrefixes(entries []string) ([]string, []netip.Prefix) {
	if len(entries) == 0 {
		return nil, nil
	}
	var singles []string
	var cidrTokens []string
	var prefixes []netip.Prefix
	seenSingle := make(map[string]bool, len(entries))
	for _, entry := range entries {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if pref, ok := parseSafePrefix(s); ok {
				prefixes = append(prefixes, pref)
				cidrTokens = append(cidrTokens, pref.String())
			}
			continue
		}
		if ip, ok := netguard.ParseRoutablePublicIP(s); ok && !seenSingle[ip] {
			seenSingle[ip] = true
			singles = append(singles, ip)
			if addr, aerr := netip.ParseAddr(ip); aerr == nil {
				prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
	}
	if len(cidrTokens) == 0 {
		return singles, prefixes
	}
	sampled, _ := parsePrefixStrings(cidrTokens, 32)
	return dedupStrings(singles, sampled), prefixes
}

// DetectCDNProvider identifies which supported built-in CDN provider owns ip using built-in official prefixes.
func DetectCDNProvider(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	for _, spec := range cdnProviders {
		for _, p := range spec.prefixes {
			if p.Contains(addr) {
				return spec.id
			}
		}
	}
	return ""
}

// DetectCDNProvider identifies which supported or custom CDN provider owns ip, checking built-in
// official prefixes first and then any dynamically refreshed live public ranges stored in this pool.
func (p *CloudflarePool) DetectCDNProvider(ip string) string {
	if builtin := DetectCDNProvider(ip); builtin != "" {
		return builtin
	}
	if p == nil {
		return ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()

	p.prefixMu.RLock()
	defer p.prefixMu.RUnlock()
	checked := make(map[string]bool, len(cdnProviderOrder))
	for _, pid := range cdnProviderOrder {
		checked[pid] = true
		rt := p.providerStates[pid]
		if rt == nil {
			continue
		}
		for _, pref := range rt.livePrefixes {
			if pref.Contains(addr) {
				return pid
			}
		}
	}
	var customIDs []string
	for pid := range p.providerStates {
		if !checked[pid] {
			customIDs = append(customIDs, pid)
		}
	}
	sort.Strings(customIDs)
	for _, pid := range customIDs {
		rt := p.providerStates[pid]
		if rt == nil {
			continue
		}
		for _, pref := range rt.livePrefixes {
			if pref.Contains(addr) {
				return pid
			}
		}
	}
	return ""
}

func initProviderStates(cfCachePath string) map[string]*cdnProviderRuntime {
	states := make(map[string]*cdnProviderRuntime, len(cdnProviders))
	var cacheDir string
	if strings.TrimSpace(cfCachePath) != "" {
		cacheDir = filepath.Dir(cfCachePath)
	}
	for _, spec := range cdnProviders {
		cp := ""
		if spec.id == CDNProviderCloudflare {
			cp = cfCachePath
		} else if cacheDir != "" {
			cp = filepath.Join(cacheDir, "cdn-pool-"+spec.id+".cache")
		}
		states[spec.id] = &cdnProviderRuntime{
			baseIPs:   append([]string(nil), spec.builtinIPs...),
			origin:    "builtin",
			cachePath: cp,
		}
	}
	return states
}

func (p *CloudflarePool) providerRuntime(pid string) *cdnProviderRuntime {
	norm, ok := NormalizeConfigurableCDNProviderID(pid)
	if !ok {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.providerStates == nil {
		p.providerStates = initProviderStates(p.cachePath)
	}
	if rt, exists := p.providerStates[norm]; exists {
		return rt
	}
	cp := ""
	if strings.TrimSpace(p.cachePath) != "" {
		cp = filepath.Join(filepath.Dir(p.cachePath), "cdn-pool-"+norm+".cache")
	}
	rt := &cdnProviderRuntime{
		origin:    "custom",
		cachePath: cp,
	}
	p.providerStates[norm] = rt
	return rt
}

func isHTTPURL(src string) bool {
	low := strings.ToLower(strings.TrimSpace(src))
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")
}

// EffectiveProviderSource returns the resolved public list URL (or empty/"builtin") for pid.
func EffectiveProviderSource(pid string, cfg v1.ProbeConfig) string {
	norm, ok := NormalizeConfigurableCDNProviderID(pid)
	if !ok {
		return ""
	}
	return effectiveProviderSource(norm, cfg)
}

// InvalidateProviders clears in-memory caches, live prefixes, and on-disk cache files for
// the specified CDN providers (or all providers when providerIDs is empty) and bumps Generation().
func (p *CloudflarePool) InvalidateProviders(providerIDs ...string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.providerStates == nil {
		p.providerStates = initProviderStates(p.cachePath)
	}
	targets := providerIDs
	if len(targets) == 0 {
		for pid := range p.providerStates {
			targets = append(targets, pid)
		}
		sort.Strings(targets)
	}
	seen := make(map[string]bool, len(targets))
	var cachePaths []string
	var clearPrefixRTs []*cdnProviderRuntime
	for _, rawID := range targets {
		pid, ok := NormalizeConfigurableCDNProviderID(rawID)
		if !ok || seen[pid] {
			continue
		}
		seen[pid] = true
		spec := cdnProviderByID[pid]
		rt := p.providerStates[pid]
		if rt != nil {
			rt.invalidationEpoch.Add(1)
			if spec != nil {
				rt.baseIPs = append([]string(nil), spec.builtinIPs...)
				rt.origin = "builtin"
			} else {
				rt.baseIPs = nil
				rt.origin = "custom"
			}
			rt.updatedAt = time.Time{}
			rt.memExpires = time.Time{}
			rt.lastError = ""
			if rt.cachePath != "" {
				cachePaths = append(cachePaths, rt.cachePath)
			}
			clearPrefixRTs = append(clearPrefixRTs, rt)
		}
		if pid == CDNProviderCloudflare {
			p.baseIPs = append([]string(nil), builtinCloudflarePool...)
			p.origin = "builtin"
			p.updatedAt = time.Time{}
			p.memExpires = time.Time{}
			p.lastError = ""
			if p.cachePath != "" {
				cachePaths = append(cachePaths, p.cachePath)
			}
		}
	}
	p.mu.Unlock()

	if len(clearPrefixRTs) > 0 {
		p.prefixMu.Lock()
		for _, rt := range clearPrefixRTs {
			rt.livePrefixes = nil
		}
		p.prefixMu.Unlock()
	}

	removedPath := make(map[string]bool, len(cachePaths))
	for _, cp := range cachePaths {
		if cp == "" || removedPath[cp] {
			continue
		}
		removedPath[cp] = true
		if atomicfs.VerifySafeRegularOrAbsent(cp) == nil {
			_ = os.Remove(cp)
		}
	}
	if len(seen) > 0 {
		p.generation.Add(1)
	}
}

func effectiveProviderSource(pid string, cfg v1.ProbeConfig) string {
	norm, ok := NormalizeConfigurableCDNProviderID(pid)
	if !ok {
		return ""
	}
	if len(cfg.CDNSources) > 0 {
		if u, exists := cfg.CDNSources[norm]; exists {
			if trimmed := strings.TrimSpace(u); trimmed != "" {
				return trimmed
			}
		} else {
			for k, v := range cfg.CDNSources {
				if kn, ok := NormalizeConfigurableCDNProviderID(k); ok && kn == norm {
					if trimmed := strings.TrimSpace(v); trimmed != "" {
						return trimmed
					}
				}
			}
		}
	}
	spec, isBuiltin := cdnProviderByID[norm]
	if !isBuiltin {
		return ""
	}
	if norm == CDNProviderCloudflare {
		return strings.TrimSpace(cfg.CloudflareSource)
	}
	if strings.EqualFold(strings.TrimSpace(cfg.CloudflareSource), "builtin") {
		return ""
	}
	return spec.defaultSource
}

func parseSafePrefix(token string) (netip.Prefix, bool) {
	s := strings.TrimSpace(token)
	if s == "" {
		return netip.Prefix{}, false
	}
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(s, "/") {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		pref = pref.Masked()
		if pref.Addr().Is4In6() {
			bits := pref.Bits() - 96
			if bits < 12 || bits > 32 {
				return netip.Prefix{}, false
			}
			pref = netip.PrefixFrom(pref.Addr().Unmap(), bits).Masked()
		}
		if pref.Addr().Is4() && pref.Bits() < 12 {
			return netip.Prefix{}, false
		}
		if pref.Addr().Is6() && pref.Bits() < 24 {
			return netip.Prefix{}, false
		}
		if !netguard.IsRoutablePublicPrefix(pref) {
			return netip.Prefix{}, false
		}
		return pref, true
	}
	norm, ok := netguard.ParseRoutablePublicIP(s)
	if !ok {
		return netip.Prefix{}, false
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func sortPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) <= 1 {
		return prefixes
	}
	sort.Slice(prefixes, func(i, j int) bool {
		return prefixes[i].Compare(prefixes[j]) < 0
	})
	return prefixes
}

func parsePrefixStrings(entries []string, maxIPs int) (ips []string, prefixes []netip.Prefix) {
	if len(entries) == 0 {
		return nil, nil
	}
	seenPref := make(map[netip.Prefix]bool, len(entries))
	for _, entry := range entries {
		pref, ok := parseSafePrefix(entry)
		if !ok || seenPref[pref] {
			continue
		}
		seenPref[pref] = true
		prefixes = append(prefixes, pref)
	}
	if len(prefixes) == 0 {
		return nil, nil
	}
	sortPrefixes(prefixes)
	if len(prefixes) > maxLivePrefixesPerProvider {
		prefixes = prefixes[:maxLivePrefixesPerProvider]
	}
	validTokens := make([]string, len(prefixes))
	for i, pref := range prefixes {
		if pref.IsSingleIP() {
			validTokens[i] = pref.Addr().String()
		} else {
			validTokens[i] = pref.String()
		}
	}
	ips = sampleCIDRList(strings.Join(validTokens, "\n"), maxIPs)
	return ips, prefixes
}

func parseTextPublicList(raw string, maxIPs int) (ips []string, prefixes []netip.Prefix) {
	seenPref := make(map[netip.Prefix]bool)
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), maxCDNScannerLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if pref, ok := parseSafePrefix(line); ok && !seenPref[pref] {
			seenPref[pref] = true
			prefixes = append(prefixes, pref)
		}
	}
	if err := sc.Err(); err != nil || len(prefixes) == 0 {
		return nil, nil
	}
	sortPrefixes(prefixes)
	if len(prefixes) > maxLivePrefixesPerProvider {
		prefixes = prefixes[:maxLivePrefixesPerProvider]
	}
	validLines := make([]string, len(prefixes))
	for i, pref := range prefixes {
		if pref.IsSingleIP() {
			validLines[i] = pref.Addr().String()
		} else {
			validLines[i] = pref.String()
		}
	}
	ips = sampleCIDRList(strings.Join(validLines, "\n"), maxIPs)
	return ips, prefixes
}

// parseProviderPublicList parses official public IP/CIDR feeds for each supported CDN provider,
// falling back to plain-text IP/CIDR parsing when a custom text feed is supplied.
func parseProviderPublicList(providerID, raw string) (ips []string, prefixes []netip.Prefix) {
	pid, ok := NormalizeCDNProviderID(providerID)
	if !ok {
		return parseTextPublicList(raw, 32)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	switch pid {
	case CDNProviderFastly:
		if strings.HasPrefix(trimmed, "{") {
			var doc struct {
				Addresses     []string `json:"addresses"`
				IPv6Addresses []string `json:"ipv6_addresses"`
			}
			if json.Unmarshal([]byte(trimmed), &doc) == nil {
				combined := make([]string, 0, len(doc.Addresses)+len(doc.IPv6Addresses))
				combined = append(combined, doc.Addresses...)
				combined = append(combined, doc.IPv6Addresses...)
				if len(combined) > 0 {
					return parsePrefixStrings(combined, 32)
				}
			}
		}
		return parseTextPublicList(raw, 32)

	case CDNProviderCloudFront:
		if strings.HasPrefix(trimmed, "{") {
			var doc struct {
				Global   []string `json:"CLOUDFRONT_GLOBAL_IP_LIST"`
				Regional []string `json:"CLOUDFRONT_REGIONAL_EDGE_IP_LIST"`
				Prefixes []struct {
					IPPrefix string `json:"ip_prefix"`
					Service  string `json:"service"`
				} `json:"prefixes"`
				IPv6Prefixes []struct {
					IPv6Prefix string `json:"ipv6_prefix"`
					Service    string `json:"service"`
				} `json:"ipv6_prefixes"`
			}
			if json.Unmarshal([]byte(trimmed), &doc) == nil {
				combined := make([]string, 0, len(doc.Global)+len(doc.Regional)+len(doc.Prefixes)+len(doc.IPv6Prefixes))
				combined = append(combined, doc.Global...)
				combined = append(combined, doc.Regional...)
				for _, p := range doc.Prefixes {
					if strings.EqualFold(strings.TrimSpace(p.Service), "CLOUDFRONT") && strings.TrimSpace(p.IPPrefix) != "" {
						combined = append(combined, p.IPPrefix)
					}
				}
				for _, p := range doc.IPv6Prefixes {
					if strings.EqualFold(strings.TrimSpace(p.Service), "CLOUDFRONT") && strings.TrimSpace(p.IPv6Prefix) != "" {
						combined = append(combined, p.IPv6Prefix)
					}
				}
				if len(combined) > 0 {
					return parsePrefixStrings(combined, 32)
				}
			}
		}
		return parseTextPublicList(raw, 32)

	case CDNProviderGcore:
		if strings.HasPrefix(trimmed, "{") {
			var doc struct {
				Addresses   []string `json:"addresses"`
				AddressesV6 []string `json:"addresses_v6"`
			}
			if json.Unmarshal([]byte(trimmed), &doc) == nil {
				combined := make([]string, 0, len(doc.Addresses)+len(doc.AddressesV6))
				combined = append(combined, doc.Addresses...)
				combined = append(combined, doc.AddressesV6...)
				if len(combined) > 0 {
					return parsePrefixStrings(combined, 32)
				}
			}
		}
		return parseTextPublicList(raw, 32)

	case CDNProviderBunny:
		if strings.HasPrefix(trimmed, "[") {
			var items []string
			if json.Unmarshal([]byte(trimmed), &items) == nil && len(items) > 0 {
				return parsePrefixStrings(items, 64)
			}
		}
		return parseTextPublicList(raw, 64)

	case CDNProviderGoogleGFE:
		if strings.HasPrefix(trimmed, "{") {
			var doc struct {
				Prefixes []struct {
					IPv4Prefix string `json:"ipv4Prefix"`
					IPv6Prefix string `json:"ipv6Prefix"`
				} `json:"prefixes"`
			}
			if json.Unmarshal([]byte(trimmed), &doc) == nil && len(doc.Prefixes) > 0 {
				combined := make([]string, 0, len(doc.Prefixes))
				for _, p := range doc.Prefixes {
					if s := strings.TrimSpace(p.IPv4Prefix); s != "" {
						combined = append(combined, s)
					}
					if s := strings.TrimSpace(p.IPv6Prefix); s != "" {
						combined = append(combined, s)
					}
				}
				if len(combined) > 0 {
					return parsePrefixStrings(combined, 32)
				}
			}
		}
		return parseTextPublicList(raw, 32)

	default:
		if strings.HasPrefix(trimmed, "[") {
			var items []string
			if json.Unmarshal([]byte(trimmed), &items) == nil && len(items) > 0 {
				return parsePrefixStrings(items, 32)
			}
		}
		return parseTextPublicList(raw, 32)
	}
}

func (p *CloudflarePool) storeProviderMemIfEpoch(
	pid string,
	expectedEpoch uint64,
	ips []string,
	prefixes []netip.Prefix,
	origin string,
	updatedAt time.Time,
	ttl time.Duration,
	lastErr string,
) bool {
	p.mu.Lock()
	if p.providerStates == nil {
		p.providerStates = initProviderStates(p.cachePath)
	}
	rt := p.providerStates[pid]
	if rt == nil || rt.invalidationEpoch.Load() != expectedEpoch {
		p.mu.Unlock()
		return false
	}
	rt.baseIPs = append([]string(nil), ips...)
	rt.origin = origin
	rt.updatedAt = updatedAt
	rt.memExpires = time.Now().Add(ttl)
	rt.lastError = lastErr
	p.mu.Unlock()

	p.prefixMu.Lock()
	if rt.invalidationEpoch.Load() == expectedEpoch {
		if len(prefixes) > 0 {
			if len(prefixes) > maxLivePrefixesPerProvider {
				prefixes = prefixes[:maxLivePrefixesPerProvider]
			}
			rt.livePrefixes = append([]netip.Prefix(nil), prefixes...)
		} else {
			rt.livePrefixes = nil
		}
	}
	p.prefixMu.Unlock()
	p.generation.Add(1)
	return true
}

func (p *CloudflarePool) resolveProviderPool(
	ctx context.Context,
	pid string,
	cfg v1.ProbeConfig,
	forceRefresh bool,
) []string {
	norm, ok := NormalizeConfigurableCDNProviderID(pid)
	if !ok {
		return nil
	}
	pid = norm
	spec := cdnProviderByID[pid]
	var builtinIPs []string
	var acceptHeader string
	var defaultSource string
	var defaultIPv6Source string
	defaultOrigin := "custom"
	if spec != nil {
		builtinIPs = spec.builtinIPs
		acceptHeader = spec.acceptHeader
		defaultSource = spec.defaultSource
		defaultIPv6Source = spec.defaultIPv6Source
		defaultOrigin = "builtin"
	}
	rt := p.providerRuntime(pid)
	if rt == nil {
		return append([]string(nil), builtinIPs...)
	}

	p.mu.Lock()
	if !forceRefresh && len(rt.baseIPs) > 0 && time.Now().Before(rt.memExpires) {
		cp := append([]string(nil), rt.baseIPs...)
		p.mu.Unlock()
		return cp
	}
	p.mu.Unlock()

	if err := rt.refreshMu.Lock(ctx); err != nil {
		p.mu.Lock()
		cp := append([]string(nil), rt.baseIPs...)
		p.mu.Unlock()
		return cp
	}
	defer rt.refreshMu.Unlock()

	// Double-check after acquiring per-provider refreshMu so concurrent callers share one fetch.
	p.mu.Lock()
	if !forceRefresh && len(rt.baseIPs) > 0 && time.Now().Before(rt.memExpires) {
		cp := append([]string(nil), rt.baseIPs...)
		p.mu.Unlock()
		return cp
	}
	cachePath := rt.cachePath
	startEpoch := rt.invalidationEpoch.Load()
	p.mu.Unlock()

	currentBase := func() []string {
		p.mu.Lock()
		defer p.mu.Unlock()
		return append([]string(nil), rt.baseIPs...)
	}

	src := effectiveProviderSource(pid, cfg)
	if !isHTTPURL(src) {
		if !p.storeProviderMemIfEpoch(pid, startEpoch, builtinIPs, nil, defaultOrigin, time.Now().UTC(), cfMemTTL, "") {
			return currentBase()
		}
		return append([]string(nil), builtinIPs...)
	}

	cacheTTL := time.Duration(cfg.CloudflareCacheDays) * 24 * time.Hour
	if cacheTTL <= 0 {
		cacheTTL = 7 * 24 * time.Hour
	}

	// 1. Check fresh disk cache unless forced.
	var staleDisk []string
	var stalePrefixes []netip.Prefix
	var staleDiskTime time.Time
	if cachePath != "" {
		if info, err := os.Lstat(cachePath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			if raw, rerr := atomicfs.ReadBoundedRegularFile(cachePath, maxCDNListBytes); rerr == nil {
				parsedIPs, parsedPrefixes := parseProviderPublicList(pid, string(raw))
				if len(parsedIPs) > 0 {
					if !forceRefresh && time.Since(info.ModTime()) < cacheTTL {
						if !p.storeProviderMemIfEpoch(pid, startEpoch, parsedIPs, parsedPrefixes, "cache", info.ModTime().UTC(), cfMemTTL, "") {
							return currentBase()
						}
						return parsedIPs
					}
					staleDisk = parsedIPs
					stalePrefixes = parsedPrefixes
					staleDiskTime = info.ModTime().UTC()
				}
			}
		}
	}

	// 2. Attempt bounded remote fetch.
	raw, err := fetchBoundedText(ctx, src, maxCDNListBytes, acceptHeader)
	if err == nil {
		parsedIPs, parsedPrefixes := parseProviderPublicList(pid, raw)
		if defaultIPv6Source != "" && src == defaultSource && ctx.Err() == nil {
			if rawV6, v6Err := fetchBoundedText(ctx, defaultIPv6Source, maxCDNListBytes, acceptHeader); v6Err == nil && strings.TrimSpace(rawV6) != "" {
				if v6IPs, v6Prefs := parseProviderPublicList(pid, rawV6); len(v6IPs) > 0 {
					mergedTokens := make([]string, 0, len(parsedPrefixes)+len(v6Prefs))
					for _, pref := range parsedPrefixes {
						mergedTokens = append(mergedTokens, pref.String())
					}
					for _, pref := range v6Prefs {
						mergedTokens = append(mergedTokens, pref.String())
					}
					maxIPs := 32
					if pid == CDNProviderBunny {
						maxIPs = 64
					}
					if mIPs, mPrefs := parsePrefixStrings(mergedTokens, maxIPs); len(mIPs) > 0 {
						parsedIPs = mIPs
						parsedPrefixes = mPrefs
						lines := make([]string, len(mPrefs))
						for i, pref := range mPrefs {
							if pref.IsSingleIP() {
								lines[i] = pref.Addr().String()
							} else {
								lines[i] = pref.String()
							}
						}
						raw = strings.Join(lines, "\n") + "\n"
					}
				}
			}
		}
		if len(parsedIPs) > 0 {
			if rt.invalidationEpoch.Load() != startEpoch {
				return currentBase()
			}
			now := time.Now().UTC()
			saveErr := ""
			if cachePath != "" {
				if werr := atomicfs.WritePrivateFile(cachePath, []byte(raw)); werr != nil {
					saveErr = fmt.Sprintf("cache save failed: %v", werr)
				}
			}
			ttl := cfMemTTL
			if saveErr != "" {
				ttl = cfRetryCooldown
			}
			if !p.storeProviderMemIfEpoch(pid, startEpoch, parsedIPs, parsedPrefixes, "remote", now, ttl, saveErr) {
				if cachePath != "" && atomicfs.VerifySafeRegularOrAbsent(cachePath) == nil {
					_ = os.Remove(cachePath)
				}
				return currentBase()
			}
			return parsedIPs
		}
		err = fmt.Errorf("remote %s list contained no valid IPs/CIDRs", pid)
	}
	if ctx.Err() != nil {
		return currentBase()
	}

	// 3. Fallback gracefully to stale disk cache or built-in pool.
	if len(staleDisk) > 0 {
		if !p.storeProviderMemIfEpoch(pid, startEpoch, staleDisk, stalePrefixes, "cache", staleDiskTime, cfRetryCooldown, err.Error()) {
			return currentBase()
		}
		return staleDisk
	}
	if !p.storeProviderMemIfEpoch(pid, startEpoch, builtinIPs, nil, defaultOrigin, time.Now().UTC(), cfRetryCooldown, err.Error()) {
		return currentBase()
	}
	return append([]string(nil), builtinIPs...)
}

// RefreshProvider force-refreshes a single built-in or custom CDN provider's public edge IP pool and returns the updated status.
func (p *CloudflarePool) RefreshProvider(ctx context.Context, providerID string, cfg v1.ProbeConfig) v1.CloudflarePoolStatus {
	pid, ok := NormalizeConfigurableCDNProviderID(providerID)
	if !ok {
		return p.Status(cfg)
	}
	if pid == CDNProviderCloudflare {
		_ = p.resolveBasePool(ctx, cfg, true)
	} else {
		_ = p.resolveProviderPool(ctx, pid, cfg, true)
	}
	return p.Status(cfg)
}

// RefreshAllProviders concurrently force-refreshes all CDN providers with an active public HTTP(S) feed,
// falling back gracefully to disk cache or built-in pools on individual network errors.
func (p *CloudflarePool) RefreshAllProviders(ctx context.Context, cfg v1.ProbeConfig) v1.CloudflarePoolStatus {
	return p.RefreshAllProvidersWithOptions(ctx, cfg, true)
}

func configuredCustomProviderIDs(cfg v1.ProbeConfig) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		pid, ok := NormalizeConfigurableCDNProviderID(raw)
		if !ok || IsBuiltinCDNProviderID(pid) || seen[pid] {
			return
		}
		seen[pid] = true
		out = append(out, pid)
	}
	for k := range cfg.CDNCustomIPs {
		add(k)
	}
	for k := range cfg.CDNSources {
		add(k)
	}
	sort.Strings(out)
	return out
}

// RefreshAllProvidersWithOptions concurrently refreshes all built-in and custom CDN providers with an active public HTTP(S) feed.
// When forceRefresh is false, providers with a fresh cache within CloudflareCacheDays skip remote network fetches.
func (p *CloudflarePool) RefreshAllProvidersWithOptions(ctx context.Context, cfg v1.ProbeConfig, forceRefresh bool) v1.CloudflarePoolStatus {
	allIDs := append(append([]string(nil), cdnProviderOrder...), configuredCustomProviderIDs(cfg)...)
	sem := make(chan struct{}, maxCDNRefreshConcurrency)
	var wg sync.WaitGroup
	for _, pid := range allIDs {
		src := effectiveProviderSource(pid, cfg)
		if !isHTTPURL(src) {
			if pid != CDNProviderCloudflare && IsBuiltinCDNProviderID(pid) {
				_ = p.resolveProviderPool(ctx, pid, cfg, false)
			}
			continue
		}
		wg.Add(1)
		go func(providerID string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if providerID == CDNProviderCloudflare {
				_ = p.resolveBasePool(ctx, cfg, forceRefresh)
			} else {
				_ = p.resolveProviderPool(ctx, providerID, cfg, forceRefresh)
			}
		}(pid)
	}
	wg.Wait()
	return p.Status(cfg)
}

// SanitizeCDNCustomIPs normalizes per-provider custom edge IP lists for built-in providers
// in deterministic key order, discarding unknown providers and non-public/invalid addresses
// and enforcing MaxCDNCustomIPsPerProvider.
func SanitizeCDNCustomIPs(raw map[string][]string) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string][]string, len(raw))
	for _, key := range keys {
		list := raw[key]
		pid, ok := NormalizeCDNProviderID(key)
		if !ok {
			continue
		}
		clean := SanitizeCustomIPs(list)
		if len(clean) == 0 {
			continue
		}
		if existing, exists := out[pid]; exists {
			clean = SanitizeCustomIPs(append(existing, clean...))
		}
		if len(clean) > MaxCDNCustomIPsPerProvider {
			clean = clean[:MaxCDNCustomIPsPerProvider]
		}
		out[pid] = clean
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SanitizeConfigurableCDNCustomIPs normalizes per-provider custom edge IPs (and public CIDRs for
// custom providers) across both built-in presets and valid custom provider IDs.
func SanitizeConfigurableCDNCustomIPs(raw map[string][]string) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string][]string, len(raw))
	for _, key := range keys {
		list := raw[key]
		pid, ok := NormalizeConfigurableCDNProviderID(key)
		if !ok {
			continue
		}
		var clean []string
		if IsBuiltinCDNProviderID(pid) {
			clean = SanitizeCustomIPs(list)
		} else {
			clean = SanitizeCustomProviderEntries(list)
		}
		if len(clean) == 0 {
			continue
		}
		if existing, exists := out[pid]; exists {
			if IsBuiltinCDNProviderID(pid) {
				clean = SanitizeCustomIPs(append(existing, clean...))
			} else {
				clean = SanitizeCustomProviderEntries(append(existing, clean...))
			}
		}
		if len(clean) > MaxCDNCustomIPsPerProvider {
			clean = clean[:MaxCDNCustomIPsPerProvider]
		}
		out[pid] = clean
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CDNProviderCustomIPs returns sanitized custom edge entries configured for a built-in or custom provider.
// For Cloudflare, it respects both cdnCustomIPs["cloudflare"] and legacy cloudflareCustomIPs.
func CDNProviderCustomIPs(cfg v1.ProbeConfig, providerID string) []string {
	pid, ok := NormalizeConfigurableCDNProviderID(providerID)
	if !ok {
		return nil
	}
	if cfg.CDNCustomIPs != nil {
		if list, exists := cfg.CDNCustomIPs[pid]; exists {
			if IsBuiltinCDNProviderID(pid) {
				return SanitizeCustomIPs(list)
			}
			return SanitizeCustomProviderEntries(list)
		}
	}
	if pid == CDNProviderCloudflare {
		return SanitizeCustomIPs(cfg.CloudflareCustomIPs)
	}
	return nil
}

// CandidatesForProvider returns deduplicated edge candidate IPs for the requested built-in or custom CDN provider.
func (p *CloudflarePool) CandidatesForProvider(
	ctx context.Context,
	providerID string,
	cfg v1.ProbeConfig,
	forceRefresh bool,
) []string {
	pid, ok := NormalizeConfigurableCDNProviderID(providerID)
	if !ok {
		return nil
	}
	if pid == CDNProviderCloudflare {
		return p.Candidates(ctx, cfg, forceRefresh)
	}
	if !IsBuiltinCDNProviderID(pid) {
		customRaw := CDNProviderCustomIPs(cfg, pid)
		src := effectiveProviderSource(pid, cfg)
		if len(customRaw) == 0 && !isHTTPURL(src) {
			return nil
		}
		customIPs, customPrefs := expandEntriesToIPsAndPrefixes(customRaw)
		var base []string
		if isHTTPURL(src) {
			base = p.resolveProviderPool(ctx, pid, cfg, forceRefresh)
		}
		if len(customPrefs) > 0 {
			rt := p.providerRuntime(pid)
			if rt != nil {
				p.prefixMu.Lock()
				merged := append([]netip.Prefix(nil), rt.livePrefixes...)
				seenP := make(map[netip.Prefix]bool, len(merged)+len(customPrefs))
				for _, pref := range merged {
					seenP[pref] = true
				}
				for _, pref := range customPrefs {
					if !seenP[pref] && len(merged) < maxLivePrefixesPerProvider {
						seenP[pref] = true
						merged = append(merged, pref)
					}
				}
				rt.livePrefixes = merged
				p.prefixMu.Unlock()
			}
		}
		return dedupStrings(customIPs, base)
	}
	custom := CDNProviderCustomIPs(cfg, pid)
	sub := p.snapshotProviderSubIPs(pid)
	base := p.resolveProviderPool(ctx, pid, cfg, forceRefresh)
	// Fastly's public-ip-list publishes broad CIDR prefixes whose synthetic .2 host samples rarely
	// serve shared TLS anycast maps; prioritize known shared Fastly anycast edges ahead of CIDR samples.
	if pid == CDNProviderFastly {
		if spec := cdnProviderByID[pid]; spec != nil && len(spec.builtinIPs) > 0 {
			return dedupStrings(custom, sub, spec.builtinIPs, base)
		}
	}
	return dedupStrings(custom, sub, base)
}

type providerRuntimeSnapshot struct {
	baseIPs   []string
	origin    string
	updatedAt time.Time
	lastError string
}

func (p *CloudflarePool) snapshotProviderStatesLocked() map[string]providerRuntimeSnapshot {
	out := make(map[string]providerRuntimeSnapshot, len(cdnProviders)+len(p.providerStates))
	for _, spec := range cdnProviders {
		if rt := p.providerStates[spec.id]; rt != nil {
			origin := rt.origin
			if origin == "" {
				origin = "builtin"
			}
			out[spec.id] = providerRuntimeSnapshot{
				baseIPs:   append([]string(nil), rt.baseIPs...),
				origin:    origin,
				updatedAt: rt.updatedAt,
				lastError: rt.lastError,
			}
		} else {
			out[spec.id] = providerRuntimeSnapshot{
				baseIPs: append([]string(nil), spec.builtinIPs...),
				origin:  "builtin",
			}
		}
	}
	for pid, rt := range p.providerStates {
		if _, exists := out[pid]; exists || rt == nil {
			continue
		}
		origin := rt.origin
		if origin == "" {
			origin = "custom"
		}
		out[pid] = providerRuntimeSnapshot{
			baseIPs:   append([]string(nil), rt.baseIPs...),
			origin:    origin,
			updatedAt: rt.updatedAt,
			lastError: rt.lastError,
		}
	}
	return out
}

// ProviderStatuses returns ordered pool status snapshots for all built-in and configured custom CDN providers.
func (p *CloudflarePool) ProviderStatuses(cfg v1.ProbeConfig) []v1.CDNProviderStatus {
	p.mu.Lock()
	base := append([]string(nil), p.baseIPs...)
	extra, sub := p.snapshotDynamicIPsLocked()
	provSubIPs := p.snapshotAllProviderSubIPsLocked()
	origin := p.origin
	updated := p.updatedAt
	lastErr := p.lastError
	provSnaps := p.snapshotProviderStatesLocked()
	p.mu.Unlock()

	cfCustom := CDNProviderCustomIPs(cfg, CDNProviderCloudflare)
	cfMerged := dedupStrings(cfCustom, sub, extra, base)
	return buildProviderStatuses(cfg, cfCustom, cfMerged, origin, updated, lastErr, provSnaps, provSubIPs)
}

func buildProviderStatuses(
	cfg v1.ProbeConfig,
	cfCustom, cfMerged []string,
	cfOrigin string,
	cfUpdated time.Time,
	cfLastErr string,
	provSnaps map[string]providerRuntimeSnapshot,
	provSubIPs map[string][]string,
) []v1.CDNProviderStatus {
	cfSample := cfMerged
	if len(cfSample) > 12 {
		cfSample = cfSample[:12]
	}
	if cfOrigin == "" {
		cfOrigin = "builtin"
	}

	customIDs := configuredCustomProviderIDs(cfg)
	out := make([]v1.CDNProviderStatus, 0, len(cdnProviders)+len(customIDs))
	for _, spec := range cdnProviders {
		src := effectiveProviderSource(spec.id, cfg)
		if spec.id == CDNProviderCloudflare {
			out = append(out, v1.CDNProviderStatus{
				ID:        spec.id,
				Name:      spec.name,
				Source:    src,
				Origin:    cfOrigin,
				PoolSize:  len(cfMerged),
				CustomIPs: cfCustom,
				SampleIPs: cfSample,
				UpdatedAt: cfUpdated,
				LastError: cfLastErr,
			})
			continue
		}
		snap, ok := provSnaps[spec.id]
		if !ok {
			snap = providerRuntimeSnapshot{
				baseIPs: spec.builtinIPs,
				origin:  "builtin",
			}
		}
		custom := CDNProviderCustomIPs(cfg, spec.id)
		merged := dedupStrings(custom, provSubIPs[spec.id], snap.baseIPs)
		sample := merged
		if len(sample) > 12 {
			sample = sample[:12]
		}
		out = append(out, v1.CDNProviderStatus{
			ID:        spec.id,
			Name:      spec.name,
			Source:    src,
			Origin:    snap.origin,
			PoolSize:  len(merged),
			CustomIPs: custom,
			SampleIPs: sample,
			UpdatedAt: snap.updatedAt,
			LastError: snap.lastError,
		})
	}
	for _, pid := range customIDs {
		src := effectiveProviderSource(pid, cfg)
		snap, ok := provSnaps[pid]
		if !ok {
			snap = providerRuntimeSnapshot{origin: "custom"}
		}
		customRaw := CDNProviderCustomIPs(cfg, pid)
		customIPs, _ := expandEntriesToIPsAndPrefixes(customRaw)
		merged := dedupStrings(customIPs, snap.baseIPs)
		sample := merged
		if len(sample) > 12 {
			sample = sample[:12]
		}
		out = append(out, v1.CDNProviderStatus{
			ID:        pid,
			Name:      pid,
			Source:    src,
			Origin:    snap.origin,
			PoolSize:  len(merged),
			CustomIPs: customRaw,
			SampleIPs: sample,
			UpdatedAt: snap.updatedAt,
			LastError: snap.lastError,
		})
	}
	return out
}

func dedupStrings(lists ...[]string) []string {
	total := 0
	for _, list := range lists {
		total += len(list)
	}
	seen := make(map[string]bool, total)
	out := make([]string, 0, total)
	for _, list := range lists {
		for _, item := range list {
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	return out
}
