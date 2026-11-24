package netprobe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxCloudflareListBytes = 1 << 20 // 1 MiB strict cap
	cfFetchTimeout         = 10 * time.Second
	cfMemTTL               = 5 * time.Minute
	cfRetryCooldown        = 30 * time.Second
)

// Official Cloudflare published anycast IPv4 and IPv6 CIDR ranges.
var cloudflareOfficialCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

var parsedCFPrefixes []netip.Prefix

func init() {
	for _, s := range cloudflareOfficialCIDRs {
		if p, err := netip.ParsePrefix(s); err == nil {
			parsedCFPrefixes = append(parsedCFPrefixes, p)
		}
	}
}

// Built-in offline fallback edge sample IPs distributed across CF anycast blocks.
var builtinCloudflarePool = []string{
	"104.16.132.229", "104.16.133.229", "104.17.2.81", "104.18.2.161",
	"104.19.128.1", "104.20.1.1", "104.21.1.1", "104.22.1.1",
	"104.24.1.1", "104.25.1.1", "104.26.1.1", "104.27.1.1",
	"162.159.128.1", "162.159.135.42", "162.159.136.234", "162.159.200.1",
	"172.64.144.1", "172.64.155.1", "172.67.1.1", "188.114.96.1",
	"188.114.97.1", "188.114.98.1", "188.114.99.1", "198.41.192.1",
}

// IsCloudflareIP reports whether ip falls inside Cloudflare's official anycast prefixes.
func IsCloudflareIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range parsedCFPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// CloudflarePool manages remote fetch, disk caching, built-in fallback, extra feed URLs,
// cloud subscription IPs, and custom IP merging.
type CloudflarePool struct {
	mu           sync.Mutex
	cachePath    string
	baseIPs      []string
	extraFeedIPs []string
	subIPs       map[string][]string
	origin       string
	updatedAt    time.Time
	memExpires   time.Time
	lastError    string
}

// NewCloudflarePool constructs a Cloudflare edge optimizer pool backed by cachePath.
func NewCloudflarePool(cachePath string) *CloudflarePool {
	return &CloudflarePool{
		cachePath: cachePath,
		origin:    "builtin",
		baseIPs:   append([]string(nil), builtinCloudflarePool...),
		subIPs:    make(map[string][]string),
	}
}

// SetSubscriptionIPs registers or clears custom acceleration edge IPs owned by a cloud subscription.
func (p *CloudflarePool) SetSubscriptionIPs(subID string, raw []string) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return
	}
	cleaned := SanitizeCustomIPs(raw)
	p.mu.Lock()
	if p.subIPs == nil {
		p.subIPs = make(map[string][]string)
	}
	if len(cleaned) == 0 {
		delete(p.subIPs, subID)
	} else {
		p.subIPs[subID] = cleaned
	}
	p.mu.Unlock()
}

// RefreshWithFeeds updates the primary Cloudflare pool (when refreshMain=true) and pulls any
// configured extra IP/CIDR feed URLs, merging them into the active acceleration pool.
func (p *CloudflarePool) RefreshWithFeeds(ctx context.Context, cfg v1.ProbeConfig, extraFeedURLs []string, refreshMain bool) (poolSize int, warnings []string, err error) {
	var mainErr error
	if refreshMain {
		_ = p.resolveBasePool(ctx, cfg, true)
		p.mu.Lock()
		if p.lastError != "" {
			mainErr = fmt.Errorf("primary pool refresh: %s", p.lastError)
		}
		p.mu.Unlock()
	}

	var fetchedExtra []string
	var feedErrors []string
	feedOK := 0
	for _, rawURL := range extraFeedURLs {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			continue
		}
		body, ferr := fetchBoundedText(ctx, u, maxCloudflareListBytes)
		if ferr != nil {
			feedErrors = append(feedErrors, fmt.Sprintf("%s: %v", u, ferr))
			continue
		}
		parsed := sampleCIDRList(body, 64)
		if len(parsed) == 0 {
			feedErrors = append(feedErrors, fmt.Sprintf("%s: no valid IPs or CIDRs", u))
			continue
		}
		feedOK++
		fetchedExtra = append(fetchedExtra, parsed...)
	}

	p.mu.Lock()
	if len(extraFeedURLs) == 0 {
		p.extraFeedIPs = nil
	} else if len(fetchedExtra) > 0 {
		p.extraFeedIPs = SanitizeCustomIPs(fetchedExtra)
		p.updatedAt = time.Now().UTC()
	}
	p.mu.Unlock()

	st := p.Status(cfg)
	warnings = append(warnings, feedErrors...)
	if mainErr != nil {
		warnings = append([]string{mainErr.Error()}, warnings...)
	}
	// Report a hard error only when every requested remote source failed.
	if (refreshMain && mainErr != nil) && (len(extraFeedURLs) == 0 || feedOK == 0) {
		return st.PoolSize, warnings, mainErr
	}
	if !refreshMain && len(extraFeedURLs) > 0 && feedOK == 0 && len(feedErrors) > 0 {
		return st.PoolSize, warnings, fmt.Errorf("all %d custom IP feeds failed: %s", len(extraFeedURLs), strings.Join(feedErrors, "; "))
	}
	return st.PoolSize, warnings, nil
}

// SanitizeCustomIPs normalizes user-supplied IP / ip:port strings (IPv4 & IPv6),
// rejects non-public/loopback/private/link-local addresses, and deduplicates them.
func SanitizeCustomIPs(raw []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range raw {
		norm, ok := netguard.ParseRoutablePublicIP(item)
		if !ok {
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

// Candidates returns merged edge candidates: custom IPs, cloud subscription IPs, custom feed IPs, then sampled base pool.
func (p *CloudflarePool) Candidates(ctx context.Context, cfg v1.ProbeConfig, forceRefresh bool) []string {
	custom := SanitizeCustomIPs(cfg.CloudflareCustomIPs)
	base := p.resolveBasePool(ctx, cfg, forceRefresh)
	extra, sub := p.snapshotDynamicIPs()

	seen := make(map[string]bool, len(custom)+len(sub)+len(extra)+len(base))
	out := make([]string, 0, len(custom)+len(sub)+len(extra)+len(base))
	addAll := func(list []string) {
		for _, ip := range list {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	addAll(custom)
	addAll(sub)
	addAll(extra)
	addAll(base)
	return out
}

func (p *CloudflarePool) snapshotDynamicIPs() (extra []string, sub []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	extra = append([]string(nil), p.extraFeedIPs...)
	keys := make([]string, 0, len(p.subIPs))
	for k := range p.subIPs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sub = append(sub, p.subIPs[k]...)
	}
	return extra, sub
}

// Status returns an observability snapshot of the Cloudflare pool.
func (p *CloudflarePool) Status(cfg v1.ProbeConfig) v1.CloudflarePoolStatus {
	p.mu.Lock()
	base := append([]string(nil), p.baseIPs...)
	extra := append([]string(nil), p.extraFeedIPs...)
	keys := make([]string, 0, len(p.subIPs))
	for k := range p.subIPs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sub []string
	for _, k := range keys {
		sub = append(sub, p.subIPs[k]...)
	}
	origin := p.origin
	updated := p.updatedAt
	lastErr := p.lastError
	p.mu.Unlock()

	custom := SanitizeCustomIPs(cfg.CloudflareCustomIPs)
	merged := make([]string, 0, len(custom)+len(sub)+len(extra)+len(base))
	seen := map[string]bool{}
	for _, list := range [][]string{custom, sub, extra, base} {
		for _, ip := range list {
			if !seen[ip] {
				seen[ip] = true
				merged = append(merged, ip)
			}
		}
	}
	sample := merged
	if len(sample) > 12 {
		sample = sample[:12]
	}
	return v1.CloudflarePoolStatus{
		Enabled:   cfg.CloudflareOptimize,
		Source:    cfg.CloudflareSource,
		Origin:    origin,
		PoolSize:  len(merged),
		CustomIPs: custom,
		SampleIPs: sample,
		UpdatedAt: updated,
		LastError: lastErr,
	}
}

func (p *CloudflarePool) resolveBasePool(ctx context.Context, cfg v1.ProbeConfig, forceRefresh bool) []string {
	p.mu.Lock()
	if !forceRefresh && len(p.baseIPs) > 0 && time.Now().Before(p.memExpires) {
		cp := append([]string(nil), p.baseIPs...)
		p.mu.Unlock()
		return cp
	}
	p.mu.Unlock()

	cacheTTL := time.Duration(cfg.CloudflareCacheDays) * 24 * time.Hour
	if cacheTTL <= 0 {
		cacheTTL = 7 * 24 * time.Hour
	}

	// 1. Check fresh disk cache unless forced.
	var staleDisk []string
	var staleDiskTime time.Time
	if p.cachePath != "" {
		if info, err := os.Stat(p.cachePath); err == nil && info.Size() <= maxCloudflareListBytes {
			if raw, rerr := os.ReadFile(p.cachePath); rerr == nil {
				if parsed := sampleCIDRList(string(raw), 32); len(parsed) > 0 {
					if !forceRefresh && time.Since(info.ModTime()) < cacheTTL {
						p.storeMem(parsed, "cache", info.ModTime(), cfMemTTL, "")
						return parsed
					}
					staleDisk = parsed
					staleDiskTime = info.ModTime()
				}
			}
		}
	}

	// 2. Attempt bounded remote fetch.
	if strings.HasPrefix(cfg.CloudflareSource, "https://") || strings.HasPrefix(cfg.CloudflareSource, "http://") {
		raw, err := fetchBoundedText(ctx, cfg.CloudflareSource, maxCloudflareListBytes)
		if err == nil {
			if parsed := sampleCIDRList(raw, 32); len(parsed) > 0 {
				now := time.Now().UTC()
				saveErr := ""
				if p.cachePath != "" {
					if werr := atomic.WriteFile(p.cachePath, []byte(raw), 0o644); werr != nil {
						saveErr = fmt.Sprintf("cache save failed: %v", werr)
					}
				}
				ttl := cfMemTTL
				if saveErr != "" {
					ttl = cfRetryCooldown
				}
				p.storeMem(parsed, "remote", now, ttl, saveErr)
				return parsed
			}
			err = fmt.Errorf("remote cloudflare list contained no valid IPs/CIDRs")
		}
		// Fallback to stale disk cache or built-in pool.
		if len(staleDisk) > 0 {
			p.storeMem(staleDisk, "cache", staleDiskTime, cfRetryCooldown, err.Error())
			return staleDisk
		}
		p.storeMem(builtinCloudflarePool, "builtin", time.Now().UTC(), cfRetryCooldown, err.Error())
		return append([]string(nil), builtinCloudflarePool...)
	}

	if len(staleDisk) > 0 {
		p.storeMem(staleDisk, "cache", staleDiskTime, cfMemTTL, "")
		return staleDisk
	}
	p.storeMem(builtinCloudflarePool, "builtin", time.Now().UTC(), cfMemTTL, "")
	return append([]string(nil), builtinCloudflarePool...)
}

func (p *CloudflarePool) storeMem(ips []string, origin string, updatedAt time.Time, ttl time.Duration, lastErr string) {
	p.mu.Lock()
	p.baseIPs = append([]string(nil), ips...)
	p.origin = origin
	p.updatedAt = updatedAt
	p.memExpires = time.Now().Add(ttl)
	p.lastError = lastErr
	p.mu.Unlock()
}

func fetchBoundedText(ctx context.Context, rawURL string, limit int64) (string, error) {
	if _, err := netguard.ValidateOutboundURL(rawURL, false); err != nil {
		return "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, cfFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)
	cli := netguard.NewSafeHTTPClient(cfFetchTimeout, 4, false)
	defer cli.CloseIdleConnections()
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(body)) > limit {
		return "", fmt.Errorf("response exceeds %d byte cap", limit)
	}
	return string(body), nil
}

// sampleCIDRList deterministically samples spread-out globally routable edge IPs across CIDR blocks or explicit IPs.
func sampleCIDRList(text string, maxCount int) []string {
	var buckets [][]string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if host, _, err := net.SplitHostPort(line); err == nil {
			line = strings.Trim(host, "[]")
		}
		if addr, err := netip.ParseAddr(line); err == nil {
			if netguard.IsRoutablePublicIP(addr) {
				buckets = append(buckets, []string{addr.Unmap().String()})
			}
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		if prefix.Addr().Is4() {
			base := prefix.Masked().Addr().As4()
			bits := prefix.Bits()
			var ips []string
			offsets := []byte{1, 17, 65, 129}
			for _, off := range offsets {
				cand := base
				if bits <= 24 {
					cand[3] = off
				} else {
					cand[3] = base[3] | (off & ((1 << (32 - bits)) - 1))
				}
				a := netip.AddrFrom4(cand)
				if prefix.Contains(a) && netguard.IsRoutablePublicIP(a) {
					ips = append(ips, a.String())
				}
			}
			if len(ips) > 0 {
				buckets = append(buckets, ips)
			}
		} else if prefix.Addr().Is6() {
			base := prefix.Masked().Addr().As16()
			bits := prefix.Bits()
			var ips []string
			offsets := []byte{1, 17, 65, 129}
			for _, off := range offsets {
				cand := base
				if bits <= 120 {
					cand[15] = off
				} else if bits < 128 {
					cand[15] = base[15] | (off & ((1 << (128 - bits)) - 1))
				}
				a := netip.AddrFrom16(cand)
				if prefix.Contains(a) && netguard.IsRoutablePublicIP(a) {
					ips = append(ips, a.String())
				}
			}
			if len(ips) > 0 {
				buckets = append(buckets, ips)
			}
		}
	}

	seen := map[string]bool{}
	var out []string
	// Round-robin across CIDR buckets for maximum network path diversity.
	for layer := 0; layer < 4 && len(out) < maxCount; layer++ {
		for _, b := range buckets {
			if layer < len(b) {
				ip := b[layer]
				if !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
					if len(out) >= maxCount {
						break
					}
				}
			}
		}
	}
	return out
}
