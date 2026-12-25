package netprobe

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxCloudflareListBytes = 1 << 20 // 1 MiB cap for plain text custom IP feeds
	maxCDNListBytes        = 4 << 20 // 4 MiB cap for public CDN JSON/CIDR lists (e.g. AWS ip-ranges.json)
	maxCDNScannerLineBytes = 1 << 20 // 1 MiB per-line scanner cap
	cfFetchTimeout         = 15 * time.Second
	cfMemTTL               = 5 * time.Minute
	cfRetryCooldown        = 30 * time.Second
	maxSubscriptionFeeds   = 16
)

// ctxMutex is a zero-value-usable, context-aware binary semaphore so canceled background
// loops (IPUpdater, Daemon.Close) never stall indefinitely behind slow network refreshes.
type ctxMutex struct {
	once sync.Once
	ch   chan struct{}
}

func (m *ctxMutex) init() {
	m.once.Do(func() {
		m.ch = make(chan struct{}, 1)
	})
}

func (m *ctxMutex) Lock(ctx context.Context) error {
	m.init()
	if ctx == nil {
		m.ch <- struct{}{}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *ctxMutex) Unlock() {
	m.init()
	<-m.ch
}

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

// Built-in offline fallback edge sample IPs distributed across CF anycast blocks.
var builtinCloudflarePool = []string{
	"104.16.132.229", "104.16.133.229", "104.17.2.81", "104.18.2.161",
	"104.19.128.17", "104.20.1.17", "104.21.1.17", "104.22.1.17",
	"104.24.1.17", "104.25.1.17", "104.26.1.17", "104.27.1.17",
	"162.159.128.17", "162.159.135.42", "162.159.136.234", "162.159.200.17",
	"172.64.144.17", "172.64.155.17", "172.67.1.17", "188.114.96.17",
	"188.114.97.17", "188.114.98.17", "188.114.99.17", "198.41.192.17",
	"2606:4700::6810:84e5", "2606:4700::6810:85e5",
}

// IsCloudflareIP reports whether ip falls inside Cloudflare's official anycast prefixes.
func IsCloudflareIP(ip string) bool {
	return DetectCDNProvider(ip) == CDNProviderCloudflare
}

// CloudflarePool manages remote fetch, disk caching, built-in fallback, extra feed URLs,
// cloud subscription IPs/feeds, and custom IP merging.
type CloudflarePool struct {
	mu             sync.Mutex
	prefixMu       sync.RWMutex
	refreshMu      ctxMutex
	generation     atomic.Uint64
	cachePath      string
	baseIPs        []string
	extraFeedIPs   []string
	subIPs         map[string][]string
	subCDNIPs      map[string]map[string][]string
	subFeeds       map[string][]string
	subFeedIPs     map[string][]string
	origin         string
	updatedAt      time.Time
	memExpires     time.Time
	lastError      string
	providerStates map[string]*cdnProviderRuntime

	digestMu    sync.Mutex
	digestGen   uint64
	digestReady bool
	digestSnap  PoolDigestSnapshot
}

// PoolDigestSnapshot captures deterministic per-provider, dynamic-feed, and combined pool digests.
type PoolDigestSnapshot struct {
	Combined  string
	Dynamic   string
	Providers map[string]string
}

// ChangedProviders returns the sorted list of CDN provider IDs whose sampled candidate pool changed.
func (s PoolDigestSnapshot) ChangedProviders(other PoolDigestSnapshot) []string {
	seen := make(map[string]bool, len(s.Providers)+len(other.Providers))
	var changed []string
	check := func(pid string) {
		if seen[pid] {
			return
		}
		seen[pid] = true
		if s.Providers[pid] != other.Providers[pid] {
			changed = append(changed, pid)
		}
	}
	for _, pid := range cdnProviderOrder {
		check(pid)
	}
	for pid := range s.Providers {
		check(pid)
	}
	for pid := range other.Providers {
		check(pid)
	}
	sort.Strings(changed)
	return changed
}

// Generation returns a monotonically increasing counter bumped on every pool refresh,
// feed update, or provider cache invalidation.
func (p *CloudflarePool) Generation() uint64 {
	if p == nil {
		return 0
	}
	return p.generation.Load()
}

// ContentDigest returns a stable 16-hex-character SHA-256 digest of the pool's active
// sampled base IPs, dynamic feed IPs, subscription IPs, and per-provider sampled edge IPs.
// Results are cached per Generation() and remain identical across restarts when loaded contents match.
func (p *CloudflarePool) ContentDigest() string {
	return p.DigestSnapshot().Combined
}

// ProviderDigest returns the stable 16-hex-character digest for a single CDN provider's sampled pool.
func (p *CloudflarePool) ProviderDigest(providerID string) string {
	pid, ok := NormalizeConfigurableCDNProviderID(providerID)
	if !ok {
		return ""
	}
	return p.DigestSnapshot().Providers[pid]
}

// DynamicDigest returns the stable 16-hex-character digest for custom feed and subscription IPs.
func (p *CloudflarePool) DynamicDigest() string {
	return p.DigestSnapshot().Dynamic
}

// DigestSnapshot returns a generation-cached snapshot of combined, dynamic, and per-provider digests.
func (p *CloudflarePool) DigestSnapshot() PoolDigestSnapshot {
	if p == nil {
		return PoolDigestSnapshot{}
	}
	gen := p.generation.Load()
	p.digestMu.Lock()
	if p.digestReady && p.digestGen == gen {
		snap := cloneDigestSnapshot(p.digestSnap)
		p.digestMu.Unlock()
		return snap
	}
	p.digestMu.Unlock()

	p.mu.Lock()
	if p.providerStates == nil {
		p.providerStates = initProviderStates(p.cachePath)
	}
	base := append([]string(nil), p.baseIPs...)
	extra, sub := p.snapshotDynamicIPsLocked()
	provSubIPs := p.snapshotAllProviderSubIPsLocked()
	provIPs := make(map[string][]string, len(p.providerStates))
	allIDs := make([]string, 0, len(p.providerStates))
	seenID := make(map[string]bool, len(cdnProviderOrder))
	for _, pid := range cdnProviderOrder {
		seenID[pid] = true
		allIDs = append(allIDs, pid)
		if rt := p.providerStates[pid]; rt != nil {
			provIPs[pid] = append([]string(nil), rt.baseIPs...)
		}
	}
	var extraIDs []string
	for pid, rt := range p.providerStates {
		if seenID[pid] || rt == nil {
			continue
		}
		extraIDs = append(extraIDs, pid)
		provIPs[pid] = append([]string(nil), rt.baseIPs...)
	}
	sort.Strings(extraIDs)
	allIDs = append(allIDs, extraIDs...)
	p.mu.Unlock()

	hashSorted := func(label string, lists ...[]string) string {
		h := sha256.New()
		_, _ = h.Write([]byte(label))
		_, _ = h.Write([]byte{':'})
		for i, list := range lists {
			if i > 0 {
				_, _ = h.Write([]byte{'|'})
			}
			cp := append([]string(nil), list...)
			sort.Strings(cp)
			for _, s := range cp {
				_, _ = h.Write([]byte(s))
				_, _ = h.Write([]byte{','})
			}
		}
		return hex.EncodeToString(h.Sum(nil))[:16]
	}

	dynDigest := hashSorted("dyn", extra, sub)
	provDigests := make(map[string]string, len(allIDs))
	comb := sha256.New()
	_, _ = comb.Write([]byte("dyn=" + dynDigest + "\n"))
	for _, pid := range allIDs {
		var d string
		if pid == CDNProviderCloudflare {
			d = hashSorted("cf", base, provIPs[pid])
		} else if len(provSubIPs[pid]) > 0 {
			d = hashSorted("ip:"+pid, provIPs[pid], provSubIPs[pid])
		} else {
			d = hashSorted("ip:"+pid, provIPs[pid])
		}
		provDigests[pid] = d
		_, _ = comb.Write([]byte(pid + "=" + d + "\n"))
	}
	snap := PoolDigestSnapshot{
		Combined:  hex.EncodeToString(comb.Sum(nil))[:16],
		Dynamic:   dynDigest,
		Providers: provDigests,
	}

	p.digestMu.Lock()
	if p.generation.Load() == gen {
		p.digestGen = gen
		p.digestSnap = cloneDigestSnapshot(snap)
		p.digestReady = true
	}
	p.digestMu.Unlock()
	return snap
}

func cloneDigestSnapshot(in PoolDigestSnapshot) PoolDigestSnapshot {
	out := PoolDigestSnapshot{
		Combined: in.Combined,
		Dynamic:  in.Dynamic,
	}
	if len(in.Providers) > 0 {
		out.Providers = make(map[string]string, len(in.Providers))
		for k, v := range in.Providers {
			out.Providers[k] = v
		}
	}
	return out
}

// NewCloudflarePool constructs a Cloudflare edge optimizer pool backed by cachePath,
// hydrating any valid on-disk provider cache snapshots so ContentDigest() and live prefix
// detection are consistent immediately after restart.
func NewCloudflarePool(cachePath string) *CloudflarePool {
	p := &CloudflarePool{
		cachePath:      cachePath,
		origin:         "builtin",
		baseIPs:        append([]string(nil), builtinCloudflarePool...),
		subIPs:         make(map[string][]string),
		subCDNIPs:      make(map[string]map[string][]string),
		subFeeds:       make(map[string][]string),
		subFeedIPs:     make(map[string][]string),
		providerStates: initProviderStates(cachePath),
	}
	p.hydrateDiskCache()
	return p
}

func (p *CloudflarePool) hydrateDiskCache() {
	if p == nil || strings.TrimSpace(p.cachePath) == "" {
		return
	}
	for _, pid := range cdnProviderOrder {
		rt := p.providerStates[pid]
		if rt == nil || rt.cachePath == "" {
			continue
		}
		info, err := os.Lstat(rt.cachePath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		raw, rerr := atomicfs.ReadBoundedRegularFile(rt.cachePath, maxCDNListBytes)
		if rerr != nil {
			continue
		}
		parsedIPs, parsedPrefixes := parseProviderPublicList(pid, string(raw))
		if len(parsedIPs) == 0 {
			continue
		}
		if len(parsedPrefixes) > maxLivePrefixesPerProvider {
			parsedPrefixes = parsedPrefixes[:maxLivePrefixesPerProvider]
		}
		modTime := info.ModTime().UTC()
		rt.baseIPs = parsedIPs
		rt.livePrefixes = parsedPrefixes
		rt.origin = "cache"
		rt.updatedAt = modTime
		// Leave memExpires zero so the first lookup still checks cacheTTL and refreshes if expired.
		if pid == CDNProviderCloudflare {
			p.baseIPs = append([]string(nil), parsedIPs...)
			p.origin = "cache"
			p.updatedAt = modTime
		}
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
	p.generation.Add(1)
}

// SetSubscriptionCDNIPs registers or clears per-provider custom acceleration edge IPs owned by a cloud subscription.
func (p *CloudflarePool) SetSubscriptionCDNIPs(subID string, raw map[string][]string) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return
	}
	cleaned := SanitizeCDNCustomIPs(raw)
	p.mu.Lock()
	if p.subCDNIPs == nil {
		p.subCDNIPs = make(map[string]map[string][]string)
	}
	if len(cleaned) == 0 {
		delete(p.subCDNIPs, subID)
	} else {
		p.subCDNIPs[subID] = cleaned
	}
	p.mu.Unlock()
	p.generation.Add(1)
}

func sanitizeSubscriptionFeedURLs(feedURLs []string) []string {
	var cleaned []string
	seen := make(map[string]bool, len(feedURLs))
	for _, raw := range feedURLs {
		if len(cleaned) >= maxSubscriptionFeeds {
			break
		}
		u := strings.TrimSpace(raw)
		if u == "" || seen[u] {
			continue
		}
		if _, err := netguard.ValidateOutboundURL(u, false); err != nil {
			continue
		}
		seen[u] = true
		cleaned = append(cleaned, u)
	}
	return cleaned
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

// SetSubscriptionFeeds registers or clears remote IP/CIDR feed URLs declared by a cloud subscription.
// Enforces ValidateOutboundURL and a 16-feed cap defensively, and clears cached subFeedIPs[subID]
// whenever the URL set changes so deleted or replaced feeds never leave stale IPs behind.
func (p *CloudflarePool) SetSubscriptionFeeds(subID string, feedURLs []string) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return
	}
	cleaned := sanitizeSubscriptionFeedURLs(feedURLs)
	p.mu.Lock()
	if p.subFeeds == nil {
		p.subFeeds = make(map[string][]string)
	}
	if p.subFeedIPs == nil {
		p.subFeedIPs = make(map[string][]string)
	}
	if len(cleaned) == 0 {
		delete(p.subFeeds, subID)
		delete(p.subFeedIPs, subID)
	} else {
		if !stringSlicesEqual(p.subFeeds[subID], cleaned) {
			delete(p.subFeedIPs, subID)
		}
		p.subFeeds[subID] = cleaned
	}
	p.mu.Unlock()
	p.generation.Add(1)
}

// AllSubscriptionFeeds returns a deduplicated sorted list of all active subscription IP feed URLs.
func (p *CloudflarePool) AllSubscriptionFeeds() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, feeds := range p.subFeeds {
		for _, u := range feeds {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	sort.Strings(out)
	return out
}

func fetchFeedList(ctx context.Context, urls []string) (ips []string, okCount int, warnings []string) {
	var fetched []string
	for _, u := range urls {
		if ctx.Err() != nil {
			break
		}
		body, ferr := fetchBoundedText(ctx, u, maxCloudflareListBytes, "")
		if ferr != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", u, ferr))
			continue
		}
		parsed := sampleCIDRList(body, 64)
		if len(parsed) == 0 {
			warnings = append(warnings, fmt.Sprintf("%s: no valid IPs or CIDRs", u))
			continue
		}
		okCount++
		fetched = append(fetched, parsed...)
	}
	return SanitizeCustomIPs(fetched), okCount, warnings
}

// RefreshSubscriptionFeeds fetches and samples IP/CIDR feeds declared by subID immediately
// and stores them exclusively under subFeedIPs[subID].
func (p *CloudflarePool) RefreshSubscriptionFeeds(ctx context.Context, subID string, feedURLs []string) (int, []string) {
	subID = strings.TrimSpace(subID)
	p.SetSubscriptionFeeds(subID, feedURLs)
	cleanedURLs := sanitizeSubscriptionFeedURLs(feedURLs)
	if subID == "" || len(cleanedURLs) == 0 {
		return 0, nil
	}
	cleanedIPs, _, warnings := fetchFeedList(ctx, cleanedURLs)
	p.mu.Lock()
	if p.subFeedIPs == nil {
		p.subFeedIPs = make(map[string][]string)
	}
	if stringSlicesEqual(p.subFeeds[subID], cleanedURLs) {
		if len(cleanedIPs) > 0 {
			p.subFeedIPs[subID] = cleanedIPs
			p.updatedAt = time.Now().UTC()
			p.generation.Add(1)
		}
	}
	p.mu.Unlock()
	return len(cleanedIPs), warnings
}

// RefreshRegisteredSubscriptionFeeds refreshes all currently registered subscription feed URLs
// directly into their per-subscription p.subFeedIPs[subID] buckets (never polluting extraFeedIPs).
func (p *CloudflarePool) RefreshRegisteredSubscriptionFeeds(ctx context.Context) (feedCount int, okFeeds int, warnings []string) {
	p.mu.Lock()
	snapshot := make(map[string][]string, len(p.subFeeds))
	ids := make([]string, 0, len(p.subFeeds))
	for id, urls := range p.subFeeds {
		if len(urls) == 0 {
			continue
		}
		ids = append(ids, id)
		snapshot[id] = append([]string(nil), urls...)
	}
	p.mu.Unlock()

	sort.Strings(ids)
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		urls := snapshot[id]
		feedCount += len(urls)
		cleanedIPs, okCount, warns := fetchFeedList(ctx, urls)
		okFeeds += okCount
		warnings = append(warnings, warns...)

		p.mu.Lock()
		if stringSlicesEqual(p.subFeeds[id], urls) && len(cleanedIPs) > 0 {
			if p.subFeedIPs == nil {
				p.subFeedIPs = make(map[string][]string)
			}
			p.subFeedIPs[id] = cleanedIPs
			p.updatedAt = time.Now().UTC()
			p.generation.Add(1)
		}
		p.mu.Unlock()
	}
	return feedCount, okFeeds, warnings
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
		body, ferr := fetchBoundedText(ctx, u, maxCloudflareListBytes, "")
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
		if len(p.extraFeedIPs) > 0 {
			p.extraFeedIPs = nil
			p.generation.Add(1)
		}
	} else if len(fetchedExtra) > 0 {
		p.extraFeedIPs = SanitizeCustomIPs(fetchedExtra)
		p.updatedAt = time.Now().UTC()
		p.generation.Add(1)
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
	custom := CDNProviderCustomIPs(cfg, CDNProviderCloudflare)
	base := p.resolveBasePool(ctx, cfg, forceRefresh)
	extra, sub := p.snapshotDynamicIPs()

	return dedupStrings(custom, sub, extra, base)
}

func (p *CloudflarePool) snapshotDynamicIPsLocked() (extra []string, sub []string) {
	extra = append([]string(nil), p.extraFeedIPs...)
	keySet := make(map[string]bool, len(p.subIPs)+len(p.subCDNIPs)+len(p.subFeedIPs))
	for k := range p.subIPs {
		keySet[k] = true
	}
	for k, provMap := range p.subCDNIPs {
		if len(provMap[CDNProviderCloudflare]) > 0 {
			keySet[k] = true
		}
	}
	for k := range p.subFeedIPs {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sub = append(sub, p.subIPs[k]...)
		if provMap := p.subCDNIPs[k]; provMap != nil {
			sub = append(sub, provMap[CDNProviderCloudflare]...)
		}
		sub = append(sub, p.subFeedIPs[k]...)
	}
	if len(sub) > 1 {
		sub = dedupStrings(sub)
	}
	return extra, sub
}

func (p *CloudflarePool) snapshotProviderSubIPsLocked(pid string) []string {
	if len(p.subCDNIPs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(p.subCDNIPs))
	for subID, provMap := range p.subCDNIPs {
		if len(provMap[pid]) > 0 {
			keys = append(keys, subID)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	var out []string
	for _, subID := range keys {
		out = append(out, p.subCDNIPs[subID][pid]...)
	}
	return dedupStrings(out)
}

func (p *CloudflarePool) snapshotProviderSubIPs(pid string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotProviderSubIPsLocked(pid)
}

func (p *CloudflarePool) snapshotAllProviderSubIPsLocked() map[string][]string {
	if len(p.subCDNIPs) == 0 {
		return nil
	}
	out := make(map[string][]string, len(cdnProviderOrder))
	for _, pid := range cdnProviderOrder {
		if ips := p.snapshotProviderSubIPsLocked(pid); len(ips) > 0 {
			out[pid] = ips
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *CloudflarePool) snapshotDynamicIPs() (extra []string, sub []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapshotDynamicIPsLocked()
}

// Status returns an observability snapshot of the Cloudflare and multi-provider CDN edge pools.
func (p *CloudflarePool) Status(cfg v1.ProbeConfig) v1.CloudflarePoolStatus {
	p.mu.Lock()
	base := append([]string(nil), p.baseIPs...)
	extra, sub := p.snapshotDynamicIPsLocked()
	provSubIPs := p.snapshotAllProviderSubIPsLocked()
	origin := p.origin
	updated := p.updatedAt
	lastErr := p.lastError
	provSnaps := p.snapshotProviderStatesLocked()
	p.mu.Unlock()

	custom := CDNProviderCustomIPs(cfg, CDNProviderCloudflare)
	merged := dedupStrings(custom, sub, extra, base)
	sample := merged
	if len(sample) > 12 {
		sample = sample[:12]
	}
	cfSource := effectiveProviderSource(CDNProviderCloudflare, cfg)
	return v1.CloudflarePoolStatus{
		Enabled:   cfg.CloudflareOptimize,
		Source:    cfSource,
		Origin:    origin,
		PoolSize:  len(merged),
		CustomIPs: custom,
		SampleIPs: sample,
		Providers: buildProviderStatuses(cfg, custom, merged, origin, updated, lastErr, provSnaps, provSubIPs),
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

	if err := p.refreshMu.Lock(ctx); err != nil {
		p.mu.Lock()
		cp := append([]string(nil), p.baseIPs...)
		p.mu.Unlock()
		return cp
	}
	defer p.refreshMu.Unlock()

	// Double-check after acquiring refreshMu so concurrent cold-start callers share one fetch/write.
	p.mu.Lock()
	if p.providerStates == nil {
		p.providerStates = initProviderStates(p.cachePath)
	}
	cfRT := p.providerStates[CDNProviderCloudflare]
	if !forceRefresh && len(p.baseIPs) > 0 && time.Now().Before(p.memExpires) {
		cp := append([]string(nil), p.baseIPs...)
		p.mu.Unlock()
		return cp
	}
	var startEpoch uint64
	if cfRT != nil {
		startEpoch = cfRT.invalidationEpoch.Load()
	}
	p.mu.Unlock()

	currentBase := func() []string {
		p.mu.Lock()
		defer p.mu.Unlock()
		return append([]string(nil), p.baseIPs...)
	}

	cacheTTL := time.Duration(cfg.CloudflareCacheDays) * 24 * time.Hour
	if cacheTTL <= 0 {
		cacheTTL = 7 * 24 * time.Hour
	}

	// 1. Check fresh disk cache unless forced.
	var staleDisk []string
	var stalePrefixes []netip.Prefix
	var staleDiskTime time.Time
	if p.cachePath != "" {
		if info, err := os.Lstat(p.cachePath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			if raw, rerr := atomicfs.ReadBoundedRegularFile(p.cachePath, maxCDNListBytes); rerr == nil {
				if parsed, parsedPrefixes := parseProviderPublicList(CDNProviderCloudflare, string(raw)); len(parsed) > 0 {
					if !forceRefresh && time.Since(info.ModTime()) < cacheTTL {
						if !p.storeMemIfEpoch(startEpoch, parsed, parsedPrefixes, "cache", info.ModTime().UTC(), cfMemTTL, "") {
							return currentBase()
						}
						return parsed
					}
					staleDisk = parsed
					stalePrefixes = parsedPrefixes
					staleDiskTime = info.ModTime().UTC()
				}
			}
		}
	}

	// 2. Attempt bounded remote fetch.
	cfSource := effectiveProviderSource(CDNProviderCloudflare, cfg)
	if isHTTPURL(cfSource) {
		raw, err := fetchBoundedText(ctx, cfSource, maxCDNListBytes, "")
		if err == nil {
			if spec := cdnProviderByID[CDNProviderCloudflare]; spec != nil && spec.defaultIPv6Source != "" && cfSource == spec.defaultSource && ctx.Err() == nil {
				if rawV6, v6Err := fetchBoundedText(ctx, spec.defaultIPv6Source, maxCDNListBytes, ""); v6Err == nil && strings.TrimSpace(rawV6) != "" {
					if int64(len(raw)+1+len(rawV6)) <= maxCDNListBytes {
						raw = raw + "\n" + rawV6
					}
				}
			}
			if parsed, parsedPrefixes := parseProviderPublicList(CDNProviderCloudflare, raw); len(parsed) > 0 {
				if cfRT != nil && cfRT.invalidationEpoch.Load() != startEpoch {
					return currentBase()
				}
				now := time.Now().UTC()
				saveErr := ""
				if p.cachePath != "" {
					if werr := atomicfs.WritePrivateFile(p.cachePath, []byte(raw)); werr != nil {
						saveErr = fmt.Sprintf("cache save failed: %v", werr)
					}
				}
				ttl := cfMemTTL
				if saveErr != "" {
					ttl = cfRetryCooldown
				}
				if !p.storeMemIfEpoch(startEpoch, parsed, parsedPrefixes, "remote", now, ttl, saveErr) {
					if p.cachePath != "" && atomicfs.VerifySafeRegularOrAbsent(p.cachePath) == nil {
						_ = os.Remove(p.cachePath)
					}
					return currentBase()
				}
				return parsed
			}
			err = fmt.Errorf("remote cloudflare list contained no valid IPs/CIDRs")
		}
		if ctx.Err() != nil {
			return currentBase()
		}
		// Fallback to stale disk cache or built-in pool.
		if len(staleDisk) > 0 {
			if !p.storeMemIfEpoch(startEpoch, staleDisk, stalePrefixes, "cache", staleDiskTime, cfRetryCooldown, err.Error()) {
				return currentBase()
			}
			return staleDisk
		}
		if !p.storeMemIfEpoch(startEpoch, builtinCloudflarePool, nil, "builtin", time.Now().UTC(), cfRetryCooldown, err.Error()) {
			return currentBase()
		}
		return append([]string(nil), builtinCloudflarePool...)
	}

	if len(staleDisk) > 0 {
		if !p.storeMemIfEpoch(startEpoch, staleDisk, stalePrefixes, "cache", staleDiskTime, cfMemTTL, "") {
			return currentBase()
		}
		return staleDisk
	}
	if !p.storeMemIfEpoch(startEpoch, builtinCloudflarePool, nil, "builtin", time.Now().UTC(), cfMemTTL, "") {
		return currentBase()
	}
	return append([]string(nil), builtinCloudflarePool...)
}

func (p *CloudflarePool) storeMemIfEpoch(expectedEpoch uint64, ips []string, prefixes []netip.Prefix, origin string, updatedAt time.Time, ttl time.Duration, lastErr string) bool {
	exp := time.Now().Add(ttl)
	p.mu.Lock()
	if p.providerStates == nil {
		p.providerStates = initProviderStates(p.cachePath)
	}
	cfRT := p.providerStates[CDNProviderCloudflare]
	if cfRT != nil && cfRT.invalidationEpoch.Load() != expectedEpoch {
		p.mu.Unlock()
		return false
	}
	p.baseIPs = append([]string(nil), ips...)
	p.origin = origin
	p.updatedAt = updatedAt
	p.memExpires = exp
	p.lastError = lastErr
	if cfRT != nil {
		cfRT.baseIPs = append([]string(nil), ips...)
		cfRT.origin = origin
		cfRT.updatedAt = updatedAt
		cfRT.memExpires = exp
		cfRT.lastError = lastErr
	}
	p.mu.Unlock()

	if cfRT != nil {
		p.prefixMu.Lock()
		if cfRT.invalidationEpoch.Load() == expectedEpoch {
			if len(prefixes) > 0 {
				if len(prefixes) > maxLivePrefixesPerProvider {
					prefixes = prefixes[:maxLivePrefixesPerProvider]
				}
				cfRT.livePrefixes = append([]netip.Prefix(nil), prefixes...)
			} else {
				cfRT.livePrefixes = nil
			}
		}
		p.prefixMu.Unlock()
	}
	p.generation.Add(1)
	return true
}

func fetchBoundedText(ctx context.Context, rawURL string, limit int64, accept string) (string, error) {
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
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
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

// sampleCIDRList deterministically samples spread-out globally routable edge IPs across CIDR blocks or explicit IPs,
// interleaving IPv4 and IPv6 buckets so neither family starves the other before maxCount truncation.
func sampleCIDRList(text string, maxCount int) []string {
	if maxCount <= 0 {
		return nil
	}
	var v4Buckets [][]string
	var v6Buckets [][]string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), maxCDNScannerLineBytes)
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
				u := addr.Unmap()
				if u.Is4() {
					v4Buckets = append(v4Buckets, []string{u.String()})
				} else {
					v6Buckets = append(v6Buckets, []string{u.String()})
				}
			}
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 || bits > 32 {
				continue
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits).Masked()
		}
		if prefix.Addr().Is4() {
			base := prefix.Addr().As4()
			bits := prefix.Bits()
			var ips []string
			// Start at .2 rather than .1 so sampled IPv4 addresses avoid network/gateway
			// addresses while keeping explicit /31 and /32 prefixes untouched.
			// For blocks larger than /24, spread samples across distinct /24s inside the block.
			offsets := []byte{2, 17, 65, 129}
			var slash24Steps [4]int
			if bits < 24 {
				num24 := 1 << (24 - bits)
				if num24 > 1 {
					slash24Steps = [4]int{0, 1, num24 / 2, num24 - 1}
				}
			}
			seenLocal := map[string]bool{}
			for i, off := range offsets {
				cand := base
				if bits <= 24 {
					if step := slash24Steps[i]; step > 0 {
						baseInt := (uint32(base[0]) << 24) | (uint32(base[1]) << 16) | (uint32(base[2]) << 8)
						nextInt := baseInt + uint32(step)<<8
						cand[0] = byte(nextInt >> 24)
						cand[1] = byte(nextInt >> 16)
						cand[2] = byte(nextInt >> 8)
					}
					cand[3] = off
				} else if bits < 32 {
					hostMask := byte((1 << (32 - bits)) - 1)
					cand[3] = base[3] | (off & hostMask)
					if bits <= 30 {
						host := cand[3] & hostMask
						if host == 0 || host == 1 || host == hostMask {
							continue
						}
					}
				}
				if bits <= 30 && (cand[3] == 0 || cand[3] == 1) {
					continue
				}
				a := netip.AddrFrom4(cand)
				if prefix.Contains(a) && netguard.IsRoutablePublicIP(a) {
					s := a.String()
					if !seenLocal[s] {
						seenLocal[s] = true
						ips = append(ips, s)
					}
				}
			}
			if len(ips) > 0 {
				v4Buckets = append(v4Buckets, ips)
			}
		} else if prefix.Addr().Is6() {
			base := prefix.Addr().As16()
			bits := prefix.Bits()
			var ips []string
			offsets := []byte{1, 17, 65, 129}
			seenLocal := map[string]bool{}
			for i, off := range offsets {
				cand := base
				if bits <= 48 && i > 0 {
					cand[7] = byte(i * 17)
				}
				if bits <= 120 {
					cand[15] = off
				} else if bits < 128 {
					cand[15] = base[15] | (off & ((1 << (128 - bits)) - 1))
				}
				a := netip.AddrFrom16(cand)
				if prefix.Contains(a) && netguard.IsRoutablePublicIP(a) {
					s := a.Unmap().String()
					if !seenLocal[s] {
						seenLocal[s] = true
						ips = append(ips, s)
					}
				}
			}
			if len(ips) > 0 {
				v6Buckets = append(v6Buckets, ips)
			}
		}
	}

	if err := sc.Err(); err != nil {
		return nil
	}

	seen := map[string]bool{}
	var out []string
	appendFrom := func(buckets [][]string, limit int) {
		added := 0
		for layer := 0; layer < 4 && added < limit && len(out) < maxCount; layer++ {
			for _, b := range buckets {
				if layer < len(b) {
					ip := b[layer]
					if !seen[ip] {
						seen[ip] = true
						out = append(out, ip)
						added++
						if added >= limit || len(out) >= maxCount {
							break
						}
					}
				}
			}
		}
	}
	if len(v4Buckets) > 0 && len(v6Buckets) > 0 {
		v6Quota := maxCount / 4
		if v6Quota < 2 {
			v6Quota = 2
		}
		v4Quota := maxCount - v6Quota
		appendFrom(v4Buckets, v4Quota)
		appendFrom(v6Buckets, v6Quota)
		if len(out) < maxCount {
			appendFrom(v4Buckets, maxCount-len(out))
		}
		if len(out) < maxCount {
			appendFrom(v6Buckets, maxCount-len(out))
		}
	} else if len(v4Buckets) > 0 {
		appendFrom(v4Buckets, maxCount)
	} else {
		appendFrom(v6Buckets, maxCount)
	}
	return out
}
