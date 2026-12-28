package resolver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// detachedValueContext preserves cancellation and deadlines while stripping attached context
// values (such as caller httptrace.ClientTrace hooks) so outbound DoH HTTP requests never
// leak resolver connection telemetry into an enclosing HTTP proxy request trace.
type detachedValueContext struct {
	parent context.Context
}

func (c detachedValueContext) Deadline() (time.Time, bool) { return c.parent.Deadline() }
func (c detachedValueContext) Done() <-chan struct{}       { return c.parent.Done() }
func (c detachedValueContext) Err() error                  { return c.parent.Err() }
func (c detachedValueContext) Value(any) any               { return nil }

func stripContextValues(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return detachedValueContext{parent: ctx}
}

const (
	minCacheTTL        = 30 * time.Second
	maxCacheTTL        = 5 * time.Minute
	negCacheTTL        = 30 * time.Second
	echMinCacheTTL     = 30 * time.Second
	echMaxCacheTTL     = 10 * time.Minute
	echNegCacheTTL     = 30 * time.Second
	echDefaultRetryTTL = 5 * time.Minute
	maxECHCacheEntries = 512
	maxECHConfigBytes  = 16384
	maxDNSBodySize     = 64 * 1024
	maxCacheEntries    = 2048
	maxDoTIdleConns    = 4
	dotIdleTTL         = 30 * time.Second
	familyGraceWait    = 250 * time.Millisecond
)

var (
	errResolverClosed = errors.New("DNS resolver is closed")
	errNXDomain       = errors.New("DNS RCODE 3")
)

// Result holds merged deduplicated public IPs and per-resolver telemetry.
type Result struct {
	Domain         string
	IPs            []string
	TTL            time.Duration
	SystemFallback bool
	Stats          []v1.ResolverNodeResult
	FromCache      bool
}

type cacheEntry struct {
	result    Result
	nxdomain  bool
	storedAt  time.Time
	expiresAt time.Time
}

type pooledDoTConn struct {
	conn   *tls.Conn
	idleAt time.Time
}

type inflightCall struct {
	done chan struct{}
	res  Result
	err  error
}

type echCacheEntry struct {
	configList []byte
	expiresAt  time.Time
}

type echInflightCall struct {
	done       chan struct{}
	configList []byte
	err        error
}

// Cascade executes tiered concurrent DNS queries (DoH+DoT -> UDP -> System)
// with early-exit quorum, singleflight deduplication, and TTL-aware caching.
type Cascade struct {
	resolvers        []v1.ResolverConfig
	fallbackToSystem bool
	preferFamily     string
	concurrency      int
	sem              chan struct{}
	nodeTimeout      time.Duration
	earlyExit        time.Duration
	httpClient       *http.Client
	customHTTP       bool
	dialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	dotTLSConfig     *tls.Config // overridable in tests
	policy           netguard.Policy
	closeCtx         context.Context
	closeCancel      context.CancelFunc

	mu          sync.Mutex
	closed      bool
	cache       map[string]cacheEntry
	inflight    map[string]*inflightCall
	echCache    map[string]echCacheEntry
	echInflight map[string]*echInflightCall
	dotPool     map[string][]pooledDoTConn
	cacheHits   atomic.Int64
	cacheMisses atomic.Int64
}

// Options configures a Cascade resolver instance.
type Options struct {
	Resolvers         []v1.ResolverConfig
	FallbackToSystem  bool
	PreferFamily      string
	Concurrency       int
	NodeTimeout       time.Duration
	EarlyExit         time.Duration
	OutboundInterface string
	HTTPClient        *http.Client
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
	DoTTLSConfig      *tls.Config
	AllowLoopback     bool // test-only policy override for local mock DNS servers
}

// NewCascade builds a tiered DNS resolver cascade protected by netguard SSRF controls.
func NewCascade(opts Options) *Cascade {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.NodeTimeout <= 0 {
		opts.NodeTimeout = 2500 * time.Millisecond
	}
	if opts.EarlyExit < 0 {
		opts.EarlyExit = 0
	}
	policy := netguard.Policy{
		AllowLoopback:     opts.AllowLoopback,
		OutboundInterface: strings.TrimSpace(opts.OutboundInterface),
	}
	hc := opts.HTTPClient
	customHTTP := hc != nil
	if hc == nil {
		// Strict SSRF-protected DoH client with zero redirects and HTTPS-only policy (unless loopback test policy enabled).
		hc = policy.NewSafeHTTPClient(opts.NodeTimeout, 0, opts.AllowLoopback)
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		dialFn = policy.SafeDialContext(opts.NodeTimeout)
	}
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &Cascade{
		resolvers:        append([]v1.ResolverConfig(nil), opts.Resolvers...),
		fallbackToSystem: opts.FallbackToSystem,
		preferFamily:     strings.ToLower(strings.TrimSpace(opts.PreferFamily)),
		concurrency:      opts.Concurrency,
		sem:              make(chan struct{}, opts.Concurrency),
		nodeTimeout:      opts.NodeTimeout,
		earlyExit:        opts.EarlyExit,
		httpClient:       hc,
		customHTTP:       customHTTP,
		dialContext:      dialFn,
		dotTLSConfig:     opts.DoTTLSConfig,
		policy:           policy,
		closeCtx:         closeCtx,
		closeCancel:      closeCancel,
		cache:            make(map[string]cacheEntry),
		inflight:         make(map[string]*inflightCall),
		echCache:         make(map[string]echCacheEntry),
		echInflight:      make(map[string]*echInflightCall),
		dotPool:          make(map[string][]pooledDoTConn),
	}
}

// Close cancels any in-flight singleflight lookups and closes idle HTTP connections owned by this Cascade.
func (c *Cascade) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	cancel := c.closeCancel
	idle := c.takeAllDoTConnsLocked()
	c.mu.Unlock()

	closeTLSConns(idle)
	if cancel != nil {
		cancel()
	}
	if !c.customHTTP && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// CloseIdle closes idle HTTP/DoT connections owned by this Cascade without canceling
// in-flight lookups (used during hot config reloads so active proxy dials can complete cleanly).
func (c *Cascade) CloseIdle() {
	if c == nil {
		return
	}
	c.mu.Lock()
	idle := c.takeAllDoTConnsLocked()
	c.mu.Unlock()
	closeTLSConns(idle)
	if !c.customHTTP && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// ClearCache purges all cached DNS answers and ECH configurations.
func (c *Cascade) ClearCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.cache)
	clear(c.echCache)
	c.mu.Unlock()
}

func clampECHTTL(d time.Duration, zeroDefault time.Duration) time.Duration {
	if d <= 0 {
		d = zeroDefault
	}
	if d < echMinCacheTTL {
		return echMinCacheTTL
	}
	if d > echMaxCacheTTL {
		return echMaxCacheTTL
	}
	return d
}

func (c *Cascade) putECHCacheLocked(domain string, configList []byte, ttl time.Duration) {
	now := time.Now()
	if len(c.echCache) >= maxECHCacheEntries {
		for k, v := range c.echCache {
			if !now.Before(v.expiresAt) {
				delete(c.echCache, k)
			}
		}
		if len(c.echCache) >= maxECHCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			for k, v := range c.echCache {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(c.echCache, oldestKey)
			}
		}
	}
	var cp []byte
	if len(configList) > 0 {
		cp = append([]byte(nil), configList...)
	}
	c.echCache[domain] = echCacheEntry{
		configList: cp,
		expiresAt:  now.Add(ttl),
	}
}

// UpdateECHConfig stores or refreshes an ECHConfigList for domain (for example, from a TLS
// ECHRejectionError.RetryConfigList) inside the bounded ECH cache with TTL clamped to [30s, 10m].
func (c *Cascade) UpdateECHConfig(domain string, retryConfigList []byte, ttl time.Duration) {
	if c == nil {
		return
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || len(retryConfigList) == 0 || len(retryConfigList) > maxECHConfigBytes {
		return
	}
	c.mu.Lock()
	if !c.closed {
		c.putECHCacheLocked(domain, retryConfigList, clampECHTTL(ttl, echDefaultRetryTTL))
	}
	c.mu.Unlock()
}

// LookupECHConfig queries DNS Type 65 (HTTPS) via encrypted DoH/DoT primary upstreams (falling
// back to UDP if needed) with singleflight deduplication and a bounded 512-entry TTL cache
// (clamped to 30s..10m). Returns (nil, nil) when DNS succeeds with no ECH SvcParam published.
func (c *Cascade) LookupECHConfig(ctx context.Context, domain string) ([]byte, error) {
	if c == nil {
		return nil, errResolverClosed
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return nil, fmt.Errorf("empty domain")
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errResolverClosed
	}
	if ent, ok := c.echCache[domain]; ok && time.Now().Before(ent.expiresAt) {
		var out []byte
		if len(ent.configList) > 0 {
			out = append([]byte(nil), ent.configList...)
		}
		c.mu.Unlock()
		return out, nil
	}
	if call, ok := c.echInflight[domain]; ok {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.done:
			if len(call.configList) > 0 {
				return append([]byte(nil), call.configList...), call.err
			}
			return nil, call.err
		}
	}
	call := &echInflightCall{done: make(chan struct{})}
	c.echInflight[domain] = call
	c.mu.Unlock()

	go func() {
		sfTimeout := c.nodeTimeout * 2
		if sfTimeout < 3*time.Second {
			sfTimeout = 3 * time.Second
		}
		if sfTimeout > 10*time.Second {
			sfTimeout = 10 * time.Second
		}
		sfCtx, cancel := context.WithTimeout(c.closeCtx, sfTimeout)
		defer cancel()

		echCfg, ttl, cacheNeg, err := c.lookupECHUncached(sfCtx, domain)

		c.mu.Lock()
		delete(c.echInflight, domain)
		if !c.closed {
			if err == nil && len(echCfg) > 0 {
				c.putECHCacheLocked(domain, echCfg, clampECHTTL(ttl, echMinCacheTTL))
			} else if cacheNeg && sfCtx.Err() == nil {
				c.putECHCacheLocked(domain, nil, echNegCacheTTL)
			}
		}
		call.configList = echCfg
		call.err = err
		close(call.done)
		c.mu.Unlock()
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-call.done:
		if len(call.configList) > 0 {
			return append([]byte(nil), call.configList...), call.err
		}
		return nil, call.err
	}
}

func (c *Cascade) lookupECHUncached(ctx context.Context, domain string) ([]byte, time.Duration, bool, error) {
	txID, err := randomTxID()
	if err != nil {
		return nil, 0, false, err
	}
	pkt, err := wire.BuildQuery(txID, domain, wire.TypeHTTPS)
	if err != nil {
		return nil, 0, false, err
	}
	rawResp, err := c.ForwardRaw(ctx, pkt)
	if err != nil {
		return nil, 0, false, err
	}
	if len(rawResp) < 12 || binary.BigEndian.Uint16(rawResp[0:2]) != txID {
		return nil, 0, false, wire.ErrTxIDMismatch
	}
	rcode := rawResp[3] & 0x0F
	if rcode == wire.RCodeNXDomain {
		return nil, 0, true, nil
	}
	echCfg, ttlSec, err := wire.ParseHTTPSRecordECH(rawResp)
	if err != nil {
		return nil, 0, false, err
	}
	if len(echCfg) == 0 {
		return nil, 0, true, nil
	}
	return echCfg, time.Duration(ttlSec) * time.Second, false, nil
}

// CacheStats returns cumulative DNS cache hit and miss counts for this Cascade instance.
func (c *Cascade) CacheStats() (hits, misses int64) {
	if c == nil {
		return 0, 0
	}
	return c.cacheHits.Load(), c.cacheMisses.Load()
}

func (c *Cascade) takeAllDoTConnsLocked() []*tls.Conn {
	if len(c.dotPool) == 0 {
		return nil
	}
	var out []*tls.Conn
	for _, list := range c.dotPool {
		for _, item := range list {
			out = append(out, item.conn)
		}
	}
	clear(c.dotPool)
	return out
}

func closeTLSConns(conns []*tls.Conn) {
	for _, conn := range conns {
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func (c *Cascade) getDoTConn(key string) *tls.Conn {
	now := time.Now()
	c.mu.Lock()
	list := c.dotPool[key]
	var expired []*tls.Conn
	var picked *tls.Conn
	for len(list) > 0 {
		last := list[len(list)-1]
		list = list[:len(list)-1]
		if now.Sub(last.idleAt) > dotIdleTTL {
			expired = append(expired, last.conn)
			continue
		}
		picked = last.conn
		break
	}
	if len(list) == 0 {
		delete(c.dotPool, key)
	} else {
		c.dotPool[key] = list
	}
	c.mu.Unlock()
	closeTLSConns(expired)
	return picked
}

func (c *Cascade) putDoTConn(key string, conn *tls.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	if c.closed || len(c.dotPool[key]) >= maxDoTIdleConns {
		c.mu.Unlock()
		_ = conn.Close()
		return
	}
	c.dotPool[key] = append(c.dotPool[key], pooledDoTConn{conn: conn, idleAt: time.Now()})
	c.mu.Unlock()
}

type queryFamilyKey struct{}

// WithPreferFamily selects the address family for this resolution only. Cascades
// are shared between rules and must never be mutated to service an override.
func WithPreferFamily(ctx context.Context, family string) context.Context {
	switch family {
	case "ipv4_only", "ipv6_only", "ipv4", "ipv6", "dual":
		return context.WithValue(ctx, queryFamilyKey{}, family)
	default:
		return ctx
	}
}

func (c *Cascade) family(ctx context.Context) string {
	if f, _ := ctx.Value(queryFamilyKey{}).(string); f != "" {
		return f
	}
	return c.preferFamily
}

// Preserve the ordinary cache key for the configured family. An override must
// not join a different family's in-flight lookup or negative cache entry.
func (c *Cascade) cacheKey(ctx context.Context, domain string) string {
	if f := c.family(ctx); f != c.preferFamily {
		return f + "\x00" + domain
	}
	return domain
}

// ResolveFresh bypasses and removes any cached positive/negative entry for domain and executes
// a fresh uncached lookup, updating the cache when an authoritative answer is obtained.
func (c *Cascade) ResolveFresh(ctx context.Context, domain string) (Result, error) {
	if c == nil {
		return Result{}, errResolverClosed
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return Result{}, fmt.Errorf("empty domain")
	}
	key := c.cacheKey(ctx, domain)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Result{}, errResolverClosed
	}
	delete(c.cache, key)
	c.mu.Unlock()
	c.cacheMisses.Add(1)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopClose := context.AfterFunc(c.closeCtx, cancel)
	defer stopClose()

	res, ttl, nxdomain, err := c.resolveUncached(runCtx, domain)
	c.mu.Lock()
	if !c.closed {
		if err == nil && len(res.IPs) > 0 {
			c.putCacheLocked(key, res, ttl, false)
		} else if nxdomain && len(res.IPs) == 0 && ctx.Err() == nil {
			c.putCacheLocked(key, res, negCacheTTL, true)
		}
	}
	c.mu.Unlock()
	return cloneResult(res), err
}

// Resolve resolves domain through configured tiers with singleflight coalescing and bounded caching.
func (c *Cascade) Resolve(ctx context.Context, domain string) (Result, error) {
	if c == nil {
		return Result{}, errResolverClosed
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return Result{}, fmt.Errorf("empty domain")
	}

	key := c.cacheKey(ctx, domain)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Result{}, errResolverClosed
	}
	if ent, ok := c.cache[key]; ok && time.Now().Before(ent.expiresAt) {
		c.cacheHits.Add(1)
		res := cloneResult(ent.result)
		res.FromCache = true
		if res.TTL > 0 && !ent.storedAt.IsZero() {
			rem := res.TTL - time.Since(ent.storedAt)
			if rem < time.Second {
				rem = time.Second
			}
			res.TTL = rem
		}
		isNX := ent.nxdomain
		c.mu.Unlock()
		if isNX {
			return res, fmt.Errorf("domain %s does not exist (NXDOMAIN)", domain)
		}
		return res, nil
	}
	c.cacheMisses.Add(1)
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-call.done:
			return cloneResult(call.res), call.err
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	// Decouple singleflight execution from the initiating caller's cancellation so other
	// coalesced waiters are not aborted if Caller A cancels early, while bounding it to
	// Cascade.Close() and a strict upper timeout cap so reloads/shutdowns never leak goroutines.
	go func() {
		sfTimeout := c.nodeTimeout * 4
		if sfTimeout < 10*time.Second {
			sfTimeout = 10 * time.Second
		}
		if sfTimeout > 15*time.Second {
			sfTimeout = 15 * time.Second
		}
		sfCtx, cancel := context.WithTimeout(WithPreferFamily(c.closeCtx, c.family(ctx)), sfTimeout)
		defer cancel()

		res, ttl, nxdomain, err := c.resolveUncached(sfCtx, domain)

		c.mu.Lock()
		delete(c.inflight, key)
		if !c.closed {
			if err == nil && len(res.IPs) > 0 {
				c.putCacheLocked(key, res, ttl, false)
			} else if nxdomain && len(res.IPs) == 0 && sfCtx.Err() == nil {
				c.putCacheLocked(key, res, negCacheTTL, true)
			}
		}
		call.res = res
		call.err = err
		close(call.done)
		c.mu.Unlock()
	}()

	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	case <-call.done:
		return cloneResult(call.res), call.err
	}
}

func (c *Cascade) putCacheLocked(domain string, res Result, ttl time.Duration, nxdomain bool) {
	now := time.Now()
	if len(c.cache) >= maxCacheEntries {
		for k, v := range c.cache {
			if !now.Before(v.expiresAt) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= maxCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			for k, v := range c.cache {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(c.cache, oldestKey)
			}
		}
	}
	c.cache[domain] = cacheEntry{
		result:    cloneResult(res),
		nxdomain:  nxdomain,
		storedAt:  now,
		expiresAt: now.Add(clampTTL(ttl)),
	}
}

// Benchmark queries every enabled configured resolver independently without early-exit.
func (c *Cascade) Benchmark(ctx context.Context, domain string) []v1.ResolverNodeResult {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		domain = "store.steampowered.com"
	}
	var enabled []v1.ResolverConfig
	for _, r := range c.resolvers {
		if isResolverEnabled(r) {
			enabled = append(enabled, r)
		}
	}
	out := make([]v1.ResolverNodeResult, len(enabled))
	var wg sync.WaitGroup
	for i, node := range enabled {
		wg.Add(1)
		go func(idx int, n v1.ResolverConfig) {
			defer wg.Done()
			select {
			case c.sem <- struct{}{}:
				defer func() { <-c.sem }()
			case <-ctx.Done():
				name := n.Name
				if name == "" {
					name = n.Address
				}
				out[idx] = v1.ResolverNodeResult{
					Name:    name,
					Type:    strings.ToLower(n.Type),
					Address: n.Address,
					Error:   ctx.Err().Error(),
				}
				return
			}
			stat, _ := c.queryNode(ctx, n, domain)
			out[idx] = stat
		}(i, node)
	}
	wg.Wait()
	return out
}

func (c *Cascade) resolveUncached(ctx context.Context, domain string) (Result, time.Duration, bool, error) {
	var encrypted, plaintext, systemNodes []v1.ResolverConfig
	for _, r := range c.resolvers {
		if !isResolverEnabled(r) {
			continue
		}
		switch strings.ToLower(r.Type) {
		case "doh", "dot":
			encrypted = append(encrypted, r)
		case "udp":
			plaintext = append(plaintext, r)
		case "system":
			systemNodes = append(systemNodes, r)
		}
	}

	var allStats []v1.ResolverNodeResult
	unanimousNX := false
	anyTierChecked := false
	if len(encrypted) > 0 {
		anyTierChecked = true
		ips, stats, ttl, allNX := c.queryTier(ctx, encrypted, domain)
		allStats = append(allStats, stats...)
		if len(ips) > 0 {
			return Result{Domain: domain, IPs: ips, TTL: ttl, Stats: allStats}, ttl, false, nil
		}
		unanimousNX = allNX
	}

	if len(plaintext) > 0 {
		ips, stats, ttl, allNX := c.queryTier(ctx, plaintext, domain)
		allStats = append(allStats, stats...)
		if len(ips) > 0 {
			return Result{Domain: domain, IPs: ips, TTL: ttl, Stats: allStats}, ttl, false, nil
		}
		if !anyTierChecked {
			anyTierChecked = true
			unanimousNX = allNX
		} else {
			unanimousNX = unanimousNX && allNX
		}
	}

	if len(systemNodes) > 0 || c.fallbackToSystem {
		start := time.Now()
		ips, ttl, err := c.querySystem(ctx, domain)
		stat := v1.ResolverNodeResult{
			Name:      "System DNS",
			Type:      "system",
			Address:   "os-default",
			Success:   err == nil && len(ips) > 0,
			LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
			IPs:       ips,
		}
		if err != nil {
			stat.Error = err.Error()
		}
		allStats = append(allStats, stat)
		if len(ips) > 0 {
			return Result{Domain: domain, IPs: ips, TTL: ttl, SystemFallback: true, Stats: allStats}, ttl, false, nil
		}
		if err != nil {
			var dnsErr *net.DNSError
			if !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
				unanimousNX = false
			}
			return Result{Domain: domain, Stats: allStats}, 0, unanimousNX, err
		}
		unanimousNX = false
	}

	if unanimousNX {
		return Result{Domain: domain, Stats: allStats}, 0, true, fmt.Errorf("domain %s does not exist (NXDOMAIN)", domain)
	}
	return Result{Domain: domain, Stats: allStats}, 0, false, fmt.Errorf("no public IPs resolved for %s", domain)
}

func isDomesticResolver(r v1.ResolverConfig) bool {
	checkHost := func(raw string) bool {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return false
		}
		host := raw
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil {
				host = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(raw); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(host, "[]"))
		switch host {
		case "doh.pub", "dot.pub", "dns.pub", "sm2.doh.pub",
			"dns.alidns.com", "doh.360.cn",
			"223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1",
			"119.29.29.29", "1.12.12.12", "120.53.53.53", "2402:4e00::":
			return true
		default:
			return false
		}
	}
	return checkHost(r.Address) || checkHost(r.ServerName)
}

func (c *Cascade) queryTier(ctx context.Context, nodes []v1.ResolverConfig, domain string) ([]string, []v1.ResolverNodeResult, time.Duration, bool) {
	tierCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	hasGlobal := false
	hasDomestic := false
	for _, n := range nodes {
		if isDomesticResolver(n) {
			hasDomestic = true
		} else {
			hasGlobal = true
		}
	}
	requireGlobalForEarlyQuorum := hasGlobal && hasDomestic

	type nodeOut struct {
		stat     v1.ResolverNodeResult
		ttl      time.Duration
		domestic bool
		nxdomain bool
	}
	ch := make(chan nodeOut, len(nodes))

	for _, n := range nodes {
		domestic := isDomesticResolver(n)
		go func(node v1.ResolverConfig, isDom bool) {
			select {
			case c.sem <- struct{}{}:
				defer func() { <-c.sem }()
			case <-tierCtx.Done():
				return
			}
			st, ttl := c.queryNode(tierCtx, node, domain)
			nx := !st.Success && strings.Contains(st.Error, "DNS RCODE 3")
			select {
			case ch <- nodeOut{stat: st, ttl: ttl, domestic: isDom, nxdomain: nx}:
			case <-tierCtx.Done():
			}
		}(n, domestic)
	}

	seen := make(map[string]bool)
	var ips []string
	var stats []v1.ResolverNodeResult
	var minTTL time.Duration
	var earlyTimer *time.Timer
	var earlyCh <-chan time.Time
	successCount := 0
	globalSuccess := 0
	nxCount := 0

	defer func() {
		if earlyTimer != nil {
			earlyTimer.Stop()
		}
	}()

	for received := 0; received < len(nodes); received++ {
		select {
		case out := <-ch:
			stats = append(stats, out.stat)
			if out.nxdomain {
				nxCount++
			}
			if out.stat.Success && len(out.stat.IPs) > 0 {
				successCount++
				if !out.domestic {
					globalSuccess++
				}
				for _, ip := range out.stat.IPs {
					if !seen[ip] {
						seen[ip] = true
						ips = append(ips, ip)
					}
				}
				if out.ttl > 0 && (minTTL == 0 || out.ttl < minTTL) {
					minTTL = out.ttl
				}
				if successCount == 1 && c.earlyExit > 0 && earlyTimer == nil && len(nodes) > 1 {
					earlyTimer = time.NewTimer(c.earlyExit)
					earlyCh = earlyTimer.C
				}
				if successCount >= 2 && len(ips) >= 4 && (!requireGlobalForEarlyQuorum || globalSuccess >= 1) {
					cancel()
					sort.Strings(ips)
					return ips, stats, minTTL, false
				}
			}
		case <-earlyCh:
			cancel()
			sort.Strings(ips)
			return ips, stats, minTTL, false
		case <-ctx.Done():
			cancel()
			sort.Strings(ips)
			return ips, stats, minTTL, false
		}
	}
	sort.Strings(ips)
	allNX := len(ips) == 0 && len(nodes) > 0 && nxCount == len(nodes)
	return ips, stats, minTTL, allNX
}

func (c *Cascade) queryNode(ctx context.Context, node v1.ResolverConfig, domain string) (v1.ResolverNodeResult, time.Duration) {
	qctx, cancel := context.WithTimeout(ctx, c.nodeTimeout)
	defer cancel()

	name := node.Name
	if name == "" {
		name = node.Address
	}
	start := time.Now()
	var (
		ips []string
		ttl time.Duration
		err error
	)
	switch strings.ToLower(node.Type) {
	case "doh":
		ips, ttl, err = c.queryDoH(qctx, node.Address, domain)
	case "dot":
		ips, ttl, err = c.queryDoT(qctx, node.Address, node.ServerName, domain)
	case "udp":
		ips, ttl, err = c.queryUDP(qctx, node.Address, domain)
	case "system":
		ips, ttl, err = c.querySystem(qctx, domain)
	default:
		err = fmt.Errorf("unsupported resolver type %q", node.Type)
	}
	stat := v1.ResolverNodeResult{
		Name:      name,
		Type:      strings.ToLower(node.Type),
		Address:   node.Address,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
		IPs:       ips,
	}
	if err != nil {
		stat.Error = err.Error()
		stat.Success = false
	} else if len(ips) == 0 {
		stat.Error = "no public IP answers"
		stat.Success = false
	} else {
		stat.Success = true
	}
	return stat, ttl
}

func ensureHostPort(addr, defaultPort string) string {
	addr = strings.TrimSpace(addr)
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), defaultPort)
}

func validateResponseQuestion(parsed wire.Response, domain string, qtype uint16) error {
	if parsed.QuestionCount != 1 {
		return fmt.Errorf("DNS question count invalid: got %d want 1", parsed.QuestionCount)
	}
	if parsed.QuestionName == "" || !strings.EqualFold(parsed.QuestionName, domain) {
		return fmt.Errorf("DNS question mismatch: got %q want %q", parsed.QuestionName, domain)
	}
	if parsed.QuestionType != qtype || parsed.QuestionClass != wire.ClassIN {
		return fmt.Errorf("DNS question type/class mismatch: got %d/%d want %d/%d", parsed.QuestionType, parsed.QuestionClass, qtype, wire.ClassIN)
	}
	return nil
}

func (c *Cascade) queryDoH(ctx context.Context, endpoint, domain string) ([]string, time.Duration, error) {
	if !c.customHTTP {
		if _, err := c.policy.ValidateOutboundURL(endpoint, c.policy.AllowLoopback); err != nil {
			return nil, 0, fmt.Errorf("blocked DoH endpoint %q: %w", endpoint, err)
		}
	}
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID, err := randomTxID()
		if err != nil {
			return nil, err
		}
		pkt, err := wire.BuildQuery(txID, domain, qtype)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(stripContextValues(ctx), http.MethodPost, endpoint, bytes.NewReader(pkt))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSBodySize+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxDNSBodySize {
			return nil, fmt.Errorf("DoH response exceeds %d byte cap", maxDNSBodySize)
		}
		parsed, err := wire.ParseResponse(raw, txID)
		if err != nil {
			return nil, err
		}
		if err := validateResponseQuestion(parsed, domain, qtype); err != nil {
			return nil, err
		}
		if parsed.RCode != 0 {
			return nil, rcodeError(parsed.RCode)
		}
		return parsed.Answers, nil
	})
}

func bindConnToContext(ctx context.Context, conn net.Conn) func() {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now().Add(-time.Second))
		_ = conn.Close()
	})
	return func() {
		stop()
	}
}

func (c *Cascade) queryDoT(ctx context.Context, addr, serverName, domain string) ([]string, time.Duration, error) {
	addr = ensureHostPort(addr, "853")
	host, _, _ := net.SplitHostPort(addr)
	if serverName == "" {
		serverName = host
	}
	poolKey := addr + "|" + strings.ToLower(serverName)
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID, err := randomTxID()
		if err != nil {
			return nil, err
		}
		pkt, err := wire.BuildQuery(txID, domain, qtype)
		if err != nil {
			return nil, err
		}
		// Try a pooled idle DoT connection once before establishing a fresh TLS session.
		if reused := c.getDoTConn(poolKey); reused != nil {
			unbind := bindConnToContext(ctx, reused)
			ans, rerr := exchangeStreamDNS(reused, pkt, txID, domain, qtype)
			unbind()
			if rerr == nil {
				c.putDoTConn(poolKey, reused)
				return ans, nil
			}
			_ = reused.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(rerr, errNXDomain) {
				return nil, rerr
			}
		}

		var tlsCfg *tls.Config
		if c.dotTLSConfig != nil {
			tlsCfg = c.dotTLSConfig.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = serverName
			}
		} else {
			tlsCfg = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
		}
		rawConn, err := c.dialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		unbind := bindConnToContext(ctx, tlsConn)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			unbind()
			_ = tlsConn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		ans, err := exchangeStreamDNS(tlsConn, pkt, txID, domain, qtype)
		unbind()
		if err != nil {
			_ = tlsConn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		c.putDoTConn(poolKey, tlsConn)
		return ans, nil
	})
}

func (c *Cascade) queryUDP(ctx context.Context, addr, domain string) ([]string, time.Duration, error) {
	addr = ensureHostPort(addr, "53")
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID, err := randomTxID()
		if err != nil {
			return nil, err
		}
		pkt, err := wire.BuildQuery(txID, domain, qtype)
		if err != nil {
			return nil, err
		}
		conn, err := c.dialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		unbind := bindConnToContext(ctx, conn)
		defer unbind()
		if _, err := conn.Write(pkt); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		parsed, err := wire.ParseResponse(buf[:n], txID)
		if err != nil {
			return nil, err
		}
		if err := validateResponseQuestion(parsed, domain, qtype); err != nil {
			return nil, err
		}
		if parsed.Truncated {
			// Fallback to DNS-over-TCP on TC=1 per RFC 1035; propagate TCP dial/exchange errors instead of returning truncated data.
			tcpConn, terr := c.dialContext(ctx, "tcp", addr)
			if terr != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, fmt.Errorf("DNS TCP fallback after truncated UDP response failed: %w", terr)
			}
			defer tcpConn.Close()
			unbindTCP := bindConnToContext(ctx, tcpConn)
			defer unbindTCP()
			ans, err := exchangeStreamDNS(tcpConn, pkt, txID, domain, qtype)
			if err != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return ans, err
		}
		if parsed.RCode != 0 {
			return nil, rcodeError(parsed.RCode)
		}
		return parsed.Answers, nil
	})
}

func exchangeStreamDNS(conn net.Conn, pkt []byte, txID uint16, domain string, qtype uint16) ([]wire.Answer, error) {
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
	copy(framed[2:], pkt)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > maxDNSBodySize {
		return nil, fmt.Errorf("invalid DNS stream response length %d", respLen)
	}
	raw := make([]byte, respLen)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, err
	}
	parsed, err := wire.ParseResponse(raw, txID)
	if err != nil {
		return nil, err
	}
	if err := validateResponseQuestion(parsed, domain, qtype); err != nil {
		return nil, err
	}
	if parsed.RCode != 0 {
		return nil, fmt.Errorf("DNS RCODE %d", parsed.RCode)
	}
	return parsed.Answers, nil
}

func rcodeError(rcode uint8) error {
	if rcode == wire.RCodeNXDomain {
		return errNXDomain
	}
	return fmt.Errorf("DNS RCODE %d", rcode)
}

func (c *Cascade) querySystem(ctx context.Context, domain string) ([]string, time.Duration, error) {
	network := "ip"
	switch c.family(ctx) {
	case "ipv4_only":
		network = "ip4"
	case "ipv6_only":
		network = "ip6"
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, network, domain)
	if err != nil {
		return nil, 0, err
	}
	seen := make(map[string]bool)
	var ips []string
	for _, a := range addrs {
		a = a.Unmap()
		if !netguard.IsRoutablePublicIP(a) {
			continue
		}
		s := a.String()
		if !seen[s] {
			seen[s] = true
			ips = append(ips, s)
		}
	}
	sort.Strings(ips)
	return ips, minCacheTTL, nil
}

func (c *Cascade) queryBothFamilies(ctx context.Context, _ string, queryFn func(context.Context, uint16) ([]wire.Answer, error)) ([]string, time.Duration, error) {
	var qtypes []uint16
	switch c.family(ctx) {
	case "ipv4_only":
		qtypes = []uint16{wire.TypeA}
	case "ipv6_only":
		qtypes = []uint16{wire.TypeAAAA}
	default:
		qtypes = []uint16{wire.TypeA, wire.TypeAAAA}
	}
	famCtx, famCancel := context.WithCancel(ctx)
	defer famCancel()

	type famOut struct {
		qtype   uint16
		answers []wire.Answer
		err     error
	}
	ch := make(chan famOut, len(qtypes))
	for _, qt := range qtypes {
		go func(qtype uint16) {
			ans, err := queryFn(famCtx, qtype)
			ch <- famOut{qtype: qtype, answers: ans, err: err}
		}(qt)
	}
	seen := make(map[string]bool)
	var ips []string
	var minTTL time.Duration
	var errs []error
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()
	primaryType := wire.TypeA
	if c.family(ctx) == "ipv6" {
		primaryType = wire.TypeAAAA
	}
	for i := 0; i < len(qtypes); i++ {
		select {
		case out := <-ch:
			if out.err != nil {
				errs = append(errs, out.err)
				continue
			}
			added := 0
			for _, a := range out.answers {
				addr := a.Addr.Unmap()
				if !netguard.IsRoutablePublicIP(addr) {
					continue
				}
				s := addr.String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
					added++
				}
				d := time.Duration(a.TTL) * time.Second
				if d > 0 && (minTTL == 0 || d < minTTL) {
					minTTL = d
				}
			}
			if len(qtypes) > 1 && i == 0 && added > 0 && out.qtype == primaryType && graceTimer == nil {
				graceTimer = time.NewTimer(familyGraceWait)
				graceCh = graceTimer.C
			}
		case <-graceCh:
			famCancel()
			i = len(qtypes)
		case <-ctx.Done():
			famCancel()
			if len(ips) == 0 {
				return nil, 0, ctx.Err()
			}
			i = len(qtypes)
		}
	}
	if len(ips) == 0 && len(errs) > 0 {
		for _, e := range errs {
			if errors.Is(e, errNXDomain) {
				return nil, 0, e
			}
		}
		return nil, 0, errs[0]
	}
	sort.Strings(ips)
	return ips, minTTL, nil
}

func isResolverEnabled(r v1.ResolverConfig) bool {
	return r.Enabled == nil || *r.Enabled
}

func clampTTL(d time.Duration) time.Duration {
	if d < minCacheTTL {
		return minCacheTTL
	}
	if d > maxCacheTTL {
		return maxCacheTTL
	}
	return d
}

func randomTxID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("generate DNS txID: %w", err)
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func cloneResult(r Result) Result {
	r.IPs = append([]string(nil), r.IPs...)
	r.Stats = append([]v1.ResolverNodeResult(nil), r.Stats...)
	return r
}

// ForwardRaw forwards an arbitrary RFC 1035 DNS wire query (e.g. CNAME, TXT, SRV, MX, PTR,
// NS, SOA, CAA, HTTPS, SVCB) through the configured encrypted (DoH/DoT) and plaintext (UDP/TCP)
// upstream tiers, swapping transaction IDs safely and restoring the client's original TxID.
func (c *Cascade) ForwardRaw(ctx context.Context, rawQuery []byte) ([]byte, error) {
	if c == nil {
		return nil, errResolverClosed
	}
	if len(rawQuery) < 12 || len(rawQuery) > maxDNSBodySize {
		return nil, fmt.Errorf("%w: query size %d out of bounds", wire.ErrMalformedPacket, len(rawQuery))
	}
	q, err := wire.ParseQuery(rawQuery)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errResolverClosed
	}
	c.mu.Unlock()

	var encrypted, plaintext []v1.ResolverConfig
	for _, r := range c.resolvers {
		if !isResolverEnabled(r) {
			continue
		}
		switch strings.ToLower(r.Type) {
		case "doh", "dot":
			encrypted = append(encrypted, r)
		case "udp":
			plaintext = append(plaintext, r)
		}
	}
	if len(encrypted) == 0 && len(plaintext) == 0 {
		return nil, fmt.Errorf("no upstream DNS resolvers configured for raw forwarding")
	}

	upTxID, err := randomTxID()
	if err != nil {
		return nil, err
	}
	outQuery := append([]byte(nil), rawQuery...)
	binary.BigEndian.PutUint16(outQuery[0:2], upTxID)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopClose := context.AfterFunc(c.closeCtx, cancel)
	defer stopClose()

	var (
		fallbackResp []byte
		lastErr      error
	)
	for _, tier := range [][]v1.ResolverConfig{encrypted, plaintext} {
		if len(tier) == 0 {
			continue
		}
		resp, rcode, terr := c.forwardTierRaw(runCtx, tier, outQuery, upTxID)
		if terr == nil && len(resp) >= 12 {
			if rcode == wire.RCodeNoError || rcode == wire.RCodeNXDomain {
				out := append([]byte(nil), resp...)
				binary.BigEndian.PutUint16(out[0:2], q.TxID)
				return out, nil
			}
			if fallbackResp == nil {
				fallbackResp = resp
			}
		} else if terr != nil {
			lastErr = terr
		}
	}
	if len(fallbackResp) >= 12 {
		out := append([]byte(nil), fallbackResp...)
		binary.BigEndian.PutUint16(out[0:2], q.TxID)
		return out, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("upstream raw DNS forward failed")
}

func (c *Cascade) forwardTierRaw(ctx context.Context, nodes []v1.ResolverConfig, pkt []byte, expectedTxID uint16) ([]byte, uint8, error) {
	tierCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type rawOut struct {
		resp  []byte
		rcode uint8
		err   error
	}
	ch := make(chan rawOut, len(nodes))
	for _, n := range nodes {
		go func(node v1.ResolverConfig) {
			select {
			case c.sem <- struct{}{}:
				defer func() { <-c.sem }()
			case <-tierCtx.Done():
				return
			}
			resp, rcode, err := c.forwardNodeRaw(tierCtx, node, pkt, expectedTxID)
			select {
			case ch <- rawOut{resp: resp, rcode: rcode, err: err}:
			case <-tierCtx.Done():
			}
		}(n)
	}

	var (
		fallbackResp  []byte
		fallbackRCode uint8
		lastErr       error
	)
	for i := 0; i < len(nodes); i++ {
		select {
		case out := <-ch:
			if out.err != nil {
				lastErr = out.err
				continue
			}
			if out.rcode == wire.RCodeNoError || out.rcode == wire.RCodeNXDomain {
				cancel()
				return out.resp, out.rcode, nil
			}
			if fallbackResp == nil {
				fallbackResp = out.resp
				fallbackRCode = out.rcode
			}
		case <-ctx.Done():
			cancel()
			if fallbackResp != nil {
				return fallbackResp, fallbackRCode, nil
			}
			return nil, 0, ctx.Err()
		}
	}
	if fallbackResp != nil {
		return fallbackResp, fallbackRCode, nil
	}
	if lastErr != nil {
		return nil, 0, lastErr
	}
	return nil, 0, fmt.Errorf("no upstream resolver answered raw DNS query")
}

func (c *Cascade) forwardNodeRaw(ctx context.Context, node v1.ResolverConfig, pkt []byte, expectedTxID uint16) ([]byte, uint8, error) {
	qctx, cancel := context.WithTimeout(ctx, c.nodeTimeout)
	defer cancel()
	switch strings.ToLower(node.Type) {
	case "doh":
		return c.forwardRawDoH(qctx, node.Address, pkt, expectedTxID)
	case "dot":
		return c.forwardRawDoT(qctx, node.Address, node.ServerName, pkt, expectedTxID)
	case "udp":
		return c.forwardRawUDP(qctx, node.Address, pkt, expectedTxID)
	default:
		return nil, 0, fmt.Errorf("unsupported raw forward resolver type %q", node.Type)
	}
}

func validateRawDNSResponse(raw []byte, expectedTxID uint16) (uint8, bool, error) {
	if len(raw) < 12 {
		return 0, false, fmt.Errorf("%w: length %d < 12", wire.ErrMalformedPacket, len(raw))
	}
	if txID := binary.BigEndian.Uint16(raw[0:2]); txID != expectedTxID {
		return 0, false, fmt.Errorf("%w: got %d want %d", wire.ErrTxIDMismatch, txID, expectedTxID)
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	if flags&0x8000 == 0 {
		return 0, false, wire.ErrNotResponse
	}
	return uint8(flags & 0x000F), flags&0x0200 != 0, nil
}

func (c *Cascade) forwardRawDoH(ctx context.Context, endpoint string, pkt []byte, expectedTxID uint16) ([]byte, uint8, error) {
	if !c.customHTTP {
		if _, err := c.policy.ValidateOutboundURL(endpoint, c.policy.AllowLoopback); err != nil {
			return nil, 0, fmt.Errorf("blocked DoH endpoint %q: %w", endpoint, err)
		}
	}
	req, err := http.NewRequestWithContext(stripContextValues(ctx), http.MethodPost, endpoint, bytes.NewReader(pkt))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSBodySize+1))
	if err != nil {
		return nil, 0, err
	}
	if len(raw) > maxDNSBodySize {
		return nil, 0, fmt.Errorf("DoH response exceeds %d byte cap", maxDNSBodySize)
	}
	rcode, _, err := validateRawDNSResponse(raw, expectedTxID)
	if err != nil {
		return nil, 0, err
	}
	return raw, rcode, nil
}

func (c *Cascade) forwardRawDoT(ctx context.Context, addr, serverName string, pkt []byte, expectedTxID uint16) ([]byte, uint8, error) {
	addr = ensureHostPort(addr, "853")
	host, _, _ := net.SplitHostPort(addr)
	if serverName == "" {
		serverName = host
	}
	poolKey := addr + "|" + strings.ToLower(serverName)

	if reused := c.getDoTConn(poolKey); reused != nil {
		unbind := bindConnToContext(ctx, reused)
		raw, rcode, rerr := exchangeStreamRawDNS(reused, pkt, expectedTxID)
		unbind()
		if rerr == nil {
			c.putDoTConn(poolKey, reused)
			return raw, rcode, nil
		}
		_ = reused.Close()
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
	}

	var tlsCfg *tls.Config
	if c.dotTLSConfig != nil {
		tlsCfg = c.dotTLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = serverName
		}
	} else {
		tlsCfg = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	}
	rawConn, err := c.dialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, err
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	unbind := bindConnToContext(ctx, tlsConn)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		unbind()
		_ = tlsConn.Close()
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	raw, rcode, err := exchangeStreamRawDNS(tlsConn, pkt, expectedTxID)
	unbind()
	if err != nil {
		_ = tlsConn.Close()
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	c.putDoTConn(poolKey, tlsConn)
	return raw, rcode, nil
}

func (c *Cascade) forwardRawUDP(ctx context.Context, addr string, pkt []byte, expectedTxID uint16) ([]byte, uint8, error) {
	addr = ensureHostPort(addr, "53")
	conn, err := c.dialContext(ctx, "udp", addr)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	unbind := bindConnToContext(ctx, conn)
	defer unbind()
	if _, err := conn.Write(pkt); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	raw := append([]byte(nil), buf[:n]...)
	rcode, truncated, err := validateRawDNSResponse(raw, expectedTxID)
	if err != nil {
		return nil, 0, err
	}
	if truncated {
		tcpConn, terr := c.dialContext(ctx, "tcp", addr)
		if terr != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			return nil, 0, fmt.Errorf("DNS TCP fallback after truncated UDP response failed: %w", terr)
		}
		defer tcpConn.Close()
		unbindTCP := bindConnToContext(ctx, tcpConn)
		defer unbindTCP()
		return exchangeStreamRawDNS(tcpConn, pkt, expectedTxID)
	}
	return raw, rcode, nil
}

func exchangeStreamRawDNS(conn net.Conn, pkt []byte, expectedTxID uint16) ([]byte, uint8, error) {
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
	copy(framed[2:], pkt)
	if _, err := conn.Write(framed); err != nil {
		return nil, 0, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > maxDNSBodySize {
		return nil, 0, fmt.Errorf("invalid DNS stream response length %d", respLen)
	}
	raw := make([]byte, respLen)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, 0, err
	}
	rcode, _, err := validateRawDNSResponse(raw, expectedTxID)
	if err != nil {
		return nil, 0, err
	}
	return raw, rcode, nil
}
