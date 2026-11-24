package resolver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	minCacheTTL    = 30 * time.Second
	maxCacheTTL    = 5 * time.Minute
	maxDNSBodySize = 64 * 1024
)

// Result holds merged deduplicated public IPs and per-resolver telemetry.
type Result struct {
	Domain         string
	IPs            []string
	SystemFallback bool
	Stats          []v1.ResolverNodeResult
	FromCache      bool
}

type cacheEntry struct {
	result    Result
	expiresAt time.Time
}

type inflightCall struct {
	done chan struct{}
	res  Result
	err  error
}

// Cascade executes tiered concurrent DNS queries (DoH+DoT -> UDP -> System)
// with early-exit quorum, singleflight deduplication, and TTL-aware caching.
type Cascade struct {
	resolvers        []v1.ResolverConfig
	fallbackToSystem bool
	concurrency      int
	nodeTimeout      time.Duration
	earlyExit        time.Duration
	httpClient       *http.Client
	dotTLSConfig     *tls.Config // overridable in tests

	mu       sync.Mutex
	cache    map[string]cacheEntry
	inflight map[string]*inflightCall
}

// Options configures a Cascade resolver instance.
type Options struct {
	Resolvers        []v1.ResolverConfig
	FallbackToSystem bool
	Concurrency      int
	NodeTimeout      time.Duration
	EarlyExit        time.Duration
	HTTPClient       *http.Client
	DoTTLSConfig     *tls.Config
}

// NewCascade builds a tiered DNS resolver cascade.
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
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: opts.NodeTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     60 * time.Second,
			},
		}
	}
	return &Cascade{
		resolvers:        append([]v1.ResolverConfig(nil), opts.Resolvers...),
		fallbackToSystem: opts.FallbackToSystem,
		concurrency:      opts.Concurrency,
		nodeTimeout:      opts.NodeTimeout,
		earlyExit:        opts.EarlyExit,
		httpClient:       hc,
		dotTLSConfig:     opts.DoTTLSConfig,
		cache:            make(map[string]cacheEntry),
		inflight:         make(map[string]*inflightCall),
	}
}

// ClearCache purges all cached DNS answers.
func (c *Cascade) ClearCache() {
	c.mu.Lock()
	clear(c.cache)
	c.mu.Unlock()
}

// Resolve resolves domain through configured tiers with singleflight coalescing and caching.
func (c *Cascade) Resolve(ctx context.Context, domain string) (Result, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return Result{}, fmt.Errorf("empty domain")
	}

	c.mu.Lock()
	if ent, ok := c.cache[domain]; ok && time.Now().Before(ent.expiresAt) {
		res := cloneResult(ent.result)
		res.FromCache = true
		c.mu.Unlock()
		return res, nil
	}
	if call, ok := c.inflight[domain]; ok {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-call.done:
			return cloneResult(call.res), call.err
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[domain] = call
	c.mu.Unlock()

	res, ttl, err := c.resolveUncached(ctx, domain)

	c.mu.Lock()
	delete(c.inflight, domain)
	if err == nil && len(res.IPs) > 0 {
		c.cache[domain] = cacheEntry{
			result:    cloneResult(res),
			expiresAt: time.Now().Add(clampTTL(ttl)),
		}
	}
	call.res = res
	call.err = err
	close(call.done)
	c.mu.Unlock()

	return cloneResult(res), err
}

// Benchmark queries every enabled configured resolver independently without early-exit.
func (c *Cascade) Benchmark(ctx context.Context, domain string) []v1.ResolverNodeResult {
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
	sem := make(chan struct{}, c.concurrency)
	var wg sync.WaitGroup
	for i, node := range enabled {
		wg.Add(1)
		go func(idx int, n v1.ResolverConfig) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			stat, _ := c.queryNode(ctx, n, domain)
			out[idx] = stat
		}(i, node)
	}
	wg.Wait()
	return out
}

func (c *Cascade) resolveUncached(ctx context.Context, domain string) (Result, time.Duration, error) {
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
	if len(encrypted) > 0 {
		ips, stats, ttl := c.queryTier(ctx, encrypted, domain)
		allStats = append(allStats, stats...)
		if len(ips) > 0 {
			return Result{Domain: domain, IPs: ips, Stats: allStats}, ttl, nil
		}
	}
	if len(plaintext) > 0 {
		ips, stats, ttl := c.queryTier(ctx, plaintext, domain)
		allStats = append(allStats, stats...)
		if len(ips) > 0 {
			return Result{Domain: domain, IPs: ips, Stats: allStats}, ttl, nil
		}
	}
	if c.fallbackToSystem {
		sysNode := v1.ResolverConfig{Type: "system", Address: "system", Name: "System Resolver"}
		if len(systemNodes) > 0 {
			sysNode = systemNodes[0]
		}
		stat, ttl := c.queryNode(ctx, sysNode, domain)
		allStats = append(allStats, stat)
		if len(stat.IPs) > 0 {
			return Result{
				Domain:         domain,
				IPs:            stat.IPs,
				SystemFallback: true,
				Stats:          allStats,
			}, ttl, nil
		}
	}
	return Result{Domain: domain, Stats: allStats}, 0, fmt.Errorf("no usable IPs resolved for %s across %d nodes", domain, len(allStats))
}

func (c *Cascade) queryTier(ctx context.Context, nodes []v1.ResolverConfig, domain string) ([]string, []v1.ResolverNodeResult, time.Duration) {
	tierCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type nodeOut struct {
		stat v1.ResolverNodeResult
		ttl  time.Duration
	}
	ch := make(chan nodeOut, len(nodes))
	sem := make(chan struct{}, c.concurrency)

	for _, n := range nodes {
		go func(node v1.ResolverConfig) {
			select {
			case sem <- struct{}{}:
			case <-tierCtx.Done():
				return
			}
			defer func() { <-sem }()
			stat, ttl := c.queryNode(tierCtx, node, domain)
			select {
			case ch <- nodeOut{stat: stat, ttl: ttl}:
			case <-tierCtx.Done():
			}
		}(n)
	}

	seen := make(map[string]bool)
	var ips []string
	var stats []v1.ResolverNodeResult
	var bestTTL time.Duration
	var earlyTimer *time.Timer
	var earlyCh <-chan time.Time

	remaining := len(nodes)
	for remaining > 0 {
		select {
		case <-ctx.Done():
			remaining = 0
		case <-earlyCh:
			cancel()
			remaining = 0
		case out := <-ch:
			remaining--
			stats = append(stats, out.stat)
			if len(out.stat.IPs) > 0 {
				for _, ip := range out.stat.IPs {
					if !seen[ip] {
						seen[ip] = true
						ips = append(ips, ip)
					}
				}
				if out.ttl > 0 && (bestTTL == 0 || out.ttl < bestTTL) {
					bestTTL = out.ttl
				}
				if earlyTimer == nil && c.earlyExit > 0 && remaining > 0 {
					earlyTimer = time.NewTimer(c.earlyExit)
					earlyCh = earlyTimer.C
				}
			}
		}
	}
	if earlyTimer != nil {
		earlyTimer.Stop()
	}
	sort.Strings(ips)
	return ips, stats, bestTTL
}

func (c *Cascade) queryNode(ctx context.Context, node v1.ResolverConfig, domain string) (v1.ResolverNodeResult, time.Duration) {
	name := node.Name
	if name == "" {
		name = strings.ToUpper(node.Type) + " " + node.Address
	}
	start := time.Now()
	qCtx, cancel := context.WithTimeout(ctx, c.nodeTimeout)
	defer cancel()

	var (
		ips []string
		ttl time.Duration
		err error
	)
	switch strings.ToLower(node.Type) {
	case "doh":
		ips, ttl, err = c.queryDoH(qCtx, node.Address, domain)
	case "dot":
		ips, ttl, err = c.queryDoT(qCtx, node.Address, node.ServerName, domain)
	case "udp":
		ips, ttl, err = c.queryUDP(qCtx, node.Address, domain)
	case "system":
		ips, ttl, err = c.querySystem(qCtx, domain)
	default:
		err = fmt.Errorf("unsupported resolver type %q", node.Type)
	}

	stat := v1.ResolverNodeResult{
		Name:      name,
		Type:      node.Type,
		Address:   node.Address,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
		IPs:       ips,
	}
	if err != nil {
		stat.Error = err.Error()
		stat.Success = false
	} else if len(ips) == 0 {
		stat.Error = "no usable public IPs returned"
		stat.Success = false
	} else {
		stat.Success = true
	}
	return stat, ttl
}

func (c *Cascade) queryDoH(ctx context.Context, endpoint, domain string) ([]string, time.Duration, error) {
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID := randomTxID()
		pkt, err := wire.BuildQuery(txID, domain, qtype)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(pkt))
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
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSBodySize))
		if err != nil {
			return nil, err
		}
		parsed, err := wire.ParseResponse(raw, txID)
		if err != nil {
			return nil, err
		}
		if parsed.RCode != 0 {
			return nil, fmt.Errorf("DNS RCODE %d", parsed.RCode)
		}
		return parsed.Answers, nil
	})
}

func (c *Cascade) queryDoT(ctx context.Context, addr, serverName, domain string) ([]string, time.Duration, error) {
	if !strings.Contains(addr, ":") {
		addr += ":853"
	}
	host, _, _ := net.SplitHostPort(addr)
	if serverName == "" {
		serverName = host
	}
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID := randomTxID()
		pkt, err := wire.BuildQuery(txID, domain, qtype)
		if err != nil {
			return nil, err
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
		dialer := &tls.Dialer{Config: tlsCfg}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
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
			return nil, fmt.Errorf("invalid DoT response length %d", respLen)
		}
		raw := make([]byte, respLen)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, err
		}
		parsed, err := wire.ParseResponse(raw, txID)
		if err != nil {
			return nil, err
		}
		if parsed.RCode != 0 {
			return nil, fmt.Errorf("DNS RCODE %d", parsed.RCode)
		}
		return parsed.Answers, nil
	})
}

func (c *Cascade) queryUDP(ctx context.Context, addr, domain string) ([]string, time.Duration, error) {
	if !strings.Contains(addr, ":") {
		addr += ":53"
	}
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID := randomTxID()
		pkt, err := wire.BuildQuery(txID, domain, qtype)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		parsed, err := wire.ParseResponse(buf[:n], txID)
		if err != nil {
			return nil, err
		}
		if parsed.RCode != 0 {
			return nil, fmt.Errorf("DNS RCODE %d", parsed.RCode)
		}
		return parsed.Answers, nil
	})
}

func (c *Cascade) querySystem(ctx context.Context, domain string) ([]string, time.Duration, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if err != nil {
		return nil, 0, err
	}
	seen := make(map[string]bool)
	var ips []string
	for _, a := range addrs {
		a = a.Unmap()
		if !isUsablePublicIP(a) {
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
	type famOut struct {
		answers []wire.Answer
		err     error
	}
	ch := make(chan famOut, 2)
	for _, qt := range []uint16{wire.TypeA, wire.TypeAAAA} {
		go func(qtype uint16) {
			ans, err := queryFn(ctx, qtype)
			ch <- famOut{answers: ans, err: err}
		}(qt)
	}
	seen := make(map[string]bool)
	var ips []string
	var minTTL time.Duration
	var errs []error
	for i := 0; i < 2; i++ {
		out := <-ch
		if out.err != nil {
			errs = append(errs, out.err)
			continue
		}
		for _, a := range out.answers {
			addr := a.Addr.Unmap()
			if !isUsablePublicIP(addr) {
				continue
			}
			s := addr.String()
			if !seen[s] {
				seen[s] = true
				ips = append(ips, s)
			}
			d := time.Duration(a.TTL) * time.Second
			if d > 0 && (minTTL == 0 || d < minTTL) {
				minTTL = d
			}
		}
	}
	if len(ips) == 0 && len(errs) > 0 {
		return nil, 0, errs[0]
	}
	sort.Strings(ips)
	return ips, minTTL, nil
}

func isUsablePublicIP(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return false
	}
	// Reject bogon 0.0.0.0/8 and RFC 1918/private poisoned DNS answers.
	if a.IsPrivate() {
		return false
	}
	return true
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

func randomTxID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func cloneResult(r Result) Result {
	r.IPs = append([]string(nil), r.IPs...)
	r.Stats = append([]v1.ResolverNodeResult(nil), r.Stats...)
	return r
}
