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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	minCacheTTL     = 30 * time.Second
	maxCacheTTL     = 5 * time.Minute
	maxDNSBodySize  = 64 * 1024
	maxCacheEntries = 2048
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

	mu       sync.Mutex
	closed   bool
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
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	DoTTLSConfig     *tls.Config
	AllowLoopback    bool // test-only policy override for local mock DNS servers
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
	policy := netguard.Policy{AllowLoopback: opts.AllowLoopback}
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
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if !c.customHTTP && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// CloseIdle closes idle HTTP connections owned by this Cascade without canceling
// in-flight lookups (used during hot config reloads so active proxy dials can complete cleanly).
func (c *Cascade) CloseIdle() {
	if c == nil {
		return
	}
	if !c.customHTTP && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// ClearCache purges all cached DNS answers.
func (c *Cascade) ClearCache() {
	c.mu.Lock()
	clear(c.cache)
	c.mu.Unlock()
}

// Resolve resolves domain through configured tiers with singleflight coalescing and bounded caching.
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
		sfCtx, cancel := context.WithTimeout(c.closeCtx, sfTimeout)
		defer cancel()

		res, ttl, err := c.resolveUncached(sfCtx, domain)

		c.mu.Lock()
		delete(c.inflight, domain)
		if err == nil && len(res.IPs) > 0 {
			c.putCacheLocked(domain, res, ttl)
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

func (c *Cascade) putCacheLocked(domain string, res Result, ttl time.Duration) {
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
		expiresAt: now.Add(clampTTL(ttl)),
	}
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
			return Result{Domain: domain, IPs: ips, SystemFallback: true, Stats: allStats}, ttl, nil
		}
		if err != nil {
			return Result{Domain: domain, Stats: allStats}, 0, err
		}
	}

	return Result{Domain: domain, Stats: allStats}, 0, fmt.Errorf("no public IPs resolved for %s", domain)
}

func (c *Cascade) queryTier(ctx context.Context, nodes []v1.ResolverConfig, domain string) ([]string, []v1.ResolverNodeResult, time.Duration) {
	tierCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type nodeOut struct {
		stat v1.ResolverNodeResult
		ttl  time.Duration
	}
	ch := make(chan nodeOut, len(nodes))

	for _, n := range nodes {
		go func(node v1.ResolverConfig) {
			select {
			case c.sem <- struct{}{}:
				defer func() { <-c.sem }()
			case <-tierCtx.Done():
				return
			}
			st, ttl := c.queryNode(tierCtx, node, domain)
			select {
			case ch <- nodeOut{stat: st, ttl: ttl}:
			case <-tierCtx.Done():
			}
		}(n)
	}

	seen := make(map[string]bool)
	var ips []string
	var stats []v1.ResolverNodeResult
	var minTTL time.Duration
	var earlyTimer *time.Timer
	var earlyCh <-chan time.Time
	successCount := 0

	defer func() {
		if earlyTimer != nil {
			earlyTimer.Stop()
		}
	}()

	for received := 0; received < len(nodes); received++ {
		select {
		case out := <-ch:
			stats = append(stats, out.stat)
			if out.stat.Success && len(out.stat.IPs) > 0 {
				successCount++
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
				if successCount >= 2 && len(ips) >= 4 {
					cancel()
					sort.Strings(ips)
					return ips, stats, minTTL
				}
			}
		case <-earlyCh:
			cancel()
			sort.Strings(ips)
			return ips, stats, minTTL
		case <-ctx.Done():
			cancel()
			sort.Strings(ips)
			return ips, stats, minTTL
		}
	}
	sort.Strings(ips)
	return ips, stats, minTTL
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
			return nil, fmt.Errorf("DNS RCODE %d", parsed.RCode)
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
	return c.queryBothFamilies(ctx, domain, func(ctx context.Context, qtype uint16) ([]wire.Answer, error) {
		txID, err := randomTxID()
		if err != nil {
			return nil, err
		}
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
		rawConn, err := c.dialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		defer tlsConn.Close()
		unbind := bindConnToContext(ctx, tlsConn)
		defer unbind()
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		ans, err := exchangeStreamDNS(tlsConn, pkt, txID, domain, qtype)
		if err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return ans, err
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
			return nil, fmt.Errorf("DNS RCODE %d", parsed.RCode)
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

func (c *Cascade) querySystem(ctx context.Context, domain string) ([]string, time.Duration, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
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
			if !netguard.IsRoutablePublicIP(addr) {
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
