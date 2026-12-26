package proxy

import (
	"container/list"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

type transportCacheEntry struct {
	key string
	tr  *http.Transport
}

type upstreamTrackerKey struct{}

type requestUpstreamTracker struct {
	mu      sync.Mutex
	ip      string
	sniMode string
}

func (t *requestUpstreamTracker) set(ip string) {
	if t == nil || ip == "" {
		return
	}
	t.mu.Lock()
	t.ip = ip
	t.mu.Unlock()
}

func (t *requestUpstreamTracker) get() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ip
}

func (t *requestUpstreamTracker) setSNIMode(mode string) {
	if t == nil || mode == "" {
		return
	}
	t.mu.Lock()
	t.sniMode = mode
	t.mu.Unlock()
}

func (t *requestUpstreamTracker) getSNIMode() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sniMode
}

func withRequestUpstreamTracker(ctx context.Context) (context.Context, *requestUpstreamTracker) {
	tr := &requestUpstreamTracker{}
	return context.WithValue(ctx, upstreamTrackerKey{}, tr), tr
}

func recordContextUpstreamIP(ctx context.Context, ip string) {
	if ctx == nil || ip == "" {
		return
	}
	if tr, ok := ctx.Value(upstreamTrackerKey{}).(*requestUpstreamTracker); ok {
		tr.set(ip)
	}
}

func recordContextSNIMode(ctx context.Context, mode string) {
	if ctx == nil || mode == "" {
		return
	}
	if tr, ok := ctx.Value(upstreamTrackerKey{}).(*requestUpstreamTracker); ok {
		tr.setSNIMode(mode)
	}
}

// detachedValueContext preserves cancellation and deadlines from parent while stripping attached
// context values (such as httptrace.ClientTrace and requestUpstreamTracker) so auxiliary DNS/DoH
// HTTP requests cannot overwrite the proxy request's upstream IP tracker or cooldown table.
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

func (s *Server) transportForHost(gen *proxyGeneration, host, scheme string) *http.Transport {
	return s.transportForHostPort(gen, host, scheme, 0)
}

func (s *Server) transportForHostPort(gen *proxyGeneration, host, scheme string, targetPort int) *http.Transport {
	port := targetPort
	if port <= 0 {
		if scheme == "https" {
			port = s.targetHTTPSPort(host, 0)
		} else {
			port = s.upstreamHTTPPort
		}
	}
	key := fmt.Sprintf("%s|%s|%d", scheme, host, port)
	gen.transportMu.Lock()
	defer gen.transportMu.Unlock()
	if gen.transportLRU == nil {
		gen.transportLRU = list.New()
	}
	if gen.transports == nil {
		gen.transports = make(map[string]*list.Element)
	}
	if elem, ok := gen.transports[key]; ok {
		gen.transportLRU.MoveToFront(elem)
		return elem.Value.(*transportCacheEntry).tr
	}
	// True LRU eviction to prevent unbounded memory/socket growth while keeping hot hosts cached.
	for gen.transportLRU.Len() >= maxTransportCache {
		oldest := gen.transportLRU.Back()
		if oldest == nil {
			break
		}
		gen.transportLRU.Remove(oldest)
		if entry, ok := oldest.Value.(*transportCacheEntry); ok {
			if entry.tr != nil {
				entry.tr.CloseIdleConnections()
			}
			delete(gen.transports, entry.key)
		}
	}
	dialPort := port
	tr := &http.Transport{
		DisableCompression:    true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: gen.responseHeaderTimeout,
		ForceAttemptHTTP2:     scheme == "https",
		HTTP2: &http.HTTP2Config{
			SendPingTimeout:  15 * time.Second,
			PingTimeout:      5 * time.Second,
			WriteByteTimeout: 15 * time.Second,
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, upIP, err := s.dialUpstreamTCPWithGen(gen, ctx, host, dialPort, nil)
			if upIP != "" {
				recordContextUpstreamIP(ctx, upIP)
				if err == nil {
					gen.setLastHostIP(host, upIP)
				}
			}
			return conn, err
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, upIP, usedMode, err := s.dialUpstreamTLSInfo(gen, ctx, host, dialPort, []string{"h2", "http/1.1"})
			if upIP != "" {
				recordContextUpstreamIP(ctx, upIP)
			}
			if usedMode != "" {
				recordContextSNIMode(ctx, usedMode)
			}
			return conn, err
		},
	}
	elem := gen.transportLRU.PushFront(&transportCacheEntry{key: key, tr: tr})
	gen.transports[key] = elem
	return tr
}

// evictTransport removes a host's cached transport (closing dead/idle H2/H1 sockets immediately)
// and places failedIP into a short-TTL cooldown so subsequent requests prioritize healthy backups.
// When an expected old transport is provided, the cached entry is removed only if it still points
// to that transport so concurrent failures on a stale connection cannot evict a healthy replacement.
func (s *Server) evictTransport(gen *proxyGeneration, host, scheme, failedIP string, oldTr ...*http.Transport) {
	s.evictTransportPort(gen, host, scheme, 0, failedIP, oldTr...)
}

func (s *Server) evictTransportPort(gen *proxyGeneration, host, scheme string, targetPort int, failedIP string, oldTr ...*http.Transport) {
	if gen == nil {
		return
	}
	port := targetPort
	if port <= 0 {
		if scheme == "https" {
			port = s.targetHTTPSPort(host, 0)
		} else {
			port = s.upstreamHTTPPort
		}
	}
	var expected *http.Transport
	if len(oldTr) > 0 {
		expected = oldTr[0]
	}
	key := fmt.Sprintf("%s|%s|%d", scheme, host, port)
	gen.transportMu.Lock()
	if elem, ok := gen.transports[key]; ok {
		entry, _ := elem.Value.(*transportCacheEntry)
		if expected == nil || (entry != nil && entry.tr == expected) {
			if gen.transportLRU != nil {
				gen.transportLRU.Remove(elem)
			}
			if entry != nil && entry.tr != nil {
				entry.tr.CloseIdleConnections()
			}
			delete(gen.transports, key)
		}
	}
	gen.transportMu.Unlock()
	if failedIP != "" {
		gen.markIPUnhealthy(failedIP, unhealthyIPCooldown)
	}
}

var errAllCandidatesExcluded = errors.New("all upstream candidates excluded")

const (
	primaryDialHeadStart        = 80 * time.Millisecond
	fallbackDialStepDelay       = 60 * time.Millisecond
	upstreamTLSHandshakeTimeout = 5 * time.Second
	echAutoLookupTimeout        = 800 * time.Millisecond
	echExplicitLookupTimeout    = 3 * time.Second
	echRetryCacheTTL            = 5 * time.Minute
)

func (s *Server) lookupECHConfig(ctx context.Context, domain string, budget time.Duration) ([]byte, error) {
	if s.echLookup == nil {
		return nil, fmt.Errorf("ech_unavailable: ECH resolver not configured")
	}
	lCtx, cancel := context.WithTimeout(stripContextValues(ctx), budget)
	defer cancel()
	cfg, err := s.echLookup(lCtx, domain)
	if err != nil {
		return nil, err
	}
	if len(cfg) == 0 {
		return nil, fmt.Errorf("ech_unavailable: no ECHConfigList published for %s", domain)
	}
	return cfg, nil
}

func (s *Server) updateECHConfig(domain string, retryConfigList []byte, ttl time.Duration) {
	if s.echUpdate != nil && len(retryConfigList) > 0 {
		s.echUpdate(domain, append([]byte(nil), retryConfigList...), ttl)
	}
}

func (s *Server) dialECHHandshakeWithRetry(
	gen *proxyGeneration,
	ctx context.Context,
	rawConn net.Conn,
	upIP string,
	domain string,
	port int,
	echConfigList []byte,
	nextProtos []string,
) (net.Conn, error) {
	tlsCfg := gen.sniStrategy.BuildECHTLSConfig(domain, echConfigList, nextProtos)
	tlsConn := tls.Client(rawConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, upstreamTLSHandshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err == nil {
		return tlsConn, nil
	}
	_ = rawConn.Close()

	var echRej *tls.ECHRejectionError
	if errors.As(err, &echRej) && len(echRej.RetryConfigList) > 0 && ctx.Err() == nil {
		retryCfg := append([]byte(nil), echRej.RetryConfigList...)
		s.updateECHConfig(domain, retryCfg, echRetryCacheTTL)

		dialCtx, dCancel := context.WithTimeout(ctx, upstreamTLSHandshakeTimeout)
		retryRaw, derr := netguard.DialOutboundContext(dialCtx, s.OutboundInterface(), upstreamTLSHandshakeTimeout, "tcp", net.JoinHostPort(upIP, strconv.Itoa(port)))
		dCancel()
		if derr != nil {
			return nil, fmt.Errorf("ech_rejected (retry TCP dial failed: %v): %w", derr, err)
		}
		retryTLSCfg := gen.sniStrategy.BuildECHTLSConfig(domain, retryCfg, nextProtos)
		retryTLS := tls.Client(retryRaw, retryTLSCfg)
		rHsCtx, rCancel := context.WithTimeout(ctx, upstreamTLSHandshakeTimeout)
		rerr := retryTLS.HandshakeContext(rHsCtx)
		rCancel()
		if rerr == nil {
			return retryTLS, nil
		}
		_ = retryRaw.Close()
		var echRej2 *tls.ECHRejectionError
		if errors.As(rerr, &echRej2) {
			return nil, fmt.Errorf("ech_rejected for %s: %w", domain, rerr)
		}
		return nil, rerr
	}
	if errors.As(err, &echRej) {
		return nil, fmt.Errorf("ech_rejected for %s: %w", domain, err)
	}
	return nil, err
}

func (s *Server) dialUpstreamTCP(ctx context.Context, domain string, port int) (net.Conn, string, error) {
	return s.dialUpstreamTCPExcluding(ctx, domain, port, nil)
}

func (s *Server) dialUpstreamTCPExcluding(ctx context.Context, domain string, port int, exclude map[string]bool) (net.Conn, string, error) {
	return s.dialUpstreamTCPWithGen(s.activeGeneration(), ctx, domain, port, exclude)
}

func (s *Server) filterRoutableCandidates(rawIPs []string) []string {
	seen := make(map[string]bool, len(rawIPs))
	ips := make([]string, 0, len(rawIPs))
	for _, rawIP := range rawIPs {
		if pub, ok := netguard.ParseRoutablePublicIP(rawIP); ok {
			if !seen[pub] {
				seen[pub] = true
				ips = append(ips, pub)
			}
			continue
		}
		if s.allowLoopbackUpstream {
			if ip := net.ParseIP(rawIP); ip != nil && ip.IsLoopback() {
				norm := ip.String()
				if !seen[norm] {
					seen[norm] = true
					ips = append(ips, norm)
				}
			}
		}
	}
	return ips
}

func orderAndCapCandidates(gen *proxyGeneration, ips []string) []string {
	// Demote IPs currently in unhealthy cooldown to the back of the candidate list (never drop
	// them completely so fallback still succeeds if all candidates are temporarily cooled down).
	if gen != nil && len(ips) > 1 {
		healthy := make([]string, 0, len(ips))
		cooled := make([]string, 0, len(ips))
		for _, ip := range ips {
			if gen.isIPUnhealthy(ip) {
				cooled = append(cooled, ip)
			} else {
				healthy = append(healthy, ip)
			}
		}
		if len(healthy) > 0 && len(cooled) > 0 {
			ips = append(healthy, cooled...)
		}
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}
	return ips
}

func (s *Server) freshCandidatesExcluding(ctx context.Context, domain string, exclude map[string]bool) []string {
	fr, ok := s.upstreamResolver.(FreshUpstreamResolver)
	if !ok || ctx.Err() != nil {
		return nil
	}
	raw, err := fr.FreshCandidatesForDomain(stripContextValues(ctx), domain)
	if err != nil || len(raw) == 0 {
		return nil
	}
	routable := s.filterRoutableCandidates(raw)
	if len(routable) == 0 {
		return nil
	}
	out := make([]string, 0, len(routable))
	for _, ip := range routable {
		if !exclude[ip] {
			out = append(out, ip)
		}
	}
	return out
}

func (s *Server) dialUpstreamTCPWithGen(gen *proxyGeneration, ctx context.Context, domain string, port int, exclude map[string]bool) (net.Conn, string, error) {
	rawIPs, err := s.resolveUpstreamIPs(ctx, domain)
	if err != nil {
		return nil, "", fmt.Errorf("no upstream candidates for %s: %w", domain, err)
	}
	if len(rawIPs) == 0 {
		return nil, "", fmt.Errorf("no upstream candidates for %s", domain)
	}
	// Defense-in-depth SSRF boundary: enforce publicly routable upstream IPs regardless of
	// custom UpstreamResolver implementation (loopback permitted only for in-package unit tests).
	ips := s.filterRoutableCandidates(rawIPs)
	if len(ips) == 0 {
		return nil, "", fmt.Errorf("no routable public upstream candidates for %s", domain)
	}
	usedFresh := false
	if len(exclude) > 0 {
		filtered := make([]string, 0, len(ips))
		for _, ip := range ips {
			if !exclude[ip] {
				filtered = append(filtered, ip)
			}
		}
		if len(filtered) > 0 {
			ips = filtered
		} else {
			freshIPs := s.freshCandidatesExcluding(ctx, domain, exclude)
			if len(freshIPs) == 0 {
				return nil, "", fmt.Errorf("all upstream candidates for %s are excluded and no fresh candidates available: %w", domain, errAllCandidatesExcluded)
			}
			ips = freshIPs
			usedFresh = true
		}
	}
	if !usedFresh && gen != nil && len(ips) > 0 {
		allUnhealthy := true
		for _, ip := range ips {
			if !gen.isIPUnhealthy(ip) {
				allUnhealthy = false
				break
			}
		}
		if allUnhealthy {
			known := make(map[string]bool, len(exclude)+len(ips))
			for k, v := range exclude {
				if v {
					known[k] = true
				}
			}
			for _, ip := range ips {
				known[ip] = true
			}
			if freshIPs := s.freshCandidatesExcluding(ctx, domain, known); len(freshIPs) > 0 {
				ips = append(freshIPs, ips...)
			}
			usedFresh = true
		}
	}
	ips = orderAndCapCandidates(gen, ips)

	conn, ip, dialErr := s.raceDialUpstreamIPs(ctx, domain, port, ips)
	if dialErr == nil || usedFresh || ctx.Err() != nil {
		return conn, ip, dialErr
	}
	tried := make(map[string]bool, len(exclude)+len(ips))
	for k, v := range exclude {
		if v {
			tried[k] = true
		}
	}
	for _, triedIP := range ips {
		tried[triedIP] = true
	}
	if freshIPs := s.freshCandidatesExcluding(ctx, domain, tried); len(freshIPs) > 0 {
		freshIPs = orderAndCapCandidates(gen, freshIPs)
		fConn, fIP, fErr := s.raceDialUpstreamIPs(ctx, domain, port, freshIPs)
		if fErr == nil {
			return fConn, fIP, nil
		}
		return nil, "", fmt.Errorf("%w (fresh fallback: %v)", dialErr, fErr)
	}
	return nil, "", dialErr
}

func (s *Server) raceDialUpstreamIPs(ctx context.Context, domain string, port int, ips []string) (net.Conn, string, error) {

	// Happy-eyeballs staggered race across candidate IPs: give primary IP[0] (prioritized from
	// optimizedUpstreams in Combined mode) an 80ms head start before staggering subsequent IPs
	// every 60ms, while immediately advancing if all previously launched attempts already failed.
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)

	type dialRes struct {
		conn net.Conn
		ip   string
		err  error
	}
	ch := make(chan dialRes, len(ips))
	var wg sync.WaitGroup
	launch := func(targetIP string) {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			c, derr := netguard.DialOutboundContext(dialCtx, s.OutboundInterface(), 10*time.Second, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
			ch <- dialRes{conn: c, ip: ip, err: derr}
		}(targetIP)
	}

	launched := 0
	failed := 0
	var staggerTimer *time.Timer
	var staggerCh <-chan time.Time
	resetStagger := func(d time.Duration) {
		if staggerTimer == nil {
			staggerTimer = time.NewTimer(d)
			staggerCh = staggerTimer.C
			return
		}
		if !staggerTimer.Stop() {
			select {
			case <-staggerTimer.C:
			default:
			}
		}
		staggerTimer.Reset(d)
		staggerCh = staggerTimer.C
	}
	stopStagger := func() {
		if staggerTimer != nil {
			if !staggerTimer.Stop() {
				select {
				case <-staggerTimer.C:
				default:
				}
			}
			staggerCh = nil
		}
	}

	drainRest := func() {
		stopStagger()
		cancel()
		go func() {
			wg.Wait()
			close(ch)
			for rem := range ch {
				if rem.conn != nil {
					_ = rem.conn.Close()
				}
			}
		}()
	}

	launch(ips[0])
	launched = 1
	if len(ips) > 1 {
		resetStagger(primaryDialHeadStart)
	}

	var lastErr error
	for failed < len(ips) {
		select {
		case res := <-ch:
			if res.err == nil && res.conn != nil {
				s.lastUpstreamIP.Store(res.ip)
				drainRest()
				return res.conn, res.ip, nil
			}
			lastErr = res.err
			failed++
			if failed == len(ips) {
				break
			}
			// If all launched attempts have already failed, immediately launch the next candidate.
			if launched < len(ips) && failed >= launched {
				launch(ips[launched])
				launched++
				if launched < len(ips) {
					resetStagger(fallbackDialStepDelay)
				} else {
					stopStagger()
				}
			}
		case <-staggerCh:
			if launched < len(ips) {
				launch(ips[launched])
				launched++
				if launched < len(ips) {
					resetStagger(fallbackDialStepDelay)
				} else {
					staggerCh = nil
				}
			} else {
				staggerCh = nil
			}
		case <-dialCtx.Done():
			drainRest()
			return nil, "", fmt.Errorf("upstream dial canceled for %s: %w", domain, dialCtx.Err())
		}
	}
	drainRest()
	return nil, "", fmt.Errorf("all %d upstream IPs failed for %s: %w", len(ips), domain, lastErr)
}

func isSNIOrCertRejection(err error) bool {
	if err == nil {
		return false
	}
	// Never treat an untrusted root CA (potential MITM) as a benign SNI virtual-host rejection.
	var uaErr x509.UnknownAuthorityError
	if errors.As(err, &uaErr) {
		return false
	}
	var hnErr x509.HostnameError
	var ciErr x509.CertificateInvalidError
	if errors.As(err, &hnErr) || errors.As(err, &ciErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unrecognized name") ||
		strings.Contains(msg, "internal error") ||
		strings.Contains(msg, "handshake failure") ||
		strings.Contains(msg, "certificate") ||
		strings.Contains(msg, "x509")
}

func (s *Server) dialUpstreamTLSInfo(gen *proxyGeneration, ctx context.Context, domain string, port int, nextProtos []string) (net.Conn, string, string, error) {
	start := time.Now()
	effSNIMode, customSNI, hasExplicitMode := s.effectiveSNIModeForHost(gen, domain)
	modes := gen.sniStrategy.AttemptOrderForMode(domain, effSNIMode, customSNI, hasExplicitMode)
	autoMode := effSNIMode == "auto" || effSNIMode == ""
	explicitECH := effSNIMode == "ech"

	var echConfigList []byte
	if explicitECH {
		var echErr error
		echConfigList, echErr = s.lookupECHConfig(ctx, domain, echExplicitLookupTimeout)
		if echErr != nil || len(echConfigList) == 0 {
			if echErr == nil {
				echErr = fmt.Errorf("ech_unavailable: no ECHConfigList available for %s", domain)
			} else if !strings.Contains(echErr.Error(), "ech_unavailable") {
				echErr = fmt.Errorf("ech_unavailable: %w", echErr)
			}
			s.emitLog("debug", fmt.Sprintf("Upstream ECH config unavailable for %s", domain), map[string]any{
				"host":       domain,
				"sniMode":    "ech",
				"outcome":    "ech_unavailable",
				"durationMs": time.Since(start).Milliseconds(),
				"error":      echErr.Error(),
			})
			return nil, "", "ech", echErr
		}
	} else if autoMode && s.echLookup != nil {
		cachedMode := gen.sniStrategy.CachedMode(domain)
		if cachedMode == "" || cachedMode == "ech" {
			if cfg, err := s.lookupECHConfig(ctx, domain, echAutoLookupTimeout); err == nil && len(cfg) > 0 {
				echConfigList = cfg
				hasECH := false
				for _, m := range modes {
					if m == "ech" {
						hasECH = true
						break
					}
				}
				if !hasECH {
					modes = append([]string{"ech"}, modes...)
				}
			} else if cachedMode == "ech" {
				// Cached ECH is no longer available; strip "ech" from auto attempt list cleanly.
				filtered := make([]string, 0, len(modes))
				for _, m := range modes {
					if m != "ech" {
						filtered = append(filtered, m)
					}
				}
				if len(filtered) > 0 {
					modes = filtered
				}
			}
		}
	}

	// When a single fixed SNI mode is configured (e.g. "empty", "random", or "ech"), allow trying a second
	// candidate IP if the first IP accepted synthetic local TCP but failed TLS handshake.
	singleMode := len(modes) == 1
	attemptModes := append([]string(nil), modes...)
	if singleMode {
		attemptModes = []string{modes[0], modes[0]}
	}
	failedIPs := make(map[string]bool)
	triedIPMode := make(map[string]bool)
	failedV4 := false
	failedV6 := false
	markFailedIP := func(ip string) {
		failedIPs[ip] = true
		if parsed := net.ParseIP(ip); parsed != nil {
			if parsed.To4() != nil {
				failedV4 = true
			} else {
				failedV6 = true
			}
		}
	}
	promoteMode := func(target string, afterIdx int) bool {
		for j := afterIdx + 1; j < len(attemptModes); j++ {
			if attemptModes[j] == target {
				attemptModes[afterIdx+1], attemptModes[j] = attemptModes[j], attemptModes[afterIdx+1]
				return true
			}
		}
		return false
	}
	var lastErr error
	var lastIP string
	for idx := 0; idx < len(attemptModes); idx++ {
		mode := attemptModes[idx]
		// Avoid duplicating a second attempt against the exact same IP in single-mode retry
		// unless a FreshUpstreamResolver can supply newly resolved DNS candidates.
		if singleMode && idx > 0 {
			if _, hasFresh := s.upstreamResolver.(FreshUpstreamResolver); !hasFresh {
				if ips, rerr := s.resolveUpstreamIPs(ctx, domain); rerr != nil || len(ips) <= len(failedIPs) {
					break
				}
			}
		}
		rawConn, upIP, err := s.dialUpstreamTCPWithGen(gen, ctx, domain, port, failedIPs)
		if err != nil {
			if errors.Is(err, errAllCandidatesExcluded) && !singleMode && len(failedIPs) > 0 && ctx.Err() == nil {
				// All known candidate IPs failed under an earlier SNI mode (e.g. a single-IP Anycast
				// origin like github.com resetting decoy/empty SNI with TCP EOF/RST). Soft-reuse the
				// candidate pool so remaining SNI strategies (such as fragment or real) still run.
				softConn, softIP, softErr := s.dialUpstreamTCPWithGen(gen, ctx, domain, port, nil)
				if softErr == nil && !triedIPMode[softIP+"|"+mode] {
					rawConn, upIP, err = softConn, softIP, nil
				} else {
					if softConn != nil {
						_ = softConn.Close()
					}
					if lastErr == nil {
						lastErr = err
					}
					break
				}
			}
			if err != nil {
				s.emitLog("debug", fmt.Sprintf("Upstream TCP dial failed for %s", domain), map[string]any{
					"host":       domain,
					"sniMode":    mode,
					"outcome":    "tcp_dial_failed",
					"durationMs": time.Since(start).Milliseconds(),
					"error":      err.Error(),
				})
				if lastErr == nil {
					lastErr = err
				}
				break
			}
		}
		triedIPMode[upIP+"|"+mode] = true
		lastIP = upIP
		if mode == "ech" {
			if len(echConfigList) == 0 {
				_ = rawConn.Close()
				if autoMode {
					continue
				}
				lastErr = fmt.Errorf("ech_unavailable: no ECHConfigList available for %s", domain)
				break
			}
			tlsConn, echErr := s.dialECHHandshakeWithRetry(gen, ctx, rawConn, upIP, domain, port, echConfigList, nextProtos)
			if echErr == nil {
				gen.clearIPUnhealthy(upIP)
				gen.sniStrategy.RecordSuccessForMode(domain, effSNIMode, "ech")
				gen.setLastHostIP(domain, upIP)
				s.stats.RecordSNIHit("ech")
				s.emitLog("debug", fmt.Sprintf("Upstream TLS 1.3 ECH handshake succeeded for %s", domain), map[string]any{
					"host":       domain,
					"upstream":   upIP,
					"sniMode":    "ech",
					"outcome":    "tls_ech_connected",
					"durationMs": time.Since(start).Milliseconds(),
				})
				return tlsConn, upIP, "ech", nil
			}
			lastErr = echErr
			var echRej *tls.ECHRejectionError
			if errors.As(echErr, &echRej) {
				if autoMode {
					// ECH rejected by server: keep upIP healthy and fall back cleanly to next SNI strategy.
					continue
				}
				// Explicit "ech" mode already retried once with RetryConfigList; fail clearly.
				break
			}
			if !singleMode && isSNIOrCertRejection(echErr) {
				continue
			}
			markFailedIP(upIP)
			if !isSNIOrCertRejection(echErr) {
				gen.markIPUnhealthy(upIP, unhealthyIPCooldown)
			}
			continue
		}
		tlsCfg := gen.sniStrategy.BuildTLSConfigWithCustomSNI(domain, mode, customSNI, nextProtos)
		var wireConn net.Conn = rawConn
		if mode == "fragment" {
			wireConn = &fragmentingConn{Conn: rawConn}
		}
		tlsConn := tls.Client(wireConn, tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, upstreamTLSHandshakeTimeout)
		err = tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err == nil {
			gen.clearIPUnhealthy(upIP)
			gen.sniStrategy.RecordSuccessForMode(domain, effSNIMode, mode)
			gen.setLastHostIP(domain, upIP)
			s.stats.RecordSNIHit(mode)
			s.emitLog("debug", fmt.Sprintf("Upstream TLS handshake succeeded for %s", domain), map[string]any{
				"host":       domain,
				"upstream":   upIP,
				"sniMode":    mode,
				"outcome":    "tls_connected",
				"durationMs": time.Since(start).Milliseconds(),
			})
			return tlsConn, upIP, mode, nil
		}
		_ = rawConn.Close()
		lastErr = err

		sniReject := isSNIOrCertRejection(err)
		if !singleMode && mode != "real" && sniReject {
			// The upstream IP completed a real TLS exchange and merely rejected decoy/empty SNI
			// (e.g., Akamai default cert or TLS unrecognized_name/internal_error alert). Do NOT
			// burn this healthy IP in failedIPs; promote "fragment" (real SNI split across TLS
			// records + TCP segments) first and "real" as fallback.
			if autoMode {
				if mode != "fragment" && promoteMode("fragment", idx) {
					continue
				}
				if !promoteMode("real", idx) && len(attemptModes) < 5 {
					attemptModes = append(attemptModes, "real")
				}
			}
			continue
		}
		markFailedIP(upIP)
		if !sniReject {
			gen.markIPUnhealthy(upIP, unhealthyIPCooldown)
		}
	}

	// Cross-family / fresh DNS recovery: if all failed IPs belonged exclusively to a single IP family
	// (e.g., cached IPv6-only upstreams hitting DPI EOF/reset), probe fresh/alternate-family candidates
	// before giving up.
	if !singleMode && ctx.Err() == nil && failedV4 != failedV6 {
		wantV6 := failedV4 && !failedV6
		if altIPs := s.alternateFamilyCandidates(ctx, domain, failedIPs, wantV6); len(altIPs) > 0 {
			altIPs = orderAndCapCandidates(gen, altIPs)
			altModes := []string{"fragment", "random", "real"}
			if customSNI != "" && autoMode {
				altModes = []string{"fragment", "custom", "real"}
			} else if !autoMode {
				altModes = modes
			}
			for _, mode := range altModes {
				if ctx.Err() != nil {
					break
				}
				rawConn, upIP, derr := s.raceDialUpstreamIPs(ctx, domain, port, altIPs)
				if derr != nil {
					lastErr = derr
					break
				}
				lastIP = upIP
				tlsCfg := gen.sniStrategy.BuildTLSConfigWithCustomSNI(domain, mode, customSNI, nextProtos)
				var wireConn net.Conn = rawConn
				if mode == "fragment" {
					wireConn = &fragmentingConn{Conn: rawConn}
				}
				tlsConn := tls.Client(wireConn, tlsCfg)
				hsCtx, cancel := context.WithTimeout(ctx, upstreamTLSHandshakeTimeout)
				err := tlsConn.HandshakeContext(hsCtx)
				cancel()
				if err == nil {
					gen.clearIPUnhealthy(upIP)
					gen.sniStrategy.RecordSuccessForMode(domain, effSNIMode, mode)
					gen.setLastHostIP(domain, upIP)
					s.stats.RecordSNIHit(mode)
					s.emitLog("debug", fmt.Sprintf("Upstream TLS handshake succeeded via cross-family fallback for %s", domain), map[string]any{
						"host":       domain,
						"upstream":   upIP,
						"sniMode":    mode,
						"outcome":    "tls_connected_alt_family",
						"durationMs": time.Since(start).Milliseconds(),
					})
					return tlsConn, upIP, mode, nil
				}
				_ = rawConn.Close()
				lastErr = err
				if !isSNIOrCertRejection(err) {
					gen.markIPUnhealthy(upIP, unhealthyIPCooldown)
					break
				}
			}
		}
	}

	gen.sniStrategy.RecordFailureForMode(domain, effSNIMode)
	s.emitLog("debug", fmt.Sprintf("Upstream TLS handshake failed for %s", domain), map[string]any{
		"host":       domain,
		"upstream":   lastIP,
		"sniMode":    effSNIMode,
		"outcome":    "tls_failed",
		"durationMs": time.Since(start).Milliseconds(),
		"error":      fmt.Sprint(lastErr),
	})
	return nil, lastIP, effSNIMode, lastErr
}

func (s *Server) alternateFamilyCandidates(ctx context.Context, domain string, exclude map[string]bool, wantV6 bool) []string {
	matchesFamily := func(ip string) bool {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return false
		}
		return (parsed.To4() == nil) == wantV6
	}
	seen := make(map[string]bool)
	var out []string
	collect := func(raw []string) {
		for _, ip := range s.filterRoutableCandidates(raw) {
			if exclude[ip] || seen[ip] || !matchesFamily(ip) {
				continue
			}
			seen[ip] = true
			out = append(out, ip)
		}
	}
	if cached, err := s.resolveUpstreamIPs(ctx, domain); err == nil {
		collect(cached)
	}
	if len(out) == 0 {
		collect(s.freshCandidatesExcluding(ctx, domain, exclude))
	}
	return out
}

func (s *Server) resolveUpstreamIPs(ctx context.Context, domain string) ([]string, error) {
	resolveCtx := stripContextValues(ctx)
	if s.upstreamResolver != nil {
		return s.upstreamResolver.CandidatesForDomain(resolveCtx, domain)
	}
	addrs, err := net.DefaultResolver.LookupHost(resolveCtx, domain)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		if pub, ok := netguard.ParseRoutablePublicIP(a); ok {
			out = append(out, pub)
		}
	}
	return out, nil
}
