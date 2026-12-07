package proxy

import (
	"container/list"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

type transportCacheEntry struct {
	key string
	tr  *http.Transport
}

func (s *Server) transportForHost(gen *proxyGeneration, host, scheme string) *http.Transport {
	key := scheme + "|" + host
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
	tr := &http.Transport{
		DisableCompression:    true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     scheme == "https",
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			port := s.upstreamHTTPPort
			if scheme == "https" {
				port = s.upstreamPort
			}
			conn, upIP, err := s.dialUpstreamTCP(ctx, host, port)
			if err == nil && upIP != "" {
				gen.lastHostIP.Store(host, upIP)
			}
			return conn, err
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, _, _, err := s.dialUpstreamTLSInfo(gen, ctx, host, s.upstreamPort, []string{"h2", "http/1.1"})
			return conn, err
		},
	}
	elem := gen.transportLRU.PushFront(&transportCacheEntry{key: key, tr: tr})
	gen.transports[key] = elem
	return tr
}

const (
	primaryDialHeadStart  = 80 * time.Millisecond
	fallbackDialStepDelay = 60 * time.Millisecond
)

func (s *Server) dialUpstreamTCP(ctx context.Context, domain string, port int) (net.Conn, string, error) {
	return s.dialUpstreamTCPExcluding(ctx, domain, port, nil)
}

func (s *Server) dialUpstreamTCPExcluding(ctx context.Context, domain string, port int, exclude map[string]bool) (net.Conn, string, error) {
	rawIPs, err := s.resolveUpstreamIPs(ctx, domain)
	if err != nil {
		return nil, "", fmt.Errorf("no upstream candidates for %s: %w", domain, err)
	}
	if len(rawIPs) == 0 {
		return nil, "", fmt.Errorf("no upstream candidates for %s", domain)
	}
	// Defense-in-depth SSRF boundary: enforce publicly routable upstream IPs regardless of
	// custom UpstreamResolver implementation (loopback permitted only for in-package unit tests).
	ips := make([]string, 0, len(rawIPs))
	for _, rawIP := range rawIPs {
		if pub, ok := netguard.ParseRoutablePublicIP(rawIP); ok {
			ips = append(ips, pub)
			continue
		}
		if s.allowLoopbackUpstream {
			if ip := net.ParseIP(rawIP); ip != nil && ip.IsLoopback() {
				ips = append(ips, ip.String())
			}
		}
	}
	if len(ips) == 0 {
		return nil, "", fmt.Errorf("no routable public upstream candidates for %s", domain)
	}
	if len(exclude) > 0 {
		filtered := make([]string, 0, len(ips))
		for _, ip := range ips {
			if !exclude[ip] {
				filtered = append(filtered, ip)
			}
		}
		if len(filtered) > 0 {
			ips = filtered
		}
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}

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
			var d net.Dialer
			c, derr := d.DialContext(dialCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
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

func (s *Server) dialUpstreamTLSInfo(gen *proxyGeneration, ctx context.Context, domain string, port int, nextProtos []string) (net.Conn, string, string, error) {
	start := time.Now()
	modes := gen.sniStrategy.AttemptOrder(domain)
	// When a single fixed SNI mode is configured (e.g. "empty" or "random"), allow trying a second
	// candidate IP if the first IP accepted synthetic local TCP but failed TLS handshake.
	attemptModes := modes
	if len(modes) == 1 {
		attemptModes = []string{modes[0], modes[0]}
	}
	failedIPs := make(map[string]bool)
	var lastErr error
	var lastIP string
	for idx, mode := range attemptModes {
		// Avoid duplicating a second attempt against the exact same IP in single-mode retry.
		if len(modes) == 1 && idx > 0 {
			if ips, rerr := s.resolveUpstreamIPs(ctx, domain); rerr != nil || len(ips) <= len(failedIPs) {
				break
			}
		}
		rawConn, upIP, err := s.dialUpstreamTCPExcluding(ctx, domain, port, failedIPs)
		if err != nil {
			s.emitLog("warn", fmt.Sprintf("Upstream TCP dial failed for %s", domain), map[string]any{
				"host":       domain,
				"sniMode":    mode,
				"outcome":    "tcp_dial_failed",
				"durationMs": time.Since(start).Milliseconds(),
				"error":      err.Error(),
			})
			return nil, "", mode, err
		}
		lastIP = upIP
		tlsCfg := gen.sniStrategy.BuildTLSConfig(domain, mode, nextProtos)
		tlsConn := tls.Client(rawConn, tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err == nil {
			gen.sniStrategy.RecordSuccess(domain, mode)
			gen.lastHostIP.Store(domain, upIP)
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
		failedIPs[upIP] = true
		lastErr = err
	}
	gen.sniStrategy.RecordFailure(domain)
	s.emitLog("warn", fmt.Sprintf("Upstream TLS handshake failed for %s", domain), map[string]any{
		"host":       domain,
		"upstream":   lastIP,
		"sniMode":    gen.sniMode,
		"outcome":    "tls_failed",
		"durationMs": time.Since(start).Milliseconds(),
		"error":      fmt.Sprint(lastErr),
	})
	return nil, lastIP, gen.sniMode, lastErr
}

func (s *Server) resolveUpstreamIPs(ctx context.Context, domain string) ([]string, error) {
	if s.upstreamResolver != nil {
		return s.upstreamResolver.CandidatesForDomain(ctx, domain)
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, domain)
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
