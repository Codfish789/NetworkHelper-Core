package proxy

import (
	"container/list"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// UpstreamResolver supplies ordered candidate upstream IP addresses for a hostname.
type UpstreamResolver interface {
	CandidatesForDomain(ctx context.Context, domain string) ([]string, error)
}

// FreshUpstreamResolver is an optional extension of UpstreamResolver queried only when
// all cached or static candidates returned by CandidatesForDomain are excluded or fail to connect.
type FreshUpstreamResolver interface {
	FreshCandidatesForDomain(ctx context.Context, domain string) ([]string, error)
}

// UpstreamPortResolver is an optional extension of UpstreamResolver supplying per-domain
// target HTTPS/TLS port overrides (e.g. from rule.Port). Return <= 0 to use default 443.
type UpstreamPortResolver interface {
	UpstreamPortForDomain(domain string) int
}

// DomainPolicy holds optional per-domain proxy SNI overrides sourced from matching rules.
type DomainPolicy struct {
	SNIMode   string // "" (inherit) | auto | real | random | empty | fragment | passthrough | ech
	CustomSNI string // optional decoy upstream SNI hostname for MITM mode
}

// DomainPolicyResolver is an optional extension of UpstreamResolver supplying per-domain
// SNI mode and custom decoy SNI overrides.
type DomainPolicyResolver interface {
	DomainPolicyForDomain(domain string) DomainPolicy
}

const (
	maxTransportCache     = 128
	maxLastHostIPEntries  = maxTransportCache * 4
	maxUnhealthyIPEntries = 512
	unhealthyIPCooldown   = 90 * time.Second
	proxyHTTPOff          = "off"
	httpHeaderReadBudget  = 15 * time.Second
)

// LogFunc receives structured diagnostic log events from the local reverse proxy.
type LogFunc func(level, msg string, fields map[string]any)

// proxyGeneration encapsulates all per-Start runtime state so Stop()+Start() restarts
// never reuse a sync.WaitGroup or cross-contaminate connSem/transports across generations.
type proxyGeneration struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	httpsLn               net.Listener
	httpLn                net.Listener
	forwardLn             net.Listener
	extraLns              []net.Listener
	quicConns             []net.PacketConn
	connSem               chan struct{}
	wg                    sync.WaitGroup
	conns                 sync.Map // net.Conn -> struct{}
	lastHostIPMu          sync.RWMutex
	lastHostIP            map[string]string // host string -> last upstream IP string (bounded)
	unhealthyMu           sync.Mutex
	unhealthyIPs          map[string]time.Time // ip -> cooldown expiry (bounded)
	sniMode               string
	sniStrategy           *SNIStrategy
	leafCache             *LeafCertCache
	idle                  time.Duration
	responseHeaderTimeout time.Duration
	transportMu           sync.Mutex
	transports            map[string]*list.Element
	transportLRU          *list.List
	clientTLSErrMu        sync.Mutex
	clientTLSErrBuckets   map[string]*clientTLSErrBucket
}

type clientTLSErrBucket struct {
	windowStart time.Time
	count       int
	warnedInWin bool
}

func (g *proxyGeneration) setLastHostIP(host, ip string) {
	if g == nil || host == "" || ip == "" {
		return
	}
	g.lastHostIPMu.Lock()
	if g.lastHostIP == nil {
		g.lastHostIP = make(map[string]string)
	} else if len(g.lastHostIP) >= maxLastHostIPEntries {
		clear(g.lastHostIP)
	}
	g.lastHostIP[host] = ip
	g.lastHostIPMu.Unlock()
}

func (g *proxyGeneration) getLastHostIP(host string) string {
	if g == nil || host == "" {
		return ""
	}
	g.lastHostIPMu.RLock()
	ip := g.lastHostIP[host]
	g.lastHostIPMu.RUnlock()
	return ip
}

func (g *proxyGeneration) markIPUnhealthy(ip string, ttl time.Duration) {
	if g == nil || ip == "" || ttl <= 0 {
		return
	}
	now := time.Now()
	exp := now.Add(ttl)
	g.unhealthyMu.Lock()
	if g.unhealthyIPs == nil {
		g.unhealthyIPs = make(map[string]time.Time)
	} else if len(g.unhealthyIPs) >= maxUnhealthyIPEntries {
		for k, v := range g.unhealthyIPs {
			if !now.Before(v) {
				delete(g.unhealthyIPs, k)
			}
		}
		if len(g.unhealthyIPs) >= maxUnhealthyIPEntries {
			clear(g.unhealthyIPs)
		}
	}
	g.unhealthyIPs[ip] = exp
	g.unhealthyMu.Unlock()
}

func (g *proxyGeneration) isIPUnhealthy(ip string) bool {
	if g == nil || ip == "" {
		return false
	}
	now := time.Now()
	g.unhealthyMu.Lock()
	exp, ok := g.unhealthyIPs[ip]
	if ok && !now.Before(exp) {
		delete(g.unhealthyIPs, ip)
		ok = false
	}
	g.unhealthyMu.Unlock()
	return ok
}

func (g *proxyGeneration) clearIPUnhealthy(ip string) {
	if g == nil || ip == "" {
		return
	}
	g.unhealthyMu.Lock()
	delete(g.unhealthyIPs, ip)
	g.unhealthyMu.Unlock()
}

func (g *proxyGeneration) clearUnhealthyIPs() {
	if g == nil {
		return
	}
	g.unhealthyMu.Lock()
	clear(g.unhealthyIPs)
	g.unhealthyMu.Unlock()
}

// Server is a loopback-only local MITM HTTPS + optional HTTP reverse proxy.
type Server struct {
	mu                    sync.Mutex
	running               bool
	cfg                   v1.ProxyConfig
	caDir                 string
	dualStackLoopback     bool
	dualStackV6Active     bool
	allowlistPtr          atomic.Pointer[Allowlist]
	gen                   *proxyGeneration
	upstreamResolver      UpstreamResolver
	echLookup             func(ctx context.Context, domain string) ([]byte, error)
	echUpdate             func(domain string, retryConfigList []byte, ttl time.Duration)
	upstreamRootCAs       *x509.CertPool
	upstreamPort          int // default 443; overridable in tests
	upstreamHTTPPort      int // default 80; overridable in tests
	allowLoopbackUpstream bool
	outboundInterface     atomic.Value // string
	onLog                 LogFunc
	stats                 *TrafficStats

	startedAt        time.Time
	restartRequired  bool
	httpListenErr    string
	forwardListenErr string
	boundExtraPorts  []int
	activeConns      atomic.Int64
	httpsRequests    atomic.Int64
	httpRequests     atomic.Int64
	tunneledConns    atomic.Int64
	forwardConns     atomic.Int64
	quicBlockedCount atomic.Int64
	lastUpstreamIP   atomic.Value
	lastError        atomic.Value
}

// ServerOptions configures a new Proxy Server instance.
type ServerOptions struct {
	UpstreamResolver  UpstreamResolver
	ECHLookup         func(ctx context.Context, domain string) ([]byte, error)
	ECHUpdate         func(domain string, retryConfigList []byte, ttl time.Duration)
	UpstreamRootCAs   *x509.CertPool
	UpstreamPort      int
	UpstreamHTTPPort  int
	OutboundInterface string
	OnLog             LogFunc
}

// NewServer creates a stopped proxy Server ready to be started.
func NewServer(opts ServerOptions) *Server {
	upPort := opts.UpstreamPort
	if upPort <= 0 {
		upPort = 443
	}
	upHTTP := opts.UpstreamHTTPPort
	if upHTTP <= 0 {
		upHTTP = 80
	}
	s := &Server{
		upstreamResolver: opts.UpstreamResolver,
		echLookup:        opts.ECHLookup,
		echUpdate:        opts.ECHUpdate,
		upstreamRootCAs:  opts.UpstreamRootCAs,
		upstreamPort:     upPort,
		upstreamHTTPPort: upHTTP,
		onLog:            opts.OnLog,
		stats:            NewTrafficStats(),
	}
	s.outboundInterface.Store(strings.TrimSpace(opts.OutboundInterface))
	return s
}

// SetOutboundInterface atomically updates the physical network interface used for non-loopback
// upstream dials (empty string restores OS default routing).
func (s *Server) SetOutboundInterface(iface string) {
	if s == nil {
		return
	}
	s.outboundInterface.Store(strings.TrimSpace(iface))
}

// OutboundInterface returns the configured outbound interface name for upstream dials.
func (s *Server) OutboundInterface() string {
	if s == nil {
		return ""
	}
	if v, ok := s.outboundInterface.Load().(string); ok {
		return v
	}
	return ""
}

// SetDualStackLoopback toggles best-effort [::1] companion listening alongside 127.0.0.1 listeners.
func (s *Server) SetDualStackLoopback(enabled bool) {
	s.mu.Lock()
	s.dualStackLoopback = enabled
	s.mu.Unlock()
}

// DualStackV6Active reports whether a companion [::1] HTTPS listener is currently bound.
func (s *Server) DualStackV6Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running && s.dualStackV6Active
}

// TrafficStats returns bounded per-domain traffic telemetry, aggregate bytes, and SNI strategy hits.
func (s *Server) TrafficStats(limit int) v1.ProxyDomainStatsResponse {
	return s.stats.Snapshot(limit)
}

// ResetTrafficStats zeroes all per-domain, aggregate byte, and SNI hit telemetry counters.
func (s *Server) ResetTrafficStats() {
	s.stats.Reset()
}

// SNIHits returns a snapshot of SNI strategy hit counts for observability / Prometheus metrics.
func (s *Server) SNIHits() map[string]int64 {
	return s.stats.SNIHits()
}

// RecordSNIHit increments the SNI strategy hit counter for observability / testing.
func (s *Server) RecordSNIHit(strategy string) {
	s.stats.RecordSNIHit(strategy)
}

// TotalBytes returns proxy-wide total ingress and egress bytes.
func (s *Server) TotalBytes() (bytesIn, bytesOut int64) {
	return s.stats.Totals()
}

func validateListenAddrs(cfg v1.ProxyConfig) error {
	host, portStr, err := net.SplitHostPort(cfg.Listen)
	if err != nil || !netguard.IsLoopbackHost(host) {
		return fmt.Errorf("refusing to bind proxy.listen %q: must be loopback", cfg.Listen)
	}
	mainPort, perr := netguard.ParseValidPort(portStr, true)
	if perr != nil {
		return fmt.Errorf("refusing to bind proxy.listen %q: %w", cfg.Listen, perr)
	}
	httpPort := 0
	if cfg.HTTPListen != "" && cfg.HTTPListen != proxyHTTPOff {
		hHost, hPortStr, herr := net.SplitHostPort(cfg.HTTPListen)
		if herr != nil || !netguard.IsLoopbackHost(hHost) {
			return fmt.Errorf("refusing to bind proxy.httpListen %q: must be loopback", cfg.HTTPListen)
		}
		hp, perr := netguard.ParseValidPort(hPortStr, true)
		if perr != nil {
			return fmt.Errorf("refusing to bind proxy.httpListen %q: %w", cfg.HTTPListen, perr)
		}
		httpPort = hp
		if netguard.ListenAddrsCollide(cfg.Listen, cfg.HTTPListen) {
			return fmt.Errorf("refusing to bind proxy: proxy.listen %q collides with proxy.httpListen %q", cfg.Listen, cfg.HTTPListen)
		}
	}
	fwdPort := 0
	fwdListen := strings.TrimSpace(cfg.ForwardListen)
	if fwdListen != "" && !strings.EqualFold(fwdListen, proxyHTTPOff) {
		fHost, fPortStr, ferr := net.SplitHostPort(fwdListen)
		if ferr != nil || !netguard.IsLoopbackHost(fHost) {
			return fmt.Errorf("refusing to bind proxy.forwardListen %q: must be loopback", cfg.ForwardListen)
		}
		fp, perr := netguard.ParseValidPort(fPortStr, true)
		if perr != nil {
			return fmt.Errorf("refusing to bind proxy.forwardListen %q: %w", cfg.ForwardListen, perr)
		}
		fwdPort = fp
		if netguard.ListenAddrsCollide(cfg.Listen, fwdListen) ||
			(cfg.HTTPListen != "" && cfg.HTTPListen != proxyHTTPOff && netguard.ListenAddrsCollide(cfg.HTTPListen, fwdListen)) {
			return fmt.Errorf("refusing to bind proxy: proxy.forwardListen %q collides with another proxy listener", cfg.ForwardListen)
		}
	}
	if len(cfg.ExtraPorts) > 8 {
		return fmt.Errorf("refusing to bind proxy: extraPorts count %d exceeds maximum of 8", len(cfg.ExtraPorts))
	}
	seenExtra := make(map[int]bool, len(cfg.ExtraPorts))
	for _, ep := range cfg.ExtraPorts {
		if ep < 1 || ep > 65535 {
			return fmt.Errorf("refusing to bind proxy: invalid extraPort %d", ep)
		}
		if seenExtra[ep] {
			return fmt.Errorf("refusing to bind proxy: duplicate extraPort %d", ep)
		}
		seenExtra[ep] = true
		if (mainPort > 0 && ep == mainPort) || (httpPort > 0 && ep == httpPort) || (fwdPort > 0 && ep == fwdPort) {
			return fmt.Errorf("refusing to bind proxy: extraPort %d collides with another proxy listener", ep)
		}
	}
	return nil
}

// ValidateStartConfig verifies loopback listen addresses, port validity, listener collisions,
// and ensures the local CA is valid before stopping an active proxy listener during a restart.
// When proxy.sniMode is "passthrough", local CA initialization is not required.
func ValidateStartConfig(cfg v1.ProxyConfig, caDir string) error {
	if err := validateListenAddrs(cfg); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(cfg.SNIMode), "passthrough") {
		return nil
	}
	if _, err := InitCA(caDir); err != nil {
		return fmt.Errorf("initialize local CA: %w", err)
	}
	return nil
}

// Start binds loopback listeners, loads/initializes the local CA (unless sniMode=="passthrough"),
// and begins serving.
func (s *Server) Start(cfg v1.ProxyConfig, caDir string, effectiveAllowed []string) error {
	return s.StartWithRules(cfg, caDir, effectiveAllowed, nil)
}

// StartWithRules binds loopback listeners and initializes the proxy with explicit allowlist
// entries and/or rule-scoped allowlist patterns (honoring per-rule ExcludeDomains).
func (s *Server) StartWithRules(cfg v1.ProxyConfig, caDir string, explicitAllowed []string, rules []AllowlistRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return fmt.Errorf("proxy is already running")
	}

	if err := validateListenAddrs(cfg); err != nil {
		s.setLastError(err.Error())
		return err
	}

	isPassthrough := strings.EqualFold(strings.TrimSpace(cfg.SNIMode), "passthrough")
	var caPair *CAPair
	if isPassthrough {
		// Passthrough mode does not terminate TLS or require a local Root CA; load/init best-effort
		// only if caDir is provided so per-rule MITM overrides can still work when a CA exists.
		if strings.TrimSpace(caDir) != "" {
			if pair, caErr := InitCA(caDir); caErr == nil {
				caPair = pair
			}
		}
	} else {
		var err error
		caPair, err = InitCA(caDir)
		if err != nil {
			startErr := fmt.Errorf("initialize local CA: %w", err)
			s.setLastError(startErr.Error())
			return startErr
		}
	}

	httpsLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		startErr := fmt.Errorf("listen HTTPS proxy on %s: %w", cfg.Listen, err)
		s.setLastError(startErr.Error())
		return startErr
	}

	var extraLns []net.Listener
	type extraHTTPSBinding struct {
		ln   net.Listener
		port int
	}
	var extraHTTPS []extraHTTPSBinding
	var extraHTTP []net.Listener
	var quicConns []net.PacketConn
	cleanupOpened := func() {
		_ = httpsLn.Close()
		for _, l := range extraLns {
			_ = l.Close()
		}
		for _, qc := range quicConns {
			_ = qc.Close()
		}
	}

	boundHost, boundPortStr, _ := net.SplitHostPort(httpsLn.Addr().String())
	boundPort, _ := strconv.Atoi(boundPortStr)
	dualStackV6Active := false
	if s.dualStackLoopback && boundHost == "127.0.0.1" && boundPort > 0 {
		v6Addr := net.JoinHostPort("::1", strconv.Itoa(boundPort))
		if v6Ln, v6Err := net.Listen("tcp6", v6Addr); v6Err == nil {
			extraLns = append(extraLns, v6Ln)
			extraHTTPS = append(extraHTTPS, extraHTTPSBinding{ln: v6Ln, port: 0})
			dualStackV6Active = true
		} else {
			s.emitLog("debug", "IPv6 loopback companion HTTPS listener unavailable; continuing with IPv4 loopback", map[string]any{
				"listen": v6Addr,
				"error":  v6Err.Error(),
			})
		}
	}

	var httpLn net.Listener
	var httpListenErr string
	if cfg.HTTPListen != "" && cfg.HTTPListen != proxyHTTPOff {
		httpLn, err = net.Listen("tcp", cfg.HTTPListen)
		if err != nil {
			// Degrade plain HTTP listener failure to a warning so HTTPS proxy remains operational
			// (e.g. when Windows HTTP.sys reserves port 80).
			httpListenErr = fmt.Sprintf("listen HTTP proxy on %s: %v", cfg.HTTPListen, err)
			s.emitLog("warn", "HTTP proxy listener unavailable; continuing with HTTPS only", map[string]any{
				"httpListen": cfg.HTTPListen,
				"error":      err.Error(),
			})
		} else if s.dualStackLoopback {
			hHost, hPortStr, _ := net.SplitHostPort(httpLn.Addr().String())
			if hHost == "127.0.0.1" && hPortStr != "" {
				v6HTTPAddr := net.JoinHostPort("::1", hPortStr)
				if v6HTTPLn, v6Err := net.Listen("tcp6", v6HTTPAddr); v6Err == nil {
					extraLns = append(extraLns, v6HTTPLn)
					extraHTTP = append(extraHTTP, v6HTTPLn)
				} else {
					s.emitLog("debug", "IPv6 loopback companion HTTP listener unavailable", map[string]any{
						"listen": v6HTTPAddr,
						"error":  v6Err.Error(),
					})
				}
			}
		}
	}

	var forwardLn net.Listener
	var forwardListenErr string
	fwdListen := strings.TrimSpace(cfg.ForwardListen)
	if fwdListen != "" && !strings.EqualFold(fwdListen, proxyHTTPOff) {
		forwardLn, err = net.Listen("tcp", fwdListen)
		if err != nil {
			forwardListenErr = fmt.Sprintf("listen forward proxy on %s: %v", fwdListen, err)
			s.emitLog("warn", "Forward proxy listener unavailable; continuing without forward proxy", map[string]any{
				"forwardListen": fwdListen,
				"error":         err.Error(),
			})
		}
	}

	// Bind configured extra HTTPS loopback ports (strictly on the validated loopback host).
	var boundExtraPorts []int
	cfgHost, _, _ := net.SplitHostPort(cfg.Listen)
	extraLoopbackHost := strings.Trim(strings.TrimSpace(cfgHost), "[]")
	if extraLoopbackHost == "" {
		extraLoopbackHost = "127.0.0.1"
	}
	for _, ep := range cfg.ExtraPorts {
		epAddr := net.JoinHostPort(extraLoopbackHost, strconv.Itoa(ep))
		epLn, epErr := net.Listen("tcp", epAddr)
		if epErr != nil {
			if httpLn != nil {
				_ = httpLn.Close()
			}
			if forwardLn != nil {
				_ = forwardLn.Close()
			}
			cleanupOpened()
			startErr := fmt.Errorf("listen extra HTTPS proxy port %s: %w", epAddr, epErr)
			s.setLastError(startErr.Error())
			return startErr
		}
		extraLns = append(extraLns, epLn)
		extraHTTPS = append(extraHTTPS, extraHTTPSBinding{ln: epLn, port: ep})
		boundExtraPorts = append(boundExtraPorts, ep)
		if s.dualStackLoopback && extraLoopbackHost == "127.0.0.1" {
			v6EPAddr := net.JoinHostPort("::1", strconv.Itoa(ep))
			if v6EPLn, v6Err := net.Listen("tcp6", v6EPAddr); v6Err == nil {
				extraLns = append(extraLns, v6EPLn)
				extraHTTPS = append(extraHTTPS, extraHTTPSBinding{ln: v6EPLn, port: ep})
			} else {
				s.emitLog("debug", "IPv6 loopback companion extraPort listener unavailable", map[string]any{
					"listen": v6EPAddr,
					"error":  v6Err.Error(),
				})
			}
		}
	}

	// Best-effort loopback UDP QUIC blocker on the HTTPS port so browsers fail fast to TCP/443.
	if cfg.BlockQUIC && boundPort > 0 {
		udpAddr := net.JoinHostPort(boundHost, strconv.Itoa(boundPort))
		if pc, uerr := net.ListenPacket("udp", udpAddr); uerr == nil {
			quicConns = append(quicConns, pc)
		} else {
			s.emitLog("warn", "Local UDP QUIC blocker unavailable; continuing with TCP proxy", map[string]any{
				"udpListen": udpAddr,
				"error":     uerr.Error(),
			})
		}
		if dualStackV6Active {
			udpV6Addr := net.JoinHostPort("::1", strconv.Itoa(boundPort))
			if pc6, uerr := net.ListenPacket("udp6", udpV6Addr); uerr == nil {
				quicConns = append(quicConns, pc6)
			} else {
				s.emitLog("debug", "IPv6 loopback UDP QUIC blocker unavailable", map[string]any{
					"udpListen": udpV6Addr,
					"error":     uerr.Error(),
				})
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	maxConns := cfg.MaxConnections
	if maxConns <= 0 {
		maxConns = 256
	}
	idle := time.Duration(cfg.IdleTimeoutSec) * time.Second
	if idle <= 0 {
		idle = 120 * time.Second
	}
	var respHeaderTimeout time.Duration
	if cfg.ResponseHeaderTimeoutSec > 0 {
		respHeaderTimeout = time.Duration(cfg.ResponseHeaderTimeoutSec) * time.Second
	}

	var leafCache *LeafCertCache
	if caPair != nil {
		leafCache = NewLeafCertCache(caPair, maxLeafCache)
	}

	gen := &proxyGeneration{
		ctx:                   ctx,
		cancel:                cancel,
		httpsLn:               httpsLn,
		httpLn:                httpLn,
		forwardLn:             forwardLn,
		extraLns:              extraLns,
		quicConns:             quicConns,
		connSem:               make(chan struct{}, maxConns),
		lastHostIP:            make(map[string]string),
		unhealthyIPs:          make(map[string]time.Time),
		sniMode:               cfg.SNIMode,
		sniStrategy:           NewSNIStrategy(cfg.SNIMode, cfg.InsecureUpstream, s.upstreamRootCAs),
		leafCache:             leafCache,
		idle:                  idle,
		responseHeaderTimeout: respHeaderTimeout,
		transports:            make(map[string]*list.Element),
		transportLRU:          list.New(),
	}

	s.cfg = cfg
	s.cfg.Listen = httpsLn.Addr().String()
	if httpLn != nil {
		s.cfg.HTTPListen = httpLn.Addr().String()
	} else if httpListenErr != "" {
		s.cfg.HTTPListen = ""
	}
	if forwardLn != nil {
		s.cfg.ForwardListen = forwardLn.Addr().String()
	} else if forwardListenErr != "" {
		s.cfg.ForwardListen = ""
	}
	s.httpListenErr = httpListenErr
	s.forwardListenErr = forwardListenErr
	s.boundExtraPorts = boundExtraPorts
	s.dualStackV6Active = dualStackV6Active
	s.caDir = caDir
	s.allowlistPtr.Store(NewAllowlistFromRules(cfg.AllowAll, explicitAllowed, rules))
	s.gen = gen
	s.startedAt = time.Now().UTC()
	s.restartRequired = false
	s.running = true
	s.lastError.Store("")

	gen.wg.Add(1)
	go s.acceptLoop(gen, httpsLn, true, 0)

	if httpLn != nil {
		gen.wg.Add(1)
		go s.acceptLoop(gen, httpLn, false, 0)
	}
	for _, b := range extraHTTPS {
		gen.wg.Add(1)
		go s.acceptLoop(gen, b.ln, true, b.port)
	}
	for _, hl := range extraHTTP {
		gen.wg.Add(1)
		go s.acceptLoop(gen, hl, false, 0)
	}
	if forwardLn != nil {
		gen.wg.Add(1)
		go s.acceptForwardLoop(gen, forwardLn)
	}
	for _, qc := range quicConns {
		gen.wg.Add(1)
		go s.quicDropLoop(gen, qc)
	}
	return nil
}

func (s *Server) quicDropLoop(gen *proxyGeneration, pc net.PacketConn) {
	defer gen.wg.Done()
	buf := make([]byte, 2048)
	for {
		_, _, err := pc.ReadFrom(buf)
		if err != nil {
			if gen.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.quicBlockedCount.Add(1)
	}
}

// Stop gracefully closes listeners, drains active handlers, and clears upstream idle pools.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running || s.gen == nil {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	s.restartRequired = false
	s.httpListenErr = ""
	s.forwardListenErr = ""
	s.boundExtraPorts = nil
	s.dualStackV6Active = false
	gen := s.gen
	s.gen = nil
	s.mu.Unlock()

	if gen.cancel != nil {
		gen.cancel()
	}
	if gen.httpsLn != nil {
		_ = gen.httpsLn.Close()
	}
	if gen.httpLn != nil {
		_ = gen.httpLn.Close()
	}
	if gen.forwardLn != nil {
		_ = gen.forwardLn.Close()
	}
	for _, l := range gen.extraLns {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, qc := range gen.quicConns {
		if qc != nil {
			_ = qc.Close()
		}
	}
	// Force-close active connections so long-lived tunnels exit cleanly without goroutine leaks.
	gen.conns.Range(func(k, _ any) bool {
		if c, ok := k.(net.Conn); ok {
			_ = c.SetDeadline(time.Now().Add(-time.Second))
			_ = c.Close()
		}
		return true
	})

	done := make(chan struct{})
	go func() {
		gen.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}

	gen.transportMu.Lock()
	for k, elem := range gen.transports {
		if entry, ok := elem.Value.(*transportCacheEntry); ok && entry.tr != nil {
			entry.tr.CloseIdleConnections()
		}
		delete(gen.transports, k)
	}
	if gen.transportLRU != nil {
		gen.transportLRU.Init()
	}
	gen.transportMu.Unlock()
	return nil
}

// UpdateAllowlist atomically hot-reloads the effective allowlist while the proxy is running.
func (s *Server) UpdateAllowlist(allowAll bool, effectiveAllowed []string) {
	s.UpdateAllowlistRules(allowAll, effectiveAllowed, nil)
}

// UpdateAllowlistRules atomically hot-reloads explicit allowlist entries and rule-scoped patterns
// (with per-rule ExcludeDomains) while the proxy is running.
func (s *Server) UpdateAllowlistRules(allowAll bool, explicitAllowed []string, rules []AllowlistRule) {
	s.mu.Lock()
	s.cfg.AllowAll = allowAll
	s.mu.Unlock()
	s.allowlistPtr.Store(NewAllowlistFromRules(allowAll, explicitAllowed, rules))
}

// CloseIdleUpstreams closes all cached upstream idle connections, clears per-host transports,
// and resets stale upstream IP cooldowns in the active proxy generation.
func (s *Server) CloseIdleUpstreams() {
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	if gen == nil {
		return
	}
	gen.transportMu.Lock()
	for k, elem := range gen.transports {
		if entry, ok := elem.Value.(*transportCacheEntry); ok && entry.tr != nil {
			entry.tr.CloseIdleConnections()
		}
		delete(gen.transports, k)
	}
	if gen.transportLRU != nil {
		gen.transportLRU.Init()
	}
	gen.transportMu.Unlock()
	gen.lastHostIPMu.Lock()
	clear(gen.lastHostIP)
	gen.lastHostIPMu.Unlock()
	gen.sniStrategy.Clear()
	gen.clearUnhealthyIPs()
}

// ReloadCA hot-reloads the signing Root CA pair inside the active proxy generation without
// dropping existing listeners or connections.
func (s *Server) ReloadCA(caDir string) error {
	pair, err := LoadCA(caDir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	gen := s.gen
	running := s.running
	if running && gen != nil {
		if gen.leafCache != nil {
			gen.leafCache.ReloadCA(pair)
		} else {
			gen.leafCache = NewLeafCertCache(pair, maxLeafCache)
		}
		s.restartRequired = false
	}
	s.mu.Unlock()
	return nil
}

// SNICache returns a snapshot of non-expired cached SNI strategy entries from the active generation.
func (s *Server) SNICache() []v1.ProxySNICacheEntry {
	gen := s.activeGeneration()
	if gen == nil || gen.sniStrategy == nil {
		return []v1.ProxySNICacheEntry{}
	}
	return gen.sniStrategy.Snapshot()
}

func (s *Server) targetHTTPSPort(domain string, incomingPort int) int {
	if s.upstreamPort > 0 && s.upstreamPort != 443 {
		return s.upstreamPort
	}
	if incomingPort > 0 && incomingPort != 443 {
		return incomingPort
	}
	if pr, ok := s.upstreamResolver.(UpstreamPortResolver); ok {
		if p := pr.UpstreamPortForDomain(domain); p > 0 {
			return p
		}
	}
	return 443
}

func (s *Server) domainPolicyForHost(domain string) DomainPolicy {
	if dr, ok := s.upstreamResolver.(DomainPolicyResolver); ok {
		return dr.DomainPolicyForDomain(domain)
	}
	return DomainPolicy{}
}

func (s *Server) effectiveSNIModeForHost(gen *proxyGeneration, domain string) (mode string, customSNI string, hasExplicitMode bool) {
	pol := s.domainPolicyForHost(domain)
	customSNI = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pol.CustomSNI)), ".")
	if customSNI != "" && !netguard.IsValidDNSName(customSNI) {
		customSNI = ""
	}
	if m := strings.ToLower(strings.TrimSpace(pol.SNIMode)); m != "" {
		return m, customSNI, true
	}
	if gen != nil {
		if m := strings.ToLower(strings.TrimSpace(gen.sniMode)); m != "" {
			return m, customSNI, false
		}
	}
	return "auto", customSNI, false
}

func (s *Server) activeGeneration() *proxyGeneration {
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	return gen
}

func (s *Server) currentAllowlist() *Allowlist {
	return s.allowlistPtr.Load()
}

// IsDomainAllowed reports whether host is permitted by the currently active proxy allowlist.
func (s *Server) IsDomainAllowed(host string) bool {
	al := s.allowlistPtr.Load()
	if al == nil {
		return false
	}
	return al.Allowed(host)
}

// MarkRestartRequired flags that staged proxy configuration differs from the active listeners.
func (s *Server) MarkRestartRequired() {
	s.mu.Lock()
	if s.running {
		s.restartRequired = true
	}
	s.mu.Unlock()
}

// Status returns a consistent runtime telemetry snapshot.
func (s *Server) Status() v1.ProxyStatus {
	s.mu.Lock()
	running := s.running
	cfg := s.cfg
	started := s.startedAt
	restartReq := s.restartRequired
	httpErr := s.httpListenErr
	fwdErr := s.forwardListenErr
	extraPorts := append([]int(nil), s.boundExtraPorts...)
	if !running {
		extraPorts = append([]int(nil), cfg.ExtraPorts...)
	}
	allowCount := 0
	if al := s.allowlistPtr.Load(); al != nil {
		allowCount = al.Count()
	}
	certSize := 0
	if s.gen != nil && s.gen.leafCache != nil {
		certSize = s.gen.leafCache.Size()
	}
	s.mu.Unlock()

	lastIP, _ := s.lastUpstreamIP.Load().(string)
	lastErr, _ := s.lastError.Load().(string)
	bytesIn, bytesOut := s.stats.Totals()

	return v1.ProxyStatus{
		Running:            running,
		Listen:             cfg.Listen,
		HTTPListen:         cfg.HTTPListen,
		HTTPListenError:    httpErr,
		ForwardListen:      cfg.ForwardListen,
		ForwardListenError: fwdErr,
		ForwardConns:       s.forwardConns.Load(),
		ExtraPorts:         extraPorts,
		BlockQUIC:          cfg.BlockQUIC,
		QUICBlockedCount:   s.quicBlockedCount.Load(),
		SNIMode:            cfg.SNIMode,
		AllowAll:           cfg.AllowAll,
		AllowedCount:       allowCount,
		RestartRequired:    restartReq,
		StartedAt:          started,
		ActiveConns:        s.activeConns.Load(),
		HTTPSRequests:      s.httpsRequests.Load(),
		HTTPRequests:       s.httpRequests.Load(),
		TunneledConns:      s.tunneledConns.Load(),
		BytesIn:            bytesIn,
		BytesOut:           bytesOut,
		CertCacheSize:      certSize,
		LastUpstreamIP:     lastIP,
		LastError:          lastErr,
	}
}

func (s *Server) acceptLoop(gen *proxyGeneration, ln net.Listener, isHTTPS bool, incomingPort int) {
	defer gen.wg.Done()
	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if gen.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.setLastError(err.Error())
			timer := time.NewTimer(backoff)
			select {
			case <-gen.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > 500*time.Millisecond {
				backoff = 500 * time.Millisecond
			}
			continue
		}
		backoff = 5 * time.Millisecond
		select {
		case gen.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			s.setLastError("maxConnections limit reached")
			continue
		}

		s.activeConns.Add(1)
		gen.conns.Store(conn, struct{}{})
		if gen.ctx.Err() != nil {
			gen.conns.Delete(conn)
			_ = conn.Close()
			s.activeConns.Add(-1)
			<-gen.connSem
			return
		}
		gen.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				gen.conns.Delete(c)
				_ = c.Close()
				s.activeConns.Add(-1)
				<-gen.connSem
				gen.wg.Done()
			}()
			ic := newIdleConn(c, gen.idle)
			if isHTTPS {
				s.handleHTTPS(gen, ic, incomingPort)
			} else {
				s.handlePlainHTTP(gen, ic)
			}
		}(conn)
	}
}

func (s *Server) trackUpstream(gen *proxyGeneration, c net.Conn) (net.Conn, func()) {
	gen.conns.Store(c, struct{}{})
	if gen.ctx.Err() != nil {
		_ = c.Close()
	}
	wrapped := newIdleConn(c, gen.idle)
	return wrapped, func() {
		gen.conns.Delete(c)
		_ = c.Close()
	}
}

// SetLastError records the most recent proxy lifecycle or runtime error for status reporting.
func (s *Server) SetLastError(msg string) {
	s.lastError.Store(msg)
}

func (s *Server) setLastError(msg string) {
	s.lastError.Store(msg)
}

func (s *Server) emitLog(level, msg string, fields map[string]any) {
	if s.onLog != nil {
		s.onLog(level, msg, fields)
	}
}
