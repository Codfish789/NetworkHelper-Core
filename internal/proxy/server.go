package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

const (
	maxTransportCache    = 128
	proxyHTTPOff         = "off"
	httpHeaderReadBudget = 15 * time.Second
)

// proxyGeneration encapsulates all per-Start runtime state so Stop()+Start() restarts
// never reuse a sync.WaitGroup or cross-contaminate connSem/transports across generations.
type proxyGeneration struct {
	ctx            context.Context
	cancel         context.CancelFunc
	httpsLn        net.Listener
	httpLn         net.Listener
	connSem        chan struct{}
	wg             sync.WaitGroup
	conns          sync.Map // net.Conn -> struct{}
	sniStrategy    *SNIStrategy
	leafCache      *LeafCertCache
	idle           time.Duration
	transportMu    sync.Mutex
	transports     map[string]*http.Transport
	transportOrder []string
}

// Server is a loopback-only local MITM HTTPS + optional HTTP reverse proxy.
type Server struct {
	mu               sync.Mutex
	running          bool
	cfg              v1.ProxyConfig
	caDir            string
	allowlistPtr     atomic.Pointer[Allowlist]
	gen              *proxyGeneration
	upstreamResolver UpstreamResolver
	upstreamRootCAs  *x509.CertPool
	upstreamPort     int // default 443; overridable in tests
	upstreamHTTPPort int // default 80; overridable in tests

	startedAt       time.Time
	restartRequired bool
	activeConns     atomic.Int64
	httpsRequests   atomic.Int64
	httpRequests    atomic.Int64
	tunneledConns   atomic.Int64
	lastUpstreamIP  atomic.Value
	lastError       atomic.Value
}

// ServerOptions configures a new Proxy Server instance.
type ServerOptions struct {
	UpstreamResolver UpstreamResolver
	UpstreamRootCAs  *x509.CertPool
	UpstreamPort     int
	UpstreamHTTPPort int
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
	return &Server{
		upstreamResolver: opts.UpstreamResolver,
		upstreamRootCAs:  opts.UpstreamRootCAs,
		upstreamPort:     upPort,
		upstreamHTTPPort: upHTTP,
	}
}

// Start binds loopback listeners, loads/initializes the local CA, and begins serving.
func (s *Server) Start(cfg v1.ProxyConfig, caDir string, effectiveAllowed []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return fmt.Errorf("proxy is already running")
	}

	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil || !netguard.IsLoopbackHost(host) {
		return fmt.Errorf("refusing to bind proxy.listen %q: must be loopback", cfg.Listen)
	}
	if cfg.HTTPListen != "" && cfg.HTTPListen != proxyHTTPOff {
		hHost, _, herr := net.SplitHostPort(cfg.HTTPListen)
		if herr != nil || !netguard.IsLoopbackHost(hHost) {
			return fmt.Errorf("refusing to bind proxy.httpListen %q: must be loopback", cfg.HTTPListen)
		}
	}

	caPair, err := InitCA(caDir)
	if err != nil {
		return fmt.Errorf("initialize local CA: %w", err)
	}

	httpsLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen HTTPS proxy on %s: %w", cfg.Listen, err)
	}

	var httpLn net.Listener
	if cfg.HTTPListen != "" && cfg.HTTPListen != proxyHTTPOff {
		httpLn, err = net.Listen("tcp", cfg.HTTPListen)
		if err != nil {
			_ = httpsLn.Close()
			return fmt.Errorf("listen HTTP proxy on %s: %w", cfg.HTTPListen, err)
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

	gen := &proxyGeneration{
		ctx:         ctx,
		cancel:      cancel,
		httpsLn:     httpsLn,
		httpLn:      httpLn,
		connSem:     make(chan struct{}, maxConns),
		sniStrategy: NewSNIStrategy(cfg.SNIMode, cfg.InsecureUpstream, s.upstreamRootCAs),
		leafCache:   NewLeafCertCache(caPair, maxLeafCache),
		idle:        idle,
		transports:  make(map[string]*http.Transport),
	}

	s.cfg = cfg
	s.cfg.Listen = httpsLn.Addr().String()
	if httpLn != nil {
		s.cfg.HTTPListen = httpLn.Addr().String()
	}
	s.caDir = caDir
	s.allowlistPtr.Store(NewAllowlist(cfg.AllowAll, effectiveAllowed))
	s.gen = gen
	s.startedAt = time.Now().UTC()
	s.restartRequired = false
	s.running = true
	s.lastError.Store("")

	gen.wg.Add(1)
	go s.acceptLoop(gen, httpsLn, true)

	if httpLn != nil {
		gen.wg.Add(1)
		go s.acceptLoop(gen, httpLn, false)
	}
	return nil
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
	for k, tr := range gen.transports {
		tr.CloseIdleConnections()
		delete(gen.transports, k)
	}
	gen.transportOrder = nil
	gen.transportMu.Unlock()
	return nil
}

// UpdateAllowlist atomically hot-reloads the effective MITM allowlist while the proxy is running.
func (s *Server) UpdateAllowlist(allowAll bool, effectiveAllowed []string) {
	s.mu.Lock()
	s.cfg.AllowAll = allowAll
	s.mu.Unlock()
	s.allowlistPtr.Store(NewAllowlist(allowAll, effectiveAllowed))
}

func (s *Server) currentAllowlist() *Allowlist {
	return s.allowlistPtr.Load()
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

	return v1.ProxyStatus{
		Running:         running,
		Listen:          cfg.Listen,
		HTTPListen:      cfg.HTTPListen,
		SNIMode:         cfg.SNIMode,
		AllowAll:        cfg.AllowAll,
		AllowedCount:    allowCount,
		RestartRequired: restartReq,
		StartedAt:       started,
		ActiveConns:     s.activeConns.Load(),
		HTTPSRequests:   s.httpsRequests.Load(),
		HTTPRequests:    s.httpRequests.Load(),
		TunneledConns:   s.tunneledConns.Load(),
		CertCacheSize:   certSize,
		LastUpstreamIP:  lastIP,
		LastError:       lastErr,
	}
}

func (s *Server) acceptLoop(gen *proxyGeneration, ln net.Listener, isHTTPS bool) {
	defer gen.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if gen.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.setLastError(err.Error())
			continue
		}
		select {
		case gen.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			s.setLastError("maxConnections limit reached")
			continue
		}

		s.activeConns.Add(1)
		gen.conns.Store(conn, struct{}{})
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
				s.handleHTTPS(gen, ic)
			} else {
				s.handlePlainHTTP(gen, ic)
			}
		}(conn)
	}
}

func (s *Server) trackUpstream(gen *proxyGeneration, c net.Conn) (net.Conn, func()) {
	gen.conns.Store(c, struct{}{})
	wrapped := newIdleConn(c, gen.idle)
	return wrapped, func() {
		gen.conns.Delete(c)
		_ = c.Close()
	}
}

func (s *Server) handleHTTPS(gen *proxyGeneration, client net.Conn) {
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	sni, replay, err := PeekClientHelloSNI(client)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	wrapped := &prefixConn{Conn: client, prefix: replay}

	if sni == "" {
		// Fail closed: no valid SNI means allowlist cannot evaluate target.
		s.setLastError("rejected TLS connection without valid SNI")
		return
	}

	if !s.currentAllowlist().Allowed(sni) {
		// Not in allowlist -> pure raw TCP tunnel passthrough without TLS termination or cert signing.
		s.tunneledConns.Add(1)
		upConn, _, err := s.dialUpstreamTCP(gen.ctx, sni, s.upstreamPort)
		if err != nil {
			s.setLastError(fmt.Sprintf("tunnel %s failed: %v", sni, err))
			return
		}
		trackedUp, closeUp := s.trackUpstream(gen, upConn)
		defer closeUp()
		bidirectionalCopy(wrapped, trackedUp)
		return
	}

	tlsConn := tls.Server(wrapped, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, sni) {
				return nil, fmt.Errorf("SNI mismatch: %q != %q", hello.ServerName, sni)
			}
			return gen.leafCache.CertificateFor(sni)
		},
	})
	hsCtx, cancel := context.WithTimeout(gen.ctx, 15*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.setLastError(fmt.Sprintf("client TLS handshake for %s: %v", sni, err))
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReaderSize(tlsConn, 16*1024)
	_ = tlsConn.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
	peek, err := br.Peek(8)
	_ = tlsConn.SetReadDeadline(time.Time{})
	if err != nil && len(peek) == 0 {
		return
	}
	// Reject leading CRLF / HTTP/2 cleartext preface smuggling on ALPN-negotiated HTTP/1.1 connections.
	if isLeadingCRLFOrHTTP2Preface(peek) {
		_, _ = io.WriteString(tlsConn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if !LooksLikeHTTP(peek) {
		// Non-HTTP protocol over TLS -> establish upstream TLS and raw-bridge bytes.
		upTLS, err := s.dialUpstreamTLS(gen, gen.ctx, sni, s.upstreamPort, nil)
		if err != nil {
			s.setLastError(fmt.Sprintf("upstream raw TLS for %s: %v", sni, err))
			return
		}
		trackedUp, closeUp := s.trackUpstream(gen, upTLS)
		defer closeUp()
		bidirectionalCopy(&bufferedConn{Conn: tlsConn, br: br}, trackedUp)
		return
	}

	s.serveHTTP1OverConn(gen, tlsConn, br, sni, "https")
}

func (s *Server) handlePlainHTTP(gen *proxyGeneration, client net.Conn) {
	br := bufio.NewReaderSize(client, 16*1024)
	s.serveHTTP1OverConn(gen, client, br, "", "http")
}

func (s *Server) serveHTTP1OverConn(gen *proxyGeneration, conn net.Conn, br *bufio.Reader, tlsSNI, scheme string) {
	for {
		if gen.ctx.Err() != nil {
			return
		}
		// Enforce bounded total HTTP request-header read budget to prevent Slowloris slot exhaustion.
		_ = conn.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
		req, err := ReadBoundedHTTPRequest(br)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			if errors.Is(err, ErrHeaderBudgetExceeded) {
				_, _ = io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			}
			return
		}
		if strings.EqualFold(req.Method, http.MethodConnect) {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}

		host := cleanHost(req.Host)
		if host == "" {
			host = tlsSNI
		}
		if scheme == "https" {
			s.httpsRequests.Add(1)
			// Enforce TLS SNI == HTTP Host parity so clients cannot smuggle non-allowlisted
			// targets over an allowlisted TLS session.
			if tlsSNI != "" && !strings.EqualFold(host, tlsSNI) {
				_, _ = io.WriteString(conn, "HTTP/1.1 421 Misdirected Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
			if !s.currentAllowlist().Allowed(host) {
				_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
		} else {
			s.httpRequests.Add(1)
			if !s.currentAllowlist().Allowed(host) {
				_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
		}

		// WebSocket upgrade: require BOTH Connection: upgrade AND Upgrade: websocket,
		// and verify upstream actually returns HTTP 101 before raw bridging.
		if hasConnectionToken(req.Header, "upgrade") && strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") {
			s.proxyUpgrade(gen, conn, br, req, host, scheme)
			return
		}

		// Satisfy Expect: 100-continue before sending to upstream so clients don't deadlock waiting.
		if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
			if _, werr := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); werr != nil {
				return
			}
			req.Header.Del("Expect")
		}

		tr := s.transportForHost(gen, host, scheme)
		outReq := req.Clone(gen.ctx)
		outReq.RequestURI = ""
		outReq.URL.Scheme = scheme
		outReq.URL.Host = host
		if req.Host != "" {
			outReq.Host = req.Host
		}
		stripHopByHopHeaders(outReq.Header)

		resp, err := tr.RoundTrip(outReq)
		if err != nil {
			s.setLastError(fmt.Sprintf("upstream %s %s: %v", scheme, host, err))
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}

		stripHopByHopHeaders(resp.Header)
		// Normalize HTTP/2 upstream status line strictly back to HTTP/1.1 for h1 client compatibility.
		resp.Proto = "HTTP/1.1"
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1

		closeAfter := req.Close || resp.Close || hasConnectionToken(req.Header, "close") || hasConnectionToken(resp.Header, "close")
		// EOF-delimited body (no Content-Length and no chunking) requires closing connection after write.
		if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
			closeAfter = true
			resp.Close = true
		}
		// If upstream replied early while client request body was not fully drained, close client after response.
		if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
			closeAfter = true
			resp.Close = true
		}

		wErr := resp.Write(conn)
		_ = resp.Body.Close()
		if wErr != nil || closeAfter {
			return
		}
	}
}

func (s *Server) proxyUpgrade(gen *proxyGeneration, client net.Conn, br *bufio.Reader, req *http.Request, host, scheme string) {
	var upConn net.Conn
	var err error
	if scheme == "https" {
		upConn, err = s.dialUpstreamTLS(gen, gen.ctx, host, s.upstreamPort, []string{"http/1.1"})
	} else {
		upConn, _, err = s.dialUpstreamTCP(gen.ctx, host, s.upstreamHTTPPort)
	}
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	trackedUp, closeUp := s.trackUpstream(gen, upConn)
	defer closeUp()

	// Normalize request target strictly to origin-form and strip proxy auth headers before forwarding upgrade.
	outReq := req.Clone(gen.ctx)
	outReq.RequestURI = ""
	if outReq.URL != nil {
		outReq.URL.Scheme = ""
		outReq.URL.Host = ""
		outReq.URL.Opaque = ""
		if outReq.URL.Path == "" {
			outReq.URL.Path = "/"
		}
	}
	outReq.Host = host
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Authenticate")
	outReq.Header.Del("Proxy-Connection")

	_ = trackedUp.SetWriteDeadline(time.Now().Add(httpHeaderReadBudget))
	wErr := outReq.Write(trackedUp)
	_ = trackedUp.SetWriteDeadline(time.Time{})
	if wErr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	// Read and validate upstream's HTTP response status line before switching to raw byte bridging.
	// If upstream does not respond 101 Switching Protocols, forward the response and close immediately.
	upBR := bufio.NewReaderSize(trackedUp, 16*1024)
	_ = trackedUp.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
	resp, rErr := http.ReadResponse(upBR, outReq)
	_ = trackedUp.SetReadDeadline(time.Time{})
	if rErr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Close = true
		_ = resp.Write(client)
		return
	}
	// Forward the 101 response headers cleanly, then raw-bridge the upgraded WebSocket stream.
	if err := resp.Write(client); err != nil {
		return
	}
	bidirectionalCopy(&bufferedConn{Conn: client, br: br}, &bufferedConn{Conn: trackedUp, br: upBR})
}

func (s *Server) transportForHost(gen *proxyGeneration, host, scheme string) *http.Transport {
	key := scheme + "|" + host
	gen.transportMu.Lock()
	defer gen.transportMu.Unlock()
	if tr, ok := gen.transports[key]; ok {
		return tr
	}
	// Bounded LRU eviction to prevent unbounded memory/socket growth.
	for len(gen.transports) >= maxTransportCache && len(gen.transportOrder) > 0 {
		oldest := gen.transportOrder[0]
		gen.transportOrder = gen.transportOrder[1:]
		if oldTr, ok := gen.transports[oldest]; ok {
			oldTr.CloseIdleConnections()
			delete(gen.transports, oldest)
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
			conn, _, err := s.dialUpstreamTCP(ctx, host, port)
			return conn, err
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return s.dialUpstreamTLS(gen, ctx, host, s.upstreamPort, []string{"h2", "http/1.1"})
		},
	}
	gen.transports[key] = tr
	gen.transportOrder = append(gen.transportOrder, key)
	return tr
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

func (s *Server) dialUpstreamTCP(ctx context.Context, domain string, port int) (net.Conn, string, error) {
	ips, err := s.resolveUpstreamIPs(ctx, domain)
	if err != nil || len(ips) == 0 {
		return nil, "", fmt.Errorf("no upstream candidates for %s: %w", domain, err)
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}

	// Happy-eyeballs style concurrent race across candidate IPs (first connected wins).
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)

	type dialRes struct {
		conn net.Conn
		ip   string
		err  error
	}
	ch := make(chan dialRes, len(ips))
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			var d net.Dialer
			c, derr := d.DialContext(dialCtx, "tcp", net.JoinHostPort(targetIP, strconv.Itoa(port)))
			ch <- dialRes{conn: c, ip: targetIP, err: derr}
		}(ip)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	drainRest := func() {
		cancel()
		go func() {
			for rem := range ch {
				if rem.conn != nil {
					_ = rem.conn.Close()
				}
			}
		}()
	}

	var lastErr error
	for i := 0; i < len(ips); i++ {
		select {
		case res, ok := <-ch:
			if !ok {
				drainRest()
				return nil, "", fmt.Errorf("all %d upstream IPs failed for %s: %w", len(ips), domain, lastErr)
			}
			if res.err == nil && res.conn != nil {
				s.lastUpstreamIP.Store(res.ip)
				drainRest()
				return res.conn, res.ip, nil
			}
			lastErr = res.err
		case <-dialCtx.Done():
			drainRest()
			return nil, "", fmt.Errorf("upstream dial canceled for %s: %w", domain, dialCtx.Err())
		}
	}
	drainRest()
	return nil, "", fmt.Errorf("all %d upstream IPs failed for %s: %w", len(ips), domain, lastErr)
}

func (s *Server) dialUpstreamTLS(gen *proxyGeneration, ctx context.Context, domain string, port int, nextProtos []string) (net.Conn, error) {
	modes := gen.sniStrategy.AttemptOrder(domain)
	var lastErr error
	for _, mode := range modes {
		rawConn, _, err := s.dialUpstreamTCP(ctx, domain, port)
		if err != nil {
			return nil, err
		}
		tlsCfg := gen.sniStrategy.BuildTLSConfig(domain, mode, nextProtos)
		tlsConn := tls.Client(rawConn, tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err == nil {
			gen.sniStrategy.RecordSuccess(domain, mode)
			return tlsConn, nil
		}
		_ = rawConn.Close()
		lastErr = err
	}
	gen.sniStrategy.RecordFailure(domain)
	return nil, lastErr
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

func (s *Server) setLastError(msg string) {
	s.lastError.Store(msg)
}

func cleanHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = h
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(hostport, "[]")), ".")
}

func bidirectionalCopy(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// idleConn applies an idle timeout while strictly preserving any shorter explicit deadline
// set by callers (ClientHello timeout, TLS HandshakeContext, HTTP header budget, Stop drain).
type idleConn struct {
	net.Conn
	idle    time.Duration
	mu      sync.Mutex
	readDL  time.Time
	writeDL time.Time
}

func newIdleConn(c net.Conn, idle time.Duration) *idleConn {
	return &idleConn{Conn: c, idle: idle}
}

func minEffectiveDeadline(explicit time.Time, idle time.Duration) time.Time {
	idleDL := time.Now().Add(idle)
	if !explicit.IsZero() && explicit.Before(idleDL) {
		return explicit
	}
	return idleDL
}

func (i *idleConn) SetDeadline(t time.Time) error {
	i.mu.Lock()
	i.readDL = t
	i.writeDL = t
	i.mu.Unlock()
	return i.Conn.SetDeadline(t)
}

func (i *idleConn) SetReadDeadline(t time.Time) error {
	i.mu.Lock()
	i.readDL = t
	i.mu.Unlock()
	return i.Conn.SetReadDeadline(t)
}

func (i *idleConn) SetWriteDeadline(t time.Time) error {
	i.mu.Lock()
	i.writeDL = t
	i.mu.Unlock()
	return i.Conn.SetWriteDeadline(t)
}

func (i *idleConn) Read(p []byte) (int, error) {
	i.mu.Lock()
	explicit := i.readDL
	i.mu.Unlock()
	_ = i.Conn.SetReadDeadline(minEffectiveDeadline(explicit, i.idle))
	return i.Conn.Read(p)
}

func (i *idleConn) Write(p []byte) (int, error) {
	i.mu.Lock()
	explicit := i.writeDL
	i.mu.Unlock()
	_ = i.Conn.SetWriteDeadline(minEffectiveDeadline(explicit, i.idle))
	return i.Conn.Write(p)
}

func (i *idleConn) CloseWrite() error {
	if cw, ok := i.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
