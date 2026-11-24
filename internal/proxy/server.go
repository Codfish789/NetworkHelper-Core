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

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// UpstreamResolver supplies ordered candidate upstream IP addresses for a hostname.
type UpstreamResolver interface {
	CandidatesForDomain(ctx context.Context, domain string) ([]string, error)
}

const maxTransportCache = 128

// Server is a loopback-only local MITM HTTPS + optional HTTP reverse proxy.
type Server struct {
	mu               sync.Mutex
	running          bool
	cfg              v1.ProxyConfig
	caDir            string
	allowlistPtr     atomic.Pointer[Allowlist]
	sniStrategy      *SNIStrategy
	leafCache        *LeafCertCache
	upstreamResolver UpstreamResolver
	upstreamRootCAs  *x509.CertPool
	upstreamPort     int // default 443; overridable in tests
	upstreamHTTPPort int // default 80; overridable in tests

	httpsLn        net.Listener
	httpLn         net.Listener
	connSem        chan struct{}
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	conns          sync.Map // net.Conn -> struct{} for immediate drain on Stop()
	transportMu    sync.Mutex
	transports     map[string]*http.Transport
	transportOrder []string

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
		transports:       make(map[string]*http.Transport),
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
	if err != nil || !config.IsLoopbackHost(host) {
		return fmt.Errorf("refusing to bind proxy.listen %q: must be loopback", cfg.Listen)
	}
	if cfg.HTTPListen != "" && cfg.HTTPListen != config.ProxyHTTPOff {
		hHost, _, herr := net.SplitHostPort(cfg.HTTPListen)
		if herr != nil || !config.IsLoopbackHost(hHost) {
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
	if cfg.HTTPListen != "" && cfg.HTTPListen != config.ProxyHTTPOff {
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

	s.cfg = cfg
	s.cfg.Listen = httpsLn.Addr().String()
	if httpLn != nil {
		s.cfg.HTTPListen = httpLn.Addr().String()
	}
	s.caDir = caDir
	s.allowlistPtr.Store(NewAllowlist(cfg.AllowAll, effectiveAllowed))
	s.sniStrategy = NewSNIStrategy(cfg.SNIMode, cfg.InsecureUpstream, s.upstreamRootCAs)
	s.leafCache = NewLeafCertCache(caPair, maxLeafCache)
	s.httpsLn = httpsLn
	s.httpLn = httpLn
	s.connSem = make(chan struct{}, maxConns)
	s.cancel = cancel
	s.startedAt = time.Now().UTC()
	s.restartRequired = false
	s.running = true
	s.lastError.Store("")

	idle := time.Duration(cfg.IdleTimeoutSec) * time.Second
	if idle <= 0 {
		idle = 120 * time.Second
	}

	s.wg.Add(1)
	go s.acceptLoop(ctx, httpsLn, true, idle)

	if httpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(ctx, httpLn, false, idle)
	}
	return nil
}

// Stop gracefully closes listeners, drains active handlers, and clears upstream idle pools.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	s.restartRequired = false
	httpsLn := s.httpsLn
	httpLn := s.httpLn
	cancel := s.cancel
	s.httpsLn = nil
	s.httpLn = nil
	s.cancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if httpsLn != nil {
		_ = httpsLn.Close()
	}
	if httpLn != nil {
		_ = httpLn.Close()
	}
	// Force-close active connections so long-lived tunnels exit cleanly without goroutine leaks.
	s.conns.Range(func(k, _ any) bool {
		if c, ok := k.(net.Conn); ok {
			_ = c.SetDeadline(time.Now().Add(-time.Second))
			_ = c.Close()
		}
		return true
	})

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}

	s.transportMu.Lock()
	for k, tr := range s.transports {
		tr.CloseIdleConnections()
		delete(s.transports, k)
	}
	s.transportOrder = nil
	s.transportMu.Unlock()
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
	if s.leafCache != nil {
		certSize = s.leafCache.Size()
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

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener, isHTTPS bool, idle time.Duration) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.setLastError(err.Error())
			continue
		}
		select {
		case s.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			s.setLastError("maxConnections limit reached")
			continue
		}

		s.activeConns.Add(1)
		s.conns.Store(conn, struct{}{})
		s.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				s.conns.Delete(c)
				_ = c.Close()
				s.activeConns.Add(-1)
				<-s.connSem
				s.wg.Done()
			}()
			ic := &idleConn{Conn: c, idle: idle}
			if isHTTPS {
				s.handleHTTPS(ctx, ic, idle)
			} else {
				s.handlePlainHTTP(ctx, ic, idle)
			}
		}(conn)
	}
}

func (s *Server) trackUpstream(c net.Conn, idle time.Duration) (net.Conn, func()) {
	s.conns.Store(c, struct{}{})
	wrapped := &idleConn{Conn: c, idle: idle}
	return wrapped, func() {
		s.conns.Delete(c)
		_ = c.Close()
	}
}

func (s *Server) handleHTTPS(ctx context.Context, client net.Conn, idle time.Duration) {
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	sni, replay, err := PeekClientHelloSNI(client)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	wrapped := &prefixConn{Conn: client, prefix: replay}

	if sni == "" {
		// Fail closed: no SNI means allowlist cannot evaluate target.
		s.setLastError("rejected TLS connection without SNI")
		return
	}

	if !s.currentAllowlist().Allowed(sni) {
		// Not in allowlist -> pure raw TCP tunnel passthrough without TLS termination or cert signing.
		s.tunneledConns.Add(1)
		upConn, _, err := s.dialUpstreamTCP(ctx, sni, s.upstreamPort)
		if err != nil {
			s.setLastError(fmt.Sprintf("tunnel %s failed: %v", sni, err))
			return
		}
		trackedUp, closeUp := s.trackUpstream(upConn, idle)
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
			return s.leafCache.CertificateFor(sni)
		},
	})
	hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.setLastError(fmt.Sprintf("client TLS handshake for %s: %v", sni, err))
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReaderSize(tlsConn, 16*1024)
	peek, err := br.Peek(8)
	if err != nil && len(peek) == 0 {
		return
	}
	if !LooksLikeHTTP(peek) {
		// Non-HTTP protocol over TLS -> establish upstream TLS and raw-bridge bytes.
		upTLS, err := s.dialUpstreamTLS(ctx, sni, s.upstreamPort, nil)
		if err != nil {
			s.setLastError(fmt.Sprintf("upstream raw TLS for %s: %v", sni, err))
			return
		}
		trackedUp, closeUp := s.trackUpstream(upTLS, idle)
		defer closeUp()
		bidirectionalCopy(&bufferedConn{Conn: tlsConn, br: br}, trackedUp)
		return
	}

	s.serveHTTP1OverConn(ctx, tlsConn, br, sni, "https", idle)
}

func (s *Server) handlePlainHTTP(ctx context.Context, client net.Conn, idle time.Duration) {
	br := bufio.NewReaderSize(client, 16*1024)
	s.serveHTTP1OverConn(ctx, client, br, "", "http", idle)
}

func (s *Server) serveHTTP1OverConn(ctx context.Context, conn net.Conn, br *bufio.Reader, tlsSNI, scheme string, idle time.Duration) {
	for {
		if ctx.Err() != nil {
			return
		}
		req, err := ReadBoundedHTTPRequest(br)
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

		// WebSocket / protocol upgrades bypass http.Transport and bridge raw streams.
		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade") {
			s.proxyUpgrade(ctx, conn, br, req, host, scheme, idle)
			return
		}

		// Satisfy Expect: 100-continue before sending to upstream so clients don't deadlock waiting.
		if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
			if _, werr := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); werr != nil {
				return
			}
			req.Header.Del("Expect")
		}

		tr := s.transportForHost(host, scheme)
		outReq := req.Clone(ctx)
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

		closeAfter := req.Close || resp.Close || strings.EqualFold(req.Header.Get("Connection"), "close")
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

func (s *Server) proxyUpgrade(ctx context.Context, client net.Conn, br *bufio.Reader, req *http.Request, host, scheme string, idle time.Duration) {
	var upConn net.Conn
	var err error
	if scheme == "https" {
		upConn, err = s.dialUpstreamTLS(ctx, host, s.upstreamPort, []string{"http/1.1"})
	} else {
		upConn, _, err = s.dialUpstreamTCP(ctx, host, s.upstreamHTTPPort)
	}
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	trackedUp, closeUp := s.trackUpstream(upConn, idle)
	defer closeUp()

	// Normalize request target strictly to origin-form and strip proxy auth headers before forwarding upgrade.
	outReq := req.Clone(ctx)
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

	if err := outReq.Write(trackedUp); err != nil {
		return
	}
	bidirectionalCopy(&bufferedConn{Conn: client, br: br}, trackedUp)
}

func (s *Server) transportForHost(host, scheme string) *http.Transport {
	key := scheme + "|" + host
	s.transportMu.Lock()
	defer s.transportMu.Unlock()
	if tr, ok := s.transports[key]; ok {
		return tr
	}
	// Bounded LRU eviction to prevent unbounded memory/socket growth.
	for len(s.transports) >= maxTransportCache && len(s.transportOrder) > 0 {
		oldest := s.transportOrder[0]
		s.transportOrder = s.transportOrder[1:]
		if oldTr, ok := s.transports[oldest]; ok {
			oldTr.CloseIdleConnections()
			delete(s.transports, oldest)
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
			return s.dialUpstreamTLS(ctx, host, s.upstreamPort, []string{"h2", "http/1.1"})
		},
	}
	s.transports[key] = tr
	s.transportOrder = append(s.transportOrder, key)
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

func (s *Server) dialUpstreamTLS(ctx context.Context, domain string, port int, nextProtos []string) (net.Conn, error) {
	modes := s.sniStrategy.AttemptOrder(domain)
	var lastErr error
	for _, mode := range modes {
		rawConn, _, err := s.dialUpstreamTCP(ctx, domain, port)
		if err != nil {
			return nil, err
		}
		tlsCfg := s.sniStrategy.BuildTLSConfig(domain, mode, nextProtos)
		tlsConn := tls.Client(rawConn, tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err == nil {
			s.sniStrategy.RecordSuccess(domain, mode)
			return tlsConn, nil
		}
		_ = rawConn.Close()
		lastErr = err
	}
	s.sniStrategy.RecordFailure(domain)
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

type idleConn struct {
	net.Conn
	idle time.Duration
}

func (i *idleConn) Read(p []byte) (int, error) {
	_ = i.Conn.SetReadDeadline(time.Now().Add(i.idle))
	return i.Conn.Read(p)
}

func (i *idleConn) Write(p []byte) (int, error) {
	_ = i.Conn.SetWriteDeadline(time.Now().Add(i.idle))
	return i.Conn.Write(p)
}

func (i *idleConn) CloseWrite() error {
	if cw, ok := i.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
