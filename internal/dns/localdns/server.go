package localdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	defaultAnswerTTL     uint32 = 60
	minUpstreamAnswerTTL uint32 = 15
	maxUpstreamAnswerTTL uint32 = 3600
	maxDNSPacketBytes           = 4096
	maxConcurrentQuery          = 64
	maxTCPQueriesPerConn        = 64
	tcpIdleReadTimeout          = 5 * time.Second
	queryTimeout                = 4 * time.Second
)

func clampAnswerTTL(d time.Duration) uint32 {
	if d <= 0 {
		return defaultAnswerTTL
	}
	secs := uint32(d / time.Second)
	if secs < minUpstreamAnswerTTL {
		return minUpstreamAnswerTTL
	}
	if secs > maxUpstreamAnswerTTL {
		return maxUpstreamAnswerTTL
	}
	return secs
}

// LookupFunc resolves an accelerated domain (exact or wildcard-matched) locally.
// If matched is true, addrs (possibly empty for the queried family) are returned with NOERROR/NODATA.
type LookupFunc func(domain string) (addrs []netip.Addr, matched bool)

// PrivateUpstreamsFunc returns saved non-loopback original OS DNS servers and whether
// Core currently manages the host OS system DNS (in which case net.DefaultResolver must
// never be called to avoid a loopback recursion loop).
type PrivateUpstreamsFunc func(ctx context.Context) (servers []string, systemDNSActive bool)

// Server is an opt-in, loopback-only lightweight UDP+TCP DNS forwarder supporting exact and
// wildcard rule domains (e.g. *.github.io, *.fastly.steamstatic.com), RFC 7766 TCP connection
// reuse, and loop-free private/LAN domain passthrough.
type Server struct {
	lookup           LookupFunc
	resolver         func() *resolver.Cascade
	privateUpstreams PrivateUpstreamsFunc
	onLog            func(level, msg string, fields map[string]any)

	// Injectable hooks for deterministic unit tests (nil in production).
	privateDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	systemLookupNetIP  func(ctx context.Context, network, host string) ([]netip.Addr, error)

	mu                  sync.Mutex
	running             bool
	enabled             bool
	listen              string
	lastError           string
	allowPrivateForward bool
	privateDomains      []string
	cancel              context.CancelFunc
	udpConn             net.PacketConn
	tcpLn               net.Listener
	wg                  sync.WaitGroup
	sem                 chan struct{}

	queriesTotal     atomic.Int64
	queriesLocal     atomic.Int64
	httpsSuppressed  atomic.Int64
	privateForwarded atomic.Int64
}

// Options configures a local loopback DNS forwarder.
type Options struct {
	Lookup              LookupFunc
	Resolver            func() *resolver.Cascade
	PrivateUpstreams    PrivateUpstreamsFunc
	AllowPrivateForward bool
	PrivateDomains      []string
	OnLog               func(level, msg string, fields map[string]any)
}

// NewServer constructs a stopped local DNS forwarder.
func NewServer(opts Options) *Server {
	return &Server{
		lookup:              opts.Lookup,
		resolver:            opts.Resolver,
		privateUpstreams:    opts.PrivateUpstreams,
		allowPrivateForward: opts.AllowPrivateForward,
		privateDomains:      normalizePrivateDomains(opts.PrivateDomains),
		onLog:               opts.OnLog,
	}
}

func normalizePrivateDomains(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ApplyConfig updates live forwarding policy (AllowPrivateForward, PrivateDomains) without
// requiring a listener restart.
func (s *Server) ApplyConfig(cfg v1.DNSServerConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.allowPrivateForward = cfg.AllowPrivateForward
	s.privateDomains = normalizePrivateDomains(cfg.PrivateDomains)
	s.mu.Unlock()
}

// A port assigned by the OS for TCP may be occupied or reserved for UDP,
// and vice versa. Bind both before returning and never move a fixed listener.
func listenDNSPair(listen string, dynamic bool, bindUDP func(string, string) (net.PacketConn, error)) (net.Listener, net.PacketConn, error) {
	bind := func(addr string) (net.Listener, net.PacketConn, error) {
		tcp, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("listen local DNS TCP %s: %w", addr, err)
		}
		actual := tcp.Addr().String()
		udp, err := bindUDP("udp", actual)
		if err != nil {
			_ = tcp.Close()
			return nil, nil, fmt.Errorf("listen local DNS UDP %s: %w", actual, err)
		}
		return tcp, udp, nil
	}
	tcp, udp, err := bind(listen)
	if err == nil || !dynamic {
		return tcp, udp, err
	}

	// Windows may hand out consecutive TCP ports throughout an entire UDP
	// exclusion range. Spread retries across the IANA dynamic port range.
	host, _, _ := net.SplitHostPort(listen)
	for range 16 {
		port := 49152 + randv2.IntN(16384)
		if tcp, udp, retryErr := bind(net.JoinHostPort(host, strconv.Itoa(port))); retryErr == nil {
			return tcp, udp, nil
		}
	}
	return nil, nil, err
}

// Start binds UDP and TCP listeners on a loopback-only address and starts serving DNS queries.
func (s *Server) Start(listen string) error {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		listen = "127.0.0.1:53"
	}
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil || !netguard.IsLoopbackHost(host) {
		return s.failStart(fmt.Errorf("refusing to bind dnsServer.listen %q: must be loopback", listen))
	}
	port, perr := netguard.ParseValidPort(portStr, true)
	if perr != nil {
		return s.failStart(fmt.Errorf("refusing to bind dnsServer.listen %q: %w", listen, perr))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}

	tcpLn, udpConn, err := listenDNSPair(listen, port == 0, net.ListenPacket)
	if err != nil {
		s.lastError = err.Error()
		return err
	}
	boundAddr := udpConn.LocalAddr().String()

	ctx, cancel := context.WithCancel(context.Background())
	s.running = true
	s.enabled = true
	s.listen = boundAddr
	s.lastError = ""
	s.cancel = cancel
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.sem = make(chan struct{}, maxConcurrentQuery)

	s.wg.Add(2)
	go s.serveUDP(ctx, udpConn)
	go s.serveTCP(ctx, tcpLn)
	if s.onLog != nil {
		s.onLog("info", fmt.Sprintf("Local DNS forwarder started on %s", boundAddr), map[string]any{"listen": boundAddr})
	}
	return nil
}

func (s *Server) failStart(err error) error {
	s.mu.Lock()
	s.lastError = err.Error()
	s.mu.Unlock()
	return err
}

// Stop shuts down UDP and TCP DNS listeners gracefully.
func (s *Server) Stop() {
	s.mu.Lock()
	if !s.running {
		s.enabled = false
		s.mu.Unlock()
		return
	}
	s.running = false
	s.enabled = false
	cancel := s.cancel
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	s.cancel = nil
	s.udpConn = nil
	s.tcpLn = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	if s.onLog != nil {
		s.onLog("info", "Local DNS forwarder stopped", nil)
	}
}

// Reconfigure updates live forwarding policy and starts, restarts, or stops listeners to match cfg.
func (s *Server) Reconfigure(cfg v1.DNSServerConfig) error {
	s.mu.Lock()
	s.allowPrivateForward = cfg.AllowPrivateForward
	s.privateDomains = normalizePrivateDomains(cfg.PrivateDomains)
	curRunning := s.running
	curListen := s.listen
	s.mu.Unlock()

	if !cfg.Enabled {
		if curRunning {
			s.Stop()
		}
		return nil
	}
	if curRunning && curListen == strings.TrimSpace(cfg.Listen) {
		return nil
	}
	if curRunning {
		s.Stop()
	}
	return s.Start(cfg.Listen)
}

// Status returns a runtime snapshot of the local DNS forwarder.
func (s *Server) Status(cfg v1.DNSServerConfig) v1.DNSServerStatus {
	if s == nil {
		return v1.DNSServerStatus{
			Enabled:                cfg.Enabled,
			Listen:                 cfg.Listen,
			AutoConfigureSystemDNS: cfg.AutoConfigureSystemDNS,
			AllowPrivateForward:    cfg.AllowPrivateForward,
			PrivateDomains:         append([]string(nil), cfg.PrivateDomains...),
		}
	}
	s.mu.Lock()
	running := s.running
	listen := s.listen
	lastErr := s.lastError
	s.mu.Unlock()
	if listen == "" {
		listen = cfg.Listen
	}
	return v1.DNSServerStatus{
		Enabled:                cfg.Enabled,
		Running:                running,
		Listen:                 listen,
		AutoConfigureSystemDNS: cfg.AutoConfigureSystemDNS,
		AllowPrivateForward:    cfg.AllowPrivateForward,
		PrivateDomains:         append([]string(nil), cfg.PrivateDomains...),
		Queries:                s.queriesTotal.Load(),
		RuleHits:               s.queriesLocal.Load(),
		HTTPSSuppressed:        s.httpsSuppressed.Load(),
		PrivateForwarded:       s.privateForwarded.Load(),
		LastError:              lastErr,
	}
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, maxDNSPacketBytes)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
		default:
			continue
		}
		s.wg.Add(1)
		go func(req []byte, dst net.Addr) {
			defer func() {
				<-s.sem
				s.wg.Done()
			}()
			resp := s.handleQuery(ctx, req)
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, dst)
			}
		}(pkt, peer)
	}
}

// serveTCP implements RFC 7766 TCP DNS connection reuse (up to 64 framed queries per TCP
// connection with a 5s per-query idle read deadline).
func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				<-s.sem
				s.wg.Done()
			}()
			stopClose := context.AfterFunc(ctx, func() {
				_ = c.SetDeadline(time.Now().Add(-time.Second))
				_ = c.Close()
			})
			defer stopClose()

			var lb [2]byte
			for qNum := 0; qNum < maxTCPQueriesPerConn; qNum++ {
				if ctx.Err() != nil {
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(tcpIdleReadTimeout))
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				reqLen := int(binary.BigEndian.Uint16(lb[:]))
				if reqLen == 0 || reqLen > maxDNSPacketBytes {
					return
				}
				req := make([]byte, reqLen)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				_ = c.SetReadDeadline(time.Time{})

				resp := s.handleQuery(ctx, req)
				if len(resp) == 0 || len(resp) > 65535 {
					return
				}
				framed := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(framed[0:2], uint16(len(resp)))
				copy(framed[2:], resp)
				_ = c.SetWriteDeadline(time.Now().Add(queryTimeout))
				if _, err := c.Write(framed); err != nil {
					return
				}
				_ = c.SetWriteDeadline(time.Time{})
			}
		}(conn)
	}
}

// IsPrivateDomain reports whether domain is a single-label hostname (no dot) or matches any
// configured private/LAN DNS suffix (exact or .<suffix>, case-insensitive).
func IsPrivateDomain(domain string, privateDomains []string) bool {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" {
		return false
	}
	if !strings.Contains(dom, ".") {
		return true
	}
	for _, raw := range privateDomains {
		sfx := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
		if sfx == "" {
			continue
		}
		if dom == sfx || strings.HasSuffix(dom, "."+sfx) {
			return true
		}
	}
	return false
}

// FilterPrivateUpstreams filters raw DNS server addresses to strictly exclude loopback
// (127.0.0.0/8, ::1, localhost), unspecified, multicast, malformed entries, and selfListen,
// returning normalized host:port endpoints safe for loop-free LAN/private forwarding.
func FilterPrivateUpstreams(upstreamServers []string, selfListen string) []string {
	var selfHost string
	var selfPort string
	if h, p, err := net.SplitHostPort(strings.TrimSpace(selfListen)); err == nil {
		selfHost = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
		selfPort = p
	}
	seen := make(map[string]bool, len(upstreamServers))
	out := make([]string, 0, len(upstreamServers))
	for _, raw := range upstreamServers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		host := s
		port := "53"
		if h, p, err := net.SplitHostPort(s); err == nil {
			host = h
			if _, perr := netguard.ParseValidPort(p, false); perr != nil {
				continue
			}
			port = p
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" || strings.EqualFold(host, "localhost") {
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		normHost := addr.String()
		if selfHost != "" && strings.EqualFold(normHost, selfHost) && port == selfPort {
			continue
		}
		endpoint := net.JoinHostPort(normHost, port)
		if !seen[endpoint] {
			seen[endpoint] = true
			out = append(out, endpoint)
		}
	}
	return out
}

// ForwardPrivatePacket forwards a raw DNS query packet to the first responsive non-loopback
// upstream server in upstreamServers, swapping TxIDs safely and preserving private RFC 1918 /
// ULA / link-local IP answers strictly for localdns client replies (never fed into hosts/proxy).
func ForwardPrivatePacket(ctx context.Context, req []byte, upstreamServers []string) ([]byte, error) {
	return forwardPrivatePacketWithDial(ctx, req, upstreamServers, "", nil)
}

func forwardPrivatePacketWithDial(
	ctx context.Context,
	req []byte,
	upstreamServers []string,
	selfListen string,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]byte, error) {
	if len(req) < 12 || len(req) > maxDNSPacketBytes {
		return nil, wire.ErrMalformedPacket
	}
	origTxID := binary.BigEndian.Uint16(req[0:2])
	targets := FilterPrivateUpstreams(upstreamServers, selfListen)
	if len(targets) == 0 {
		return nil, fmt.Errorf("no non-loopback private upstream DNS servers available")
	}
	if dialFn == nil {
		d := &net.Dialer{Timeout: 2 * time.Second}
		dialFn = d.DialContext
	}

	var rnd [2]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	upTxID := binary.BigEndian.Uint16(rnd[:])
	outQuery := append([]byte(nil), req...)
	binary.BigEndian.PutUint16(outQuery[0:2], upTxID)

	var lastErr error
	for _, target := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp, err := exchangePrivateUpstream(ctx, dialFn, target, outQuery, upTxID)
		if err != nil {
			lastErr = err
			continue
		}
		out := append([]byte(nil), resp...)
		binary.BigEndian.PutUint16(out[0:2], origTxID)
		return out, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("private upstream DNS forwarding failed")
}

func exchangePrivateUpstream(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	target string,
	pkt []byte,
	expectedTxID uint16,
) ([]byte, error) {
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	conn, err := dialFn(qCtx, "udp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := qCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	raw := append([]byte(nil), buf[:n]...)
	if len(raw) < 12 {
		return nil, wire.ErrMalformedPacket
	}
	if binary.BigEndian.Uint16(raw[0:2]) != expectedTxID {
		return nil, wire.ErrTxIDMismatch
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	if flags&0x8000 == 0 {
		return nil, wire.ErrNotResponse
	}
	if flags&0x0200 != 0 {
		// Truncated UDP response -> retry over TCP.
		tcpConn, terr := dialFn(qCtx, "tcp", target)
		if terr != nil {
			return nil, terr
		}
		defer tcpConn.Close()
		if dl, ok := qCtx.Deadline(); ok {
			_ = tcpConn.SetDeadline(dl)
		}
		framed := make([]byte, 2+len(pkt))
		binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
		copy(framed[2:], pkt)
		if _, werr := tcpConn.Write(framed); werr != nil {
			return nil, werr
		}
		var lb [2]byte
		if _, rerr := io.ReadFull(tcpConn, lb[:]); rerr != nil {
			return nil, rerr
		}
		respLen := int(binary.BigEndian.Uint16(lb[:]))
		if respLen < 12 || respLen > 65535 {
			return nil, wire.ErrMalformedPacket
		}
		tcpRaw := make([]byte, respLen)
		if _, rerr := io.ReadFull(tcpConn, tcpRaw); rerr != nil {
			return nil, rerr
		}
		if binary.BigEndian.Uint16(tcpRaw[0:2]) != expectedTxID || binary.BigEndian.Uint16(tcpRaw[2:4])&0x8000 == 0 {
			return nil, wire.ErrMalformedPacket
		}
		return tcpRaw, nil
	}
	return raw, nil
}

func (s *Server) currentPolicy() (allowPriv bool, privDoms []string, listen string) {
	s.mu.Lock()
	allowPriv = s.allowPrivateForward
	privDoms = append([]string(nil), s.privateDomains...)
	listen = s.listen
	s.mu.Unlock()
	return allowPriv, privDoms, listen
}

func (s *Server) forwardPrivateQuery(ctx context.Context, req []byte, q wire.Query, selfListen string) ([]byte, bool) {
	qCtx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	var (
		upstreams       []string
		systemDNSActive bool
	)
	if s.privateUpstreams != nil {
		upstreams, systemDNSActive = s.privateUpstreams(qCtx)
	}
	if len(upstreams) > 0 {
		if resp, err := forwardPrivatePacketWithDial(qCtx, req, upstreams, selfListen, s.privateDialContext); err == nil && len(resp) >= 12 {
			return resp, true
		}
	}

	// Anti-loop guard: when Core manages system DNS (OS points to 127.0.0.1:53), NEVER invoke
	// net.DefaultResolver because it would recurse directly back into this server!
	if systemDNSActive {
		return nil, false
	}

	if q.QuestionType != wire.TypeA && q.QuestionType != wire.TypeAAAA {
		return nil, false
	}
	network := "ip4"
	if q.QuestionType == wire.TypeAAAA {
		network = "ip6"
	}
	lookupFn := s.systemLookupNetIP
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupNetIP
	}
	addrs, err := lookupFn(qCtx, network, q.QuestionName)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return wire.BuildResponse(req, q, wire.RCodeNXDomain, nil, 0), true
		}
		return nil, false
	}
	outAddrs := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if !u.IsValid() {
			continue
		}
		// Preserve private RFC 1918 / ULA / link-local IPs strictly for localdns client replies.
		outAddrs = append(outAddrs, u)
	}
	return wire.BuildResponse(req, q, wire.RCodeNoError, outAddrs, defaultAnswerTTL), true
}

func rawResponseHasAnswers(raw []byte) bool {
	if len(raw) < 12 {
		return false
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	if flags&0x8000 == 0 || uint8(flags&0x000F) != wire.RCodeNoError {
		return false
	}
	return binary.BigEndian.Uint16(raw[6:8]) > 0
}

func (s *Server) handleQuery(ctx context.Context, req []byte) []byte {
	q, err := wire.ParseQuery(req)
	if err != nil {
		return nil
	}
	s.queriesTotal.Add(1)
	if q.Opcode != 0 {
		return wire.BuildResponse(req, q, wire.RCodeNotImp, nil, 0)
	}
	if q.QuestionClass != wire.ClassIN {
		return wire.BuildResponse(req, q, wire.RCodeRefused, nil, 0)
	}

	allowPriv, privDomains, selfListen := s.currentPolicy()

	// Suppress QUIC/HTTP3 upgrade advertisements (HTTPS Type 65 / SVCB Type 64) for matched
	// accelerated/SNI-guarded rule domains by returning NOERROR/NODATA so browsers route HTTPS
	// over TCP to 127.0.0.1:443 instead of bypassing SNI Guard via UDP/443 QUIC.
	if q.QuestionType == wire.TypeHTTPS || q.QuestionType == wire.TypeSVCB {
		if s.lookup != nil {
			if _, matched := s.lookup(q.QuestionName); matched {
				s.queriesLocal.Add(1)
				s.httpsSuppressed.Add(1)
				return wire.BuildResponse(req, q, wire.RCodeNoError, nil, defaultAnswerTTL)
			}
		}
	}

	// Accelerated exact/wildcard rule hits take precedence for A/AAAA queries.
	if (q.QuestionType == wire.TypeA || q.QuestionType == wire.TypeAAAA) && s.lookup != nil {
		if addrs, matched := s.lookup(q.QuestionName); matched {
			s.queriesLocal.Add(1)
			return wire.BuildResponse(req, q, wire.RCodeNoError, addrs, defaultAnswerTTL)
		}
	}

	// Private/LAN domain passthrough: single-label names or configured privateDomains suffixes
	// are forwarded loop-free via original OS DNS servers without public-IP stripping.
	if allowPriv && IsPrivateDomain(q.QuestionName, privDomains) {
		if resp, ok := s.forwardPrivateQuery(ctx, req, q, selfListen); ok {
			s.privateForwarded.Add(1)
			return resp
		}
		return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
	}

	// Forward all non-A/AAAA RR types (CNAME, TXT, SRV, MX, PTR, NS, SOA, CAA, and non-rule
	// HTTPS/SVCB) verbatim as raw wire DNS packets to the upstream resolver cascade.
	if q.QuestionType != wire.TypeA && q.QuestionType != wire.TypeAAAA {
		if s.resolver == nil {
			return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
		}
		cas := s.resolver()
		if cas == nil {
			return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
		}
		qCtx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		rawResp, ferr := cas.ForwardRaw(qCtx, req)
		if ferr != nil || len(rawResp) < 12 {
			return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
		}
		return rawResp
	}

	if s.resolver == nil {
		if allowPriv {
			if resp, ok := s.forwardPrivateQuery(ctx, req, q, selfListen); ok {
				s.privateForwarded.Add(1)
				return resp
			}
		}
		return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
	}
	cas := s.resolver()
	if cas == nil {
		return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
	}
	qCtx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	res, rerr := cas.Resolve(qCtx, q.QuestionName)
	if rerr != nil {
		isNX := strings.Contains(strings.ToUpper(rerr.Error()), "NXDOMAIN") || strings.Contains(rerr.Error(), "RCODE 3")
		// When AllowPrivateForward is enabled and public-only Resolve returned no public IPs
		// (e.g. split-horizon internal A/AAAA record pointing at RFC 1918/ULA), preserve private
		// IPs strictly for this localdns client reply via raw upstream forwarding or private fallback
		// without weakening netguard anywhere in Core.
		if allowPriv && !isNX {
			if rawResp, ferr := cas.ForwardRaw(qCtx, req); ferr == nil && rawResponseHasAnswers(rawResp) {
				s.privateForwarded.Add(1)
				return rawResp
			}
			if privResp, ok := s.forwardPrivateQuery(ctx, req, q, selfListen); ok && rawResponseHasAnswers(privResp) {
				s.privateForwarded.Add(1)
				return privResp
			}
		}
		if isNX {
			return wire.BuildResponse(req, q, wire.RCodeNXDomain, nil, 0)
		}
		return wire.BuildResponse(req, q, wire.RCodeServFail, nil, 0)
	}
	addrs := make([]netip.Addr, 0, len(res.IPs))
	for _, rawIP := range res.IPs {
		if a, perr := netip.ParseAddr(strings.TrimSpace(rawIP)); perr == nil {
			addrs = append(addrs, a.Unmap())
		}
	}
	return wire.BuildResponse(req, q, wire.RCodeNoError, addrs, clampAnswerTTL(res.TTL))
}
