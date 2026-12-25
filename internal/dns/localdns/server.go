package localdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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

// Server is an opt-in, loopback-only lightweight UDP+TCP DNS forwarder supporting exact and
// wildcard rule domains (e.g. *.github.io, *.fastly.steamstatic.com) without modifying OS hosts.
type Server struct {
	lookup   LookupFunc
	resolver func() *resolver.Cascade
	onLog    func(level, msg string, fields map[string]any)

	mu        sync.Mutex
	running   bool
	enabled   bool
	listen    string
	lastError string
	cancel    context.CancelFunc
	udpConn   net.PacketConn
	tcpLn     net.Listener
	wg        sync.WaitGroup
	sem       chan struct{}

	queriesTotal    atomic.Int64
	queriesLocal    atomic.Int64
	httpsSuppressed atomic.Int64
}

// Options configures a local loopback DNS forwarder.
type Options struct {
	Lookup   LookupFunc
	Resolver func() *resolver.Cascade
	OnLog    func(level, msg string, fields map[string]any)
}

// NewServer constructs a stopped local DNS forwarder.
func NewServer(opts Options) *Server {
	return &Server{
		lookup:   opts.Lookup,
		resolver: opts.Resolver,
		onLog:    opts.OnLog,
	}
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
	if _, perr := netguard.ParseValidPort(portStr, true); perr != nil {
		return s.failStart(fmt.Errorf("refusing to bind dnsServer.listen %q: %w", listen, perr))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}

	udpConn, err := net.ListenPacket("udp", listen)
	if err != nil {
		s.lastError = fmt.Sprintf("listen local DNS UDP %s: %v", listen, err)
		return err
	}
	boundAddr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", boundAddr)
	if err != nil {
		_ = udpConn.Close()
		s.lastError = fmt.Sprintf("listen local DNS TCP %s: %v", boundAddr, err)
		return err
	}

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

// Reconfigure starts, restarts, or stops the local DNS forwarder to match cfg.
func (s *Server) Reconfigure(cfg v1.DNSServerConfig) error {
	s.mu.Lock()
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
		return v1.DNSServerStatus{Enabled: cfg.Enabled, Listen: cfg.Listen}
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
		Enabled:         cfg.Enabled,
		Running:         running,
		Listen:          listen,
		Queries:         s.queriesTotal.Load(),
		RuleHits:        s.queriesLocal.Load(),
		HTTPSSuppressed: s.httpsSuppressed.Load(),
		LastError:       lastErr,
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
			_ = c.SetDeadline(time.Now().Add(queryTimeout + time.Second))
			var lb [2]byte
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
			resp := s.handleQuery(ctx, req)
			if len(resp) == 0 || len(resp) > 65535 {
				return
			}
			framed := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(framed[0:2], uint16(len(resp)))
			copy(framed[2:], resp)
			_, _ = c.Write(framed)
		}(conn)
	}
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
	if s.lookup != nil {
		if addrs, matched := s.lookup(q.QuestionName); matched {
			s.queriesLocal.Add(1)
			return wire.BuildResponse(req, q, wire.RCodeNoError, addrs, defaultAnswerTTL)
		}
	}
	if s.resolver == nil {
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
		if strings.Contains(strings.ToUpper(rerr.Error()), "NXDOMAIN") || strings.Contains(rerr.Error(), "RCODE 3") {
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
