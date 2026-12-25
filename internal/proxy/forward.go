package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

const (
	socks5Version          = 0x05
	socks5AuthNone         = 0x00
	socks5AuthNoAcceptable = 0xFF
	socks5CmdConnect       = 0x01
	socks5AtypIPv4         = 0x01
	socks5AtypDomain       = 0x03
	socks5AtypIPv6         = 0x04

	socks5RepSucceeded        = 0x00
	socks5RepGeneralFailure   = 0x01
	socks5RepNotAllowed       = 0x02
	socks5RepHostUnreachable  = 0x04
	socks5RepCmdNotSupported  = 0x07
	socks5RepAtypNotSupported = 0x08
)

func (s *Server) acceptForwardLoop(gen *proxyGeneration, ln net.Listener) {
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
		s.forwardConns.Add(1)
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
			s.handleForwardConn(gen, ic)
		}(conn)
	}
}

func (s *Server) handleForwardConn(gen *proxyGeneration, client net.Conn) {
	br := bufio.NewReaderSize(client, 16*1024)
	_ = client.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
	peek, err := br.Peek(1)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil || len(peek) == 0 {
		return
	}
	if peek[0] == socks5Version {
		s.handleSOCKS5(gen, client, br)
		return
	}
	s.handleHTTPForward(gen, client, br)
}

func (s *Server) isAllowAll() bool {
	if al := s.currentAllowlist(); al != nil {
		return al.allowAll
	}
	return false
}

// validateForwardTarget enforces strict allowlist membership and SSRF filtering for both
// SOCKS5 and HTTP forward proxy targets. Returns (normalizedHost, isLiteralIP, routableLiteralIP, allowed).
func (s *Server) validateForwardTarget(rawHost string, forceLiteral bool) (host string, isLiteral bool, literalIP string, allowed bool) {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(rawHost), "[]")), ".")
	if h == "" {
		return "", false, "", false
	}
	if forceLiteral || net.ParseIP(h) != nil {
		if !s.isAllowAll() {
			return h, true, "", false
		}
		routable := s.filterRoutableCandidates([]string{h})
		if len(routable) == 0 {
			return h, true, "", false
		}
		return routable[0], true, routable[0], true
	}
	if !netguard.IsValidDNSName(h) {
		return h, false, "", false
	}
	if !s.currentAllowlist().Allowed(h) {
		return h, false, "", false
	}
	return h, false, "", true
}

func (s *Server) dialForwardUpstream(gen *proxyGeneration, ctx context.Context, host string, isLiteral bool, literalIP string, port int) (net.Conn, string, error) {
	if isLiteral {
		return s.raceDialUpstreamIPs(ctx, host, port, []string{literalIP})
	}
	return s.dialUpstreamTCPWithGen(gen, ctx, host, port, nil)
}

func (s *Server) shouldFragmentForwardPort(host string, port int) bool {
	if port == 443 {
		return true
	}
	if target := s.targetHTTPSPort(host, 0); target > 0 && port == target {
		return true
	}
	return false
}

func writeSOCKS5Reply(w io.Writer, rep byte) {
	_, _ = w.Write([]byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
}

func (s *Server) handleSOCKS5(gen *proxyGeneration, client net.Conn, br *bufio.Reader) {
	start := time.Now()
	_ = client.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))

	// 1. Greeting: VER (1) + NMETHODS (1) + METHODS (NMETHODS)
	var greetHdr [2]byte
	if _, err := io.ReadFull(br, greetHdr[:]); err != nil || greetHdr[0] != socks5Version {
		return
	}
	nMethods := int(greetHdr[1])
	if nMethods == 0 {
		_, _ = client.Write([]byte{socks5Version, socks5AuthNoAcceptable})
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = client.Write([]byte{socks5Version, socks5AuthNoAcceptable})
		return
	}
	if _, err := client.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return
	}

	// 2. Request: VER (1) + CMD (1) + RSV (1) + ATYP (1) + DST.ADDR + DST.PORT (2)
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socks5Version {
		return
	}
	if reqHdr[1] != socks5CmdConnect {
		writeSOCKS5Reply(client, socks5RepCmdNotSupported)
		return
	}

	var rawHost string
	isLiteral := false
	switch reqHdr[3] {
	case socks5AtypIPv4:
		var addr [4]byte
		if _, err := io.ReadFull(br, addr[:]); err != nil {
			return
		}
		rawHost = net.IP(addr[:]).String()
		isLiteral = true
	case socks5AtypDomain:
		lenByte, err := br.ReadByte()
		if err != nil || lenByte == 0 {
			writeSOCKS5Reply(client, socks5RepGeneralFailure)
			return
		}
		domBuf := make([]byte, int(lenByte))
		if _, err := io.ReadFull(br, domBuf); err != nil {
			return
		}
		rawHost = string(domBuf)
	case socks5AtypIPv6:
		var addr [16]byte
		if _, err := io.ReadFull(br, addr[:]); err != nil {
			return
		}
		rawHost = net.IP(addr[:]).String()
		isLiteral = true
	default:
		writeSOCKS5Reply(client, socks5RepAtypNotSupported)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	_ = client.SetReadDeadline(time.Time{})

	if port < 1 || port > 65535 {
		writeSOCKS5Reply(client, socks5RepNotAllowed)
		return
	}

	host, resolvedLiteral, literalIP, allowed := s.validateForwardTarget(rawHost, isLiteral)
	if !allowed {
		writeSOCKS5Reply(client, socks5RepNotAllowed)
		s.stats.Record(host, false, 0, 0, float64(time.Since(start).Microseconds())/1000.0, "socks5", "", 403, "blocked by allowlist or SSRF policy")
		s.emitLog("debug", fmt.Sprintf("SOCKS5 target rejected: %s:%d", rawHost, port), map[string]any{
			"host":    host,
			"port":    port,
			"outcome": "forbidden",
		})
		return
	}

	dialStart := time.Now()
	upConn, upIP, err := s.dialForwardUpstream(gen, gen.ctx, host, resolvedLiteral, literalIP, port)
	dialLatencyMs := float64(time.Since(dialStart).Microseconds()) / 1000.0
	if err != nil {
		writeSOCKS5Reply(client, socks5RepHostUnreachable)
		s.setLastError(fmt.Sprintf("socks5 dial %s:%d failed: %v", host, port, err))
		s.stats.Record(host, false, 0, 0, dialLatencyMs, "socks5", "", 502, err.Error())
		s.emitLog("warn", fmt.Sprintf("SOCKS5 upstream dial failed for %s:%d", host, port), map[string]any{
			"host":       host,
			"port":       port,
			"outcome":    "dial_failed",
			"durationMs": time.Since(start).Milliseconds(),
			"error":      err.Error(),
		})
		return
	}
	trackedUp, closeUp := s.trackUpstream(gen, upConn)
	defer closeUp()
	gen.setLastHostIP(host, upIP)

	writeSOCKS5Reply(client, socks5RepSucceeded)

	var relayUp net.Conn = trackedUp
	sniMode := "forward-tunnel"
	if s.shouldFragmentForwardPort(host, port) {
		relayUp = &fragmentingConn{Conn: trackedUp}
		sniMode = "forward-fragment"
		s.stats.RecordSNIHit(sniMode)
	}

	var relayClient net.Conn = client
	if br.Buffered() > 0 {
		relayClient = &bufferedConn{Conn: client, br: br}
	}
	bytesIn, bytesOut := bidirectionalCopyWithBytes(relayClient, relayUp)
	s.stats.Record(host, true, bytesIn, bytesOut, dialLatencyMs, sniMode, upIP, 200, "")
	s.emitLog("debug", fmt.Sprintf("SOCKS5 relay completed for %s:%d", host, port), map[string]any{
		"host":       host,
		"port":       port,
		"upstream":   upIP,
		"sniMode":    sniMode,
		"bytesIn":    bytesIn,
		"bytesOut":   bytesOut,
		"durationMs": time.Since(start).Milliseconds(),
	})
}

func (s *Server) handleHTTPForward(gen *proxyGeneration, client net.Conn, br *bufio.Reader) {
	start := time.Now()
	_ = client.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
	req, err := ReadBoundedHTTPRequest(br)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		if errors.Is(err, ErrHeaderBudgetExceeded) {
			_, _ = io.WriteString(client, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		} else if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		s.handleHTTPConnect(gen, client, br, req, start)
		return
	}
	s.handleHTTPAbsoluteForward(gen, client, req, start)
}

func (s *Server) handleHTTPConnect(gen *proxyGeneration, client net.Conn, br *bufio.Reader, req *http.Request, start time.Time) {
	target := strings.TrimSpace(req.Host)
	if target == "" && req.URL != nil {
		target = strings.TrimSpace(req.URL.Host)
	}
	rawHost, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	port, perr := netguard.ParseValidPort(portStr, false)
	if perr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	host, isLiteral, literalIP, allowed := s.validateForwardTarget(rawHost, false)
	if !allowed {
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		s.stats.Record(host, false, 0, 0, float64(time.Since(start).Microseconds())/1000.0, "connect", "", 403, "blocked by allowlist or SSRF policy")
		s.emitLog("debug", fmt.Sprintf("HTTP CONNECT target rejected: %s:%d", rawHost, port), map[string]any{
			"host":    host,
			"port":    port,
			"outcome": "forbidden",
		})
		return
	}

	dialStart := time.Now()
	upConn, upIP, err := s.dialForwardUpstream(gen, gen.ctx, host, isLiteral, literalIP, port)
	dialLatencyMs := float64(time.Since(dialStart).Microseconds()) / 1000.0
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		s.setLastError(fmt.Sprintf("http connect %s:%d failed: %v", host, port, err))
		s.stats.Record(host, false, 0, 0, dialLatencyMs, "connect", "", 502, err.Error())
		s.emitLog("warn", fmt.Sprintf("HTTP CONNECT upstream dial failed for %s:%d", host, port), map[string]any{
			"host":       host,
			"port":       port,
			"outcome":    "dial_failed",
			"durationMs": time.Since(start).Milliseconds(),
			"error":      err.Error(),
		})
		return
	}
	trackedUp, closeUp := s.trackUpstream(gen, upConn)
	defer closeUp()
	gen.setLastHostIP(host, upIP)

	if _, werr := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); werr != nil {
		return
	}

	var relayUp net.Conn = trackedUp
	sniMode := "forward-tunnel"
	if s.shouldFragmentForwardPort(host, port) {
		relayUp = &fragmentingConn{Conn: trackedUp}
		sniMode = "forward-fragment"
		s.stats.RecordSNIHit(sniMode)
	}

	var relayClient net.Conn = client
	if br.Buffered() > 0 {
		relayClient = &bufferedConn{Conn: client, br: br}
	}
	bytesIn, bytesOut := bidirectionalCopyWithBytes(relayClient, relayUp)
	s.stats.Record(host, true, bytesIn, bytesOut, dialLatencyMs, sniMode, upIP, 200, "")
	s.emitLog("debug", fmt.Sprintf("HTTP CONNECT completed for %s:%d", host, port), map[string]any{
		"host":       host,
		"port":       port,
		"upstream":   upIP,
		"sniMode":    sniMode,
		"bytesIn":    bytesIn,
		"bytesOut":   bytesOut,
		"durationMs": time.Since(start).Milliseconds(),
	})
}

func (s *Server) handleHTTPAbsoluteForward(gen *proxyGeneration, client net.Conn, req *http.Request, start time.Time) {
	s.httpRequests.Add(1)
	if req.URL == nil || (req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "http")) {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	rawHost := ""
	port := s.upstreamHTTPPort
	if port <= 0 {
		port = 80
	}
	if req.URL.Host != "" {
		rawHost = req.URL.Hostname()
		if ps := req.URL.Port(); ps != "" {
			p, perr := netguard.ParseValidPort(ps, false)
			if perr != nil {
				_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
			port = p
		}
	} else if req.Host != "" {
		if h, ps, err := net.SplitHostPort(req.Host); err == nil {
			rawHost = h
			p, perr := netguard.ParseValidPort(ps, false)
			if perr != nil {
				_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
			port = p
		} else {
			rawHost = req.Host
		}
	}

	host, isLiteral, literalIP, allowed := s.validateForwardTarget(rawHost, false)
	if !allowed {
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		s.stats.Record(host, false, 0, 0, float64(time.Since(start).Microseconds())/1000.0, "forward-http", "", 403, "blocked by allowlist or SSRF policy")
		return
	}

	reqCtx, reqCancel := context.WithCancel(gen.ctx)
	defer reqCancel()
	tracedCtx, tracker := attachUpstreamTrace(reqCtx)
	outReq := req.Clone(tracedCtx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	if port != 80 {
		outReq.URL.Host = net.JoinHostPort(host, strconv.Itoa(port))
	} else {
		outReq.URL.Host = host
	}
	outReq.URL.Opaque = ""
	outReq.URL.User = nil
	outReq.Host = outReq.URL.Host
	stripHopByHopHeaders(outReq.Header)
	outReq.Header.Del("Expect")

	var inCounter *countingReadCloser
	if outReq.Body != nil && outReq.Body != http.NoBody {
		inCounter = &countingReadCloser{rc: outReq.Body}
		outReq.Body = inCounter
	}

	var tr *http.Transport
	if isLiteral {
		tr = &http.Transport{
			DisableCompression:    true,
			ResponseHeaderTimeout: gen.responseHeaderTimeout,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, upIP, derr := s.raceDialUpstreamIPs(ctx, host, port, []string{literalIP})
				if upIP != "" {
					recordContextUpstreamIP(ctx, upIP)
				}
				return c, derr
			},
		}
		defer tr.CloseIdleConnections()
	} else {
		tr = s.transportForHostPort(gen, host, "http", port)
	}

	reqStart := time.Now()
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		latMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
		var bytesIn int64
		if inCounter != nil {
			bytesIn = inCounter.count.Load()
		}
		s.setLastError(fmt.Sprintf("forward http %s: %v", host, err))
		s.stats.Record(host, false, bytesIn, 0, latMs, "forward-http", tracker.get(), 502, err.Error())
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	resp.Header.Del("Alt-Svc")
	resp.Close = true
	cw := &countingWriter{w: client}
	_ = resp.Write(cw)

	latMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
	var bytesIn int64
	if inCounter != nil {
		bytesIn = inCounter.count.Load()
	}
	s.stats.Record(host, resp.StatusCode < 500, bytesIn, cw.count.Load(), latMs, "forward-http", tracker.get(), resp.StatusCode, "")
}
