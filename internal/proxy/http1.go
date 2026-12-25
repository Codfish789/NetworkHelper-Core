package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"
)

func (s *Server) handleHTTPS(gen *proxyGeneration, client net.Conn, incomingPort int) {
	start := time.Now()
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
		s.emitLog("warn", "Rejected TLS connection without valid SNI", map[string]any{
			"sniMode":    gen.sniMode,
			"outcome":    "rejected_no_sni",
			"durationMs": time.Since(start).Milliseconds(),
		})
		return
	}

	targetPort := s.targetHTTPSPort(sni, incomingPort)

	if !s.currentAllowlist().Allowed(sni) {
		// Not in allowlist -> pure raw TCP tunnel passthrough without TLS termination or cert signing.
		s.tunneledConns.Add(1)
		upConn, upIP, err := s.dialUpstreamTCPWithGen(gen, gen.ctx, sni, targetPort, nil)
		if err != nil {
			s.setLastError(fmt.Sprintf("tunnel %s failed: %v", sni, err))
			s.emitLog("warn", fmt.Sprintf("HTTPS tunnel dial failed for %s", sni), map[string]any{
				"host":       sni,
				"sniMode":    "passthrough",
				"outcome":    "tunnel_dial_failed",
				"durationMs": time.Since(start).Milliseconds(),
				"error":      err.Error(),
			})
			return
		}
		trackedUp, closeUp := s.trackUpstream(gen, upConn)
		defer closeUp()
		bytesIn, bytesOut := bidirectionalCopyWithBytes(wrapped, trackedUp)
		s.stats.AddTotalBytes(bytesIn, bytesOut)
		s.emitLog("debug", fmt.Sprintf("HTTPS tunnel completed for %s", sni), map[string]any{
			"host":       sni,
			"upstream":   upIP,
			"sniMode":    "passthrough",
			"outcome":    "tunneled",
			"durationMs": time.Since(start).Milliseconds(),
		})
		return
	}

	effSNIMode, _, _ := s.effectiveSNIModeForHost(gen, sni)
	if effSNIMode == "passthrough" {
		// Zero-MITM fragmenting passthrough: bypass local TLS termination & CA signing entirely,
		// dial the optimized upstream IP, fragment the peeked ClientHello across the SNI hostname,
		// and transparently relay encrypted TLS bytes end-to-end.
		s.httpsRequests.Add(1)
		s.tunneledConns.Add(1)
		dialStart := time.Now()
		upConn, upIP, err := s.dialUpstreamTCPWithGen(gen, gen.ctx, sni, targetPort, nil)
		dialLatMs := float64(time.Since(dialStart).Microseconds()) / 1000.0
		if err != nil {
			s.setLastError(fmt.Sprintf("passthrough %s failed: %v", sni, err))
			s.stats.Record(sni, false, int64(len(replay)), 0, dialLatMs, "passthrough", "", 502, err.Error())
			s.emitLog("warn", fmt.Sprintf("HTTPS passthrough dial failed for %s", sni), map[string]any{
				"host":       sni,
				"sniMode":    "passthrough",
				"outcome":    "passthrough_dial_failed",
				"durationMs": time.Since(start).Milliseconds(),
				"error":      err.Error(),
			})
			return
		}
		trackedUp, closeUp := s.trackUpstream(gen, upConn)
		defer closeUp()
		gen.setLastHostIP(sni, upIP)

		fragUp := &fragmentingConn{Conn: trackedUp}
		_ = trackedUp.SetWriteDeadline(time.Now().Add(upstreamTLSHandshakeTimeout))
		_, werr := fragUp.Write(replay)
		_ = trackedUp.SetWriteDeadline(time.Time{})
		if werr != nil {
			gen.markIPUnhealthy(upIP, unhealthyIPCooldown)
			s.setLastError(fmt.Sprintf("passthrough write ClientHello %s failed: %v", sni, werr))
			s.stats.Record(sni, false, int64(len(replay)), 0, dialLatMs, "passthrough", upIP, 502, werr.Error())
			s.emitLog("warn", fmt.Sprintf("HTTPS passthrough ClientHello write failed for %s", sni), map[string]any{
				"host":       sni,
				"upstream":   upIP,
				"sniMode":    "passthrough",
				"outcome":    "passthrough_write_failed",
				"durationMs": time.Since(start).Milliseconds(),
				"error":      werr.Error(),
			})
			return
		}

		s.stats.RecordSNIHit("passthrough")
		bytesIn, bytesOut := bidirectionalCopyWithBytes(client, trackedUp)
		s.stats.Record(sni, true, int64(len(replay))+bytesIn, bytesOut, dialLatMs, "passthrough", upIP, 200, "")
		s.emitLog("debug", fmt.Sprintf("HTTPS fragmenting passthrough completed for %s", sni), map[string]any{
			"host":       sni,
			"upstream":   upIP,
			"sniMode":    "passthrough",
			"outcome":    "passthrough_fragmented",
			"durationMs": time.Since(start).Milliseconds(),
		})
		return
	}

	if gen.leafCache == nil {
		s.setLastError(fmt.Sprintf("local CA not initialized for MITM host %s", sni))
		s.stats.Record(sni, false, 0, 0, float64(time.Since(start).Microseconds())/1000.0, effSNIMode, "", 0, "local CA not initialized")
		s.emitLog("warn", fmt.Sprintf("Local CA unavailable for MITM host %s", sni), map[string]any{
			"host":       sni,
			"sniMode":    effSNIMode,
			"outcome":    "ca_unavailable",
			"durationMs": time.Since(start).Milliseconds(),
		})
		return
	}

	tlsConn := tls.Server(wrapped, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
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
		s.recordClientTLSHandshakeFailure(gen, sni, start, err)
		return
	}
	defer tlsConn.Close()

	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		s.serveHTTP2OverConn(gen, tlsConn, sni, incomingPort)
		return
	}

	br := bufio.NewReaderSize(tlsConn, 16*1024)
	_ = tlsConn.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
	peek, err := peekHTTPPrefix(br)
	_ = tlsConn.SetReadDeadline(time.Time{})
	if err != nil || len(peek) == 0 {
		return
	}
	// Reject leading CRLF / HTTP/2 cleartext preface smuggling on ALPN-negotiated HTTP/1.1 connections.
	if isLeadingCRLFOrHTTP2Preface(peek) {
		_, _ = io.WriteString(tlsConn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	isHTTP := LooksLikeHTTP(peek) || (len(peek) >= maxHTTPMethodPeek && isAllRFC9110TokenChars(peek))
	if !isHTTP {
		// If the client explicitly negotiated ALPN http/1.1, never fall through to raw TLS bridging.
		if tlsConn.ConnectionState().NegotiatedProtocol == "http/1.1" {
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		// Non-HTTP protocol over TLS -> establish upstream TLS and raw-bridge bytes.
		upTLS, upIP, usedMode, err := s.dialUpstreamTLSInfo(gen, gen.ctx, sni, targetPort, nil)
		if err != nil {
			s.setLastError(fmt.Sprintf("upstream raw TLS for %s: %v", sni, err))
			s.stats.Record(sni, false, 0, 0, float64(time.Since(start).Microseconds())/1000.0, gen.sniMode, upIP, 502, err.Error())
			s.emitLog("warn", fmt.Sprintf("Upstream raw TLS failed for %s", sni), map[string]any{
				"host":       sni,
				"sniMode":    gen.sniMode,
				"outcome":    "upstream_tls_failed",
				"durationMs": time.Since(start).Milliseconds(),
				"error":      err.Error(),
			})
			return
		}
		trackedUp, closeUp := s.trackUpstream(gen, upTLS)
		defer closeUp()
		bytesIn, bytesOut := bidirectionalCopyWithBytes(&bufferedConn{Conn: tlsConn, br: br}, trackedUp)
		s.stats.Record(sni, true, bytesIn, bytesOut, float64(time.Since(start).Microseconds())/1000.0, usedMode, upIP, 200, "")
		s.emitLog("debug", fmt.Sprintf("Raw TLS bridge completed for %s", sni), map[string]any{
			"host":       sni,
			"upstream":   upIP,
			"sniMode":    usedMode,
			"outcome":    "tls_bridged",
			"durationMs": time.Since(start).Milliseconds(),
		})
		return
	}

	s.serveHTTP1OverConnOnPort(gen, tlsConn, br, sni, "https", incomingPort)
}

func isAllRFC9110TokenChars(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !isRFC9110TokenChar(c) {
			return false
		}
	}
	return true
}

func (s *Server) handlePlainHTTP(gen *proxyGeneration, client net.Conn) {
	br := bufio.NewReaderSize(client, 16*1024)
	s.serveHTTP1OverConnOnPort(gen, client, br, "", "http", 0)
}

type clientBodyTracker struct {
	rc     io.ReadCloser
	failed atomic.Bool
	bytes  atomic.Int64
}

func (b *clientBodyTracker) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.bytes.Add(int64(n))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		b.failed.Store(true)
	}
	return n, err
}

func (b *clientBodyTracker) Close() error {
	return b.rc.Close()
}

func attachUpstreamTrace(ctx context.Context) (context.Context, *requestUpstreamTracker) {
	trCtx, tracker := withRequestUpstreamTracker(ctx)
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				if h, _, err := net.SplitHostPort(info.Conn.RemoteAddr().String()); err == nil {
					tracker.set(strings.Trim(h, "[]"))
				}
			}
		},
	}
	return httptrace.WithClientTrace(trCtx, trace), tracker
}

func shouldEvictUpstream(err error, clientBodyFailed bool) bool {
	if err == nil || clientBodyFailed {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "timeout awaiting response headers") || strings.Contains(low, "context canceled") {
		return false
	}
	return true
}

func isRetryableUpstreamTransportErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "http2: client connection lost") ||
		strings.Contains(low, "http2: server sent goaway") ||
		strings.Contains(low, "refused_stream") ||
		strings.Contains(low, "use of closed network connection") ||
		strings.Contains(low, "connection reset by peer") ||
		strings.Contains(low, "forcibly closed") ||
		strings.Contains(low, "broken pipe")
}

func canRetrySafeRequest(r *http.Request, bodyTrack *clientBodyTracker, err error) bool {
	if r == nil || !isRetryableUpstreamTransportErr(err) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	if bodyTrack != nil && bodyTrack.failed.Load() {
		return false
	}
	return true
}

func cloneSafeRetryRequest(r *http.Request, ctx context.Context, scheme, host string) *http.Request {
	outReq := r.Clone(ctx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = scheme
	outReq.URL.Host = host
	outReq.URL.Opaque = ""
	outReq.URL.User = nil
	if r.Host != "" {
		outReq.Host = r.Host
	}
	stripHopByHopHeaders(outReq.Header)
	outReq.Header.Del("Expect")
	outReq.Body = http.NoBody
	outReq.ContentLength = 0
	return outReq
}

func (s *Server) serveHTTP2OverConn(gen *proxyGeneration, tlsConn *tls.Conn, tlsSNI string, incomingPort int) {
	var protos http.Protocols
	protos.SetHTTP2(true)
	protos.SetHTTP1(true)
	ln := newSingleConnListener(tlsConn)
	defer ln.Close()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.serveHTTP2Request(gen, tlsSNI, incomingPort, w, r)
		}),
		IdleTimeout:       gen.idle,
		ReadHeaderTimeout: httpHeaderReadBudget,
		MaxHeaderBytes:    1 << 20,
		Protocols:         &protos,
		BaseContext:       func(net.Listener) context.Context { return gen.ctx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = ln.Close()
			}
		},
	}
	stopGen := context.AfterFunc(gen.ctx, func() {
		_ = ln.Close()
		_ = srv.Close()
	})
	defer stopGen()
	_ = srv.Serve(ln)
}

func (s *Server) serveHTTP2Request(gen *proxyGeneration, tlsSNI string, incomingPort int, w http.ResponseWriter, r *http.Request) {
	s.httpsRequests.Add(1)
	if strings.EqualFold(r.Method, http.MethodConnect) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	host := cleanHost(r.Host)
	if host == "" {
		host = tlsSNI
	}
	if tlsSNI != "" && !strings.EqualFold(host, tlsSNI) {
		w.WriteHeader(http.StatusMisdirectedRequest)
		return
	}
	if !s.currentAllowlist().Allowed(host) {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	reqCtx, tracker := attachUpstreamTrace(r.Context())
	outReq := r.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = "https"
	outReq.URL.Host = host
	outReq.URL.Opaque = ""
	outReq.URL.User = nil
	if r.Host != "" {
		outReq.Host = r.Host
	}
	stripHopByHopHeaders(outReq.Header)
	outReq.Header.Del("Expect")
	var bodyTrack *clientBodyTracker
	if outReq.Body != nil && outReq.Body != http.NoBody {
		bodyTrack = &clientBodyTracker{rc: outReq.Body}
		outReq.Body = bodyTrack
	}

	targetPort := s.targetHTTPSPort(host, incomingPort)
	tr := s.transportForHostPort(gen, host, "https", targetPort)
	reqStart := time.Now()
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		failedIP := tracker.get()
		evicted := shouldEvictUpstream(err, bodyTrack != nil && bodyTrack.failed.Load())
		if evicted {
			s.evictTransportPort(gen, host, "https", targetPort, failedIP, tr)
		}
		if evicted && r.Context().Err() == nil && canRetrySafeRequest(r, bodyTrack, err) {
			retryCtx, retryTracker := attachUpstreamTrace(r.Context())
			retryReq := cloneSafeRetryRequest(r, retryCtx, "https", host)
			retryTr := s.transportForHostPort(gen, host, "https", targetPort)
			retryResp, retryErr := retryTr.RoundTrip(retryReq)
			if retryErr == nil {
				resp, err = retryResp, nil
				tracker = retryTracker
			} else {
				retryFailedIP := retryTracker.get()
				if shouldEvictUpstream(retryErr, false) {
					s.evictTransportPort(gen, host, "https", targetPort, retryFailedIP, retryTr)
				}
				err = retryErr
				if retryFailedIP != "" {
					failedIP = retryFailedIP
				}
			}
		}
		if err != nil {
			latMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
			var bytesIn int64
			if bodyTrack != nil {
				bytesIn = bodyTrack.bytes.Load()
			}
			usedMode := tracker.getSNIMode()
			if usedMode == "" {
				usedMode = gen.sniMode
			}
			s.stats.Record(host, false, bytesIn, 0, latMs, usedMode, failedIP, http.StatusBadGateway, err.Error())
			if !errors.Is(err, context.Canceled) {
				s.setLastError(fmt.Sprintf("upstream https %s: %v", host, err))
				s.emitLog("warn", fmt.Sprintf("Upstream https request failed for %s", host), map[string]any{
					"host":       host,
					"scheme":     "https",
					"proto":      "h2",
					"upstream":   failedIP,
					"sniMode":    usedMode,
					"outcome":    "upstream_error",
					"durationMs": time.Since(reqStart).Milliseconds(),
					"error":      err.Error(),
				})
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	defer resp.Body.Close()

	upstreamIP := tracker.get()
	usedMode := tracker.getSNIMode()
	if usedMode == "" {
		usedMode = gen.sniMode
	}
	latMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
	s.emitLog("debug", fmt.Sprintf("Proxied %s %s -> %d", r.Method, host, resp.StatusCode), map[string]any{
		"host":       host,
		"method":     r.Method,
		"scheme":     "https",
		"proto":      "h2",
		"status":     resp.StatusCode,
		"upstream":   upstreamIP,
		"sniMode":    usedMode,
		"outcome":    "ok",
		"durationMs": time.Since(reqStart).Milliseconds(),
	})

	stripHopByHopHeaders(resp.Header)
	resp.Header.Del("Alt-Svc")
	dstHdr := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			dstHdr.Add(k, v)
		}
	}
	// Pre-announce any response trailer keys (e.g. gRPC grpc-status / grpc-message) before WriteHeader.
	announcedTrailers := make(map[string]bool, len(resp.Trailer))
	for k := range resp.Trailer {
		ck := http.CanonicalHeaderKey(k)
		if !announcedTrailers[ck] {
			announcedTrailers[ck] = true
			dstHdr.Add("Trailer", k)
		}
	}
	if resp.ContentLength >= 0 && len(announcedTrailers) == 0 {
		dstHdr.Set("Content-Length", fmt.Sprintf("%d", resp.ContentLength))
	}
	w.WriteHeader(resp.StatusCode)

	var bytesOut int64
	streamOK := true
	if r.Method != http.MethodHead {
		if resp.ContentLength < 0 {
			rc := http.NewResponseController(w)
			_ = rc.Flush()
			buf := make([]byte, 16*1024)
			for {
				n, rerr := resp.Body.Read(buf)
				if n > 0 {
					wn, werr := w.Write(buf[:n])
					bytesOut += int64(wn)
					if werr != nil {
						streamOK = false
						break
					}
					_ = rc.Flush()
				}
				if rerr != nil {
					if !errors.Is(rerr, io.EOF) {
						streamOK = false
					}
					break
				}
			}
		} else {
			n, cerr := io.Copy(w, resp.Body)
			bytesOut = n
			if cerr != nil {
				streamOK = false
			}
		}
	}
	// Forward all HTTP/2 response trailers (including unannounced gRPC trailers via http.TrailerPrefix).
	if streamOK && len(resp.Trailer) > 0 {
		for k, vals := range resp.Trailer {
			ck := http.CanonicalHeaderKey(k)
			targetKey := k
			if !announcedTrailers[ck] {
				targetKey = http.TrailerPrefix + k
			}
			for _, v := range vals {
				dstHdr.Add(targetKey, v)
			}
		}
	}
	var bytesIn int64
	if bodyTrack != nil {
		bytesIn = bodyTrack.bytes.Load()
	}
	s.stats.Record(host, streamOK && resp.StatusCode < 500, bytesIn, bytesOut, latMs, usedMode, upstreamIP, resp.StatusCode, "")
}

func (s *Server) serveHTTP1OverConn(gen *proxyGeneration, conn net.Conn, br *bufio.Reader, tlsSNI, scheme string) {
	s.serveHTTP1OverConnOnPort(gen, conn, br, tlsSNI, scheme, 0)
}

func (s *Server) serveHTTP1OverConnOnPort(gen *proxyGeneration, conn net.Conn, br *bufio.Reader, tlsSNI, scheme string, incomingPort int) {
	for {
		if gen.ctx.Err() != nil {
			return
		}
		// Honor proxy.idleTimeoutSec while waiting for the first byte of the next keep-alive request,
		// then switch to the tighter 15s header-read budget once a request actually begins arriving.
		if br.Buffered() == 0 && gen.idle > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(gen.idle))
			if _, perr := br.Peek(1); perr != nil {
				return
			}
		}
		// Enforce bounded total HTTP request-header read budget to prevent Slowloris slot exhaustion.
		_ = conn.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
		req, err := ReadBoundedHTTPRequest(br)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			if errors.Is(err, ErrHeaderBudgetExceeded) {
				_, _ = io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			} else if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				}
			}
			return
		}
		if strings.EqualFold(req.Method, http.MethodConnect) {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if req.URL != nil && req.URL.Opaque != "" {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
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
				s.emitLog("debug", fmt.Sprintf("Rejected misdirected request for %s (sni=%s)", host, tlsSNI), map[string]any{
					"host":    host,
					"sniMode": gen.sniMode,
					"outcome": "misdirected",
				})
				_, _ = io.WriteString(conn, "HTTP/1.1 421 Misdirected Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
			if !s.currentAllowlist().Allowed(host) {
				s.emitLog("debug", fmt.Sprintf("Blocked non-allowlisted HTTPS host %s", host), map[string]any{
					"host":    host,
					"sniMode": gen.sniMode,
					"outcome": "forbidden",
				})
				_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
		} else {
			s.httpRequests.Add(1)
			if !s.currentAllowlist().Allowed(host) {
				s.emitLog("debug", fmt.Sprintf("Blocked non-allowlisted HTTP host %s", host), map[string]any{
					"host":    host,
					"sniMode": gen.sniMode,
					"outcome": "forbidden",
				})
				_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
		}

		// WebSocket upgrade: require GET, HTTP/1.1+, zero body, BOTH Connection: upgrade AND Upgrade: websocket,
		// and verify upstream actually returns HTTP 101 Switching Protocols with WebSocket upgrade headers.
		wantsWSUpgrade := strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket")
		if hasConnectionToken(req.Header, "upgrade") && wantsWSUpgrade {
			if req.Method != http.MethodGet || !req.ProtoAtLeast(1, 1) || req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
				_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
			s.proxyUpgrade(gen, conn, br, req, host, scheme, incomingPort)
			return
		}
		if wantsWSUpgrade && (req.Method != http.MethodGet || !req.ProtoAtLeast(1, 1) || req.ContentLength > 0 || len(req.TransferEncoding) > 0) {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}

		// Satisfy Expect: 100-continue before sending to upstream so clients don't deadlock waiting.
		if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
			if _, werr := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); werr != nil {
				return
			}
			req.Header.Del("Expect")
		}

		targetPort := s.upstreamHTTPPort
		if scheme == "https" {
			targetPort = s.targetHTTPSPort(host, incomingPort)
		}
		tr := s.transportForHostPort(gen, host, scheme, targetPort)
		reqCtx, reqCancel := context.WithCancel(gen.ctx)
		tracedCtx, tracker := attachUpstreamTrace(reqCtx)
		outReq := req.Clone(tracedCtx)
		outReq.RequestURI = ""
		outReq.URL.Scheme = scheme
		outReq.URL.Host = host
		outReq.URL.Opaque = ""
		outReq.URL.User = nil
		if req.Host != "" {
			outReq.Host = req.Host
		}
		stripHopByHopHeaders(outReq.Header)
		var bodyTrack *clientBodyTracker
		if outReq.Body != nil && outReq.Body != http.NoBody {
			bodyTrack = &clientBodyTracker{rc: outReq.Body}
			outReq.Body = bodyTrack
		}

		reqStart := time.Now()
		resp, err := tr.RoundTrip(outReq)
		if err != nil {
			failedIP := tracker.get()
			evicted := shouldEvictUpstream(err, bodyTrack != nil && bodyTrack.failed.Load())
			if evicted {
				s.evictTransportPort(gen, host, scheme, targetPort, failedIP, tr)
			}
			if evicted && reqCtx.Err() == nil && canRetrySafeRequest(req, bodyTrack, err) {
				retryCtx, retryTracker := attachUpstreamTrace(reqCtx)
				retryReq := cloneSafeRetryRequest(req, retryCtx, scheme, host)
				retryTr := s.transportForHostPort(gen, host, scheme, targetPort)
				retryResp, retryErr := retryTr.RoundTrip(retryReq)
				if retryErr == nil {
					resp, err = retryResp, nil
					tracker = retryTracker
				} else {
					retryFailedIP := retryTracker.get()
					if shouldEvictUpstream(retryErr, false) {
						s.evictTransportPort(gen, host, scheme, targetPort, retryFailedIP, retryTr)
					}
					err = retryErr
					if retryFailedIP != "" {
						failedIP = retryFailedIP
					}
				}
			}
			if err != nil {
				reqCancel()
				latMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
				var bytesIn int64
				if bodyTrack != nil {
					bytesIn = bodyTrack.bytes.Load()
				}
				usedMode := tracker.getSNIMode()
				if usedMode == "" {
					usedMode = gen.sniMode
				}
				s.stats.Record(host, false, bytesIn, 0, latMs, usedMode, failedIP, http.StatusBadGateway, err.Error())
				if !errors.Is(err, context.Canceled) {
					s.setLastError(fmt.Sprintf("upstream %s %s: %v", scheme, host, err))
					s.emitLog("warn", fmt.Sprintf("Upstream %s request failed for %s", scheme, host), map[string]any{
						"host":       host,
						"scheme":     scheme,
						"upstream":   failedIP,
						"sniMode":    usedMode,
						"outcome":    "upstream_error",
						"durationMs": time.Since(reqStart).Milliseconds(),
						"error":      err.Error(),
					})
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
				return
			}
		}

		upstreamIP := tracker.get()
		usedMode := tracker.getSNIMode()
		if usedMode == "" {
			if scheme == "http" {
				usedMode = "plain"
			} else {
				usedMode = gen.sniMode
			}
		}
		logSNIMode := gen.sniMode
		if scheme == "https" && usedMode != "" {
			logSNIMode = usedMode
		}
		latMs := float64(time.Since(reqStart).Microseconds()) / 1000.0
		s.emitLog("debug", fmt.Sprintf("Proxied %s %s -> %d", req.Method, host, resp.StatusCode), map[string]any{
			"host":       host,
			"method":     req.Method,
			"scheme":     scheme,
			"status":     resp.StatusCode,
			"upstream":   upstreamIP,
			"sniMode":    logSNIMode,
			"outcome":    "ok",
			"durationMs": time.Since(reqStart).Milliseconds(),
		})

		// Check upstream Connection: close BEFORE stripping hop-by-hop headers.
		respWantsClose := resp.Close || hasConnectionToken(resp.Header, "close")
		stripHopByHopHeaders(resp.Header)
		// Strip Alt-Svc so browsers do not upgrade around the loopback proxy (e.g. HTTP/3 UDP/443).
		resp.Header.Del("Alt-Svc")
		// Normalize HTTP/2 upstream status line back to HTTP/1.1 (or HTTP/1.0 for HTTP/1.0 clients).
		resp.Proto = "HTTP/1.1"
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1

		closeAfter := req.Close || respWantsClose || hasConnectionToken(req.Header, "close")
		if !req.ProtoAtLeast(1, 1) {
			resp.Proto = "HTTP/1.0"
			resp.ProtoMajor = 1
			resp.ProtoMinor = 0
			if len(resp.TransferEncoding) > 0 {
				resp.TransferEncoding = nil
				resp.ContentLength = -1
			}
			closeAfter = true
		} else if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 &&
			req.Method != http.MethodHead && resp.StatusCode >= 200 &&
			resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
			// Frame unknown-length H2->H1/streaming responses with chunked encoding so keep-alive survives.
			resp.TransferEncoding = []string{"chunked"}
		}
		// If upstream replied early while client request body was not fully drained, close client after response.
		if req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
			closeAfter = true
		}
		if closeAfter {
			resp.Close = true
		}

		cw := &countingWriter{w: conn}
		wErr := resp.Write(cw)
		_ = resp.Body.Close()
		reqCancel()

		var bytesIn int64
		if bodyTrack != nil {
			bytesIn = bodyTrack.bytes.Load()
		}
		s.stats.Record(host, wErr == nil && resp.StatusCode < 500, bytesIn, cw.count.Load(), latMs, usedMode, upstreamIP, resp.StatusCode, "")
		if wErr != nil || closeAfter {
			return
		}
	}
}

func (s *Server) proxyUpgrade(gen *proxyGeneration, client net.Conn, br *bufio.Reader, req *http.Request, host, scheme string, incomingPort int) {
	start := time.Now()
	var upConn net.Conn
	var upIP string
	usedMode := gen.sniMode
	var err error
	if scheme == "https" {
		upConn, upIP, usedMode, err = s.dialUpstreamTLSInfo(gen, gen.ctx, host, s.targetHTTPSPort(host, incomingPort), []string{"http/1.1"})
	} else {
		upConn, upIP, err = s.dialUpstreamTCPWithGen(gen, gen.ctx, host, s.upstreamHTTPPort, nil)
		usedMode = "plain"
	}
	if err != nil {
		s.emitLog("warn", fmt.Sprintf("WebSocket upstream dial failed for %s", host), map[string]any{
			"host":       host,
			"scheme":     scheme,
			"sniMode":    usedMode,
			"outcome":    "upgrade_dial_failed",
			"durationMs": time.Since(start).Milliseconds(),
			"error":      err.Error(),
		})
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	trackedUp, closeUp := s.trackUpstream(gen, upConn)
	defer closeUp()

	// Normalize request target strictly to origin-form and strip hop-by-hop headers
	// while preserving Connection: Upgrade, Upgrade: websocket, and Sec-WebSocket-* headers.
	outReq := req.Clone(gen.ctx)
	outReq.RequestURI = ""
	if outReq.URL != nil {
		outReq.URL.Scheme = ""
		outReq.URL.Host = ""
		outReq.URL.Opaque = ""
		outReq.URL.User = nil
		if outReq.URL.Path == "" {
			outReq.URL.Path = "/"
		}
	}
	outReq.Host = host
	stripUpgradeHopByHopHeaders(outReq.Header)

	_ = trackedUp.SetWriteDeadline(time.Now().Add(httpHeaderReadBudget))
	wErr := outReq.Write(trackedUp)
	_ = trackedUp.SetWriteDeadline(time.Time{})
	if wErr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	// Read upstream response headers through a strict bounded reader before switching to raw bridging.
	upBR := bufio.NewReaderSize(trackedUp, 16*1024)
	_ = trackedUp.SetReadDeadline(time.Now().Add(httpHeaderReadBudget))
	resp, rErr := ReadBoundedHTTPResponse(upBR, outReq)
	_ = trackedUp.SetReadDeadline(time.Time{})
	if rErr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols ||
		!hasConnectionToken(resp.Header, "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") {
		if resp.StatusCode == http.StatusSwitchingProtocols {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		stripHopByHopHeaders(resp.Header)
		resp.Close = true
		_ = resp.Write(client)
		return
	}
	// Forward the validated 101 response headers cleanly, then raw-bridge the upgraded WebSocket stream.
	if err := resp.Write(client); err != nil {
		return
	}
	bytesIn, bytesOut := bidirectionalCopyWithBytes(&bufferedConn{Conn: client, br: br}, &bufferedConn{Conn: trackedUp, br: upBR})
	s.stats.Record(host, true, bytesIn, bytesOut, float64(time.Since(start).Microseconds())/1000.0, usedMode, upIP, http.StatusSwitchingProtocols, "")
	s.emitLog("debug", fmt.Sprintf("WebSocket session completed for %s", host), map[string]any{
		"host":       host,
		"upstream":   upIP,
		"sniMode":    usedMode,
		"outcome":    "websocket",
		"durationMs": time.Since(start).Milliseconds(),
	})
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

func stripUpgradeHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			f := strings.TrimSpace(field)
			if f == "" || strings.EqualFold(f, "upgrade") {
				continue
			}
			h.Del(f)
		}
	}
	for _, hdr := range []string{
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Expect",
	} {
		h.Del(hdr)
	}
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "websocket")
}

func cleanHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = h
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(hostport, "[]")), ".")
}

const (
	clientTLSErrLogWindow    = 60 * time.Second
	clientTLSErrMaxBuckets   = 256
	clientTLSEOFWarnBurstMin = 10
)

func classifyClientTLSError(err error) string {
	if err == nil {
		return "other"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unknown certificate authority") ||
		strings.Contains(msg, "bad certificate") ||
		strings.Contains(msg, "unknown ca") {
		return "ca_untrusted"
	}
	if strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "closed network connection") {
		return "eof"
	}
	return "other"
}

// recordClientTLSHandshakeFailure throttles repetitive client-side TLS handshake errors per
// (host, category) window so speculative browser preconnects or clients rejecting the local CA
// cannot flood logs with tens of thousands of identical WARN lines.
func (s *Server) recordClientTLSHandshakeFailure(gen *proxyGeneration, sni string, start time.Time, err error) {
	cat := classifyClientTLSError(err)
	if cat == "ca_untrusted" {
		s.stats.RecordCATrustError(sni, err.Error())
	}
	if cat != "eof" {
		s.setLastError(fmt.Sprintf("client TLS handshake for %s: %v", sni, err))
	}

	now := time.Now()
	key := strings.ToLower(strings.TrimSpace(sni)) + "|" + cat
	var (
		emitLevel       string
		emitMsg         string
		suppressedPrior int
		burstCount      int
	)

	if gen != nil {
		gen.clientTLSErrMu.Lock()
		if gen.clientTLSErrBuckets == nil {
			gen.clientTLSErrBuckets = make(map[string]*clientTLSErrBucket)
		} else if len(gen.clientTLSErrBuckets) >= clientTLSErrMaxBuckets {
			for k, b := range gen.clientTLSErrBuckets {
				if now.Sub(b.windowStart) >= clientTLSErrLogWindow {
					delete(gen.clientTLSErrBuckets, k)
				}
			}
			if len(gen.clientTLSErrBuckets) >= clientTLSErrMaxBuckets {
				clear(gen.clientTLSErrBuckets)
			}
		}
		b, ok := gen.clientTLSErrBuckets[key]
		if !ok || now.Sub(b.windowStart) >= clientTLSErrLogWindow {
			if ok && b.count > 1 {
				suppressedPrior = b.count - 1
			}
			b = &clientTLSErrBucket{windowStart: now, count: 1}
			gen.clientTLSErrBuckets[key] = b
			if cat == "eof" {
				emitLevel = "debug"
				emitMsg = fmt.Sprintf("Client TLS handshake closed early for %s", sni)
			} else if cat == "ca_untrusted" {
				b.warnedInWin = true
				emitLevel = "warn"
				emitMsg = fmt.Sprintf("Client rejected local CA for %s (install/trust CA or configure NODE_EXTRA_CA_CERTS / SSL_CERT_FILE / git http.sslCAInfo)", sni)
			} else {
				b.warnedInWin = true
				emitLevel = "warn"
				emitMsg = fmt.Sprintf("Client TLS handshake failed for %s", sni)
			}
		} else {
			b.count++
			if cat == "eof" && !b.warnedInWin && b.count >= clientTLSEOFWarnBurstMin {
				b.warnedInWin = true
				burstCount = b.count
				emitLevel = "warn"
				emitMsg = fmt.Sprintf("Repeated client TLS handshake EOF for %s (%d+ times in %ds; client may not trust local CA or is dropping preconnects)", sni, b.count, int(clientTLSErrLogWindow/time.Second))
			}
		}
		gen.clientTLSErrMu.Unlock()
	} else {
		emitLevel = "warn"
		emitMsg = fmt.Sprintf("Client TLS handshake failed for %s", sni)
	}

	if emitLevel == "" {
		return
	}
	sniMode := ""
	if gen != nil {
		sniMode = gen.sniMode
	}
	fields := map[string]any{
		"host":       sni,
		"sniMode":    sniMode,
		"outcome":    "client_tls_failed",
		"category":   cat,
		"durationMs": time.Since(start).Milliseconds(),
		"error":      err.Error(),
	}
	if suppressedPrior > 0 {
		fields["suppressedPrior"] = suppressedPrior
	}
	if burstCount > 0 {
		fields["burstCount"] = burstCount
	}
	s.emitLog(emitLevel, emitMsg, fields)
}
