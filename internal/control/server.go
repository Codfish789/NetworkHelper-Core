package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	sseTicketTTL            = 30 * time.Second
	maxActiveTickets        = 64
	defaultSSEWriteTimeout  = 5 * time.Second
	maxLoggedAPIPathBytes   = 256
	maxLoggedAPIMethodBytes = 32
	unauthLogBurst          = 8
	unauthLogWindow         = 10 * time.Second
)

// Server exposes NetworkHelper-Core's Control API v1 over HTTP/1.1 + SSE.
// The exact same handler can be attached to Loopback TCP, Unix Domain Sockets, and Windows Named Pipes.
type Server struct {
	daemon          *runtime.Daemon
	secret          string
	allowExternal   bool
	allowedOrigins  map[string]bool
	mux             *http.ServeMux
	sseWriteTimeout time.Duration

	rateDisabled        bool
	localAuthDelay      time.Duration
	authLimiter         *keyedLimiter
	globalAuthLimiter   *keyedLimiter
	tktLimiter          *keyedLimiter
	mutLimiter          *keyedLimiter
	unauthLogLimiter    *keyedLimiter
	unauthLogSuppressed atomic.Int64

	ticketMu sync.Mutex
	tickets  map[string]time.Time
}

// Options configures the Control Plane Server.
type Options struct {
	Daemon          *runtime.Daemon
	Secret          string
	AllowExternal   bool
	AllowedOrigins  []string
	RateLimits      RateLimitConfig
	SSEWriteTimeout time.Duration
}

// NewServer constructs a Control API v1 HTTP/SSE handler.
func NewServer(opts Options) *Server {
	ao := make(map[string]bool, len(opts.AllowedOrigins))
	for _, o := range opts.AllowedOrigins {
		if t := strings.TrimSpace(o); t != "" {
			ao[t] = true
		}
	}
	rl := defaultRateLimitConfig(opts.RateLimits)
	sseTimeout := opts.SSEWriteTimeout
	if sseTimeout <= 0 {
		sseTimeout = defaultSSEWriteTimeout
	}
	s := &Server{
		daemon:            opts.Daemon,
		secret:            strings.TrimSpace(opts.Secret),
		allowExternal:     opts.AllowExternal,
		allowedOrigins:    ao,
		mux:               http.NewServeMux(),
		sseWriteTimeout:   sseTimeout,
		rateDisabled:      rl.DisableRateLimiting,
		localAuthDelay:    rl.LocalAuthFailureDelay,
		authLimiter:       newKeyedLimiter(rl.AuthFailureBurst, rl.AuthFailureWindow),
		globalAuthLimiter: newKeyedLimiter(rl.AuthFailureBurst*4, rl.AuthFailureWindow),
		tktLimiter:        newKeyedLimiter(rl.SSETicketBurst, rl.SSETicketWindow),
		mutLimiter:        newKeyedLimiter(rl.MutationBurst, rl.MutationWindow),
		unauthLogLimiter:  newKeyedLimiter(unauthLogBurst, unauthLogWindow),
		tickets:           make(map[string]time.Time),
	}
	s.registerRoutes()
	return s
}

type statusCapturingWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func truncateUTF8(s string, maxBytes int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := 0
	for idx := range s {
		if idx > maxBytes {
			break
		}
		cut = idx
	}
	return s[:cut] + "..."
}

func (s *Server) logAPIRequest(r *http.Request, status int, dur time.Duration, transport string) {
	if s.daemon == nil || s.daemon.Logs() == nil {
		return
	}
	method := truncateUTF8(r.Method, maxLoggedAPIMethodBytes)
	path := truncateUTF8(r.URL.Path, maxLoggedAPIPathBytes)
	fields := map[string]any{
		"method":     method,
		"path":       path,
		"status":     status,
		"durationMs": dur.Milliseconds(),
		"transport":  transport,
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests {
		if s.unauthLogLimiter != nil {
			if ok, _ := s.unauthLogLimiter.allow("global"); !ok {
				s.unauthLogSuppressed.Add(1)
				return
			}
			if suppressed := s.unauthLogSuppressed.Swap(0); suppressed > 0 {
				fields["suppressed"] = suppressed
			}
		}
	}
	if status >= 400 {
		s.daemon.Logs().Warn("control", fmt.Sprintf("%s %s -> %d", method, path, status), fields)
		return
	}
	if r.URL.Path == "/api/v1/logs" || r.URL.Path == "/api/v1/logs/stream" || r.URL.Path == "/api/v1/healthz" {
		return
	}
	s.daemon.Logs().Debug("control", fmt.Sprintf("%s %s -> %d", method, path, status), fields)
}

type transportContextKey struct{}

func withRequestTransport(r *http.Request, transport string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), transportContextKey{}, transport))
}

func requestTransport(r *http.Request) string {
	if r != nil {
		if t, ok := r.Context().Value(transportContextKey{}).(string); ok && t != "" {
			return t
		}
	}
	return "http"
}

// Handler returns the secured HTTP handler ready for net/http.Server over TCP or IPC listeners.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		s.serveWithSecurity(sw, withRequestTransport(r, "http"))
		s.logAPIRequest(r, sw.status, time.Since(start), "http")
	})
}

func setAPISecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Referrer-Policy", "no-referrer")
}

func writeRateLimited(w http.ResponseWriter, msg string, retryAfterSec int) {
	if retryAfterSec < 1 {
		retryAfterSec = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
	writeAPIError(w, v1.NewAPIError(v1.ErrCodeRateLimited, msg, true, map[string]any{"retryAfterSec": retryAfterSec}))
}

// A client sending Connection: close may still be writing its POST body when
// we reject it. Closing with unread data can replace the 429 with a TCP reset.
// Drain only admitted callers, never an authentication failure. Bound both
// the time and the number of bytes by the largest supported mutation.
func drainRejectedMutation(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 1 || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return
	}
	rc := http.NewResponseController(w)
	if r.Header.Get("Expect") != "" || r.ContentLength > maxRuleImportBytes {
		// Do not trigger 100 Continue or invite an oversized upload.
		w.Header().Set("Connection", "close")
		_ = rc.SetReadDeadline(time.Now())
		return
	}
	if err := rc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		w.Header().Set("Connection", "close")
		return
	}
	n, err := io.Copy(io.Discard, io.LimitReader(r.Body, maxRuleImportBytes+1))
	if err != nil || n > maxRuleImportBytes {
		w.Header().Set("Connection", "close")
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
}

func (s *Server) checkMutationRate(w http.ResponseWriter, r *http.Request) bool {
	if s.rateDisabled {
		return true
	}
	if ok, retry := s.mutLimiter.allow(clientRateKey(r)); !ok {
		if s.secret != "" || requestTransport(r) == "ipc" || isLoopbackOrIPCRemote(r.RemoteAddr) {
			drainRejectedMutation(w, r)
		}
		writeRateLimited(w, "too many control-plane mutation requests; retry later", retry)
		return false
	}
	return true
}

// HandlerIPC returns a handler for already OS-authenticated local IPC transports (Unix socket / Named Pipe).
func (s *Server) HandlerIPC() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			s.logAPIRequest(r, sw.status, time.Since(start), "ipc")
		}()
		setAPISecurityHeaders(sw)
		if r.URL.Path == "/api/v1/healthz" && r.Method == http.MethodGet {
			writeJSON(sw, http.StatusOK, map[string]string{"status": "ok"})
			return
		}
		if s.secret != "" && !s.authenticateRequest(sw, r, false) {
			return
		}
		s.mux.ServeHTTP(sw, withRequestTransport(r, "ipc"))
	})
}

func (s *Server) isLoopbackRequestHost(rawHost string) bool {
	host := strings.TrimSpace(rawHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host != "" && netguard.IsLoopbackHost(host)
}

func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request, allowExternalLimit bool) bool {
	key := clientRateKey(r)
	externalRemote := allowExternalLimit && s.allowExternal && !isLoopbackOrIPCRemote(r.RemoteAddr)

	if !externalRemote {
		// On loopback and local IPC transports, never permanently lock out legitimate Desktop/TUI
		// clients carrying a valid token, while still throttling loopback brute-force attempts:
		// once the failure burst is exhausted, apply a bounded context-aware backoff delay BEFORE
		// evaluating credentials (preventing fast-cancel timing oracles) and return 429 on invalid
		// guesses while still allowing valid credentials to succeed after the bounded delay.
		if !s.rateDisabled {
			if blocked, retry := s.authLimiter.isBlocked(key); blocked {
				if s.localAuthDelay > 0 {
					timer := time.NewTimer(s.localAuthDelay)
					select {
					case <-timer.C:
					case <-r.Context().Done():
						timer.Stop()
						w.WriteHeader(http.StatusRequestTimeout)
						return false
					}
				}
				if s.validAuth(r) {
					return true
				}
				if _, nextRetry := s.authLimiter.recordPenalty(key); nextRetry > retry {
					retry = nextRetry
				}
				writeRateLimited(w, "too many failed authentication attempts; retry later", retry)
				return false
			}
		}
		if s.validAuth(r) {
			return true
		}
		if !s.rateDisabled {
			if blocked, retry := s.authLimiter.recordPenalty(key); blocked {
				writeRateLimited(w, "too many failed authentication attempts; retry later", retry)
				return false
			}
		}
		writeAPIError(w, v1.NewAPIError(v1.ErrCodeUnauthorized, "missing or invalid bearer token", false, nil))
		return false
	}

	// For non-loopback external callers (allowExternal=true), enforce per-client (/64 for IPv6)
	// blocking before credential checks so a single brute-forcing peer is stopped immediately,
	// while evaluating validAuth BEFORE rejecting on the global external failure bucket so an
	// unauthenticated distributed flood cannot lock out legitimate Bearer-authenticated clients.
	if !s.rateDisabled {
		if blocked, retry := s.authLimiter.isBlocked(key); blocked {
			writeRateLimited(w, "too many failed authentication attempts; retry later", retry)
			return false
		}
	}
	if s.validAuth(r) {
		return true
	}
	if !s.rateDisabled {
		if blocked, retry := s.globalAuthLimiter.isBlocked(globalExternalAuthKey); blocked {
			_, _ = s.authLimiter.recordPenalty(key)
			if _, nextRetry := s.globalAuthLimiter.recordPenalty(globalExternalAuthKey); nextRetry > retry {
				retry = nextRetry
			}
			writeRateLimited(w, "too many failed external authentication attempts; retry later", retry)
			return false
		}
		b1, r1 := s.authLimiter.recordPenalty(key)
		b2, r2 := s.globalAuthLimiter.recordPenalty(globalExternalAuthKey)
		if b1 || b2 {
			retry := r1
			if r2 > retry {
				retry = r2
			}
			writeRateLimited(w, "too many failed authentication attempts; retry later", retry)
			return false
		}
	}
	writeAPIError(w, v1.NewAPIError(v1.ErrCodeUnauthorized, "missing or invalid bearer token", false, nil))
	return false
}

func (s *Server) serveWithSecurity(w http.ResponseWriter, r *http.Request) {
	setAPISecurityHeaders(w)
	// Liveness probe requires no auth, while still honoring allowed-origin CORS headers for browser/WebView callers.
	if r.URL.Path == "/api/v1/healthz" && r.Method == http.MethodGet {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && (s.allowExternal || s.isLoopbackRequestHost(r.Host)) && s.isAllowedOrigin(origin, r.Host) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	// 1. DNS-rebinding defense: verify non-empty Host header is loopback unless external access explicitly enabled.
	if !s.allowExternal {
		if !s.isLoopbackRequestHost(r.Host) {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeForbidden, "non-loopback or empty Host header rejected", false, nil))
			return
		}
	}

	// 2. Fetch-Metadata & Origin protection for browser callers (strict same-host or explicit allowlist; no wildcard ports).
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	if strings.EqualFold(fetchSite, "cross-site") {
		if origin == "" || !s.isAllowedOrigin(origin, r.Host) {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeForbidden, "cross-site browser request rejected", false, nil))
			return
		}
	}
	if origin != "" {
		if !s.isAllowedOrigin(origin, r.Host) {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeForbidden, "cross-origin request rejected", false, nil))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept-Language, X-NH-Control, Last-Event-ID")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Browser mutations must carry custom header X-NH-Control: 1 to block simple cross-site CSRF forms.
		if isMutatingMethod(r.Method) && r.Header.Get("X-NH-Control") != "1" {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeForbidden, "missing required X-NH-Control header", false, nil))
			return
		}
	}

	// 3. Constant-time Bearer token (or single-use SSE ticket) check when secret is configured,
	// with per-client rate limiting on authentication failures.
	if s.secret != "" && !s.authenticateRequest(w, r, true) {
		return
	}

	s.mux.ServeHTTP(w, r)
}

func (s *Server) validAuth(r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.secret)) == 1 {
			return true
		}
	}
	// For browser EventSource SSE streams, accept ONLY short-lived single-use tickets (?ticket=),
	// never long-lived bearer secrets in URL query parameters.
	if (r.URL.Path == "/api/v1/events" || r.URL.Path == "/api/v1/logs/stream") && r.Method == http.MethodGet {
		if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
			return s.consumeSSETicket(ticket)
		}
	}
	return false
}

var errSSETicketCapReached = v1.NewAPIError(v1.ErrCodeRateLimited, "active SSE ticket capacity reached; retry shortly", true, map[string]any{"retryAfterSec": 5})

func (s *Server) issueSSETicket() (v1.SSETicketResponse, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return v1.SSETicketResponse{}, fmt.Errorf("generate SSE ticket: %w", err)
	}
	tok := hex.EncodeToString(raw[:])
	now := time.Now().UTC()
	exp := now.Add(sseTicketTTL)

	s.ticketMu.Lock()
	for k, t := range s.tickets {
		if now.After(t) {
			delete(s.tickets, k)
		}
	}
	// Refuse new tickets instead of silently evicting active unconsumed tickets past capacity.
	if len(s.tickets) >= maxActiveTickets {
		s.ticketMu.Unlock()
		return v1.SSETicketResponse{}, errSSETicketCapReached
	}
	s.tickets[tok] = exp
	s.ticketMu.Unlock()

	return v1.SSETicketResponse{
		Ticket:    tok,
		ExpiresAt: exp,
	}, nil
}

func (s *Server) consumeSSETicket(ticket string) bool {
	now := time.Now().UTC()
	s.ticketMu.Lock()
	defer s.ticketMu.Unlock()
	exp, ok := s.tickets[ticket]
	if !ok {
		return false
	}
	delete(s.tickets, ticket)
	return !now.After(exp)
}

func (s *Server) isAllowedOrigin(origin, reqHost string) bool {
	if s.daemon != nil {
		cfg, _ := s.daemon.ConfigStore().Snapshot()
		for _, ao := range cfg.Control.AllowedOrigins {
			if ao == origin {
				return true
			}
		}
	} else if s.allowedOrigins[origin] {
		return true
	}
	// When allowExternal=true, require explicit control.allowedOrigins — never auto-trust tauri://localhost or r.Host.
	if s.allowExternal {
		return false
	}
	if origin == "tauri://localhost" || origin == "https://tauri.localhost" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	// On loopback listeners, permit exact same host:port origin as this control listener (no wildcard arbitrary localhost ports).
	if reqHost != "" && strings.EqualFold(u.Host, reqHost) {
		return true
	}
	return false
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"failed to encode JSON response"}}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

func writeAPIError(w http.ResponseWriter, err error) {
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) {
		apiErr = v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	writeJSON(w, apiErr.HTTPStatus(), v1.ErrorEnvelope{Error: *apiErr})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	if w != nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(15 * time.Second))
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("read body: %v", err), false, nil)
	}
	if int64(len(body)) > maxBytes {
		return v1.NewAPIError(v1.ErrCodeValidationFailed, "request body exceeds size limit", false, nil)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid JSON body: %v", err), false, nil)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return v1.NewAPIError(v1.ErrCodeValidationFailed, "invalid JSON body: unexpected trailing data", false, nil)
	}
	return nil
}

// ServeListeners starts HTTP servers over all provided listeners and blocks until ctx is canceled.
// On cancellation, active SSE streams are terminated instantaneously via BaseContext cancellation
// and EventBus.Close() before calling http.Server.Shutdown.
func ServeListeners(ctx context.Context, tcpLn, ipcLn net.Listener, srv *Server) error {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	defer baseCancel()

	var servers []*http.Server
	errCh := make(chan error, 2)

	if tcpLn != nil {
		hs := &http.Server{
			Handler:           srv.Handler(),
			BaseContext:       func(_ net.Listener) context.Context { return baseCtx },
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		servers = append(servers, hs)
		go func() {
			if err := hs.Serve(tcpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("HTTP control listener: %w", err)
			}
		}()
	}

	if ipcLn != nil {
		hs := &http.Server{
			Handler:           srv.HandlerIPC(),
			BaseContext:       func(_ net.Listener) context.Context { return baseCtx },
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		servers = append(servers, hs)
		go func() {
			if err := hs.Serve(ipcLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("IPC control listener: %w", err)
			}
		}()
	}

	shutdownAll := func(timeout time.Duration) {
		// Terminate open SSE streams and request contexts immediately before Shutdown waits on handlers.
		baseCancel()
		if srv != nil && srv.daemon != nil {
			if srv.daemon.Bus() != nil {
				srv.daemon.Bus().Close()
			}
			if srv.daemon.Logs() != nil && srv.daemon.Logs().LogBus() != nil {
				srv.daemon.Logs().LogBus().Close()
			}
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		for _, hs := range servers {
			if err := hs.Shutdown(shutCtx); err != nil {
				_ = hs.Close()
			}
		}
	}

	select {
	case <-ctx.Done():
		shutdownAll(5 * time.Second)
		return nil
	case err := <-errCh:
		shutdownAll(3 * time.Second)
		return err
	}
}
