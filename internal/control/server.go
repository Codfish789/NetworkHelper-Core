package control

import (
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
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	sseTicketTTL     = 30 * time.Second
	maxActiveTickets = 64
)

// Server exposes NetworkHelper-Core's Control API v1 over HTTP/1.1 + SSE.
// The exact same handler can be attached to Loopback TCP, Unix Domain Sockets, and Windows Named Pipes.
type Server struct {
	daemon         *runtime.Daemon
	secret         string
	allowExternal  bool
	allowedOrigins map[string]bool
	mux            *http.ServeMux

	ticketMu sync.Mutex
	tickets  map[string]time.Time
}

// Options configures the Control Plane Server.
type Options struct {
	Daemon         *runtime.Daemon
	Secret         string
	AllowExternal  bool
	AllowedOrigins []string
}

// NewServer constructs a Control API v1 HTTP/SSE handler.
func NewServer(opts Options) *Server {
	ao := make(map[string]bool, len(opts.AllowedOrigins))
	for _, o := range opts.AllowedOrigins {
		if t := strings.TrimSpace(o); t != "" {
			ao[t] = true
		}
	}
	s := &Server{
		daemon:         opts.Daemon,
		secret:         strings.TrimSpace(opts.Secret),
		allowExternal:  opts.AllowExternal,
		allowedOrigins: ao,
		mux:            http.NewServeMux(),
		tickets:        make(map[string]time.Time),
	}
	s.registerRoutes()
	return s
}

// Handler returns the secured HTTP handler ready for net/http.Server over TCP or IPC listeners.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveWithSecurity)
}

func setAPISecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Referrer-Policy", "no-referrer")
}

// HandlerIPC returns a handler for already OS-authenticated local IPC transports (Unix socket / Named Pipe).
func (s *Server) HandlerIPC() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAPISecurityHeaders(w)
		if r.URL.Path == "/api/v1/healthz" && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			return
		}
		if s.secret != "" {
			if !s.validAuth(r) {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeUnauthorized, "missing or invalid bearer token", false, nil))
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) serveWithSecurity(w http.ResponseWriter, r *http.Request) {
	setAPISecurityHeaders(w)
	// Liveness probe requires no auth.
	if r.URL.Path == "/api/v1/healthz" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	// 1. DNS-rebinding defense: verify non-empty Host header is loopback unless external access explicitly enabled.
	if !s.allowExternal {
		host := strings.TrimSpace(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host == "" || !config.IsLoopbackHost(host) {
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
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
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

	// 3. Constant-time Bearer token (or single-use SSE ticket) check when secret is configured.
	if s.secret != "" && !s.validAuth(r) {
		writeAPIError(w, v1.NewAPIError(v1.ErrCodeUnauthorized, "missing or invalid bearer token", false, nil))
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
	if r.URL.Path == "/api/v1/events" && r.Method == http.MethodGet {
		if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
			return s.consumeSSETicket(ticket)
		}
	}
	return false
}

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
	for len(s.tickets) >= maxActiveTickets {
		var oldestKey string
		var oldestExp time.Time
		for k, t := range s.tickets {
			if oldestKey == "" || t.Before(oldestExp) {
				oldestKey = k
				oldestExp = t
			}
		}
		if oldestKey != "" {
			delete(s.tickets, oldestKey)
		}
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
	if origin == "tauri://localhost" || origin == "https://tauri.localhost" {
		return true
	}
	if s.allowedOrigins[origin] {
		return true
	}
	if s.daemon != nil {
		cfg, _ := s.daemon.ConfigStore().Snapshot()
		for _, ao := range cfg.Control.AllowedOrigins {
			if ao == origin {
				return true
			}
		}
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
	// When allowExternal=true, require explicit allowedOrigins rather than auto-trusting r.Host.
	if s.allowExternal {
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
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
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
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid JSON body: %v", err), false, nil)
	}
	return nil
}

// ServeListeners starts HTTP servers over all provided listeners and blocks until ctx is canceled.
func ServeListeners(ctx context.Context, tcpLn, ipcLn net.Listener, srv *Server) error {
	var servers []*http.Server
	errCh := make(chan error, 2)

	if tcpLn != nil {
		hs := &http.Server{
			Handler:           srv.Handler(),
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

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, hs := range servers {
			if err := hs.Shutdown(shutCtx); err != nil {
				_ = hs.Close()
			}
		}
		return nil
	case err := <-errCh:
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, hs := range servers {
			_ = hs.Shutdown(shutCtx)
		}
		return err
	}
}
