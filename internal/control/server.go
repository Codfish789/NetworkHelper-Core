package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// Server exposes NetworkHelper-Core's Control API v1 over HTTP/1.1 + SSE.
// The exact same handler can be attached to Loopback TCP, Unix Domain Sockets, and Windows Named Pipes.
type Server struct {
	daemon        *runtime.Daemon
	secret        string
	allowExternal bool
	mux           *http.ServeMux
}

// Options configures the Control Plane Server.
type Options struct {
	Daemon        *runtime.Daemon
	Secret        string
	AllowExternal bool
}

// NewServer constructs a Control API v1 HTTP/SSE handler.
func NewServer(opts Options) *Server {
	s := &Server{
		daemon:        opts.Daemon,
		secret:        strings.TrimSpace(opts.Secret),
		allowExternal: opts.AllowExternal,
		mux:           http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// Handler returns the secured HTTP handler ready for net/http.Server over TCP or IPC listeners.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveWithSecurity)
}

// HandlerIPC returns a handler for already OS-authenticated local IPC transports (Unix socket / Named Pipe).
func (s *Server) HandlerIPC() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.secret != "" && r.URL.Path != "/api/v1/healthz" {
			if !s.validBearer(r) {
				writeAPIError(w, v1.NewAPIError(v1.ErrCodeUnauthorized, "missing or invalid bearer token", false, nil))
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) serveWithSecurity(w http.ResponseWriter, r *http.Request) {
	// Liveness probe requires no auth.
	if r.URL.Path == "/api/v1/healthz" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	// 1. DNS-rebinding defense: verify Host header is loopback unless external access explicitly enabled.
	if !s.allowExternal {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "" && !config.IsLoopbackHost(host) {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeForbidden, "non-loopback Host header rejected", false, nil))
			return
		}
	}

	// 2. Origin / Referer protection for browser callers (CORS preflight support for local Tauri/WebUI).
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if !isAllowedLocalOrigin(origin) {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeForbidden, "cross-origin request rejected", false, nil))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-NH-Control, Last-Event-ID")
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

	// 3. Constant-time Bearer token check when secret is configured.
	if s.secret != "" && !s.validBearer(r) {
		writeAPIError(w, v1.NewAPIError(v1.ErrCodeUnauthorized, "missing or invalid bearer token", false, nil))
		return
	}

	s.mux.ServeHTTP(w, r)
}

func (s *Server) validBearer(r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.secret)) == 1 {
			return true
		}
	}
	// Allow query token ONLY for EventSource SSE streams where browsers cannot set Authorization headers.
	if r.URL.Path == "/api/v1/events" && r.Method == http.MethodGet {
		qTok := strings.TrimSpace(r.URL.Query().Get("token"))
		if qTok != "" && subtle.ConstantTimeCompare([]byte(qTok), []byte(s.secret)) == 1 {
			return true
		}
	}
	return false
}

func isAllowedLocalOrigin(origin string) bool {
	if origin == "tauri://localhost" || origin == "http://tauri.localhost" || origin == "https://tauri.localhost" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return config.IsLoopbackHost(u.Hostname())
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

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 2 << 20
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
			_ = hs.Shutdown(shutCtx)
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
