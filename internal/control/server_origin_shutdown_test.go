package control

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
)

func TestIsAllowedOriginRejectsTauriWhenAllowExternal(t *testing.T) {
	extSrv := NewServer(Options{
		AllowExternal:  true,
		AllowedOrigins: []string{"https://app.example.com"},
		Secret:         "test-external-secret-0123456789abcdef",
	})
	if extSrv.isAllowedOrigin("tauri://localhost", "192.168.1.10:35566") {
		t.Fatalf("tauri://localhost must NOT be implicitly allowed when allowExternal=true")
	}
	if !extSrv.isAllowedOrigin("https://app.example.com", "192.168.1.10:35566") {
		t.Fatalf("explicitly allowlisted external origin should be allowed")
	}

	localSrv := NewServer(Options{
		AllowExternal: false,
		Secret:        "test-local-secret-0123456789",
	})
	if !localSrv.isAllowedOrigin("tauri://localhost", "127.0.0.1:35566") {
		t.Fatalf("tauri://localhost should remain allowed in local-only desktop mode")
	}
}

func TestGracefulShutdownWithActiveSSEStreamIsFast(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	d, err := runtime.NewDaemon(runtime.DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	secret := "sse-shutdown-test-secret"
	srv := NewServer(Options{Daemon: d, Secret: secret})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ServeListeners(runCtx, ln, nil, srv)
	}()

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/api/v1/events", nil)
	if err != nil {
		runCancel()
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		runCancel()
		t.Fatalf("open SSE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		runCancel()
		t.Fatalf("expected 200 for SSE stream, got %d", resp.StatusCode)
	}

	start := time.Now()
	runCancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeListeners returned error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("expected fast graceful shutdown with open SSE stream, took %v", elapsed)
	}
}

func TestShutdownConsumesRequestAndFlushesAcknowledgement(t *testing.T) {
	const secret = "shutdown-fixture"
	srv := NewServer(Options{Daemon: newControlTestDaemon(t), Secret: secret})
	for _, input := range []string{"", "{}", "{}\n", strings.Repeat(" ", 9000) + "{}"} {
		body := strings.NewReader(input)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/shutdown", body)
		req.Header.Set("Authorization", "Bearer "+secret)
		out := httptest.NewRecorder()
		srv.Handler().ServeHTTP(out, req)
		if out.Code != http.StatusAccepted || body.Len() != 0 || !out.Flushed ||
			out.Header().Get("Content-Length") != strconv.Itoa(out.Body.Len()) ||
			out.Body.String() != `{"status":"shutting_down"}`+"\n" {
			t.Fatalf("invalid shutdown acknowledgement: %d, unread=%d, flushed=%t, body=%q", out.Code, body.Len(), out.Flushed, out.Body.String())
		}
	}
	for _, body := range []string{"{", strings.Repeat(" ", 64<<10) + "{}"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/shutdown", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		out := httptest.NewRecorder()
		srv.Handler().ServeHTTP(out, req)
		if out.Code != http.StatusBadRequest {
			t.Fatalf("incomplete or oversized shutdown body accepted: status=%d", out.Code)
		}
	}
}
