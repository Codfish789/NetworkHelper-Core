package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestControlLogUTF8PathTruncationMethodCapAndCleanSSE(t *testing.T) {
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

	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	ctrl := NewServer(Options{
		Daemon: d,
		Secret: "test-control-log-secret",
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// Construct a >256-byte multi-byte UTF-8 path containing an ANSI escape plus a >32-byte HTTP method.
	longMethod := strings.Repeat("X", 64)
	req, err := http.NewRequest(longMethod, ts.URL+"/api/v1/%1b%5b31m"+strings.Repeat("%E4%B8%AD", 100), nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = resp.Body.Close()

	warns := d.Logs().QueryFilter(runtime.LogFilter{
		Level:     "warn",
		Component: "control",
		Limit:     10,
	})
	if len(warns) == 0 {
		t.Fatal("expected control warn log entry")
	}
	entry := warns[len(warns)-1]

	// Wait for matching SSE log.entry event.
	var sseEntry v1.LogEntry
	deadline := time.After(2 * time.Second)
	for sseEntry.Seq != entry.Seq {
		select {
		case ev := <-ch:
			if ev.Type == "log.entry" {
				if le, ok := ev.Payload.(v1.LogEntry); ok && le.Seq == entry.Seq {
					sseEntry = le
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE log.entry seq=%d", entry.Seq)
		}
	}

	for label, e := range map[string]v1.LogEntry{"ring": entry, "sse": sseEntry} {
		if strings.Contains(e.Message, "\x1b") {
			t.Fatalf("%s message retained raw ESC: %q", label, e.Message)
		}
		if !utf8.ValidString(e.Message) {
			t.Fatalf("%s message is not valid UTF-8: %q", label, e.Message)
		}
		loggedPath, _ := e.Fields["path"].(string)
		if !utf8.ValidString(loggedPath) {
			t.Fatalf("%s path truncated mid-rune (invalid UTF-8): %q", label, loggedPath)
		}
		if strings.Contains(loggedPath, "\x1b") {
			t.Fatalf("%s path retained raw ESC: %q", label, loggedPath)
		}
		if !strings.HasSuffix(loggedPath, "...") || len(loggedPath) > maxLoggedAPIPathBytes+3 {
			t.Fatalf("%s path not properly bounded: len=%d val=%q", label, len(loggedPath), loggedPath)
		}
		loggedMethod, _ := e.Fields["method"].(string)
		if loggedMethod != strings.Repeat("X", maxLoggedAPIMethodBytes)+"..." {
			t.Fatalf("%s method not capped at %d bytes: %q", label, maxLoggedAPIMethodBytes, loggedMethod)
		}
	}
}

func TestSSEUnserializableEventEmitsResyncAndWriteJSONErrorsCleanly(t *testing.T) {
	// 1. writeJSON must return HTTP 500 JSON error envelope on marshal failure instead of 200 with empty body.
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, map[string]float64{"bad": math.Inf(1)})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected writeJSON marshal failure status 500, got %d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"INTERNAL_ERROR"`) {
		t.Fatalf("expected INTERNAL_ERROR JSON envelope, got %q", rec.Body.String())
	}

	// 2. handleSSE must not silently close the stream on an unserializable backlog event;
	//    it must emit resync_required at the bad event's seq so clients advance instead of looping.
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

	beforeSeq := d.Bus().Cursor()
	poison := d.Bus().Publish("rule.probed", "", map[string]float64{"score": math.Inf(1)})

	ctrl := NewServer(Options{
		Daemon: d,
		Secret: "test-sse-resync-secret",
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/v1/events?cursor=%d", ts.URL, beforeSeq), nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer test-sse-resync-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 SSE stream, got %d", resp.StatusCode)
	}

	sc := bufio.NewScanner(resp.Body)
	sawResync := false
	for sc.Scan() {
		line := sc.Text()
		if line == "event: resync_required" {
			sawResync = true
			break
		}
	}
	if !sawResync {
		t.Fatalf("expected resync_required fallback for unserializable SSE event seq=%d (err=%v)", poison.Seq, sc.Err())
	}
}

func TestSSESlowSubscriberResyncAndMonotonicGapCursor(t *testing.T) {
	d := newControlTestDaemon(t)

	// 1. Slow subscriber drops events including a terminal job.completed event -> resync channel fires immediately!
	sub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	var lastPublished int64
	for i := 0; i < 160; i++ {
		ev := d.Bus().Publish("job.progress", "job-1", map[string]any{"i": i})
		lastPublished = ev.Seq
	}
	termEv := d.Bus().Publish("job.completed", "job-1", map[string]any{"done": true})
	lastPublished = termEv.Seq

	select {
	case <-sub.Resync:
		droppedSeq, ok := sub.ConsumeResync()
		if !ok || droppedSeq != lastPublished {
			t.Fatalf("CORE-M3: expected ConsumeResync() == (terminal seq %d, true), got (%d, %v)", lastPublished, droppedSeq, ok)
		}
	case <-time.After(time.Second):
		t.Fatal("CORE-M3: slow subscriber did not receive resync signal after terminal event drop")
	}

	// 2. HTTP SSE stream with stale cursor triggers gap resync_required with atomic cursor
	// and strictly monotonic IDs for subsequent live events.
	for i := 0; i < 1100; i++ {
		d.Bus().Publish("log.entry", "", map[string]any{"n": i})
	}

	ctrl := NewServer(Options{
		Daemon: d,
		Secret: "test-sse-gap-monotonic-secret",
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events?cursor=1", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer test-sse-gap-monotonic-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/events: %v", err)
	}
	defer resp.Body.Close()

	// Publish a live event shortly after connecting so we see resync_required followed by a live event.
	go func() {
		time.Sleep(80 * time.Millisecond)
		d.Bus().Publish("hosts.applied", "", map[string]any{"ok": true})
	}()

	sc := bufio.NewScanner(resp.Body)
	var (
		resyncID int64
		liveID   int64
		curID    int64
		curEvent string
	)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "id: ") {
			_, _ = fmt.Sscanf(strings.TrimPrefix(line, "id: "), "%d", &curID)
		} else if strings.HasPrefix(line, "event: ") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
		} else if line == "" && curEvent != "" {
			if curEvent == "resync_required" && resyncID == 0 {
				resyncID = curID
			} else if curEvent == "hosts.applied" {
				liveID = curID
				break
			}
			curEvent = ""
			curID = 0
		}
	}
	if resyncID <= 0 || liveID <= resyncID {
		t.Fatalf("CORE-M3: expected strictly monotonic SSE IDs after gap resync_required (resyncID=%d, liveID=%d)", resyncID, liveID)
	}
}

type failingSSEResponseWriter struct {
	hdr        http.Header
	status     int
	writeErr   error
	flushErr   error
	failOnCall int
	writes     int
}

func (f *failingSSEResponseWriter) Header() http.Header {
	if f.hdr == nil {
		f.hdr = make(http.Header)
	}
	return f.hdr
}

func (f *failingSSEResponseWriter) WriteHeader(code int) { f.status = code }

func (f *failingSSEResponseWriter) Write(p []byte) (int, error) {
	f.writes++
	if f.writeErr != nil && (f.failOnCall == 0 || f.writes >= f.failOnCall) {
		return 0, f.writeErr
	}
	return len(p), nil
}

func (f *failingSSEResponseWriter) FlushError() error { return f.flushErr }

func TestHandleSSELogsNonCanceledWriteAndFlushErrors(t *testing.T) {
	d := newControlTestDaemon(t)
	d.Logs().Clear()

	ctrl := NewServer(Options{
		Daemon: d,
		Secret: "test-sse-write-err-secret",
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})

	// 1. Non-canceled write error on HTTP handler is logged with error/cursor/transport.
	wHTTP := &failingSSEResponseWriter{writeErr: errors.New("broken pipe simulated")}
	reqHTTP := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/events?cursor=7", nil)
	reqHTTP.Header.Set("Authorization", "Bearer test-sse-write-err-secret")
	ctrl.Handler().ServeHTTP(wHTTP, reqHTTP)

	warns := d.Logs().QueryFilter(runtime.LogFilter{Level: "warn", Component: "control", Search: "SSE stream write closed"})
	if len(warns) != 1 {
		t.Fatalf("expected 1 SSE write-closed warn log, got %d: %+v", len(warns), warns)
	}
	if warns[0].Fields["transport"] != "http" || warns[0].Fields["cursor"] != int64(7) || warns[0].Fields["error"] != "broken pipe simulated" {
		t.Fatalf("unexpected SSE warn log fields: %+v", warns[0].Fields)
	}

	// 2. Non-canceled flush error on IPC handler is logged with transport="ipc".
	wIPC := &failingSSEResponseWriter{flushErr: errors.New("flush timeout simulated")}
	reqIPC := httptest.NewRequest(http.MethodGet, "http://ipc.local/api/v1/events?cursor=12", nil)
	reqIPC.Header.Set("Authorization", "Bearer test-sse-write-err-secret")
	ctrl.HandlerIPC().ServeHTTP(wIPC, reqIPC)

	warns = d.Logs().QueryFilter(runtime.LogFilter{Level: "warn", Component: "control", Search: "SSE stream write closed"})
	if len(warns) != 2 {
		t.Fatalf("expected 2 SSE write-closed warn logs, got %d: %+v", len(warns), warns)
	}
	if warns[1].Fields["transport"] != "ipc" || warns[1].Fields["cursor"] != int64(12) || warns[1].Fields["error"] != "flush timeout simulated" {
		t.Fatalf("unexpected IPC SSE warn log fields: %+v", warns[1].Fields)
	}

	// 3. context.Canceled error and canceled request context are NOT logged.
	wCanceled := &failingSSEResponseWriter{writeErr: context.Canceled}
	reqCanceled := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/events", nil)
	reqCanceled.Header.Set("Authorization", "Bearer test-sse-write-err-secret")
	ctrl.Handler().ServeHTTP(wCanceled, reqCanceled)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wCtxDone := &failingSSEResponseWriter{writeErr: errors.New("closed after cancel")}
	reqCtxDone := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/events", nil).WithContext(ctx)
	reqCtxDone.Header.Set("Authorization", "Bearer test-sse-write-err-secret")
	ctrl.Handler().ServeHTTP(wCtxDone, reqCtxDone)

	warnsAfter := d.Logs().QueryFilter(runtime.LogFilter{Level: "warn", Component: "control", Search: "SSE stream write closed"})
	if len(warnsAfter) != 2 {
		t.Fatalf("expected canceled SSE write errors not to be logged, got %d: %+v", len(warnsAfter), warnsAfter)
	}
}
