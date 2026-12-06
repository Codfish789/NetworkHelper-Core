package control

import (
	"context"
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

	_, _, ch, unsub, err := d.Bus().Subscribe(d.Bus().Cursor())
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer unsub()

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
