package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestUnauthLogRateLimitAndANSISanitization(t *testing.T) {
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

	secret := "test-control-secret-999"
	ctrl := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// Send 40 unauthenticated requests containing ANSI escape sequences in path.
	for i := 0; i < 40; i++ {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/info/%1b%5b31mINJECTED", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
	}

	warns := d.Logs().QueryFilter(runtime.LogFilter{
		Level:     "warn",
		Component: "control",
		Limit:     200,
	})
	if len(warns) > unauthLogBurst+2 {
		t.Fatalf("expected unauthenticated 401 warnings to be rate-limited near %d, got %d", unauthLogBurst, len(warns))
	}

	rawLog, err := os.ReadFile(filepath.Join(dir, "logs", "core.log"))
	if err != nil {
		t.Fatalf("read core.log: %v", err)
	}
	if bytes.IndexByte(rawLog, 0x1b) >= 0 {
		t.Fatalf("core.log contained raw ANSI ESC byte 0x1b:\n%s", string(rawLog))
	}
}

func TestHostsRawSixMiBJSONCapPreservesFourMiBDecodedLimit(t *testing.T) {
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

	if _, _, err := d.ConfigStore().Update(context.Background(), nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		return nil
	}); err != nil {
		t.Fatalf("disable flushDNS: %v", err)
	}

	secret := "test-hosts-cap-secret"
	ctrl := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	cli := v1.NewClient(ts.URL, v1.WithSecret(secret), v1.WithTimeout(10*time.Second))
	defer cli.Close()
	doc, err := cli.GetHostsRaw(context.Background())
	if err != nil {
		t.Fatalf("GetHostsRaw: %v", err)
	}

	// Build a valid ~3.6 MiB hosts payload with dense \r\n lines so its JSON encoding exceeds 4 MiB + 64 KiB
	// (because each \r\n expands from 2 bytes to 4 bytes `\r\n` in JSON) while decoded len < 4 MiB.
	// Line "#\r\n" is 3 raw bytes -> 5 JSON bytes (`#\r\n`). 1,250,000 lines = 3,750,000 raw bytes (< 4 MiB)
	// and ~6,250,000 JSON bytes (> 6 MiB). So use 1,100,000 lines: 3,300,000 raw bytes, ~5,500,000 JSON bytes (~5.25 MiB)!
	content := "127.0.0.1 localhost\r\n" + strings.Repeat("#\r\n", 1100000)
	if len(content) >= 4<<20 {
		t.Fatalf("test setup error: raw content %d >= 4 MiB", len(content))
	}
	backupFalse := false
	flushFalse := false
	bodyBytes, err := json.Marshal(v1.HostsRawWriteRequest{
		Content:        content,
		ExpectedDigest: doc.Digest,
		CreateBackup:   &backupFalse,
		FlushDNS:       &flushFalse,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(bodyBytes) <= (4<<20 + 64*1024) {
		t.Fatalf("test setup error: expected JSON body > 4MiB+64KiB, got %d", len(bodyBytes))
	}

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/hosts/raw", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT /hosts/raw: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for valid <4MiB hosts with >4MiB JSON body, got %d", resp.StatusCode)
	}
}
