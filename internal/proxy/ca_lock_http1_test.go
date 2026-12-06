package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestInstallAndRemoveCATrustHoldLockAndSurfaceNSSError(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	// 1. Hold ca.nh.lock externally and verify InstallCATrust and RemoveCATrust block/fail on lock acquisition.
	lh, err := lock.Acquire(context.Background(), filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		t.Fatalf("acquire ca.nh.lock: %v", err)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	_, installLockErr := InstallCATrust(shortCtx, caDir, v1.ProxyConfig{})
	cancel()
	if installLockErr == nil || !strings.Contains(installLockErr.Error(), "acquire CA lock") {
		lh.Release()
		t.Fatalf("expected InstallCATrust to block on ca.nh.lock, got: %v", installLockErr)
	}

	shortCtx2, cancel2 := context.WithTimeout(context.Background(), 120*time.Millisecond)
	_, removeLockErr := RemoveCATrust(shortCtx2, caDir, v1.ProxyConfig{})
	cancel2()
	lh.Release()
	if removeLockErr == nil || !strings.Contains(removeLockErr.Error(), "acquire CA lock") {
		t.Fatalf("expected RemoveCATrust to block on ca.nh.lock, got: %v", removeLockErr)
	}

	// 2. Verify NSS installation errors are surfaced (not silently discarded) in InstallCATrust and RotateCA.
	origInstallSys := installSystemTrustFn
	origRemoveSys := removeSystemTrustFn
	origInstallNSS := installNSSTrustFn
	origRemoveNSS := removeNSSTrustFn
	origInspectSys := inspectSystemTrustFn
	origInspectNSS := inspectNSSTrustFn
	defer func() {
		installSystemTrustFn = origInstallSys
		removeSystemTrustFn = origRemoveSys
		installNSSTrustFn = origInstallNSS
		removeNSSTrustFn = origRemoveNSS
		inspectSystemTrustFn = origInspectSys
		inspectNSSTrustFn = origInspectNSS
	}()

	nssBoom := errors.New("certutil mock failure")
	installSystemTrustFn = func(context.Context, *CAPair) error { return nil }
	removeSystemTrustFn = func(context.Context, *CAPair) error { return nil }
	removeNSSTrustFn = func(context.Context, *CAPair, v1.ProxyConfig) error { return nil }
	inspectSystemTrustFn = func(context.Context, *CAPair) (bool, bool, string) { return true, false, "ok" }
	inspectNSSTrustFn = func(context.Context, *CAPair, v1.ProxyConfig) (bool, string) { return false, "failed" }
	installNSSTrustFn = func(context.Context, *CAPair, v1.ProxyConfig) error { return nssBoom }

	if _, err := InstallCATrust(context.Background(), caDir, v1.ProxyConfig{}); !errors.Is(err, nssBoom) {
		t.Fatalf("expected InstallCATrust to surface NSS error, got: %v", err)
	}
	if _, err := RotateCA(context.Background(), caDir, v1.ProxyConfig{}, true); !errors.Is(err, nssBoom) {
		t.Fatalf("expected RotateCA(reinstallTrust=true) to surface NSS error, got: %v", err)
	}
}

func TestHTTP1RejectsOpaqueURL(t *testing.T) {
	srv := NewServer(ServerOptions{})
	srv.allowlistPtr.Store(NewAllowlist(true, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gen := &proxyGeneration{ctx: ctx, cancel: cancel}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveHTTP1OverConn(gen, c1, bufio.NewReader(c1), "", "http")
	}()

	// Send an HTTP/1.1 request whose target parses with non-empty URL.Opaque (scheme:opaque).
	_, _ = c2.Write([]byte("GET http:opaque-target HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _ := c2.Read(buf)
	_ = c2.Close()
	<-done

	resp := string(buf[:n])
	if !strings.HasPrefix(resp, "HTTP/1.1 400 Bad Request") {
		t.Fatalf("expected 400 Bad Request for non-empty req.URL.Opaque, got %q", resp)
	}
}
