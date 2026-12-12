package control

import (
	"bytes"
	"context"
	"errors"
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

func newControlTestDaemon(t *testing.T) *runtime.Daemon {
	t.Helper()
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
	t.Cleanup(func() { _ = d.Close(context.Background()) })
	return d
}

func TestConfigPatchIPAutoUpdatePreservesOmittedFieldsAndRejectsUnknown(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "test-config-secret"
	srv := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			DisableRateLimiting: true,
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Seed full IPAutoUpdate config with custom feed URLs and non-default values.
	seedBody := `{
		"ipAutoUpdate": {
			"enabled": true,
			"intervalSec": 1800,
			"attemptsPerInterval": 5,
			"retryBackoffSec": 45,
			"refreshCloudflarePool": true,
			"probeOnUpdate": true,
			"applyOnUpdate": true,
			"customFeedUrls": ["https://www.cloudflare.com/ips-v4"]
		}
	}`
	req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/config", strings.NewReader(seedBody))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("seed PATCH /config failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Partial update changing ONLY enabled and intervalSec must preserve all omitted fields.
	partialBody := `{"ipAutoUpdate": {"enabled": false, "intervalSec": 900}}`
	req2, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/config", strings.NewReader(partialBody))
	req2.Header.Set("Authorization", "Bearer "+secret)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("partial PATCH /config failed: err=%v resp=%v", err, resp2)
	}
	_ = resp2.Body.Close()

	cfg, _ := d.ConfigStore().Snapshot()
	if cfg.IPAutoUpdate.Enabled {
		t.Fatalf("expected enabled=false after partial patch")
	}
	if cfg.IPAutoUpdate.IntervalSec != 900 {
		t.Fatalf("expected intervalSec=900, got %d", cfg.IPAutoUpdate.IntervalSec)
	}
	if cfg.IPAutoUpdate.AttemptsPerInterval != 5 || cfg.IPAutoUpdate.RetryBackoffSec != 45 ||
		!cfg.IPAutoUpdate.RefreshCloudflarePool || !cfg.IPAutoUpdate.ProbeOnUpdate || !cfg.IPAutoUpdate.ApplyOnUpdate ||
		len(cfg.IPAutoUpdate.CustomFeedURLs) != 1 || cfg.IPAutoUpdate.CustomFeedURLs[0] != "https://www.cloudflare.com/ips-v4" {
		t.Fatalf("partial PATCH /config clobbered omitted ipAutoUpdate fields: %+v", cfg.IPAutoUpdate)
	}

	// Unknown fields inside ipAutoUpdate must still be rejected by DisallowUnknownFields().
	badBody := `{"ipAutoUpdate": {"enabled": true, "unknownExtraField": 123}}`
	req3, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/config", strings.NewReader(badBody))
	req3.Header.Set("Authorization", "Bearer "+secret)
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("unknown field PATCH err: %v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field inside ipAutoUpdate, got %d", resp3.StatusCode)
	}
}

func TestAuthLimiterNeverLocksOutValidTokenOnLoopbackAndIPC(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "super-valid-local-token"
	srv := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			AuthFailureBurst:  2,
			AuthFailureWindow: time.Minute,
		},
	})

	// 1. Loopback HTTP handler: exhaust failure bucket from unauthenticated local caller.
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Authorization", "Bearer wrong-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if i < 2 && rec.Code != http.StatusUnauthorized {
			t.Fatalf("loopback bad auth #%d: expected 401, got %d", i, rec.Code)
		}
		if i >= 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("loopback bad auth #%d: expected 429, got %d", i, rec.Code)
		}
	}

	// Valid Bearer token on loopback must STILL succeed even while unauthenticated local caller is blocked!
	validReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil)
	validReq.RemoteAddr = "127.0.0.1:54321"
	validReq.Header.Set("Authorization", "Bearer "+secret)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, validReq)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid Bearer token on loopback was locked out: got %d", validRec.Code)
	}

	// 2. IPC handler: exhaust failure bucket, then verify valid Bearer token still succeeds.
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://ipc/api/v1/info", nil)
		req.RemoteAddr = ""
		req.Header.Set("Authorization", "Bearer bad")
		rec := httptest.NewRecorder()
		srv.HandlerIPC().ServeHTTP(rec, req)
		if i >= 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("IPC bad auth #%d: expected 429, got %d", i, rec.Code)
		}
	}
	validIPC := httptest.NewRequest(http.MethodGet, "http://ipc/api/v1/info", nil)
	validIPC.RemoteAddr = ""
	validIPC.Header.Set("Authorization", "Bearer "+secret)
	validIPCRec := httptest.NewRecorder()
	srv.HandlerIPC().ServeHTTP(validIPCRec, validIPC)
	if validIPCRec.Code != http.StatusOK {
		t.Fatalf("valid Bearer token on IPC was locked out: got %d", validIPCRec.Code)
	}
}

func TestClientRateKeyIPv6PrefixAndGlobalExternalFallback(t *testing.T) {
	reqA := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/info", nil)
	reqA.RemoteAddr = "[2001:db8:abcd:1234::1]:40001"
	reqB := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/info", nil)
	reqB.RemoteAddr = "[2001:db8:abcd:1234:ffff:ffff:ffff:9999]:50002"
	keyA := clientRateKey(reqA)
	keyB := clientRateKey(reqB)
	if keyA != "2001:db8:abcd:1234::/64" || keyA != keyB {
		t.Fatalf("expected IPv6 addresses in same /64 to share key 2001:db8:abcd:1234::/64, got %q vs %q", keyA, keyB)
	}

	reqV4Mapped := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/info", nil)
	reqV4Mapped.RemoteAddr = "[::ffff:203.0.113.7]:12345"
	if got := clientRateKey(reqV4Mapped); got != "203.0.113.7" {
		t.Fatalf("expected IPv4-mapped IPv6 to normalize to 203.0.113.7, got %q", got)
	}

	// Verify maxRateLimiterKeys raised to 4096 and isBlocked refreshes lastSeen.
	if maxRateLimiterKeys != 4096 {
		t.Fatalf("expected maxRateLimiterKeys=4096, got %d", maxRateLimiterKeys)
	}
	lim := newKeyedLimiter(1, time.Minute)
	lim.recordPenalty("k1")
	lim.mu.Lock()
	lim.buckets["k1"].lastSeen = time.Now().Add(-10 * time.Minute)
	oldSeen := lim.buckets["k1"].lastSeen
	lim.mu.Unlock()
	if blocked, _ := lim.isBlocked("k1"); !blocked {
		t.Fatal("expected k1 to be blocked")
	}
	lim.mu.Lock()
	newSeen := lim.buckets["k1"].lastSeen
	lim.mu.Unlock()
	if !newSeen.After(oldSeen) {
		t.Fatalf("expected isBlocked to refresh lastSeen: old=%v new=%v", oldSeen, newSeen)
	}

	// External mode global fallback bucket triggers 429 even when rotating across distinct /64 prefixes.
	d := newControlTestDaemon(t)
	srv := NewServer(Options{
		Daemon:        d,
		Secret:        "ext-token-0123456789abcdef0123456789",
		AllowExternal: true,
		RateLimits: RateLimitConfig{
			AuthFailureBurst:  2, // global external burst = 2 * 4 = 8
			AuthFailureWindow: time.Minute,
		},
	})
	hitGlobal429 := false
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://10.0.0.5:35566/api/v1/info", nil)
		req.RemoteAddr = "[2001:db8:99:" + string(rune('a'+i)) + "::1]:1234"
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			hitGlobal429 = true
			break
		}
	}
	if !hitGlobal429 {
		t.Fatal("expected global external auth-failure fallback bucket to trigger 429 across distinct IPv6 /64 prefixes")
	}
	// Even with global external bucket saturated, valid external Bearer-authenticated caller from a fresh IP MUST succeed.
	validExtReq := httptest.NewRequest(http.MethodGet, "http://10.0.0.5:35566/api/v1/info", nil)
	validExtReq.RemoteAddr = "[2001:db8:cafe:1::1]:44444"
	validExtReq.Header.Set("Authorization", "Bearer ext-token-0123456789abcdef0123456789")
	validExtRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validExtRec, validExtReq)
	if validExtRec.Code != http.StatusOK {
		t.Fatalf("expected valid external Bearer token to succeed despite saturated global failure bucket, got %d", validExtRec.Code)
	}
	// Another unauthenticated external caller from a fresh IP MUST still receive 429 while global bucket is saturated.
	unauthExtReq := httptest.NewRequest(http.MethodGet, "http://10.0.0.5:35566/api/v1/info", nil)
	unauthExtReq.RemoteAddr = "[2001:db8:cafe:2::1]:44444"
	unauthExtReq.Header.Set("Authorization", "Bearer still-wrong")
	unauthExtRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthExtRec, unauthExtReq)
	if unauthExtRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected unauthenticated external caller to still receive 429 under saturated global bucket, got %d", unauthExtRec.Code)
	}
	// Even with global external bucket saturated, valid local loopback caller still succeeds.
	localReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil)
	localReq.RemoteAddr = "127.0.0.1:55555"
	localReq.Header.Set("Authorization", "Bearer ext-token-0123456789abcdef0123456789")
	localRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(localRec, localReq)
	if localRec.Code != http.StatusOK {
		t.Fatalf("expected loopback valid token to succeed despite external global rate limit, got %d", localRec.Code)
	}
}

func TestHealthzCORSAndUniformMutationRateLimit(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "cors-mut-secret-0123456789"
	srv := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			MutationBurst:  2,
			MutationWindow: time.Minute,
		},
	})

	// Allowed origin receives CORS headers on /api/v1/healthz.
	hReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/healthz", nil)
	hReq.Header.Set("Origin", "tauri://localhost")
	hRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK || hRec.Header().Get("Access-Control-Allow-Origin") != "tauri://localhost" || hRec.Header().Get("Vary") != "Origin" {
		t.Fatalf("expected CORS headers on /healthz for allowed origin, got code=%d headers=%+v", hRec.Code, hRec.Header())
	}

	// Disallowed origin gets NO CORS allow header on /api/v1/healthz.
	badHReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/healthz", nil)
	badHReq.Header.Set("Origin", "https://evil.example")
	badHRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badHRec, badHReq)
	if badHRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected no CORS allow header for disallowed origin, got %q", badHRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// Mutating endpoints like PATCH /api/v1/config must enforce checkMutationRate.
	for i := 0; i < 3; i++ {
		mReq := httptest.NewRequest(http.MethodPatch, "http://127.0.0.1:35566/api/v1/config", bytes.NewBufferString(`{"language":"en-US"}`))
		mReq.RemoteAddr = "127.0.0.1:44444"
		mReq.Header.Set("Authorization", "Bearer "+secret)
		mRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(mRec, mReq)
		if i < 2 && mRec.Code != http.StatusOK {
			t.Fatalf("mutation #%d: expected 200, got %d", i, mRec.Code)
		}
		if i == 2 && mRec.Code != http.StatusTooManyRequests {
			t.Fatalf("mutation #%d: expected 429 from checkMutationRate, got %d", i, mRec.Code)
		}
	}
}

type failingFlushWriter struct {
	header      http.Header
	status      int
	buf         bytes.Buffer
	flushErr    error
	flushCalled int
}

func (w *failingFlushWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *failingFlushWriter) WriteHeader(code int)        { w.status = code }
func (w *failingFlushWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *failingFlushWriter) FlushError() error {
	w.flushCalled++
	return w.flushErr
}
func (w *failingFlushWriter) SetWriteDeadline(time.Time) error { return nil }

func TestHandleSSEExitsImmediatelyOnFlushError(t *testing.T) {
	d := newControlTestDaemon(t)
	srv := NewServer(Options{
		Daemon:          d,
		Secret:          "sse-secret-0123456789abcdef",
		SSEWriteTimeout: 50 * time.Millisecond,
	})

	fw := &failingFlushWriter{flushErr: errors.New("write deadline exceeded")}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer sse-secret-0123456789abcdef")

	done := make(chan struct{})
	go func() {
		srv.handleSSE(fw, req)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleSSE did not exit when ResponseController.Flush() returned an error")
	}
	if fw.flushCalled == 0 {
		t.Fatal("expected rc.Flush() to invoke FlushError()")
	}
	// Verify EventBus subscriber slot was released cleanly (can still subscribe).
	sub, err := d.Bus().Subscribe(0)
	if err != nil {
		t.Fatalf("expected EventBus to remain healthy after failed SSE flush: %v", err)
	}
	sub.Close()
	_ = v1.ErrCodeRateLimited
}

func TestLoopbackAuthBruteForceThrottledWhileValidTokenSucceeds(t *testing.T) {
	d := newControlTestDaemon(t)
	secret := "loopback-throttle-valid-token-1234"
	delay := 80 * time.Millisecond
	srv := NewServer(Options{
		Daemon: d,
		Secret: secret,
		RateLimits: RateLimitConfig{
			AuthFailureBurst:      2,
			AuthFailureWindow:     time.Minute,
			LocalAuthFailureDelay: delay,
		},
	})

	// Exhaust loopback auth-failure burst (2 x 401).
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil)
		req.RemoteAddr = "127.0.0.1:51234"
		req.Header.Set("Authorization", "Bearer wrong-guess")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt #%d: expected 401, got %d", i, rec.Code)
		}
	}

	// Next wrong guess on loopback must be delayed by LocalAuthFailureDelay and return 429 + Retry-After.
	start := time.Now()
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil)
	req3.RemoteAddr = "127.0.0.1:51234"
	req3.Header.Set("Authorization", "Bearer wrong-guess-again")
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	elapsed := time.Since(start)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on throttled loopback brute-force attempt, got %d", rec3.Code)
	}
	if rec3.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}
	if elapsed < delay-15*time.Millisecond {
		t.Fatalf("expected loopback brute-force penalty delay >= %v, got %v", delay, elapsed)
	}

	// Canceling context during backoff must fail fast without granting access even with valid secret.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	reqCanceled := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil).WithContext(cancelCtx)
	reqCanceled.RemoteAddr = "127.0.0.1:51234"
	reqCanceled.Header.Set("Authorization", "Bearer "+secret)
	recCanceled := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCanceled, reqCanceled)
	if recCanceled.Code == http.StatusOK {
		t.Fatal("canceled request during backoff must not return 200 OK")
	}

	// Legitimate local client with valid Bearer token must STILL succeed (never locked out).
	reqValid := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:35566/api/v1/info", nil)
	reqValid.RemoteAddr = "127.0.0.1:51234"
	reqValid.Header.Set("Authorization", "Bearer "+secret)
	recValid := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("expected valid token on loopback to succeed despite brute-force throttle, got %d", recValid.Code)
	}
}
