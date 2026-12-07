package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

type staticUpstream struct {
	ips []string
}

func (s staticUpstream) CandidatesForDomain(_ context.Context, _ string) ([]string, error) {
	return s.ips, nil
}

func TestCAInspectIsStrictlyReadOnly(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca-does-not-exist")
	st := InspectCA(context.Background(), caDir, v1.ProxyConfig{})
	if st.Exists || st.Valid {
		t.Fatalf("expected non-existent CA status, got %+v", st)
	}
	if _, err := os.Stat(caDir); !os.IsNotExist(err) {
		t.Fatalf("InspectCA must NEVER create caDir!")
	}

	pair, err := InitCA(caDir)
	if err != nil || pair.Fingerprint == "" {
		t.Fatalf("InitCA failed: %v", err)
	}
	st2 := InspectCA(context.Background(), caDir, v1.ProxyConfig{})
	if !st2.Exists || !st2.Valid || !st2.PermissionsSafe || st2.FingerprintSHA256 != pair.Fingerprint {
		t.Fatalf("unexpected initialized CA status: %+v", st2)
	}
}

func TestHeaderBudgetsReturn431(t *testing.T) {
	oversized := "GET / HTTP/1.1\r\nHost: a.test\r\nX-Big: " + strings.Repeat("A", MaxHeaderLineBytes+10) + "\r\n\r\n"
	if _, err := ReadBoundedHTTPRequest(bufio.NewReader(strings.NewReader(oversized))); !errors.Is(err, ErrHeaderBudgetExceeded) {
		t.Fatalf("expected ErrHeaderBudgetExceeded for huge header line, got %v", err)
	}

	var many strings.Builder
	many.WriteString("GET / HTTP/1.1\r\nHost: a.test\r\n")
	for i := 0; i < MaxHeaderLines+5; i++ {
		many.WriteString("X-H: 1\r\n")
	}
	many.WriteString("\r\n")
	if _, err := ReadBoundedHTTPRequest(bufio.NewReader(strings.NewReader(many.String()))); !errors.Is(err, ErrHeaderBudgetExceeded) {
		t.Fatalf("expected ErrHeaderBudgetExceeded for too many headers, got %v", err)
	}
}

func TestMITMProxyRandomSNIAndAllowlistTunnel(t *testing.T) {
	// 1. Start mock upstream HTTPS server for "allowed.example.test" and "tunnel.example.test".
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "allowed.example.test"},
		DNSNames:     []string{"allowed.example.test", "tunnel.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	upCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	upParsed, _ := x509.ParseCertificate(der)
	upRootPool := x509.NewCertPool()
	upRootPool.AddCert(upParsed)

	var seenUpstreamSNI atomic.Value
	upServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenUpstreamSNI.Store(r.TLS.ServerName)
		}
		w.Header().Set("X-Upstream", "ok")
		_, _ = io.WriteString(w, "hello-from-upstream")
	}))
	upServer.TLS = &tls.Config{Certificates: []tls.Certificate{upCert}}
	upServer.StartTLS()
	defer upServer.Close()

	upPort := upServer.Listener.Addr().(*net.TCPAddr).Port

	// 2. Start NetworkHelper MITM Proxy with random SNI mode and allowlist = ["allowed.example.test"].
	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamRootCAs:  upRootPool,
		UpstreamPort:     upPort,
	})
	srv.allowLoopbackUpstream = true
	cfg := v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     config.ProxyHTTPOff,
		SNIMode:        "random",
		AllowAll:       false,
		IdleTimeoutSec: 30,
		MaxConnections: 32,
	}
	if err := srv.Start(cfg, caDir, []string{"allowed.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	proxyAddr := srv.Status().Listen
	caPair, err := LoadCA(caDir)
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}
	proxyPool := x509.NewCertPool()
	proxyPool.AddCert(caPair.Cert)

	// 3. Allowed domain -> decrypted by proxy, signed by local CA, upstream received decoy random SNI!
	clientAllowed := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
			},
			TLSClientConfig: &tls.Config{RootCAs: proxyPool, ServerName: "allowed.example.test"},
		},
	}
	resp, err := clientAllowed.Get("https://allowed.example.test/test")
	if err != nil {
		t.Fatalf("MITM request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-from-upstream" {
		t.Fatalf("unexpected MITM body %q", string(body))
	}
	upSNI, _ := seenUpstreamSNI.Load().(string)
	if !strings.HasSuffix(upSNI, ".invalid") {
		t.Fatalf("expected decoy random SNI ending in .invalid, got %q", upSNI)
	}

	// 4. Non-allowlisted domain -> tunneled raw without MITM (trusts upstream cert directly, NOT proxy CA!).
	clientTunnel := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
			},
			TLSClientConfig: &tls.Config{RootCAs: upRootPool, ServerName: "tunnel.example.test"},
		},
	}
	resp2, err := clientTunnel.Get("https://tunnel.example.test/raw")
	if err != nil {
		t.Fatalf("tunneled request failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != "hello-from-upstream" {
		t.Fatalf("unexpected tunneled body %q", string(body2))
	}
	st := srv.Status()
	if st.TunneledConns != 1 || st.HTTPSRequests < 1 {
		t.Fatalf("unexpected proxy stats: %+v", st)
	}
}

func TestAllowlistRejectsIPLiteralEvenWhenAllowAll(t *testing.T) {
	al := NewAllowlist(true, nil)
	if al.Allowed("127.0.0.1") || al.Allowed("1.1.1.1") || al.Allowed("2606:4700::1") {
		t.Fatal("allowlist must never permit raw IP literals even when allowAll=true")
	}
	if !al.Allowed("example.com") {
		t.Fatal("expected hostname allowed when allowAll=true")
	}
}

func TestHTTPProxyRejectsCONNECTMethod(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
	})
	cfg := v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "127.0.0.1:0",
		SNIMode:        "random",
		IdleTimeoutSec: 15,
		MaxConnections: 16,
	}
	if err := srv.Start(cfg, caDir, []string{"allowed.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial http proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read response status: %v", err)
	}
	if !strings.Contains(line, "405") {
		t.Fatalf("expected 405 Method Not Allowed for CONNECT, got %q", line)
	}
}

func TestDialUpstreamTCPCancelDoesNotDeadlock(t *testing.T) {
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1", "127.0.0.2"}},
	})
	srv.allowLoopbackUpstream = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		_, _, _ = srv.dialUpstreamTCP(ctx, "example.test", 1)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dialUpstreamTCP deadlocked on canceled context")
	}
}

func TestAllowlistAndCertCacheRejectMalformedSNI(t *testing.T) {
	al := NewAllowlist(true, nil)
	for _, bad := range []string{"", "*", "*.example.com", "a..b.com", "foo/bar.com", "localhost", "-bad.example.com", "bad-.example.com"} {
		if al.Allowed(bad) {
			t.Fatalf("allowlist must reject malformed SNI %q even with allowAll=true", bad)
		}
	}
	caDir := filepath.Join(t.TempDir(), "ca")
	pair, err := InitCA(caDir)
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	cache := NewLeafCertCache(pair, 16)
	for _, bad := range []string{"*.example.com", "127.0.0.1", "localhost", "a..b.com"} {
		if _, err := cache.CertificateFor(bad); err == nil {
			t.Fatalf("LeafCertCache must refuse malformed/wildcard host %q", bad)
		}
	}
}

func TestProxyRapidStopStartRestart(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
	})
	cfg := v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "off",
		SNIMode:        "random",
		IdleTimeoutSec: 15,
		MaxConnections: 8,
	}
	for i := 0; i < 5; i++ {
		if err := srv.Start(cfg, caDir, []string{"example.com"}); err != nil {
			t.Fatalf("iteration %d Start failed: %v", i, err)
		}
		if err := srv.Stop(); err != nil {
			t.Fatalf("iteration %d Stop failed: %v", i, err)
		}
	}
}

func TestLeadingCRLFAndHTTP2PrefaceRejected(t *testing.T) {
	if !isLeadingCRLFOrHTTP2Preface([]byte("\r\nGET / HTTP/1.1")) {
		t.Fatal("expected leading CRLF to be flagged")
	}
	if !isLeadingCRLFOrHTTP2Preface([]byte("PRI * HTTP/2.0\r\n")) {
		t.Fatal("expected HTTP/2 PRI preface to be flagged")
	}
	if isLeadingCRLFOrHTTP2Preface([]byte("GET / HTTP/1.1\r\n")) {
		t.Fatal("valid HTTP/1.1 GET must not be flagged")
	}
	if !hasConnectionToken(http.Header{"Connection": []string{"keep-alive, Close, upgrade"}}, "close") {
		t.Fatal("expected hasConnectionToken to match multi-token Connection header")
	}
}

func TestIdleConnPreservesShorterDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ic := newIdleConn(c1, 10*time.Second)
	short := time.Now().Add(80 * time.Millisecond)
	if err := ic.SetReadDeadline(short); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	start := time.Now()
	buf := make([]byte, 8)
	_, err := ic.Read(buf)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected read timeout error")
	}
	if elapsed > time.Second {
		t.Fatalf("idleConn overwrote short deadline with long idle timeout (elapsed=%v)", elapsed)
	}
}

func TestProxyUpgradeRejectsNon101Response(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	go func() {
		conn, err := upLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnope")
	}()

	caDir := filepath.Join(t.TempDir(), "ca")
	upPort := upLn.Addr().(*net.TCPAddr).Port
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamHTTPPort: upPort,
	})
	srv.allowLoopbackUpstream = true
	cfg := v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "127.0.0.1:0",
		SNIMode:        "real",
		IdleTimeoutSec: 5,
		MaxConnections: 8,
	}
	if err := srv.Start(cfg, caDir, []string{"ws.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial http proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "GET /chat HTTP/1.1\r\nHost: ws.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")

	req, _ := http.NewRequest(http.MethodGet, "http://ws.example.test/chat", nil)
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read proxied response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "nope" {
		t.Fatalf("expected forwarded 200 OK 'nope', got %d %q", resp.StatusCode, string(body))
	}
}

func TestRotateCAGeneratesNewFingerprint(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	p1, err := InitCA(caDir)
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	st, err := RotateCA(context.Background(), caDir, v1.ProxyConfig{}, false)
	if err != nil {
		t.Fatalf("RotateCA: %v", err)
	}
	if !st.Exists || !st.Valid || !st.PermissionsSafe || st.FingerprintSHA256 == "" {
		t.Fatalf("unexpected rotated CA status: %+v", st)
	}
	if st.FingerprintSHA256 == p1.Fingerprint {
		t.Fatal("expected rotated CA to have a new SHA-256 fingerprint")
	}
}

func TestProxyOnLogEmitsDebugAndWarnEvents(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upSrv.Close()
	upAddr := upSrv.Listener.Addr().(*net.TCPAddr)

	var logMu sync.Mutex
	type loggedEvent struct {
		level  string
		msg    string
		fields map[string]any
	}
	var events []loggedEvent

	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamHTTPPort: upAddr.Port,
		OnLog: func(level, msg string, fields map[string]any) {
			logMu.Lock()
			events = append(events, loggedEvent{level: level, msg: msg, fields: fields})
			logMu.Unlock()
		},
	})
	srv.allowLoopbackUpstream = true
	cfg := v1.ProxyConfig{
		Listen:         "127.0.0.1:0",
		HTTPListen:     "127.0.0.1:0",
		SNIMode:        "auto",
		IdleTimeoutSec: 5,
		MaxConnections: 8,
	}
	if err := srv.Start(cfg, caDir, []string{"ok.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	// 1. Successful HTTP request emits a Debug log with host, upstream, sniMode, outcome, durationMs.
	conn, err := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "GET /ping HTTP/1.1\r\nHost: ok.example.test\r\nConnection: close\r\n\r\n")
	req, _ := http.NewRequest(http.MethodGet, "http://ok.example.test/ping", nil)
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()
	_ = conn.Close()

	// 2. Shut down upstream and trigger a 502 error to confirm Warn log is emitted.
	upSrv.Close()
	conn2, err := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 2: %v", err)
	}
	_ = conn2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn2, "GET /fail HTTP/1.1\r\nHost: ok.example.test\r\nConnection: close\r\n\r\n")
	_, _ = io.ReadAll(conn2)
	_ = conn2.Close()

	logMu.Lock()
	defer logMu.Unlock()
	var sawDebugOK, sawWarnFail bool
	for _, ev := range events {
		if ev.level == "debug" && ev.fields["host"] == "ok.example.test" && ev.fields["outcome"] == "ok" && ev.fields["sniMode"] == "auto" {
			sawDebugOK = true
		}
		if ev.level == "warn" && ev.fields["host"] == "ok.example.test" && ev.fields["outcome"] == "upstream_error" {
			sawWarnFail = true
		}
	}
	if !sawDebugOK || !sawWarnFail {
		t.Fatalf("expected both debug ok and warn upstream_error logs, got sawDebugOK=%v sawWarnFail=%v events=%+v", sawDebugOK, sawWarnFail, events)
	}
}

func TestProxyValidateStartConfigCollisionAndPorts(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")

	for _, bad := range []v1.ProxyConfig{
		{Listen: "127.0.0.1:https", HTTPListen: "off"},
		{Listen: "127.0.0.1:70000", HTTPListen: "off"},
		{Listen: "127.0.0.1:8443", HTTPListen: "127.0.0.1:8443"},
		{Listen: "localhost:8443", HTTPListen: "127.0.0.1:8443"},
	} {
		if err := ValidateStartConfig(bad, caDir); err == nil {
			t.Fatalf("CORE-M6: expected ValidateStartConfig(%+v) to fail", bad)
		}
	}
}

func TestProxyDialUpstreamRejectsNonPublicIPsByDefault(t *testing.T) {
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"}},
	})
	_, _, err := srv.dialUpstreamTCP(context.Background(), "example.com", 443)
	if err == nil || !strings.Contains(err.Error(), "no routable public upstream candidates") {
		t.Fatalf("CORE-L7: expected default proxy to reject non-public upstream IPs, got err=%v", err)
	}
}
