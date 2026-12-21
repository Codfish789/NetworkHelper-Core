package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

type staticPortResolver struct {
	ips  []string
	port int
}

func (r staticPortResolver) CandidatesForDomain(context.Context, string) ([]string, error) {
	return r.ips, nil
}

func (r staticPortResolver) UpstreamPortForDomain(string) int { return r.port }

func TestIsSNIOrCertRejectionRejectsUnknownAuthority(t *testing.T) {
	if isSNIOrCertRejection(x509.UnknownAuthorityError{}) {
		t.Fatal("x509.UnknownAuthorityError must not be treated as benign SNI rejection")
	}
	if !isSNIOrCertRejection(x509.HostnameError{Host: "example.com"}) {
		t.Fatal("expected HostnameError to be treated as SNI/cert rejection")
	}
}

func TestHTTPPortBusyDegradesToHTTPSOnly(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy: %v", err)
	}
	defer busy.Close()

	srv := NewServer(ServerOptions{})
	cfg := v1.ProxyConfig{
		Listen:     "127.0.0.1:0",
		HTTPListen: busy.Addr().String(),
		SNIMode:    "real",
	}
	if err := srv.Start(cfg, t.TempDir(), []string{"example.test"}); err != nil {
		t.Fatalf("expected Start to degrade HTTP failure and keep HTTPS running, got %v", err)
	}
	defer srv.Stop()
	st := srv.Status()
	if !st.Running || st.Listen == "" || st.HTTPListen != "" || st.HTTPListenError == "" {
		t.Fatalf("unexpected degraded proxy status: %+v", st)
	}
}

func TestProxyHTTP2AltSvcStripFragmentAndCAReload(t *testing.T) {
	upSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		if r.URL.Path == "/stream" {
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				_, _ = io.WriteString(w, "chunk1-")
				fl.Flush()
				_, _ = io.WriteString(w, "chunk2")
			}
			return
		}
		_, _ = io.WriteString(w, "hello-h2")
	}))
	upSrv.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
	}
	// Replace default cert with one covering h2.example.test signed by a temporary CA.
	upCADir := t.TempDir()
	upCA, err := InitCA(upCADir)
	if err != nil {
		t.Fatalf("InitCA upstream: %v", err)
	}
	upLeaf, err := NewLeafCertCache(upCA, 4).CertificateFor("h2.example.test")
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	upSrv.TLS.Certificates = []tls.Certificate{*upLeaf}
	upSrv.StartTLS()
	defer upSrv.Close()

	upPort := upSrv.Listener.Addr().(*net.TCPAddr).Port
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCA.Cert)

	caDir := t.TempDir()
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticPortResolver{ips: []string{"127.0.0.1"}, port: upPort},
		UpstreamRootCAs:  upRoots,
	})
	srv.allowLoopbackUpstream = true

	if err := srv.Start(v1.ProxyConfig{
		Listen:                   "127.0.0.1:0",
		HTTPListen:               "off",
		SNIMode:                  "fragment",
		IdleTimeoutSec:           30,
		ResponseHeaderTimeoutSec: 5,
	}, caDir, []string{"h2.example.test"}); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer srv.Stop()

	caPair, err := LoadCA(caDir)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(caPair.Cert)
	proxyAddr := srv.Status().Listen

	// 1. Client-side HTTP/2 request (h2 ALPN) + fragment upstream + UpstreamPortResolver + Alt-Svc stripped.
	var protos http.Protocols
	protos.SetHTTP2(true)
	protos.SetHTTP1(true)
	cli := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Protocols:         &protos,
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    clientRoots,
				ServerName: "h2.example.test",
				NextProtos: []string{"h2", "http/1.1"},
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", proxyAddr)
			},
		},
	}
	resp, err := cli.Get("https://h2.example.test/ok")
	if err != nil {
		t.Fatalf("H2 GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 || string(body) != "hello-h2" || resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("unexpected H2 response: proto=%s body=%q alt-svc=%q", resp.Proto, body, resp.Header.Get("Alt-Svc"))
	}

	// 2. HTTP/1.1 client requesting streaming endpoint gets chunked transfer without Connection: close.
	rawConn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
		RootCAs:    clientRoots,
		ServerName: "h2.example.test",
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("TLS dial h1: %v", err)
	}
	defer rawConn.Close()
	_, _ = io.WriteString(rawConn, "GET /stream HTTP/1.1\r\nHost: h2.example.test\r\n\r\n")
	br := bufio.NewReader(rawConn)
	h1Resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	sBody, _ := io.ReadAll(h1Resp.Body)
	_ = h1Resp.Body.Close()
	if string(sBody) != "chunk1-chunk2" || h1Resp.Close || strings.ToLower(h1Resp.Header.Get("Alt-Svc")) != "" {
		t.Fatalf("unexpected H1 streaming response: body=%q close=%v te=%v", sBody, h1Resp.Close, h1Resp.TransferEncoding)
	}

	// 3. Hot-reload CA swaps leaf issuer without restarting proxy.
	newCADir := t.TempDir()
	newCA, err := InitCA(newCADir)
	if err != nil {
		t.Fatalf("InitCA new: %v", err)
	}
	if err := srv.ReloadCA(newCADir); err != nil {
		t.Fatalf("ReloadCA: %v", err)
	}
	c2, err := tls.Dial("tcp", proxyAddr, &tls.Config{InsecureSkipVerify: true, ServerName: "h2.example.test"})
	if err != nil {
		t.Fatalf("dial after reload: %v", err)
	}
	chains := c2.ConnectionState().PeerCertificates
	_ = c2.Close()
	if len(chains) < 2 || !chains[1].Equal(newCA.Cert) {
		t.Fatalf("expected peer chain to include newly reloaded CA (len=%d)", len(chains))
	}

	// 4. SNIStrategy snapshot and TTL.
	strat := NewSNIStrategy("auto", false, nil)
	strat.RecordSuccess("a.example.test", "empty")
	snap := strat.Snapshot()
	if len(snap) != 1 || snap[0].Host != "a.example.test" || snap[0].Mode != "empty" || snap[0].ExpiresAt.IsZero() {
		t.Fatalf("unexpected SNI cache snapshot: %+v", snap)
	}
	strat.Clear()
	if len(strat.Snapshot()) != 0 {
		t.Fatal("expected SNI cache cleared")
	}
	if !shouldEvictUpstream(fmt.Errorf("dial tcp timeout"), false) {
		t.Fatal("expected dial error to evict")
	}
	if shouldEvictUpstream(context.Canceled, false) || shouldEvictUpstream(fmt.Errorf("read error"), true) {
		t.Fatal("expected canceled/client-body error not to evict")
	}
}

func TestSNIAutoIncludesFragmentAndClientTLSEOFThrottling(t *testing.T) {
	strat := NewSNIStrategy("auto", false, nil)
	order := strat.AttemptOrder("raw.githubusercontent.com")
	want := []string{"random", "empty", "fragment", "real"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("AttemptOrder(auto) = %v, want %v", order, want)
	}

	var debugCount, warnCount int
	srv := NewServer(ServerOptions{
		OnLog: func(level, _ string, _ map[string]any) {
			switch level {
			case "debug":
				debugCount++
			case "warn":
				warnCount++
			}
		},
	})
	gen := &proxyGeneration{sniMode: "auto"}

	// Simulate 100 client TLS io.EOF handshakes in one window: must NOT overwrite lastError,
	// must emit 1 debug + 1 summary warn instead of 100 warns.
	for i := 0; i < 100; i++ {
		srv.recordClientTLSHandshakeFailure(gen, "github.com", time.Now(), io.EOF)
	}
	if debugCount != 1 || warnCount != 1 {
		t.Fatalf("expected 1 debug + 1 burst warn for 100 client EOFs, got debug=%d warn=%d", debugCount, warnCount)
	}
	if gotErr, _ := srv.lastError.Load().(string); gotErr != "" {
		t.Fatalf("client EOF noise must not overwrite proxy.lastError, got %q", gotErr)
	}

	// Simulate 20 repeated CA-untrusted alerts in one window: must emit 1 actionable warn and set lastError.
	warnCount = 0
	for i := 0; i < 20; i++ {
		srv.recordClientTLSHandshakeFailure(gen, "www.github.com", time.Now(), fmt.Errorf("remote error: tls: unknown certificate authority"))
	}
	if warnCount != 1 {
		t.Fatalf("expected 1 rate-limited warn for 20 CA untrusted errors, got %d", warnCount)
	}
	if gotErr, _ := srv.lastError.Load().(string); !strings.Contains(gotErr, "unknown certificate authority") {
		t.Fatalf("expected CA untrusted error recorded in lastError, got %q", gotErr)
	}
}
