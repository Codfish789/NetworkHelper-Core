package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

type writeRecorderConn struct {
	net.Conn
	mu     sync.Mutex
	chunks [][]byte
}

func (w *writeRecorderConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	w.mu.Lock()
	w.chunks = append(w.chunks, cp)
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func (w *writeRecorderConn) Chunks() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.chunks))
	copy(out, w.chunks)
	return out
}

func makeSelfSignedCert(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool, [32]byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool, sha256.Sum256(der)
}

func TestSplitTLSClientHelloAtSNIAndHandshake(t *testing.T) {
	const targetHost = "github.com"
	cert, pool, _ := makeSelfSignedCert(t, targetHost)

	versions := []struct {
		name   string
		minVer uint16
		maxVer uint16
	}{
		{name: "TLS1.2", minVer: tls.VersionTLS12, maxVer: tls.VersionTLS12},
		{name: "TLS1.3", minVer: tls.VersionTLS13, maxVer: tls.VersionTLS13},
	}

	for _, tc := range versions {
		t.Run(tc.name, func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			rec := &writeRecorderConn{Conn: clientRaw}
			frag := &fragmentingConn{Conn: rec}

			var (
				gotServerName string
				srvErr        error
				wg            sync.WaitGroup
			)
			wg.Add(1)
			go func() {
				defer wg.Done()
				srv := tls.Server(serverRaw, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tc.minVer,
					MaxVersion:   tc.maxVer,
				})
				if err := srv.Handshake(); err != nil {
					srvErr = err
					return
				}
				gotServerName = srv.ConnectionState().ServerName
				buf := make([]byte, 4)
				if _, err := io.ReadFull(srv, buf); err != nil {
					srvErr = err
					return
				}
				_, srvErr = srv.Write([]byte("pong"))
			}()

			cli := tls.Client(frag, &tls.Config{
				ServerName: targetHost,
				RootCAs:    pool,
				MinVersion: tc.minVer,
				MaxVersion: tc.maxVer,
			})
			if err := cli.Handshake(); err != nil {
				t.Fatalf("%s client handshake failed: %v", tc.name, err)
			}
			if _, err := cli.Write([]byte("ping")); err != nil {
				t.Fatalf("%s client write: %v", tc.name, err)
			}
			reply := make([]byte, 4)
			if _, err := io.ReadFull(cli, reply); err != nil {
				t.Fatalf("%s client read: %v", tc.name, err)
			}
			_ = cli.Close()
			wg.Wait()

			if srvErr != nil {
				t.Fatalf("%s server error: %v", tc.name, srvErr)
			}
			if string(reply) != "pong" {
				t.Fatalf("unexpected reply %q", string(reply))
			}
			if gotServerName != targetHost {
				t.Fatalf("server saw ServerName=%q, want %q", gotServerName, targetHost)
			}

			chunks := rec.Chunks()
			if len(chunks) < 2 {
				t.Fatalf("expected >= 2 written TLS record chunks for ClientHello, got %d", len(chunks))
			}

			// Verify the first 2-3 chunks are valid TLSPlaintext Handshake records (0x16)
			// and NO single chunk contains the full SNI hostname bytes.
			var clientHelloChunks [][]byte
			for _, ch := range chunks {
				if bytes.Contains(ch, []byte(targetHost)) {
					t.Fatalf("found full SNI hostname %q inside a single written chunk (len=%d)", targetHost, len(ch))
				}
				if len(ch) >= 5 && ch[0] == 0x16 && len(clientHelloChunks) < 3 {
					fragLen := int(binary.BigEndian.Uint16(ch[3:5]))
					if fragLen == len(ch)-5 {
						clientHelloChunks = append(clientHelloChunks, ch)
					}
				}
			}
			if len(clientHelloChunks) < 2 {
				t.Fatalf("expected >= 2 valid TLSPlaintext ClientHello records, got %d", len(clientHelloChunks))
			}
		})
	}

	// Verify SplitTLSClientHelloAtSNI direct unit behavior + fallback on invalid/non-SNI data.
	if frags := SplitTLSClientHelloAtSNI([]byte("not-a-tls-hello")); frags != nil {
		t.Fatalf("expected nil for non-TLS bytes, got %d fragments", len(frags))
	}
}

type recordInspectingListener struct {
	net.Listener
	mu          sync.Mutex
	firstWrites [][]byte
}

func (l *recordInspectingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &inspectingServerConn{Conn: c, parent: l}, nil
}

type inspectingServerConn struct {
	net.Conn
	parent   *recordInspectingListener
	captured bool
	buf      []byte
}

func (c *inspectingServerConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.captured {
		c.buf = append(c.buf, p[:n]...)
		// Parse any complete TLSPlaintext records seen at the start of the connection.
		var recs [][]byte
		off := 0
		for off+5 <= len(c.buf) && c.buf[off] == 0x16 {
			rlen := int(binary.BigEndian.Uint16(c.buf[off+3 : off+5]))
			if off+5+rlen > len(c.buf) {
				break
			}
			recs = append(recs, append([]byte(nil), c.buf[off:off+5+rlen]...))
			off += 5 + rlen
		}
		if len(recs) >= 2 {
			c.captured = true
			c.parent.mu.Lock()
			c.parent.firstWrites = recs
			c.parent.mu.Unlock()
		}
	}
	return n, err
}

func TestPassthroughModeZeroMITMAndFragmentation(t *testing.T) {
	const targetHost = "passthrough.example.test"
	upCert, upPool, upFP := makeSelfSignedCert(t, targetHost)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	inspLn := &recordInspectingListener{Listener: rawLn}

	var seenSNI atomic.Value
	upServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			seenSNI.Store(r.TLS.ServerName)
		}
		_, _ = io.WriteString(w, "passthrough-ok")
	}))
	upServer.Listener = inspLn
	upServer.TLS = &tls.Config{Certificates: []tls.Certificate{upCert}}
	upServer.StartTLS()
	defer upServer.Close()

	upPort := rawLn.Addr().(*net.TCPAddr).Port

	// Start proxy in "passthrough" mode with NO caDir at all (proving zero-MITM requires no local CA!).
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamPort:     upPort,
	})
	srv.allowLoopbackUpstream = true
	cfg := v1.ProxyConfig{
		Enabled:    true,
		Listen:     "127.0.0.1:0",
		HTTPListen: config.ProxyHTTPOff,
		SNIMode:    "passthrough",
		AllowAll:   false,
	}
	if err := ValidateStartConfig(cfg, ""); err != nil {
		t.Fatalf("ValidateStartConfig should allow empty caDir in passthrough mode: %v", err)
	}
	if err := srv.Start(cfg, "", []string{targetHost}); err != nil {
		t.Fatalf("Start passthrough proxy without CA failed: %v", err)
	}
	defer srv.Stop()

	proxyAddr := srv.Status().Listen

	// Strict TLS client trusting ONLY the upstream server's CA (NOT any proxy Root CA!).
	var seenPeerFP [32]byte
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    upPool,
				ServerName: targetHost,
				MinVersion: tls.VersionTLS12,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, proxyAddr)
			},
		},
	}
	resp, err := client.Get("https://" + targetHost + "/check")
	if err != nil {
		t.Fatalf("passthrough HTTPS GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		seenPeerFP = sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	}

	if resp.StatusCode != http.StatusOK || string(body) != "passthrough-ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if seenPeerFP != upFP {
		t.Fatalf("expected direct upstream leaf cert (zero-MITM), fingerprint mismatch")
	}
	if sni, _ := seenSNI.Load().(string); sni != targetHost {
		t.Fatalf("expected upstream ServerName=%q, got %q", targetHost, sni)
	}

	// Verify ClientHello arrived at upstream split across multiple TLS records without full SNI in any single record.
	inspLn.mu.Lock()
	recs := append([][]byte(nil), inspLn.firstWrites...)
	inspLn.mu.Unlock()
	if len(recs) < 2 {
		t.Fatalf("expected >= 2 fragmented TLS records at upstream, got %d", len(recs))
	}
	for i, rec := range recs {
		if bytes.Contains(rec, []byte(targetHost)) {
			t.Fatalf("upstream TLS record #%d contained full unsplit SNI %q", i, targetHost)
		}
	}

	st := srv.Status()
	if st.HTTPSRequests < 1 || st.TunneledConns < 1 {
		t.Fatalf("expected httpsRequests>=1 and tunneledConns>=1, got %+v", st)
	}
}

type policyUpstream struct {
	ips      []string
	policies map[string]DomainPolicy
}

func (p policyUpstream) CandidatesForDomain(_ context.Context, _ string) ([]string, error) {
	return p.ips, nil
}

func (p policyUpstream) DomainPolicyForDomain(domain string) DomainPolicy {
	return p.policies[strings.ToLower(strings.TrimSpace(domain))]
}

func TestPerDomainPolicyCustomSNIAndAllowlistExclusions(t *testing.T) {
	const (
		mitmHost = "decoy.example.test"
		decoySNI = "decoy-front.example.net"
	)
	upCert, upPool, _ := makeSelfSignedCert(t, mitmHost)
	var gotUpstreamSNI atomic.Value
	upServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			gotUpstreamSNI.Store(r.TLS.ServerName)
		}
		_, _ = io.WriteString(w, "custom-sni-ok")
	}))
	upServer.TLS = &tls.Config{Certificates: []tls.Certificate{upCert}}
	upServer.StartTLS()
	defer upServer.Close()

	upPort := upServer.Listener.Addr().(*net.TCPAddr).Port
	caDir := t.TempDir()
	srv := NewServer(ServerOptions{
		UpstreamResolver: policyUpstream{
			ips: []string{"127.0.0.1"},
			policies: map[string]DomainPolicy{
				mitmHost: {SNIMode: "random", CustomSNI: decoySNI},
			},
		},
		UpstreamRootCAs: upPool,
		UpstreamPort:    upPort,
	})
	srv.allowLoopbackUpstream = true
	cfg := v1.ProxyConfig{
		Enabled:    true,
		Listen:     "127.0.0.1:0",
		HTTPListen: config.ProxyHTTPOff,
		SNIMode:    "auto",
	}
	rules := []AllowlistRule{
		{
			Domains:        []string{"*.example.test"},
			ExcludeDomains: []string{"blocked.example.test", "*.secret.example.test"},
		},
	}
	if err := srv.StartWithRules(cfg, caDir, nil, rules); err != nil {
		t.Fatalf("StartWithRules: %v", err)
	}
	defer srv.Stop()

	if !srv.IsDomainAllowed(mitmHost) {
		t.Fatalf("expected %s allowed by wildcard rule", mitmHost)
	}
	if srv.IsDomainAllowed("blocked.example.test") {
		t.Fatal("expected blocked.example.test excluded by ExcludeDomains")
	}
	if srv.IsDomainAllowed("api.secret.example.test") {
		t.Fatal("expected api.secret.example.test excluded by wildcard ExcludeDomains")
	}

	// Client trusts the proxy's local Root CA for MITM test.
	caPEM, err := ReadCACertPEM(caDir)
	if err != nil {
		t.Fatalf("ReadCACertPEM: %v", err)
	}
	proxyPool := x509.NewCertPool()
	proxyPool.AppendCertsFromPEM(caPEM)

	proxyAddr := srv.Status().Listen
	cli := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: proxyPool, ServerName: mitmHost},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, proxyAddr)
			},
		},
	}
	resp, err := cli.Get("https://" + mitmHost + "/")
	if err != nil {
		t.Fatalf("MITM customSNI GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "custom-sni-ok" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if sni, _ := gotUpstreamSNI.Load().(string); sni != decoySNI {
		t.Fatalf("expected upstream decoy SNI %q, got %q", decoySNI, sni)
	}
}
