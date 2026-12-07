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
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestMalformedNonALPNHTTPLinesRejectedWithoutRawBridging(t *testing.T) {
	// Unit-level classification assertions
	for _, sample := range []string{"GET  / HTTP/1.1\r\n", "GET\t/ HTTP/1.1\r\n", "POST\t/api HTTP/1.1\r\n"} {
		if !LooksLikeHTTP([]byte(sample)) {
			t.Fatalf("expected LooksLikeHTTP(%q) = true", sample)
		}
	}
	for _, sample := range []string{" GET / HTTP/1.1\r\n", "\tGET / HTTP/1.1\r\n", "\r\nGET / HTTP/1.1\r\n", "PRI\t* HTTP/2.0\r\n"} {
		if !isLeadingCRLFOrHTTP2Preface([]byte(sample)) {
			t.Fatalf("expected isLeadingCRLFOrHTTP2Preface(%q) = true", sample)
		}
	}

	// End-to-end TLS test WITHOUT ALPN verifying malformed HTTP lines are rejected with 400 and NEVER reach upstream.
	var upstreamHits atomic.Int32
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aerr := upLn.Accept()
			if aerr != nil {
				return
			}
			upstreamHits.Add(1)
			_ = c.Close()
		}
	}()

	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamPort:     upLn.Addr().(*net.TCPAddr).Port,
	})
	srv.allowLoopbackUpstream = true
	cfg := v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "off",
		SNIMode:        "real",
		IdleTimeoutSec: 5,
		MaxConnections: 16,
	}
	if err := srv.Start(cfg, caDir, []string{"malformed.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	caPair, err := LoadCA(caDir)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caPair.Cert)

	malformedPayloads := []string{
		" GET / HTTP/1.1\r\nHost: malformed.example.test\r\n\r\n",
		"\tGET / HTTP/1.1\r\nHost: malformed.example.test\r\n\r\n",
		"GET  / HTTP/1.1\r\nHost: malformed.example.test\r\n\r\n",
		"GET\t/ HTTP/1.1\r\nHost: malformed.example.test\r\n\r\n",
	}
	for _, wire := range malformedPayloads {
		raw, derr := net.DialTimeout("tcp", srv.Status().Listen, 2*time.Second)
		if derr != nil {
			t.Fatalf("dial proxy: %v", derr)
		}
		// Explicitly omit NextProtos (non-ALPN client).
		tc := tls.Client(raw, &tls.Config{
			ServerName: "malformed.example.test",
			RootCAs:    pool,
		})
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		if herr := tc.Handshake(); herr != nil {
			_ = tc.Close()
			t.Fatalf("TLS handshake failed: %v", herr)
		}
		_, _ = io.WriteString(tc, wire)
		line, rerr := bufio.NewReader(tc).ReadString('\n')
		_ = tc.Close()
		if rerr != nil || !strings.Contains(line, "400") {
			t.Fatalf("expected 400 Bad Request for malformed non-ALPN HTTP %q, got line=%q err=%v", wire, line, rerr)
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("malformed non-ALPN HTTP lines reached upstream %d times (raw TLS bridging bypass!)", upstreamHits.Load())
	}
}

func TestUpstreamConnectionClosePreservedBeforeStripping(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		conn, aerr := upLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	caDir := filepath.Join(t.TempDir(), "ca")
	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstream{ips: []string{"127.0.0.1"}},
		UpstreamHTTPPort: upLn.Addr().(*net.TCPAddr).Port,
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
	if err := srv.Start(cfg, caDir, []string{"close.example.test"}); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", srv.Status().HTTPListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: close.example.test\r\n\r\n")

	br := bufio.NewReader(conn)
	req, _ := http.NewRequest(http.MethodGet, "http://close.example.test/", nil)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !resp.Close {
		t.Fatalf("expected proxy to set Connection: close (resp.Close=true) when upstream requested close")
	}
	// Verify server closed connection after response.
	var one [1]byte
	if _, rerr := br.Read(one[:]); rerr != io.EOF {
		t.Fatalf("expected EOF after Connection: close response, got %v", rerr)
	}
}

func TestNSSHasSSLTrustAttrExactNicknameBoundary(t *testing.T) {
	listOut := strings.Join([]string{
		"Certificate Nickname                                         Trust Attributes",
		"                                                             SSL,S/MIME,JAR/XPI",
		"",
		"NetworkHelper-Local-Root-CA-Old                              C,,",
		"NetworkHelper-Local-Root-CA 2                                CT,,",
		"NetworkHelper-Local-Root-CA                                  p,,",
	}, "\n")
	if nssHasSSLTrustAttr(listOut, "NetworkHelper-Local-Root-CA") {
		t.Fatal("expected prefix-colliding nicknames and distrusted entry not to match NetworkHelper-Local-Root-CA")
	}

	trustedOut := "NetworkHelper-Local-Root-CA                                  C,,\n"
	if !nssHasSSLTrustAttr(trustedOut, "NetworkHelper-Local-Root-CA") {
		t.Fatal("expected exact nickname with C,, to match")
	}
	trustedTab := "NetworkHelper-Local-Root-CA\tCT,C,C\n"
	if !nssHasSSLTrustAttr(trustedTab, "NetworkHelper-Local-Root-CA") {
		t.Fatal("expected exact nickname separated by tab with CT,C,C to match")
	}
}

func TestLoadCertPoolFromPathsReadsLiveDiskUpdates(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	pair, err := InitCA(caDir)
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(bundlePath, nil, 0o644); err != nil {
		t.Fatalf("write empty bundle: %v", err)
	}
	if _, ok := loadCertPoolFromPaths([]string{bundlePath}); ok {
		t.Fatal("expected empty bundle to return ok=false")
	}

	// Simulate live update-ca-certificates writing the new CA to disk.
	if err := os.WriteFile(bundlePath, pair.CertPEM, 0o644); err != nil {
		t.Fatalf("write updated bundle: %v", err)
	}
	pool, ok := loadCertPoolFromPaths([]string{bundlePath})
	if !ok || pool == nil {
		t.Fatal("expected live disk bundle to load into fresh CertPool")
	}
	if _, verr := pair.Cert.Verify(x509.VerifyOptions{Roots: pool}); verr != nil {
		t.Fatalf("expected freshly loaded bundle to verify CA cert: %v", verr)
	}
}

func TestDarwinDumpHasDistrustedCertPrefersFingerprint(t *testing.T) {
	sha1Good := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	sha1Other := "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

	// Stanza has same CN but DIFFERENT SHA-1 fingerprint -> must NOT match.
	dumpDifferentFP := `Cert 0: NetworkHelper Local Root CA
   SHA-1 hash: ` + sha1Other + `
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
`
	if darwinDumpHasDistrustedCert(dumpDifferentFP, "NetworkHelper Local Root CA", sha1Good, "") {
		t.Fatal("must not match distrust stanza with different fingerprint despite same CN")
	}

	// Stanza has matching SHA-1 fingerprint -> must match.
	dumpSameFP := `Cert 0: Some Alias
   SHA-1 hash: ` + sha1Good + `
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
`
	if !darwinDumpHasDistrustedCert(dumpSameFP, "NetworkHelper Local Root CA", sha1Good, "") {
		t.Fatal("expected matching fingerprint distrust stanza to be detected")
	}

	// Legacy output without fingerprint falls back to CN match.
	dumpLegacy := `Cert 0: NetworkHelper Local Root CA
   Trust Setting 0:
      Result Type : kSecTrustSettingsResultDeny
`
	if !darwinDumpHasDistrustedCert(dumpLegacy, "NetworkHelper Local Root CA", sha1Good, "") {
		t.Fatal("expected legacy stanza without fingerprint to fall back to CN matching")
	}
}

func TestRotateCACleansExpiredCAAndRollsBackTrustOnPartialFailure(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Create an EXPIRED CA cert+key on disk so LoadCA fails on expiry.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	expiredTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(777),
		Subject:               pkix.Name{CommonName: "NetworkHelper Local Root CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, expiredTmpl, expiredTmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create expired cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPath, keyPath := CAPaths(caDir)
	if err := atomicfs.WritePrivateFile(keyPath, keyPEM); err != nil {
		t.Fatalf("write expired key: %v", err)
	}
	if err := atomicfs.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write expired cert: %v", err)
	}

	// Confirm LoadCA rejects expired cert.
	if _, err := LoadCA(caDir); err == nil {
		t.Fatal("expected LoadCA to reject expired CA")
	}

	// Hook trust store functions to verify expired CA removal AND rollback on NSS removal failure.
	origInspectSys := inspectSystemTrustFn
	origInspectNSS := inspectNSSTrustFn
	origInstallSys := installSystemTrustFn
	origRemoveSys := removeSystemTrustFn
	origInstallNSS := installNSSTrustFn
	origRemoveNSS := removeNSSTrustFn
	t.Cleanup(func() {
		inspectSystemTrustFn = origInspectSys
		inspectNSSTrustFn = origInspectNSS
		installSystemTrustFn = origInstallSys
		removeSystemTrustFn = origRemoveSys
		installNSSTrustFn = origInstallNSS
		removeNSSTrustFn = origRemoveNSS
	})

	var removedSysFP string
	var restoredSysFP string
	inspectSystemTrustFn = func(_ context.Context, _ *CAPair) (bool, bool, string) { return true, false, "trusted" }
	inspectNSSTrustFn = func(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) { return false, "" }
	removeSystemTrustFn = func(_ context.Context, p *CAPair) error {
		removedSysFP = p.Fingerprint
		return nil
	}
	installSystemTrustFn = func(_ context.Context, p *CAPair) error {
		restoredSysFP = p.Fingerprint
		return nil
	}
	removeNSSTrustFn = func(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error {
		return errors.New("nss removal failed")
	}

	if _, err := RotateCA(context.Background(), caDir, v1.ProxyConfig{}, true); err == nil {
		t.Fatal("expected RotateCA to fail when NSS removal fails")
	}
	if removedSysFP == "" {
		t.Fatal("expected RotateCA to remove expired CA from OS trust store despite LoadCA expiry error")
	}
	if restoredSysFP != removedSysFP {
		t.Fatalf("expected OS trust rollback for %s on NSS failure, got %q", removedSysFP, restoredSysFP)
	}

	// Now allow NSS removal to succeed -> expired CA is cleaned and new valid CA is written & installed.
	var removedNSSFP string
	var installedNewFP string
	removeNSSTrustFn = func(_ context.Context, p *CAPair, _ v1.ProxyConfig) error {
		removedNSSFP = p.Fingerprint
		return nil
	}
	installSystemTrustFn = func(_ context.Context, p *CAPair) error {
		installedNewFP = p.Fingerprint
		return nil
	}
	installNSSTrustFn = func(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }

	st, err := RotateCA(context.Background(), caDir, v1.ProxyConfig{}, true)
	if err != nil {
		t.Fatalf("RotateCA should succeed when trust removal succeeds: %v", err)
	}
	if removedNSSFP != removedSysFP {
		t.Fatalf("expected NSS cleanup for expired CA fingerprint %s, got %s", removedSysFP, removedNSSFP)
	}
	if !st.Valid || installedNewFP == "" || installedNewFP == removedSysFP {
		t.Fatalf("expected fresh rotated CA installed: status=%+v newFP=%s oldFP=%s", st, installedNewFP, removedSysFP)
	}
}
