package proxy

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// buildTestECHConfig constructs a valid RFC 9849 ECHConfig + ECHConfigList using Go stdlib X25519
// for real end-to-end TLS 1.3 Encrypted ClientHello server & client testing (zero external deps).
func buildTestECHConfig(t *testing.T, configID uint8, publicName string) (config []byte, configList []byte, privBytes []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	pub := priv.PublicKey().Bytes()

	// ECHConfigContents:
	// - HpkeKeyConfig: config_id (1), kem_id (2 = 0x0020 X25519), public_key<1..2^16-1>, cipher_suites<4..2^16-4>
	// - maximum_name_length (1)
	// - public_name<1..255>
	// - extensions<0..2^16-1>
	var contents []byte
	contents = append(contents, configID)
	contents = binary.BigEndian.AppendUint16(contents, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(pub)))
	contents = append(contents, pub...)
	// Cipher suite: KDF=HKDF-SHA256 (0x0001), AEAD=AES-128-GCM (0x0001)
	contents = binary.BigEndian.AppendUint16(contents, 4)
	contents = binary.BigEndian.AppendUint16(contents, 0x0001)
	contents = binary.BigEndian.AppendUint16(contents, 0x0001)
	contents = append(contents, 64) // maximum_name_length
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = binary.BigEndian.AppendUint16(contents, 0) // empty extensions

	// ECHConfig: version (0xfe0d), length (2), contents
	config = binary.BigEndian.AppendUint16(nil, 0xfe0d)
	config = binary.BigEndian.AppendUint16(config, uint16(len(contents)))
	config = append(config, contents...)

	// ECHConfigList: total length (2) + ECHConfig
	configList = binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	configList = append(configList, config...)
	return config, configList, priv.Bytes()
}

func startTestECHUpstream(
	t *testing.T,
	caPair *CAPair,
	outerName string,
	innerName string,
	echKeys []tls.EncryptedClientHelloKey,
	onHandshake func(state tls.ConnectionState),
) (port int, closeFn func()) {
	t.Helper()
	outerCert, err := signTestCert(caPair, outerName)
	if err != nil {
		t.Fatalf("sign outer cert: %v", err)
	}
	innerCert, err := signTestCert(caPair, innerName)
	if err != nil {
		t.Fatalf("sign inner cert: %v", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		NextProtos:               []string{"http/1.1"},
		EncryptedClientHelloKeys: echKeys,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if strings.EqualFold(hello.ServerName, outerName) {
				return outerCert, nil
			}
			return innerCert, nil
		},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && onHandshake != nil {
				onHandshake(*r.TLS)
			}
			w.Header().Set("X-ECH-Accepted", map[bool]string{true: "true", false: "false"}[r.TLS != nil && r.TLS.ECHAccepted])
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ech-ok:" + r.Host))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func signTestCert(ca *CAPair, host string) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &priv.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  priv,
	}, nil
}

func proxyHTTPSGet(t *testing.T, proxyAddr string, rootCAs *x509.CertPool, host string) (*http.Response, string) {
	t.Helper()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: host,
			RootCAs:    rootCAs,
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, proxyAddr)
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/ech-test", nil)
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestProxyUpstreamECHSuccessRetryFallbackAndStats(t *testing.T) {
	caDir := t.TempDir()
	upstreamCADir := t.TempDir()
	upCA, err := InitCA(upstreamCADir)
	if err != nil {
		t.Fatalf("InitCA upstream: %v", err)
	}
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upCA.Cert)

	const outerName = "public-ech.example.net"
	const innerName = "secret.ech.test"

	activeCfg, activeList, activePriv := buildTestECHConfig(t, 1, outerName)
	_, staleList, _ := buildTestECHConfig(t, 2, outerName)

	var echAcceptedCount atomic.Int32
	upPort, closeUp := startTestECHUpstream(t, upCA, outerName, innerName, []tls.EncryptedClientHelloKey{
		{Config: activeCfg, PrivateKey: activePriv, SendAsRetry: true},
	}, func(st tls.ConnectionState) {
		if st.ECHAccepted {
			echAcceptedCount.Add(1)
		}
	})
	defer closeUp()

	// --- Scenario 1: Explicit "ech" mode with stale config triggers ECHRejectionError -> ECHUpdate + immediate single retry ---
	var mu sync.Mutex
	currentECH := append([]byte(nil), staleList...)
	var updatedRetry []byte
	var updateCalls atomic.Int32

	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1"}},
		UpstreamRootCAs:  upRoots,
		UpstreamPort:     upPort,
		ECHLookup: func(_ context.Context, domain string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]byte(nil), currentECH...), nil
		},
		ECHUpdate: func(domain string, retryConfigList []byte, _ time.Duration) {
			mu.Lock()
			updatedRetry = append([]byte(nil), retryConfigList...)
			currentECH = append([]byte(nil), retryConfigList...)
			mu.Unlock()
			updateCalls.Add(1)
		},
	})
	srv.allowLoopbackUpstream = true

	cfg := v1.ProxyConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		HTTPListen:     "off",
		SNIMode:        "ech",
		IdleTimeoutSec: 30,
		MaxConnections: 32,
	}
	if err := srv.Start(cfg, caDir, []string{innerName}); err != nil {
		t.Fatalf("Start proxy (ech): %v", err)
	}
	defer func() { _ = srv.Stop() }()

	proxyPair, err := LoadCA(caDir)
	if err != nil {
		t.Fatalf("LoadCA proxy: %v", err)
	}
	proxyRoots := x509.NewCertPool()
	proxyRoots.AddCert(proxyPair.Cert)

	resp, body := proxyHTTPSGet(t, srv.Status().Listen, proxyRoots, innerName)
	if resp == nil || resp.StatusCode != http.StatusOK || body != "ech-ok:"+innerName {
		t.Fatalf("expected ECH retry success (200), got resp=%v body=%q", resp, body)
	}
	if resp.Header.Get("X-ECH-Accepted") != "true" {
		t.Fatalf("expected upstream X-ECH-Accepted=true, got %q", resp.Header.Get("X-ECH-Accepted"))
	}
	if updateCalls.Load() != 1 || !bytes.Equal(updatedRetry, activeList) {
		t.Fatalf("expected ECHUpdate called once with server RetryConfigList, calls=%d", updateCalls.Load())
	}
	if hits := srv.SNIHits()["ech"]; hits != 1 {
		t.Fatalf("expected TrafficStats SNIHits[ech]==1, got %+v", srv.SNIHits())
	}
	if echAcceptedCount.Load() < 1 {
		t.Fatalf("expected upstream ECHAccepted >= 1, got %d", echAcceptedCount.Load())
	}

	// --- Scenario 2: Explicit "ech" mode with unavailable ECH config returns 502 with ech_unavailable error ---
	_ = srv.Stop()
	unavailSrv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1"}},
		UpstreamRootCAs:  upRoots,
		UpstreamPort:     upPort,
		ECHLookup: func(_ context.Context, _ string) ([]byte, error) {
			return nil, nil
		},
	})
	unavailSrv.allowLoopbackUpstream = true
	if err := unavailSrv.Start(cfg, caDir, []string{innerName}); err != nil {
		t.Fatalf("Start unavail proxy: %v", err)
	}
	defer func() { _ = unavailSrv.Stop() }()

	resp2, _ := proxyHTTPSGet(t, unavailSrv.Status().Listen, proxyRoots, innerName)
	if resp2 == nil || resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when explicit ECH unavailable, got %v", resp2)
	}
	if !strings.Contains(unavailSrv.Status().LastError, "ech_unavailable") {
		t.Fatalf("expected LastError to contain ech_unavailable, got %q", unavailSrv.Status().LastError)
	}

	// --- Scenario 3: Auto mode falls back cleanly when upstream rejects ECH with NO retry config ---
	noRetryPort, closeNoRetry := startTestECHUpstream(t, upCA, outerName, innerName, []tls.EncryptedClientHelloKey{
		{Config: activeCfg, PrivateKey: activePriv, SendAsRetry: false},
	}, nil)
	defer closeNoRetry()

	autoSrv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1"}},
		UpstreamRootCAs:  upRoots,
		UpstreamPort:     noRetryPort,
		ECHLookup: func(_ context.Context, _ string) ([]byte, error) {
			return append([]byte(nil), staleList...), nil
		},
	})
	autoSrv.allowLoopbackUpstream = true
	autoCfg := cfg
	autoCfg.SNIMode = "auto"
	if err := autoSrv.Start(autoCfg, caDir, []string{innerName}); err != nil {
		t.Fatalf("Start auto proxy: %v", err)
	}
	defer func() { _ = autoSrv.Stop() }()

	resp3, body3 := proxyHTTPSGet(t, autoSrv.Status().Listen, proxyRoots, innerName)
	if resp3 == nil || resp3.StatusCode != http.StatusOK || body3 != "ech-ok:"+innerName {
		t.Fatalf("expected auto mode to fall back cleanly after ECH rejection, got resp=%v body=%q lastErr=%q", resp3, body3, autoSrv.Status().LastError)
	}
	if autoSrv.SNIHits()["ech"] != 0 {
		t.Fatalf("expected ech hit count 0 on fallback, got %+v", autoSrv.SNIHits())
	}
}

func TestFirefoxPolicyMergePreserveRemoveAndSymlinkRejection(t *testing.T) {
	base := t.TempDir()
	policyPath := filepath.Join(base, "distribution", "policies.json")
	certPath := filepath.Join(base, "ca", "networkhelper-ca.pem")
	corpCert := filepath.Join(base, "corp", "corp-root.pem")

	// 1. Seed existing policies.json with unrelated policies AND an existing corp CA cert.
	if err := os.MkdirAll(filepath.Dir(policyPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	initialJSON := `{
  "policies": {
    "DisableTelemetry": true,
    "DNSOverHTTPS": {
      "Enabled": false
    },
    "Certificates": {
      "Install": [
        ` + mustJSONString(corpCert) + `
      ]
    }
  }
}`
	if err := os.WriteFile(policyPath, []byte(initialJSON), 0o644); err != nil {
		t.Fatalf("seed policies.json: %v", err)
	}

	// 2. Apply merges certPath + ImportEnterpriseRoots=true while preserving all unrelated policies.
	applyRes, err := ApplyFirefoxPolicyAt(policyPath, certPath)
	if err != nil {
		t.Fatalf("ApplyFirefoxPolicyAt: %v", err)
	}
	if !applyRes.Applied || !applyRes.Installed || !applyRes.RestartRequired {
		t.Fatalf("unexpected apply response: %+v", applyRes)
	}
	if installed, gotPath := InspectFirefoxPolicyAt(policyPath, certPath); !installed || gotPath != policyPath {
		t.Fatalf("InspectFirefoxPolicyAt expected installed=true path=%s, got %v %q", policyPath, installed, gotPath)
	}

	// Idempotent re-apply does not duplicate certPath.
	if _, err := ApplyFirefoxPolicyAt(policyPath, certPath); err != nil {
		t.Fatalf("second ApplyFirefoxPolicyAt: %v", err)
	}
	raw, _ := os.ReadFile(policyPath)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse merged policies.json: %v", err)
	}
	policies := doc["policies"].(map[string]any)
	if policies["DisableTelemetry"] != true {
		t.Fatalf("unrelated DisableTelemetry lost: %+v", policies)
	}
	if doh, ok := policies["DNSOverHTTPS"].(map[string]any); !ok || doh["Enabled"] != false {
		t.Fatalf("unrelated DNSOverHTTPS lost: %+v", policies)
	}
	certs := policies["Certificates"].(map[string]any)
	if certs["ImportEnterpriseRoots"] != true {
		t.Fatalf("expected ImportEnterpriseRoots=true, got %+v", certs)
	}
	installArr := certs["Install"].([]any)
	if len(installArr) != 2 {
		t.Fatalf("expected deduplicated Install with 2 entries [corp, nh], got %+v", installArr)
	}

	// 3. Remove removes ONLY certPath, keeping corpCert, ImportEnterpriseRoots, and unrelated policies intact.
	rmRes, err := RemoveFirefoxPolicyAt(policyPath, certPath)
	if err != nil || !rmRes.Removed || rmRes.Installed {
		t.Fatalf("RemoveFirefoxPolicyAt unexpected: %+v err=%v", rmRes, err)
	}
	raw, _ = os.ReadFile(policyPath)
	doc = nil
	_ = json.Unmarshal(raw, &doc)
	certs = doc["policies"].(map[string]any)["Certificates"].(map[string]any)
	if certs["ImportEnterpriseRoots"] != true {
		t.Fatalf("expected ImportEnterpriseRoots preserved while corpCert remains, got %+v", certs)
	}
	if len(certs["Install"].([]any)) != 1 {
		t.Fatalf("expected only corpCert remaining in Install, got %+v", certs["Install"])
	}

	// 4. Remove corpCert too -> Install becomes empty and no other cert entries remain -> removes ImportEnterpriseRoots & Certificates, keeping DisableTelemetry & DNSOverHTTPS intact!
	if _, err := RemoveFirefoxPolicyAt(policyPath, corpCert); err != nil {
		t.Fatalf("RemoveFirefoxPolicyAt corpCert: %v", err)
	}
	raw, _ = os.ReadFile(policyPath)
	doc = nil
	_ = json.Unmarshal(raw, &doc)
	policies = doc["policies"].(map[string]any)
	if _, exists := policies["Certificates"]; exists {
		t.Fatalf("expected Certificates section deleted when empty, got %+v", policies)
	}
	if policies["DisableTelemetry"] != true {
		t.Fatalf("expected unrelated DisableTelemetry preserved after cert cleanup")
	}

	// 5. Fresh policies.json with ONLY NetworkHelper cert -> Remove deletes the empty policies.json file!
	standalonePath := filepath.Join(base, "standalone", "policies.json")
	if _, err := ApplyFirefoxPolicyAt(standalonePath, certPath); err != nil {
		t.Fatalf("ApplyFirefoxPolicyAt standalone: %v", err)
	}
	if _, err := RemoveFirefoxPolicyAt(standalonePath, certPath); err != nil {
		t.Fatalf("RemoveFirefoxPolicyAt standalone: %v", err)
	}
	if _, err := os.Stat(standalonePath); !os.IsNotExist(err) {
		t.Fatalf("expected empty standalone policies.json to be deleted, stat err=%v", err)
	}

	// 6. Symlink rejection on both policies.json file AND parent directory.
	realTarget := filepath.Join(base, "real-policies.json")
	_ = os.WriteFile(realTarget, []byte(`{"policies":{}}`), 0o644)
	symFile := filepath.Join(base, "sym-policies.json")
	if err := os.Symlink(realTarget, symFile); err == nil {
		if _, aerr := ApplyFirefoxPolicyAt(symFile, certPath); !errors.Is(aerr, atomicfs.ErrUnsafeTarget) {
			t.Fatalf("expected ErrUnsafeTarget for symlink policies.json, got %v", aerr)
		}
		if _, rerr := RemoveFirefoxPolicyAt(symFile, certPath); !errors.Is(rerr, atomicfs.ErrUnsafeTarget) {
			t.Fatalf("expected ErrUnsafeTarget on remove for symlink policies.json, got %v", rerr)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("create file symlink failed: %v", err)
	}

	realDir := filepath.Join(base, "real-dir")
	_ = os.MkdirAll(realDir, 0o755)
	symDir := filepath.Join(base, "sym-dir")
	if err := os.Symlink(realDir, symDir); err == nil {
		symDirPolicy := filepath.Join(symDir, "policies.json")
		if _, aerr := ApplyFirefoxPolicyAt(symDirPolicy, certPath); !errors.Is(aerr, atomicfs.ErrUnsafeTarget) {
			t.Fatalf("expected ErrUnsafeTarget for symlink parent dir, got %v", aerr)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("create dir symlink failed: %v", err)
	}
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestCombinedCABundleGenerationDedupAndSecurity(t *testing.T) {
	caDir := t.TempDir()
	otherDir := t.TempDir()

	// Create a synthetic "system root" CA cert for deterministic testing.
	sysPair, err := InitCA(otherDir)
	if err != nil {
		t.Fatalf("InitCA sysPair: %v", err)
	}
	origSysFn := systemRootCertsPEMFn
	systemRootCertsPEMFn = func() ([]byte, error) {
		// Include duplicate copies of sysPair to verify SHA-256 deduplication.
		return append(append([]byte(nil), sysPair.CertPEM...), sysPair.CertPEM...), nil
	}
	defer func() { systemRootCertsPEMFn = origSysFn }()

	// 1. InitCA automatically builds ca-bundle.pem and InspectCA populates BundlePath.
	localPair, err := InitCA(caDir)
	if err != nil {
		t.Fatalf("InitCA local: %v", err)
	}
	st := InspectCA(context.Background(), caDir, v1.ProxyConfig{})
	wantBundle := CABundlePath(caDir)
	if st.BundlePath != wantBundle {
		t.Fatalf("expected CAStatus.BundlePath=%q, got %q", wantBundle, st.BundlePath)
	}

	rawBundle, err := ReadCABundlePEM(caDir)
	if err != nil {
		t.Fatalf("ReadCABundlePEM: %v", err)
	}
	if strings.Contains(string(rawBundle), "PRIVATE KEY") {
		t.Fatal("combined CA bundle must NEVER contain private key material")
	}

	// Count PEM blocks: exactly 2 (1 deduplicated system root + 1 local CA).
	count := 0
	rest := rawBundle
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			t.Fatalf("unexpected PEM block type %q in ca-bundle.pem", blk.Type)
		}
		count++
	}
	if count != 2 {
		t.Fatalf("expected 2 deduplicated certs in ca-bundle.pem, got %d", count)
	}
	if !bytes.Contains(rawBundle, bytes.TrimSpace(localPair.CertPEM)) || !bytes.Contains(rawBundle, bytes.TrimSpace(sysPair.CertPEM)) {
		t.Fatal("expected ca-bundle.pem to contain both system root and local CA")
	}

	// 2. Reject private key input to EnsureCombinedCABundle.
	keyPEM, _ := os.ReadFile(localPair.KeyPath)
	if _, err := EnsureCombinedCABundle(keyPEM, filepath.Join(t.TempDir(), "bad.pem")); err == nil {
		t.Fatal("expected EnsureCombinedCABundle to reject private key input")
	}

	// 3. Fallback cleanly to local CA alone when system root export fails.
	systemRootCertsPEMFn = func() ([]byte, error) { return nil, errors.New("no system store") }
	fbPath := filepath.Join(t.TempDir(), "fallback-bundle.pem")
	if _, err := EnsureCombinedCABundle(localPair.CertPEM, fbPath); err != nil {
		t.Fatalf("EnsureCombinedCABundle fallback failed: %v", err)
	}
	fbRaw, _ := os.ReadFile(fbPath)
	if !bytes.Contains(fbRaw, bytes.TrimSpace(localPair.CertPEM)) {
		t.Fatal("expected fallback ca-bundle.pem to contain local CA cert")
	}
}
