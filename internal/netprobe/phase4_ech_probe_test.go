package netprobe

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
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func buildProbeTestECHConfig(t *testing.T, id uint8, publicName string) (cfg, cfgList, privBytes []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	pub := priv.PublicKey().Bytes()
	var contents []byte
	contents = append(contents, id)
	contents = binary.BigEndian.AppendUint16(contents, 0x0020)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(pub)))
	contents = append(contents, pub...)
	contents = binary.BigEndian.AppendUint16(contents, 4)
	contents = binary.BigEndian.AppendUint16(contents, 0x0001)
	contents = binary.BigEndian.AppendUint16(contents, 0x0001)
	contents = append(contents, 64)
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = binary.BigEndian.AppendUint16(contents, 0)

	cfg = binary.BigEndian.AppendUint16(nil, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(contents)))
	cfg = append(cfg, contents...)

	cfgList = binary.BigEndian.AppendUint16(nil, uint16(len(cfg)))
	cfgList = append(cfgList, cfg...)
	return cfg, cfgList, priv.Bytes()
}

func makeProbeTestCAAndCerts(t *testing.T, hosts ...string) (*x509.CertPool, map[string]*tls.Certificate) {
	t.Helper()
	caPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Probe Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	certs := make(map[string]*tls.Certificate, len(hosts))
	for i, h := range hosts {
		leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 10)),
			Subject:      pkix.Name{CommonName: h},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{h},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
		if err != nil {
			t.Fatalf("create leaf %s: %v", h, err)
		}
		certs[h] = &tls.Certificate{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafPriv,
		}
	}
	return pool, certs
}

func TestProbeTLSWithECHRetryAndAutoFallback(t *testing.T) {
	const outerName = "public-probe.example.net"
	const innerName = "target-probe.example.test"

	roots, certs := makeProbeTestCAAndCerts(t, outerName, innerName)
	activeCfg, activeList, activePriv := buildProbeTestECHConfig(t, 7, outerName)
	_, staleList, _ := buildProbeTestECHConfig(t, 8, outerName)

	// 1. Server with SendAsRetry=true: ProbeTLSWithECH retries ONCE with RetryConfigList & invokes callback.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: activeCfg, PrivateKey: activePriv, SendAsRetry: true},
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if strings.EqualFold(hello.ServerName, outerName) {
				return certs[outerName], nil
			}
			return certs[innerName], nil
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var retryGot []byte
	var retryCalls atomic.Int32
	res := ProbeTLSWithECH(context.Background(), NewLimiter(4), "127.0.0.1", port, innerName, staleList, func(retry []byte) {
		retryGot = append([]byte(nil), retry...)
		retryCalls.Add(1)
	}, 4*time.Second, roots)
	if !res.OK || res.HTTPStatus != http.StatusOK {
		t.Fatalf("expected ProbeTLSWithECH retry success, got %+v", res)
	}
	if retryCalls.Load() != 1 || !bytes.Equal(retryGot, activeList) {
		t.Fatalf("expected onRetry called once with activeList, calls=%d", retryCalls.Load())
	}

	// 2. Server with SendAsRetry=false: VerifyTLSWithSNIEvasionECH in "auto" mode falls back cleanly!
	lnNoRetry, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: activeCfg, PrivateKey: activePriv, SendAsRetry: false},
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if strings.EqualFold(hello.ServerName, outerName) {
				return certs[outerName], nil
			}
			return certs[innerName], nil
		},
	})
	if err != nil {
		t.Fatalf("tls.Listen noRetry: %v", err)
	}
	srvNoRetry := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srvNoRetry.Serve(lnNoRetry) }()
	defer func() {
		_ = srvNoRetry.Close()
		_ = lnNoRetry.Close()
	}()
	noRetryPort := lnNoRetry.Addr().(*net.TCPAddr).Port

	autoRes := VerifyTLSWithSNIEvasionECH(
		context.Background(),
		NewLimiter(4),
		"127.0.0.1",
		noRetryPort,
		innerName,
		"auto",
		"",
		ECHOptions{
			Lookup: func(_ context.Context, _ string) ([]byte, error) {
				return append([]byte(nil), staleList...), nil
			},
		},
		4*time.Second,
		roots,
	)
	if !autoRes.OK {
		t.Fatalf("expected auto mode to fall back cleanly on ECH rejection, got %+v", autoRes)
	}

	// Explicit "ech" mode against SendAsRetry=false must fail with ech_rejected.
	explicitRes := VerifyTLSWithSNIEvasionECH(
		context.Background(),
		NewLimiter(4),
		"127.0.0.1",
		noRetryPort,
		innerName,
		"ech",
		"",
		ECHOptions{
			Lookup: func(_ context.Context, _ string) ([]byte, error) {
				return append([]byte(nil), staleList...), nil
			},
		},
		4*time.Second,
		roots,
	)
	if explicitRes.OK || !strings.Contains(explicitRes.Error, "ech_rejected") {
		t.Fatalf("expected explicit ech mode failure with ech_rejected, got %+v", explicitRes)
	}
}
