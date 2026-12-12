package netprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestClassifyTLSErrorStrictSNIAlertsAndFastPathPromotion(t *testing.T) {
	for _, msg := range []string{
		"remote error: tls: unrecognized name",
		"remote error: tls: internal error",
		"remote error: tls: handshake failure",
	} {
		if got := ClassifyTLSError(errors.New(msg)); got != TLSKindAlert {
			t.Fatalf("ClassifyTLSError(%q) = %q, want %q", msg, got, TLSKindAlert)
		}
	}

	// TLS alerts must NOT be misclassified as SNI DPI blocking.
	alerts := []v1.CandidateMetric{
		{IP: "1.1.1.1", TLSChecked: true, TLSValid: false, TLSErrorKind: string(TLSKindAlert)},
		{IP: "1.1.1.2", TLSChecked: true, TLSValid: false, TLSErrorKind: string(TLSKindAlert)},
		{IP: "1.1.1.3", TLSChecked: true, TLSValid: false, TLSErrorKind: string(TLSKindAlert)},
	}
	if DetectSNIBlocking(alerts) {
		t.Fatal("TLSKindAlert must not trigger DetectSNIBlocking")
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "checkout.steampowered.test"},
		DNSNames:     []string{"checkout.steampowered.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	realCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	var mu sync.Mutex
	var seenSNIs []string
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := tls.Server(conn, &tls.Config{
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						mu.Lock()
						seenSNIs = append(seenSNIs, hello.ServerName)
						mu.Unlock()
						// Simulate strict-SNI Akamai edge that rejects unknown/empty SNI with TLS alert.
						time.Sleep(250 * time.Millisecond)
						if hello.ServerName == "checkout.steampowered.test" {
							return &tls.Config{Certificates: []tls.Certificate{realCert}}, nil
						}
						return nil, errors.New("unrecognized name")
					},
				})
				_ = tc.Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	res := VerifyTLSWithSNIEvasion(context.Background(), nil, "127.0.0.1", port, "checkout.steampowered.test", "auto", 1000*time.Millisecond, roots)
	if !res.OK {
		t.Fatalf("expected VerifyTLSWithSNIEvasion to promote real SNI after strict-SNI TLS alert, got %+v", res)
	}
	mu.Lock()
	gotSNIs := append([]string(nil), seenSNIs...)
	mu.Unlock()
	if len(gotSNIs) != 2 || gotSNIs[0] != "edge-probe.invalid" || gotSNIs[1] != "checkout.steampowered.test" {
		t.Fatalf("expected [edge-probe.invalid, realDomain] order skipping empty SNI, got %v", gotSNIs)
	}
}

func TestMeasureThroughputWithSNIPromotesRealOnStrictSNIAlert(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1002),
		Subject:      pkix.Name{CommonName: "help.steampowered.test"},
		DNSNames:     []string{"help.steampowered.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	realCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	var mu sync.Mutex
	var seenSNIs []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("X", 16384)))
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			seenSNIs = append(seenSNIs, hello.ServerName)
			mu.Unlock()
			if hello.ServerName == "help.steampowered.test" {
				return &tls.Config{Certificates: []tls.Certificate{realCert}}, nil
			}
			return nil, errors.New("unrecognized name")
		},
	}
	srv.StartTLS()
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	speed := MeasureThroughputWithSNI(
		context.Background(), nil, "127.0.0.1", port, "help.steampowered.test",
		"https://{domain}/payload", 2*time.Second, 65536, true, "auto", roots,
	)
	if speed <= 0 {
		t.Fatalf("expected positive throughput after real-SNI promotion, got %v", speed)
	}
	mu.Lock()
	gotSNIs := append([]string(nil), seenSNIs...)
	mu.Unlock()
	if len(gotSNIs) != 2 || gotSNIs[0] != "edge-probe.invalid" || gotSNIs[1] != "help.steampowered.test" {
		t.Fatalf("expected throughput probe to promote real SNI directly after decoy alert, got %v", gotSNIs)
	}
}
