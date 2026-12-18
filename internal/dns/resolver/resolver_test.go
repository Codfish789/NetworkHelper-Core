package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func buildMockAResponse(req []byte, ip [4]byte) []byte {
	qEnd := len(req)
	if q, err := wire.ParseQuery(req); err == nil && q.QuestionEndOff >= 12 && q.QuestionEndOff <= len(req) {
		qEnd = q.QuestionEndOff
	}
	resp := make([]byte, qEnd)
	copy(resp, req[:qEnd])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, wire.TypeA)
	resp = binary.BigEndian.AppendUint16(resp, wire.ClassIN)
	resp = binary.BigEndian.AppendUint32(resp, 180)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, ip[:]...)
	return resp
}

func TestDoHDoTUDPAndSingleflight(t *testing.T) {
	// 1. Mock DoH server
	var dohHits atomic.Int32
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildMockAResponse(body, [4]byte{1, 1, 1, 1}))
	}))
	defer dohSrv.Close()

	// 2. Mock UDP DNS server
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(buildMockAResponse(buf[:n], [4]byte{8, 8, 4, 4}), addr)
		}
	}()

	// 3. Mock DoT TLS server
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dot.local"},
		DNSNames:     []string{"dot.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen dot: %v", err)
	}
	defer dotLn.Close()
	go func() {
		for {
			conn, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				reply := buildMockAResponse(msg, [4]byte{9, 9, 9, 9})
				out := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(out[0:2], uint16(len(reply)))
				copy(out[2:], reply)
				_, _ = c.Write(out)
			}(conn)
		}
	}()

	pool := x509.NewCertPool()
	parsedCert, _ := x509.ParseCertificate(der)
	pool.AddCert(parsedCert)

	cas := NewCascade(Options{
		Resolvers: []v1.ResolverConfig{
			{Type: "doh", Address: dohSrv.URL, Name: "Mock DoH"},
			{Type: "dot", Address: dotLn.Addr().String(), ServerName: "dot.local", Name: "Mock DoT"},
			{Type: "udp", Address: udpConn.LocalAddr().String(), Name: "Mock UDP"},
		},
		FallbackToSystem: false,
		Concurrency:      4,
		NodeTimeout:      2 * time.Second,
		EarlyExit:        200 * time.Millisecond,
		DoTTLSConfig:     &tls.Config{RootCAs: pool, ServerName: "dot.local"},
		AllowLoopback:    true,
	})

	res, err := cas.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(res.IPs) == 0 {
		t.Fatalf("expected resolved IPs, got empty")
	}

	// Second lookup must hit cache.
	res2, err := cas.Resolve(context.Background(), "example.com")
	if err != nil || !res2.FromCache {
		t.Fatalf("expected cache hit, got fromCache=%v err=%v", res2.FromCache, err)
	}

	// Benchmark runs all 3 nodes (DoH + DoT + UDP).
	bench := cas.Benchmark(context.Background(), "example.com")
	if len(bench) != 3 {
		t.Fatalf("expected 3 benchmark stats, got %d", len(bench))
	}
	for _, b := range bench {
		if !b.Success || len(b.IPs) == 0 {
			t.Fatalf("benchmark node %s failed: %+v", b.Name, b)
		}
	}
}
