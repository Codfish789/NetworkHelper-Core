package netprobe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

func TestVerifyTLSFragmentModeSingleBatchAndThroughput(t *testing.T) {
	domains := []string{"frag-a.example.test", "frag-b.example.test"}
	cert, roots := generateTestSANCert(t, domains)

	var seenSNIs []string
	var mu sync.Mutex
	port, _ := startCountingTLSServer(t, func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		seenSNIs = append(seenSNIs, chi.ServerName)
		mu.Unlock()
		return &cert, nil
	})

	// 1. Single-domain VerifyTLSWithSNIEvasion in explicit "fragment" mode sends real SNI and verifies strictly.
	res := VerifyTLSWithSNIEvasion(context.Background(), NewLimiter(4), "127.0.0.1", port, "frag-a.example.test", "fragment", 2*time.Second, roots)
	if !res.OK {
		t.Fatalf("VerifyTLSWithSNIEvasion fragment mode failed: %+v", res)
	}

	// 2. Batch VerifyTLSBatchWithSNIEvasion in explicit "fragment" mode validates all SAN domains.
	batchRes := VerifyTLSBatchWithSNIEvasion(context.Background(), NewLimiter(4), "127.0.0.1", port, domains, "fragment", 2*time.Second, roots)
	if len(batchRes) != 2 || !batchRes[0].OK || !batchRes[1].OK {
		t.Fatalf("VerifyTLSBatchWithSNIEvasion fragment mode failed: %+v", batchRes)
	}

	mu.Lock()
	for _, sni := range seenSNIs {
		if sni != "frag-a.example.test" {
			mu.Unlock()
			t.Fatalf("expected fragment mode to send real SNI frag-a.example.test (not decoy/empty), got %v", seenSNIs)
		}
	}
	mu.Unlock()

	// 3. MeasureThroughputWithSNI in explicit "fragment" mode succeeds cleanly.
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	payload := strings.Repeat("A", 32*1024)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	srvPort := srv.Listener.Addr().(*net.TCPAddr).Port
	bps := MeasureThroughputWithSNI(
		context.Background(), NewLimiter(4), "127.0.0.1", srvPort,
		"frag-a.example.test", "https://{domain}/data", 2*time.Second, 64*1024,
		true, "fragment", roots,
	)
	if bps <= 0 {
		t.Fatalf("expected positive throughput in fragment mode, got %v", bps)
	}
}

func TestVerifyTLSBatchAbortsRealSNIFanoutAfterDPIReset(t *testing.T) {
	// Simulate an origin (like bangumi 178.79.181.137) whose default cert covers ok.example.test
	// on decoy/empty SNI, while sending plaintext real SNI for uncovered domains triggers a TCP RST.
	cert, roots := generateTestSANCert(t, []string{"ok.example.test"})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var realSNIProbes atomic.Int32
	go func() {
		for {
			rawConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var dropped atomic.Bool
				tc := tls.Server(c, &tls.Config{
					GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
						if chi.ServerName != "" && !strings.HasPrefix(chi.ServerName, "edge-") {
							realSNIProbes.Add(1)
							dropped.Store(true)
							// Force immediate abrupt close (simulating GFW DPI TCP RST).
							if tcpC, ok := c.(*net.TCPConn); ok {
								_ = tcpC.SetLinger(0)
							}
							_ = c.Close()
							return nil, io.EOF
						}
						return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
					},
				})
				_ = tc.Handshake()
				_ = dropped.Load()
			}(rawConn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	domains := []string{
		"ok.example.test",
		"blocked-1.example.test",
		"blocked-2.example.test",
		"blocked-3.example.test",
		"blocked-4.example.test",
	}
	res := VerifyTLSBatchWithSNIEvasion(context.Background(), NewLimiter(8), "127.0.0.1", port, domains, "auto", 3*time.Second, roots)
	if len(res) != len(domains) {
		t.Fatalf("unexpected results length: %d", len(res))
	}
	if !res[0].OK {
		t.Fatalf("expected ok.example.test to stay verified from decoy SNI, got %+v", res[0])
	}
	for i := 1; i < len(res); i++ {
		if res[i].OK {
			t.Fatalf("expected blocked domain %s to fail, got %+v", domains[i], res[i])
		}
	}
	// Only the single probe in the main loop (blocked-1) should have sent real SNI;
	// blocked-2/3/4 MUST NOT be fanned out after TLSKindReset!
	if got := realSNIProbes.Load(); got != 1 {
		t.Fatalf("expected real-SNI fanout to abort after first DPI reset (1 real-SNI probe), got %d (res[1]=%+v)", got, res[1])
	}
}

func TestClassifyTLSErrorSyscallAndWindowsResetRefused(t *testing.T) {
	if got := ClassifyTLSError(syscall.ECONNRESET); got != TLSKindReset {
		t.Fatalf("ECONNRESET = %q, want %q", got, TLSKindReset)
	}
	if got := ClassifyTLSError(syscall.ECONNABORTED); got != TLSKindReset {
		t.Fatalf("ECONNABORTED = %q, want %q", got, TLSKindReset)
	}
	if got := ClassifyTLSError(syscall.ECONNREFUSED); got != TLSKindRefused {
		t.Fatalf("ECONNREFUSED = %q, want %q", got, TLSKindRefused)
	}
	if got := ClassifyTLSError(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}); got != TLSKindReset {
		t.Fatalf("wrapped ECONNRESET = %q, want %q", got, TLSKindReset)
	}
	if got := ClassifyTLSError(io.ErrUnexpectedEOF); got != TLSKindReset {
		t.Fatalf("ErrUnexpectedEOF = %q, want %q", got, TLSKindReset)
	}
}
