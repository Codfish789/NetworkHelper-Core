package netprobe

import (
	"context"
	"crypto/tls"
	"errors"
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

func TestMeasureThroughputWithSNIAutoAttemptsFragment(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	domain := "auto-frag.example.test"
	cert, roots := generateTestSANCert(t, []string{domain})
	payload := strings.Repeat("F", 16*1024)

	t.Run("default auto fallback uses fragment after random and empty", func(t *testing.T) {
		var mu sync.Mutex
		var seenSNIs []string
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			mu.Lock()
			seenSNIs = append(seenSNIs, sni)
			mu.Unlock()
			if sni != domain {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, payload)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		defer srv.Close()

		beforeFrag := probeFragmentWrites.Load()
		port := srv.Listener.Addr().(*net.TCPAddr).Port
		bps := MeasureThroughputWithSNI(
			context.Background(), NewLimiter(4), "127.0.0.1", port,
			domain, "https://{domain}/data", 3*time.Second, 64*1024,
			true, "auto", roots,
		)
		if bps <= 0 {
			t.Fatalf("expected positive throughput via fragment in auto mode, got %v", bps)
		}
		if gotFrag := probeFragmentWrites.Load() - beforeFrag; gotFrag != 1 {
			t.Fatalf("expected exactly 1 fragmented ClientHello write in auto mode, got %d", gotFrag)
		}
		mu.Lock()
		gotSNIs := append([]string(nil), seenSNIs...)
		mu.Unlock()
		if len(gotSNIs) != 3 || !isRandomDecoySNI(gotSNIs[0]) || gotSNIs[1] != "" || gotSNIs[2] != domain {
			t.Fatalf("expected [decoy, empty, real(fragment)] sequence, got %v", gotSNIs)
		}
	})

	t.Run("strict SNI alert promotes fragment ahead of real and empty", func(t *testing.T) {
		var mu sync.Mutex
		var seenSNIs []string
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, payload)
		}))
		srv.TLS = &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				seenSNIs = append(seenSNIs, hello.ServerName)
				mu.Unlock()
				if hello.ServerName == domain {
					return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
				}
				return nil, errors.New("unrecognized name")
			},
		}
		srv.StartTLS()
		defer srv.Close()

		beforeFrag := probeFragmentWrites.Load()
		port := srv.Listener.Addr().(*net.TCPAddr).Port
		bps := MeasureThroughputWithSNI(
			context.Background(), NewLimiter(4), "127.0.0.1", port,
			domain, "https://{domain}/data", 3*time.Second, 64*1024,
			true, "auto", roots,
		)
		if bps <= 0 {
			t.Fatalf("expected positive throughput after promoting fragment on strict-SNI alert, got %v", bps)
		}
		if gotFrag := probeFragmentWrites.Load() - beforeFrag; gotFrag != 1 {
			t.Fatalf("expected promoted attempt to use fragmented ClientHello (got %d fragment writes)", gotFrag)
		}
		mu.Lock()
		gotSNIs := append([]string(nil), seenSNIs...)
		mu.Unlock()
		if len(gotSNIs) != 2 || !isRandomDecoySNI(gotSNIs[0]) || gotSNIs[1] != domain {
			t.Fatalf("expected [decoy, real(fragment)] skipping empty, got %v", gotSNIs)
		}
	})

	t.Run("non-reset fragment failure falls through to unfragmented real", func(t *testing.T) {
		var mu sync.Mutex
		var seenSNIs []string
		realAttempts := 0
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			mu.Lock()
			seenSNIs = append(seenSNIs, sni)
			if sni == domain {
				realAttempts++
			}
			attemptNum := realAttempts
			mu.Unlock()
			// Reject decoy, empty, and first real-SNI (fragment) with 503; succeed on second real-SNI (unfragmented real).
			if sni != domain || attemptNum == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, payload)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		defer srv.Close()

		beforeFrag := probeFragmentWrites.Load()
		port := srv.Listener.Addr().(*net.TCPAddr).Port
		bps := MeasureThroughputWithSNI(
			context.Background(), NewLimiter(4), "127.0.0.1", port,
			domain, "https://{domain}/data", 3*time.Second, 64*1024,
			true, "auto", roots,
		)
		if bps <= 0 {
			t.Fatalf("expected positive throughput after falling through from fragment to real, got %v", bps)
		}
		if gotFrag := probeFragmentWrites.Load() - beforeFrag; gotFrag != 1 {
			t.Fatalf("expected exactly 1 fragmented ClientHello write before unfragmented real fallback, got %d", gotFrag)
		}
		mu.Lock()
		gotSNIs := append([]string(nil), seenSNIs...)
		mu.Unlock()
		if len(gotSNIs) != 4 || !isRandomDecoySNI(gotSNIs[0]) || gotSNIs[1] != "" || gotSNIs[2] != domain || gotSNIs[3] != domain {
			t.Fatalf("expected [decoy, empty, fragment, real] 4-step sequence, got %v", gotSNIs)
		}
	})

	t.Run("DPI reset in fragment aborts unfragmented real", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		var realHits atomic.Int32
		go func() {
			for {
				rawConn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					tc := tls.Server(c, &tls.Config{
						GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
							if chi.ServerName == domain {
								realHits.Add(1)
								if tcpC, ok := c.(*net.TCPConn); ok {
									_ = tcpC.SetLinger(0)
								}
								_ = c.Close()
								return nil, io.EOF
							}
							return nil, errors.New("unrecognized name")
						},
					})
					_ = tc.Handshake()
				}(rawConn)
			}
		}()

		beforeFrag := probeFragmentWrites.Load()
		port := ln.Addr().(*net.TCPAddr).Port
		bps := MeasureThroughputWithSNI(
			context.Background(), NewLimiter(4), "127.0.0.1", port,
			domain, "https://{domain}/data", 3*time.Second, 64*1024,
			true, "auto", roots,
		)
		if bps != 0 {
			t.Fatalf("expected 0 throughput on DPI reset, got %v", bps)
		}
		if gotFrag := probeFragmentWrites.Load() - beforeFrag; gotFrag != 1 {
			t.Fatalf("expected 1 fragmented ClientHello attempt, got %d", gotFrag)
		}
		if gotReal := realHits.Load(); gotReal != 1 {
			t.Fatalf("expected unfragmented real SNI to be aborted after fragment DPI reset (1 real-SNI attempt), got %d", gotReal)
		}
	})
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
