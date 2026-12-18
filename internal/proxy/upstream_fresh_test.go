package proxy

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
)

type stubFreshResolver struct {
	fast       []string
	fresh      []string
	freshCalls atomic.Int32
}

func (r *stubFreshResolver) CandidatesForDomain(_ context.Context, _ string) ([]string, error) {
	return append([]string(nil), r.fast...), nil
}

func (r *stubFreshResolver) FreshCandidatesForDomain(_ context.Context, _ string) ([]string, error) {
	r.freshCalls.Add(1)
	return append([]string(nil), r.fresh...), nil
}

func TestDialUpstreamFreshResolverFallbackAndFastPath(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln4.Close()
	port4 := ln4.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := ln4.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// 1. When fast-path candidate succeeds, FreshCandidatesForDomain must NOT be called.
	resOK := &stubFreshResolver{fast: []string{"127.0.0.1"}, fresh: []string{"127.0.0.1"}}
	srvOK := &Server{upstreamResolver: resOK, allowLoopbackUpstream: true}
	conn, ip, err := srvOK.dialUpstreamTCPWithGen(nil, context.Background(), "fast.example.test", port4, nil)
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("fast-path dial failed: ip=%q err=%v", ip, err)
	}
	_ = conn.Close()
	if got := resOK.freshCalls.Load(); got != 0 {
		t.Fatalf("expected 0 FreshCandidatesForDomain calls on fast-path hit, got %d", got)
	}

	// 2. When all fast-path candidates are excluded, FreshCandidatesForDomain supplies the fallback.
	resExcl := &stubFreshResolver{fast: []string{"::1"}, fresh: []string{"127.0.0.1"}}
	srvExcl := &Server{upstreamResolver: resExcl, allowLoopbackUpstream: true}
	conn, ip, err = srvExcl.dialUpstreamTCPWithGen(nil, context.Background(), "excl.example.test", port4, map[string]bool{"::1": true})
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("excluded fallback dial failed: ip=%q err=%v", ip, err)
	}
	_ = conn.Close()
	if got := resExcl.freshCalls.Load(); got != 1 {
		t.Fatalf("expected 1 FreshCandidatesForDomain call when all fast candidates excluded, got %d", got)
	}

	// 3. When the fast-path TCP dial itself fails (tcp4 127.0.0.1 refused against tcp6-only ::1 listener),
	// FreshCandidatesForDomain must be queried and succeed on ::1.
	ln6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer ln6.Close()
	port6 := ln6.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := ln6.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	resFail := &stubFreshResolver{fast: []string{"127.0.0.1"}, fresh: []string{"::1"}}
	srvFail := &Server{upstreamResolver: resFail, allowLoopbackUpstream: true}
	conn, ip, err = srvFail.dialUpstreamTCPWithGen(nil, context.Background(), "fail.example.test", port6, nil)
	if err != nil || ip != "::1" {
		t.Fatalf("dial-failure fallback failed: ip=%q err=%v", ip, err)
	}
	_ = conn.Close()
	if got := resFail.freshCalls.Load(); got != 1 {
		t.Fatalf("expected 1 FreshCandidatesForDomain call after fast-path dial failure, got %d", got)
	}
}
