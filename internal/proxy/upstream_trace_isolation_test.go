package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type dohSimulatingResolver struct {
	dohURL string
	called int
}

func (r *dohSimulatingResolver) CandidatesForDomain(ctx context.Context, _ string) ([]string, error) {
	r.called++
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.dohURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	// Return an IP that fails dial (unused port) or no routable candidates so upstream dial fails.
	return nil, nil
}

func TestStripContextValuesPreventsDoHTracePollutingUpstreamTracker(t *testing.T) {
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer dohSrv.Close()

	dohHost, _, err := net.SplitHostPort(dohSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split doh addr: %v", err)
	}

	res := &dohSimulatingResolver{dohURL: dohSrv.URL}
	srv := NewServer(ServerOptions{UpstreamResolver: res})

	parentCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tracedCtx, tracker := attachUpstreamTrace(parentCtx)

	gen := &proxyGeneration{
		sniMode:     "auto",
		sniStrategy: NewSNIStrategy("auto", false, nil),
	}
	_, upIP, dialErr := srv.dialUpstreamTCPWithGen(gen, tracedCtx, "github.com", 443, nil)
	if dialErr == nil {
		t.Fatal("expected dialUpstreamTCPWithGen to fail when resolver returns no candidates")
	}
	if res.called == 0 {
		t.Fatal("expected resolver to be called")
	}
	if upIP != "" {
		t.Fatalf("expected empty upstream IP on resolution failure, got %q", upIP)
	}
	if got := tracker.get(); got != "" {
		t.Fatalf("expected proxy requestUpstreamTracker to stay empty (must not capture DoH IP %s), got %q", dohHost, got)
	}

	// Verify cancellation still propagates cleanly through stripContextValues.
	cCtx, cCancel := context.WithCancel(parentCtx)
	detached := stripContextValues(cCtx)
	if detached.Value(upstreamTrackerKey{}) != nil {
		t.Fatal("expected stripped context to omit parent values")
	}
	cCancel()
	select {
	case <-detached.Done():
	case <-time.After(time.Second):
		t.Fatal("expected cancellation to propagate through detachedValueContext")
	}
	if detached.Err() == nil {
		t.Fatal("expected non-nil Err after parent cancel")
	}
}
