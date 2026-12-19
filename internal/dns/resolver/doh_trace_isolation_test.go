package resolver

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestDoHQueryDoesNotInvokeCallerHTTPTrace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildMockAResponse(body, [4]byte{93, 184, 216, 34}))
	}))
	defer srv.Close()

	cas := NewCascade(Options{
		Resolvers:        []v1.ResolverConfig{{Type: "doh", Address: srv.URL}},
		FallbackToSystem: false,
		PreferFamily:     "ipv4_only",
		NodeTimeout:      2 * time.Second,
		HTTPClient:       srv.Client(),
	})
	defer cas.Close()

	var gotConnHits atomic.Int32
	tracedCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			gotConnHits.Add(1)
		},
	})

	// Ensure wire package builds valid query and DoH resolves cleanly without firing caller's GotConn.
	if _, err := wire.BuildQuery(1, "example.com", wire.TypeA); err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	res, err := cas.ResolveFresh(tracedCtx, "example.com")
	if err != nil {
		t.Fatalf("ResolveFresh: %v", err)
	}
	if len(res.IPs) == 0 || res.IPs[0] != "93.184.216.34" {
		t.Fatalf("unexpected resolved IPs: %+v", res.IPs)
	}
	if hits := gotConnHits.Load(); hits != 0 {
		t.Fatalf("expected DoH HTTP call not to trigger caller httptrace.GotConn, got %d hits", hits)
	}
}
