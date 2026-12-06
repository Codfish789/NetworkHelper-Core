package resolver

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestDoHRejectsOversizedBodyExplicitly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte{0x41}, maxDNSBodySize+128))
	}))
	defer srv.Close()

	cas := NewCascade(Options{
		Resolvers: []v1.ResolverConfig{
			{Type: "doh", Address: srv.URL, Name: "Oversized DoH"},
		},
		FallbackToSystem: false,
		NodeTimeout:      2 * time.Second,
		AllowLoopback:    true,
	})
	defer cas.Close()

	res, err := cas.Resolve(context.Background(), "oversized.example.test")
	if err == nil || len(res.IPs) != 0 {
		t.Fatalf("expected oversized DoH response to fail, got res=%+v err=%v", res, err)
	}
	if len(res.Stats) == 0 || !strings.Contains(res.Stats[0].Error, "exceeds") {
		t.Fatalf("expected explicit byte-cap error in DoH stats, got %+v", res.Stats)
	}
}
