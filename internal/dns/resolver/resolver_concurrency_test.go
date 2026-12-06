package resolver

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestCascadeGlobalConcurrencyCapAcrossParallelResolves(t *testing.T) {
	var inflight atomic.Int32
	var maxInflight atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inflight.Add(1)
		for {
			prev := maxInflight.Load()
			if cur <= prev || maxInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inflight.Add(-1)

		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		time.Sleep(35 * time.Millisecond)

		txID := uint16(body[0])<<8 | uint16(body[1])
		// Extract question section verbatim and append one A record answer.
		qEnd := 12
		for qEnd < len(body) {
			l := int(body[qEnd])
			qEnd++
			if l == 0 {
				break
			}
			qEnd += l
		}
		if qEnd+4 > len(body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		qtype := uint16(body[qEnd])<<8 | uint16(body[qEnd+1])
		qSection := body[12 : qEnd+4]

		var resp []byte
		resp = append(resp, byte(txID>>8), byte(txID), 0x81, 0x80, 0, 1)
		if qtype == wire.TypeA {
			resp = append(resp, 0, 1, 0, 0, 0, 0)
			resp = append(resp, qSection...)
			ip4 := netip.MustParseAddr("104.16.132.229").As4()
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ip4[0], ip4[1], ip4[2], ip4[3])
		} else {
			resp = append(resp, 0, 0, 0, 0, 0, 0)
			resp = append(resp, qSection...)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	// Configure 4 DoH nodes with global Concurrency=2.
	// Each acquired slot queries A + AAAA (2 concurrent requests), so global HTTP concurrency
	// across 8 parallel Resolve() calls must remain <= 2 * 2 = 4 (vs unbounded 8 * 4 * 2 = 64).
	nodes := make([]v1.ResolverConfig, 4)
	for i := range nodes {
		nodes[i] = v1.ResolverConfig{
			Type:    "doh",
			Address: fmt.Sprintf("%s/dns-query?node=%d", srv.URL, i),
			Name:    fmt.Sprintf("mock-%d", i),
		}
	}
	cas := NewCascade(Options{
		Resolvers:        nodes,
		FallbackToSystem: false,
		Concurrency:      2,
		NodeTimeout:      2 * time.Second,
		EarlyExit:        0,
		HTTPClient:       srv.Client(),
		AllowLoopback:    true,
	})
	defer cas.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := cas.Resolve(context.Background(), fmt.Sprintf("domain-%d.example.test", idx))
			if err != nil || len(res.IPs) == 0 {
				t.Errorf("Resolve domain-%d failed: res=%+v err=%v", idx, res, err)
			}
		}(i)
	}
	wg.Wait()

	if peak := maxInflight.Load(); peak > 4 {
		t.Fatalf("Cascade global concurrency cap violated: observed %d simultaneous DoH queries (limit 4 for Concurrency=2)", peak)
	}
}
