package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func buildMockHTTPSWireResponse(req []byte, ttl uint32, echPayload []byte) []byte {
	q, err := wire.ParseQuery(req)
	if err != nil {
		return nil
	}
	pkt := make([]byte, q.QuestionEndOff)
	copy(pkt, req[:q.QuestionEndOff])
	binary.BigEndian.PutUint16(pkt[2:4], 0x8180)
	binary.BigEndian.PutUint16(pkt[10:12], 0)
	if len(echPayload) == 0 {
		binary.BigEndian.PutUint16(pkt[6:8], 0)
		return pkt
	}
	var rdata []byte
	rdata = binary.BigEndian.AppendUint16(rdata, 1) // SvcPriority=1
	rdata = append(rdata, 0)                        // TargetName="."
	rdata = binary.BigEndian.AppendUint16(rdata, 5) // SvcParamKey=ech(5)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(echPayload)))
	rdata = append(rdata, echPayload...)

	binary.BigEndian.PutUint16(pkt[6:8], 1)
	pkt = append(pkt, 0xC0, 0x0C)
	pkt = binary.BigEndian.AppendUint16(pkt, wire.TypeHTTPS)
	pkt = binary.BigEndian.AppendUint16(pkt, wire.ClassIN)
	pkt = binary.BigEndian.AppendUint32(pkt, ttl)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(rdata)))
	pkt = append(pkt, rdata...)
	return pkt
}

func TestCascadeLookupECHConfigSingleflightCacheAndUpdate(t *testing.T) {
	wantECH := []byte{0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	var dohHits atomic.Int32

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, err := wire.ParseQuery(body)
		if err != nil || q.QuestionType != wire.TypeHTTPS {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dohHits.Add(1)
		time.Sleep(35 * time.Millisecond) // widen window for singleflight coalescing
		var resp []byte
		if q.QuestionName == "ech.example.test" {
			resp = buildMockHTTPSWireResponse(body, 180, wantECH)
		} else {
			resp = buildMockHTTPSWireResponse(body, 60, nil)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	cas := NewCascade(Options{
		Resolvers: []v1.ResolverConfig{
			{Name: "mock-doh", Type: "doh", Address: dohSrv.URL},
		},
		AllowLoopback: true,
		NodeTimeout:   2 * time.Second,
	})
	defer cas.Close()

	// 1. Concurrent singleflight lookups coalesce into a single upstream HTTPS(65) query.
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := cas.LookupECHConfig(context.Background(), "ech.example.test")
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, wantECH) {
				errs <- errResolverClosed
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent LookupECHConfig error: %v", err)
	}
	if hits := dohHits.Load(); hits != 1 {
		t.Fatalf("expected singleflight to emit 1 DoH query, got %d", hits)
	}

	// 2. Subsequent call serves from TTL cache without hitting DoH.
	gotCached, err := cas.LookupECHConfig(context.Background(), "ech.example.test")
	if err != nil || !bytes.Equal(gotCached, wantECH) {
		t.Fatalf("cached LookupECHConfig mismatch: got=%x err=%v", gotCached, err)
	}
	if hits := dohHits.Load(); hits != 1 {
		t.Fatalf("expected cache hit with still 1 DoH query, got %d", hits)
	}

	// 3. UpdateECHConfig refreshes cached bytes immediately.
	retryECH := []byte{0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0x99, 0x88}
	cas.UpdateECHConfig("ech.example.test", retryECH, 2*time.Minute)
	gotUpdated, err := cas.LookupECHConfig(context.Background(), "ech.example.test")
	if err != nil || !bytes.Equal(gotUpdated, retryECH) {
		t.Fatalf("expected updated retry ECH %x, got %x (err=%v)", retryECH, gotUpdated, err)
	}

	// 4. Negative caching for non-ECH domain.
	noECH, err := cas.LookupECHConfig(context.Background(), "plain.example.test")
	if err != nil || len(noECH) != 0 {
		t.Fatalf("expected empty ECH for plain domain, got %x err=%v", noECH, err)
	}
	beforeHits := dohHits.Load()
	noECH2, err := cas.LookupECHConfig(context.Background(), "plain.example.test")
	if err != nil || len(noECH2) != 0 || dohHits.Load() != beforeHits {
		t.Fatalf("expected negative ECH cache hit, got %x err=%v hits=%d (was %d)", noECH2, err, dohHits.Load(), beforeHits)
	}

	// 5. Fallback from failing encrypted DoH to UDP tier.
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, rerr := udpPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			resp := buildMockHTTPSWireResponse(buf[:n], 120, wantECH)
			_, _ = udpPC.WriteTo(resp, peer)
		}
	}()
	failDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failDoH.Close()

	fbCas := NewCascade(Options{
		Resolvers: []v1.ResolverConfig{
			{Name: "broken-doh", Type: "doh", Address: failDoH.URL},
			{Name: "udp-fallback", Type: "udp", Address: udpPC.LocalAddr().String()},
		},
		AllowLoopback: true,
		NodeTimeout:   2 * time.Second,
	})
	defer fbCas.Close()
	gotFB, err := fbCas.LookupECHConfig(context.Background(), "fallback.example.test")
	if err != nil || !bytes.Equal(gotFB, wantECH) {
		t.Fatalf("expected UDP fallback ECH %x, got %x err=%v", wantECH, gotFB, err)
	}

	// 6. Bounded cache cap (max 512 entries).
	for i := 0; i < 600; i++ {
		cas.UpdateECHConfig("cap-"+string(rune('a'+(i%26)))+string(rune('a'+((i/26)%26)))+".example.test", wantECH, time.Minute)
	}
	cas.mu.Lock()
	cacheLen := len(cas.echCache)
	cas.mu.Unlock()
	if cacheLen > maxECHCacheEntries {
		t.Fatalf("expected echCache <= %d, got %d", maxECHCacheEntries, cacheLen)
	}
}
