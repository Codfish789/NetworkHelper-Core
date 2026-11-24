package v1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientRejectsNon2xxAndOversizedResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/info":
			w.Header().Set("Location", "http://127.0.0.1/elsewhere")
			w.WriteHeader(http.StatusFound)
		case "/api/v1/rules/export":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", (8<<20)+64)))
		case "/api/v1/doctor":
			if r.URL.Query().Get("lang") != "zh-CN" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(DoctorReport{CheckedAt: time.Now().UTC()})
		case "/api/v1/locales":
			_ = json.NewEncoder(w).Encode(LocalesResponse{Active: r.URL.Query().Get("lang")})
		case "/api/v1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			// Write event without trailing blank line before EOF to verify EOF flush.
			_, _ = w.Write([]byte(`data: {"seq":7,"type":"snapshot.ready"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, WithTimeout(5*time.Second))
	defer cli.Close()
	cli.httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	if _, err := cli.Info(context.Background()); err == nil {
		t.Fatal("expected 302 redirect status to be rejected as an error")
	}
	if _, err := cli.ExportRulesYAML(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
	if _, err := cli.DoctorWithLang(context.Background(), "zh-CN"); err != nil {
		t.Fatalf("DoctorWithLang failed: %v", err)
	}
	if loc, err := cli.LocalesWithLang(context.Background(), "ja-JP"); err != nil || loc.Active != "ja-JP" {
		t.Fatalf("LocalesWithLang unexpected: %+v err=%v", loc, err)
	}

	var got []EventEnvelope
	if err := cli.StreamEvents(context.Background(), 0, func(ev EventEnvelope) error {
		got = append(got, ev)
		return nil
	}); err != nil {
		t.Fatalf("StreamEvents failed: %v", err)
	}
	if len(got) != 1 || got[0].Seq != 7 || got[0].Type != "snapshot.ready" {
		t.Fatalf("expected trailing EOF SSE event to be flushed, got %+v", got)
	}
}
