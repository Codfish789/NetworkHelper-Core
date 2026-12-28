package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestMutationLimitDeliversRetryMetadata(t *testing.T) {
	const secret = "mutation-response-test"
	s := NewServer(Options{
		Daemon: newControlTestDaemon(t),
		Secret: secret,
		RateLimits: RateLimitConfig{
			MutationBurst:  1,
			MutationWindow: time.Minute,
		},
	})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 8 * time.Second
	post := func(t *testing.T, body io.Reader) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/rules/restore", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		req.Header.Set("Authorization", "Bearer "+secret)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	check := func(t *testing.T, res *http.Response) {
		t.Helper()
		defer res.Body.Close()
		var envelope v1.ErrorEnvelope
		if err := json.NewDecoder(res.Body).Decode(&envelope); err != nil {
			t.Fatal(err)
		}
		wait, err := strconv.Atoi(res.Header.Get("Retry-After"))
		e := envelope.Error
		if res.StatusCode != http.StatusTooManyRequests || err != nil || wait < 1 ||
			e.Code != v1.ErrCodeRateLimited || !e.Retryable || e.Details["retryAfterSec"] != float64(wait) {
			t.Fatalf("unexpected %d retry-after=%d error=%+v", res.StatusCode, wait, e)
		}
	}
	// Consume one token without modifying any rules.
	first := post(t, strings.NewReader("{}"))
	first.Body.Close()
	if first.StatusCode != http.StatusBadRequest {
		t.Fatalf("initial request returned %d", first.StatusCode)
	}
	t.Run("small", func(t *testing.T) {
		check(t, post(t, strings.NewReader("{}")))
	})
	t.Run("full restore", func(t *testing.T) {
		check(t, post(t, strings.NewReader(strings.Repeat(" ", maxRuleRestoreBytes))))
	})
	t.Run("chunked", func(t *testing.T) {
		check(t, post(t, io.NopCloser(strings.NewReader(strings.Repeat(" ", 512<<10)))))
	})
	// Sending headers separately lets the test observe an unwanted interim
	// 100 response, or a server that waits indefinitely for a stalled upload.
	for _, tc := range []struct{ name, extra string }{
		{"expect continue", "Expect: 100-continue\r\n"},
		{"stalled sender", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err = fmt.Fprintf(conn, "POST /api/v1/rules/restore HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: 32\r\nConnection: close\r\n%s\r\n", srv.Listener.Addr(), secret, tc.extra)
			if err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			check(t, res)
		})
	}
}

type mutationDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *mutationDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestMutationLimitReadBounds(t *testing.T) {
	input := make([]byte, maxRuleImportBytes+10)
	for _, tc := range []struct {
		name     string
		length   int64
		consumed int
	}{
		{"known oversized", int64(len(input)), 0},
		{"unknown oversized", -1, maxRuleImportBytes + 1},
		{"complete", 20, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := input
			if tc.length > 0 {
				data = input[:tc.length]
			}
			body := bytes.NewReader(data)
			r := httptest.NewRequest(http.MethodPost, "/api/v1/rules/import", body)
			r.ContentLength = tc.length
			w := &mutationDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			drainRejectedMutation(w, r)
			if n := len(data) - body.Len(); n != tc.consumed {
				t.Fatalf("read %d bytes, want %d", n, tc.consumed)
			}
			complete := body.Len() == 0
			if w.deadline.IsZero() != complete || (w.Header().Get("Connection") == "close") == complete {
				t.Fatalf("unexpected deadline or connection policy, complete=%v", complete)
			}
		})
	}
}
