package proxy

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Verifies ROB-01: ReadBoundedHTTPRequest must NEVER consume bytes past \r\n\r\n
// into an internal throwaway bufio.Reader buffer (preserving pipelined requests & WebSocket frames).
func TestReadBoundedHTTPRequestPreservesTrailingBytes(t *testing.T) {
	wire := "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nWS_FRAME_PAYLOAD_12345"
	br := bufio.NewReader(strings.NewReader(wire))

	req, err := ReadBoundedHTTPRequest(br)
	if err != nil {
		t.Fatalf("ReadBoundedHTTPRequest failed: %v", err)
	}
	if req.Method != http.MethodGet || req.Host != "example.com" {
		t.Fatalf("unexpected parsed request: %s %s", req.Method, req.Host)
	}

	remaining, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read remaining bytes: %v", err)
	}
	if string(remaining) != "WS_FRAME_PAYLOAD_12345" {
		t.Fatalf("trailing WebSocket bytes corrupted/lost: got %q", string(remaining))
	}
}

func TestReadBoundedHTTPRequestKeepAliveTwoRequests(t *testing.T) {
	wire := "GET /one HTTP/1.1\r\nHost: a.example\r\n\r\nPOST /two HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello"
	br := bufio.NewReader(strings.NewReader(wire))

	req1, err := ReadBoundedHTTPRequest(br)
	if err != nil || req1.URL.Path != "/one" {
		t.Fatalf("first request failed: %v %+v", err, req1)
	}
	req2, err := ReadBoundedHTTPRequest(br)
	if err != nil || req2.URL.Path != "/two" {
		t.Fatalf("second pipelined request failed: %v %+v", err, req2)
	}
	body, err := io.ReadAll(req2.Body)
	if err != nil || string(body) != "hello" {
		t.Fatalf("second request body mismatch: got %q err=%v", string(body), err)
	}
}

func TestStripHopByHopHeaders(t *testing.T) {
	h := http.Header{
		"Connection":       []string{"keep-alive, X-Custom-Hop"},
		"Keep-Alive":       []string{"timeout=5"},
		"Proxy-Connection": []string{"keep-alive"},
		"X-Custom-Hop":     []string{"remove-me"},
		"X-Keep-Me":        []string{"preserve"},
	}
	stripHopByHopHeaders(h)
	for _, k := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "X-Custom-Hop"} {
		if h.Get(k) != "" {
			t.Fatalf("expected hop-by-hop header %s to be stripped", k)
		}
	}
	if h.Get("X-Keep-Me") != "preserve" {
		t.Fatalf("end-to-end header X-Keep-Me was unexpectedly modified")
	}
}
