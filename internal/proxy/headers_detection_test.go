package proxy

import (
	"bufio"
	"bytes"
	"testing"
)

func TestLooksLikeHTTPExtendedMethodsAndNonHTTP(t *testing.T) {
	httpCases := []string{
		"GET / HTTP/1.1\r\n",
		"CONNECT example.com:443 HTTP/1.1\r\n",
		"PROPFIND /dav/ HTTP/1.1\r\n",
		"PROPPATCH /dav/ HTTP/1.1\r\n",
		"CHECKOUT /svn/ HTTP/1.1\r\n",
		"VERSION-CONTROL /svn/ HTTP/1.1\r\n",
	}
	for _, sample := range httpCases {
		br := bufio.NewReader(bytes.NewBufferString(sample))
		peek, err := peekHTTPPrefix(br)
		if err != nil {
			t.Fatalf("peekHTTPPrefix(%q) failed: %v", sample, err)
		}
		if !LooksLikeHTTP(peek) {
			t.Fatalf("expected LooksLikeHTTP=true for %q (peek=%q)", sample, string(peek))
		}
	}

	// Short binary TLS/non-HTTP payloads must return immediately without blocking for 8+ bytes.
	nonHTTP := [][]byte{
		{0x00, 0x01, 0x02},
		{0x16, 0x03, 0x01, 0x00},
		[]byte("\r\nGET / HTTP/1.1\r\n"),
	}
	for _, raw := range nonHTTP {
		br := bufio.NewReader(bytes.NewReader(raw))
		peek, err := peekHTTPPrefix(br)
		if err != nil {
			t.Fatalf("peekHTTPPrefix(%x) failed: %v", raw, err)
		}
		if LooksLikeHTTP(peek) {
			t.Fatalf("expected LooksLikeHTTP=false for %x", raw)
		}
	}
}
