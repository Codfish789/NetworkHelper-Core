package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

const (
	MaxRequestLineBytes      = 8 * 1024        // 8 KiB
	MaxHeaderLineBytes       = 64 * 1024       // 64 KiB
	MaxHeaderTotalBytes      = 1 * 1024 * 1024 // 1 MiB
	MaxHeaderLines           = 256
	maxTLSRecordPayloadBytes = 16384 // RFC 8446 §5.1 maximum TLSPlaintext record fragment length
	maxClientHelloBytes      = 32 * 1024
	maxHTTPMethodPeek        = 24
)

// ErrHeaderBudgetExceeded indicates an HTTP/1.x request violated header size or count limits (HTTP 431).
var ErrHeaderBudgetExceeded = errors.New("HTTP request header budget exceeded")

// ReadBoundedHTTPRequest reads an HTTP/1.x request from br while strictly enforcing
// request-line, single-header-line, total-header-block, and header-line-count limits.
// The returned request's Body reads directly from br so large uploads and chunked bodies remain unbounded.
func ReadBoundedHTTPRequest(br *bufio.Reader) (*http.Request, error) {
	var rawHeader bytes.Buffer
	lineIdx := 0

	for {
		line, err := readLineLimited(br, maxLineBudget(lineIdx))
		if err != nil {
			if errors.Is(err, ErrHeaderBudgetExceeded) {
				return nil, err
			}
			return nil, err
		}
		if rawHeader.Len()+len(line) > MaxHeaderTotalBytes {
			return nil, fmt.Errorf("%w: total header block exceeds %d bytes", ErrHeaderBudgetExceeded, MaxHeaderTotalBytes)
		}
		rawHeader.Write(line)

		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if lineIdx == 0 {
				return nil, io.EOF
			}
			break
		}
		if lineIdx > 0 {
			if lineIdx > MaxHeaderLines {
				return nil, fmt.Errorf("%w: header line count exceeds %d", ErrHeaderBudgetExceeded, MaxHeaderLines)
			}
		}
		lineIdx++
	}

	// Parse ONLY the bounded header block so http.ReadRequest never reads ahead from br
	// (preventing byte loss on HTTP/1.1 keep-alive pipelining or WebSocket upgrade frames).
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawHeader.Bytes())))
	if err != nil {
		return nil, err
	}
	// Re-attach request body directly to br at the exact first body byte.
	if len(req.TransferEncoding) > 0 && strings.EqualFold(req.TransferEncoding[0], "chunked") {
		req.Body = io.NopCloser(httputil.NewChunkedReader(br))
	} else if req.ContentLength > 0 {
		req.Body = io.NopCloser(io.LimitReader(br, req.ContentLength))
	} else {
		req.Body = http.NoBody
	}
	return req, nil
}

// ReadBoundedHTTPResponse reads an HTTP/1.x response header block from br while strictly enforcing
// status-line, single-header-line, total-header-block, and header-line-count limits, without
// reading ahead past \r\n\r\n so upgraded WebSocket frames remaining in br are never lost.
func ReadBoundedHTTPResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	var rawHeader bytes.Buffer
	lineIdx := 0

	for {
		line, err := readLineLimited(br, maxLineBudget(lineIdx))
		if err != nil {
			return nil, err
		}
		if rawHeader.Len()+len(line) > MaxHeaderTotalBytes {
			return nil, fmt.Errorf("%w: total response header block exceeds %d bytes", ErrHeaderBudgetExceeded, MaxHeaderTotalBytes)
		}
		rawHeader.Write(line)

		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if lineIdx == 0 {
				return nil, io.EOF
			}
			break
		}
		if lineIdx > 0 && lineIdx > MaxHeaderLines {
			return nil, fmt.Errorf("%w: response header line count exceeds %d", ErrHeaderBudgetExceeded, MaxHeaderLines)
		}
		lineIdx++
	}

	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(rawHeader.Bytes())), req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols ||
		(resp.StatusCode >= 100 && resp.StatusCode < 200) ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified ||
		(req != nil && req.Method == http.MethodHead) {
		resp.Body = http.NoBody
		return resp, nil
	}
	if len(resp.TransferEncoding) > 0 && strings.EqualFold(resp.TransferEncoding[0], "chunked") {
		resp.Body = io.NopCloser(httputil.NewChunkedReader(br))
	} else if resp.ContentLength > 0 {
		resp.Body = io.NopCloser(io.LimitReader(br, resp.ContentLength))
	} else if resp.ContentLength == 0 {
		resp.Body = http.NoBody
	} else {
		resp.Body = io.NopCloser(br)
	}
	return resp, nil
}

func maxLineBudget(lineIdx int) int {
	if lineIdx == 0 {
		return MaxRequestLineBytes
	}
	return MaxHeaderLineBytes
}

func readLineLimited(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > limit {
			return nil, fmt.Errorf("%w: single line exceeds %d bytes", ErrHeaderBudgetExceeded, limit)
		}
		line = append(line, frag...)
		if err == nil {
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return nil, err
	}
}

// isRFC9110TokenChar reports whether c is a valid RFC 9110 §5.6.2 HTTP token character (tchar).
func isRFC9110TokenChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

// LooksLikeHTTP returns true if the peeked initial bytes look like an HTTP/1.x request line:
// a valid RFC 9110 method token (1..23 tchars) followed by SP or HTAB. Routing any
// <tchar+><SP|HTAB> prefix (including malformed double-space "GET  /" or tab-delimited
// "GET\t/") into bounded HTTP inspection ensures malformed HTTP lines are rejected instead
// of bypassing policy via raw TLS bridging.
func LooksLikeHTTP(peek []byte) bool {
	if len(peek) < 2 {
		return false
	}
	sep := -1
	for i := 0; i < len(peek) && i < maxHTTPMethodPeek; i++ {
		if peek[i] == ' ' || peek[i] == '\t' {
			sep = i
			break
		}
		if !isRFC9110TokenChar(peek[i]) {
			return false
		}
	}
	return sep >= 1
}

// peekHTTPPrefix safely inspects up to maxHTTPMethodPeek (24) bytes from br without hanging
// short non-HTTP TLS protocols: after the first read fills bufio's buffer, it returns immediately
// whenever a space, a non-token byte, or 24 bytes are already buffered; it only waits for
// additional bytes when the buffered prefix consists purely of RFC 9110 token characters (e.g.
// a fragmented HTTP method line).
func peekHTTPPrefix(br *bufio.Reader) ([]byte, error) {
	if _, err := br.Peek(1); err != nil {
		return nil, err
	}
	for {
		avail := br.Buffered()
		if avail > maxHTTPMethodPeek {
			avail = maxHTTPMethodPeek
		}
		peek, err := br.Peek(avail)
		if len(peek) == 0 {
			return nil, err
		}
		if len(peek) >= maxHTTPMethodPeek {
			return peek, nil
		}
		// Decisive termination: either we saw SP (end of potential method token) or a non-tchar
		// (binary protocol, leading CRLF, etc.), so return immediately without blocking further.
		for _, c := range peek {
			if c == ' ' || !isRFC9110TokenChar(c) {
				return peek, nil
			}
		}
		// All bytes seen so far are pure HTTP method token chars (< maxHTTPMethodPeek):
		// wait for at least one more byte to see whether a space or non-token follows.
		if _, err := br.Peek(len(peek) + 1); err != nil {
			// If EOF arrives cleanly on a short non-HTTP stream, return what we have;
			// on read timeout, propagate the error so stalled partial tokens cannot bypass HTTP checks.
			if errors.Is(err, io.EOF) {
				availNow := br.Buffered()
				if availNow > maxHTTPMethodPeek {
					availNow = maxHTTPMethodPeek
				}
				rem, _ := br.Peek(availNow)
				return rem, nil
			}
			return nil, err
		}
	}
}

// isLeadingCRLFOrHTTP2Preface detects malformed leading whitespace/CRLF or HTTP/2 cleartext preface
// so it cannot smuggle past HTTP inspection into raw TLS bridging.
func isLeadingCRLFOrHTTP2Preface(peek []byte) bool {
	if len(peek) == 0 {
		return false
	}
	if peek[0] == '\r' || peek[0] == '\n' || peek[0] == ' ' || peek[0] == '\t' {
		return true
	}
	return strings.HasPrefix(string(peek), "PRI ") || strings.HasPrefix(string(peek), "PRI\t")
}

func hasConnectionToken(h http.Header, token string) bool {
	if h == nil {
		return false
	}
	for _, val := range h.Values("Connection") {
		for _, part := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// PeekClientHelloSNI reads and buffers one or more fragmented TLS ClientHello handshake records
// from r (up to maxClientHelloBytes) without consuming them from the returned replay bytes.
func PeekClientHelloSNI(r io.Reader) (sni string, replay []byte, err error) {
	var hsPayload []byte
	expectedHSLen := -1

	for len(replay) < maxClientHelloBytes {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if len(replay) > 0 {
				return parseSNIFromClientHello(hsPayload), replay, nil
			}
			return "", nil, err
		}
		replay = append(replay, hdr[:]...)
		// Record type 22 = Handshake.
		if hdr[0] != 22 {
			return "", replay, nil
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > maxTLSRecordPayloadBytes || len(replay)+recLen > maxClientHelloBytes {
			return "", replay, nil
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return "", replay, err
		}
		replay = append(replay, payload...)
		hsPayload = append(hsPayload, payload...)

		if expectedHSLen < 0 && len(hsPayload) >= 4 {
			if hsPayload[0] != 0x01 {
				return "", replay, nil
			}
			expectedHSLen = 4 + (int(hsPayload[1])<<16 | int(hsPayload[2])<<8 | int(hsPayload[3]))
		}
		if expectedHSLen > 0 && len(hsPayload) >= expectedHSLen {
			break
		}
	}
	return parseSNIFromClientHello(hsPayload), replay, nil
}

func parseSNIFromClientHello(data []byte) string {
	// Handshake header: 1 byte type (0x01=ClientHello) + 3 bytes length.
	if len(data) < 4 || data[0] != 0x01 {
		return ""
	}
	pos := 4
	// ClientVersion (2) + Random (32).
	if pos+34 > len(data) {
		return ""
	}
	pos += 34

	// SessionID
	if pos+1 > len(data) {
		return ""
	}
	sessLen := int(data[pos])
	pos += 1 + sessLen

	// CipherSuites
	if pos+2 > len(data) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen

	// CompressionMethods
	if pos+1 > len(data) {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen

	// Extensions
	if pos+2 > len(data) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(data) {
		extTotal = len(data) - pos
	}
	end := pos + extTotal

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 { // server_name extension
			ext := data[pos : pos+extLen]
			if len(ext) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			p := 2
			if p+listLen > len(ext) {
				listLen = len(ext) - p
			}
			for p+3 <= 2+listLen {
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if p+nameLen > len(ext) {
					break
				}
				if nameType == 0x00 { // host_name
					cand := strings.ToLower(strings.TrimSuffix(string(ext[p:p+nameLen]), "."))
					if !netguard.IsValidDNSName(cand) {
						return ""
					}
					return cand
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}
