package redact

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type customSecretStringer struct{ raw string }

func (c customSecretStringer) String() string { return c.raw }

type customPayloadStruct struct {
	Host       string `json:"host"`
	APIToken   string `json:"api_token"`
	BackendURL string `json:"backendUrl"`
}

func TestBroadenedSecretScrubbing(t *testing.T) {
	// Multi-scheme case-insensitive URLs and extended query parameter redaction.
	text := strings.Join([]string{
		"HTTPS://alice:pw123@example.com/a?access_token=tokAAA#frag",
		"WSS://ws.example.com/stream?jwt=jwtBBB",
		"socks5://proxyuser:proxypass@1.2.3.4:1080",
		"SOCKS5H://u2:p2@proxy.example.com:1080",
		"/api/v1/events?ticket=tktCCC&refresh_token=refDDD&session=sessEEE&sig=sigFFF&signature=sigGGG&pwd=pwdHHH&pass=passIII&x-api-key=keyJJJ",
	}, " | ")
	scrubbed := Text(text)
	for _, leaked := range []string{"pw123", "tokAAA", "jwtBBB", "proxypass", "p2", "tktCCC", "refDDD", "sessEEE", "sigFFF", "sigGGG", "pwdHHH", "passIII", "keyJJJ"} {
		if strings.Contains(scrubbed, leaked) {
			t.Fatalf("Text() leaked %q in: %s", leaked, scrubbed)
		}
	}

	// Normalized sensitive key substring matching.
	for _, sensitive := range []string{
		"X-Api-Key", "custom_secret_val", "userPassword", "my_passwd", "Authorization",
		"Set-Cookie", "clientCredential", "private_key_pem", "PrivateKey", "sseTicket", "access_token",
	} {
		if !IsSensitiveFieldKey(sensitive) {
			t.Fatalf("expected %q to be classified as sensitive field key", sensitive)
		}
	}
	for _, safe := range []string{"host", "method", "path", "status", "durationMs", "entries", "ruleId"} {
		if IsSensitiveFieldKey(safe) {
			t.Fatalf("expected %q NOT to be classified as sensitive field key", safe)
		}
	}

	// http.Header, map[string][]string, fmt.Stringer, and struct fallback.
	hdr := http.Header{
		"Authorization": []string{"Bearer hdrSecret12345"},
		"X-Api-Key":     []string{"hdrKey67890"},
		"X-Trace":       []string{"https://u:p@trace.example.com/?token=traceSecret"},
	}
	out := Map(map[string]any{
		"headers":  hdr,
		"multi":    map[string][]string{"Cookie": {"sid=cookieSecret"}},
		"stringer": customSecretStringer{raw: "failed wss://u:strSecret@host/ws?sig=strSig"},
		"payload":  customPayloadStruct{Host: "ok.example.com", APIToken: "structTok999", BackendURL: "https://u:structPass@api.example.com/?jwt=structJWT"},
	})
	// Check zero sensitive strings anywhere in scrubbed result.
	flat := strings.Join([]string{
		out["stringer"].(string),
		strings.Join(out["headers"].(map[string][]string)["Authorization"], ","),
		strings.Join(out["headers"].(map[string][]string)["X-Api-Key"], ","),
		strings.Join(out["headers"].(map[string][]string)["X-Trace"], ","),
		strings.Join(out["multi"].(map[string][]string)["Cookie"], ","),
	}, " ")
	pmap := out["payload"].(map[string]any)
	flat += " " + pmap["api_token"].(string) + " " + pmap["backendUrl"].(string)
	for _, leaked := range []string{"hdrSecret12345", "hdrKey67890", "traceSecret", "cookieSecret", "strSecret", "strSig", "structTok999", "structPass", "structJWT"} {
		if strings.Contains(flat, leaked) {
			t.Fatalf("Map() leaked %q in: %s", leaked, flat)
		}
	}
	if pmap["host"] != "ok.example.com" {
		t.Fatalf("expected non-sensitive struct field preserved, got %+v", pmap)
	}
}

func TestMalformedURLByteSliceAndMaxDepthFailClosed(t *testing.T) {
	// 1. Malformed URLs that fail url.Parse must fail closed and never leak credentials, query, or fragment.
	cases := []struct {
		in     string
		want   string
		forbid []string
	}{
		{
			in:     "https://alice:p%ss@example.com/sub",
			want:   "https://example.com/sub",
			forbid: []string{"alice", "p%ss"},
		},
		{
			in:     "https://u:pass@host:badport?k=secretVal#secretFrag",
			want:   "https://host:badport?redacted",
			forbid: []string{"u:pass", "pass", "secretVal", "secretFrag"},
		},
		{
			in:     "https://alice:p@ss%zz@example.com/sub?token=abc#frag",
			want:   "https://example.com/sub?redacted",
			forbid: []string{"alice", "p@ss", "abc", "frag"},
		},
	}
	for _, tc := range cases {
		got := URL(tc.in)
		if got != tc.want {
			t.Fatalf("URL(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, bad := range tc.forbid {
			if strings.Contains(got, bad) {
				t.Fatalf("URL(%q) leaked %q in %q", tc.in, bad, got)
			}
		}
		embedded := Text("request failed: " + tc.in + ".")
		for _, bad := range tc.forbid {
			if strings.Contains(embedded, bad) {
				t.Fatalf("Text() leaked %q for malformed URL %q in %q", bad, tc.in, embedded)
			}
		}
	}

	// Non-URL string remains unchanged.
	if got := URL("plain-text-not-a-url"); got != "plain-text-not-a-url" {
		t.Fatalf("expected non-URL preserved, got %q", got)
	}

	// 2. []byte must be scrubbed as text rather than base64-encoded past Text().
	rawBytes := []byte("Authorization: Bearer rawByteSecret12345 https://u:bytePass@example.com/?token=byteTok")
	scrubbedBytes, ok := Any(rawBytes).(string)
	if !ok {
		t.Fatalf("expected Any([]byte) to return scrubbed string, got %T", Any(rawBytes))
	}
	for _, bad := range []string{"rawByteSecret12345", "bytePass", "byteTok"} {
		if strings.Contains(scrubbedBytes, bad) {
			t.Fatalf("Any([]byte) leaked %q in %q", bad, scrubbedBytes)
		}
	}

	// 3. Nesting past depth 8 must fail closed with "[redacted:max-depth]" instead of returning unscrubbed data.
	deep := map[string]any{"secret": "deepNestedSecret999", "note": "Bearer deepNestedToken999"}
	for i := 0; i < 12; i++ {
		deep = map[string]any{"next": deep}
	}
	out := Map(deep)
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal deep redacted map: %v", err)
	}
	if strings.Contains(string(encoded), "deepNestedSecret999") || strings.Contains(string(encoded), "deepNestedToken999") {
		t.Fatalf("Map() failed open past max depth and leaked secrets: %s", string(encoded))
	}
	if !strings.Contains(string(encoded), "[redacted:max-depth]") {
		t.Fatalf("expected [redacted:max-depth] marker in deeply nested map, got: %s", string(encoded))
	}
}
