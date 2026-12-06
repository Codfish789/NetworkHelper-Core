package redact

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	embeddedURLRe        = regexp.MustCompile(`(?i)\b(?:https?|wss?|socks5h?)://[^\s"'<>)\]]+`)
	malformedURLSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	malformedURLUserRe   = regexp.MustCompile(`(?s)://[^/?#]*@`)
	malformedURLQueryRe  = regexp.MustCompile(`(?s)\?[^#]*`)
	malformedURLFragRe   = regexp.MustCompile(`(?s)#.*`)
	embeddedAuthHeaderRe = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+`)
	embeddedBearerRe     = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	embeddedQuerySecRe   = regexp.MustCompile(`(?i)([?&](?:ticket|token|access[_-]?token|refresh[_-]?token|session|sig|signature|secret|key|api[_-]?key|x-api-key|password|passwd|pwd|pass|auth|jwt)=)[^&\s"'<>)\]]+`)

	keyNormalizer = strings.NewReplacer("-", "", "_", "", " ", "")

	sensitiveKeySubstrings = []string{
		"secret",
		"token",
		"password",
		"passwd",
		"apikey",
		"authorization",
		"cookie",
		"credential",
		"privatekey",
		"ticket",
		"bearer",
		"jwt",
		"session",
	}
)

// URL redacts userinfo credentials, query parameters, and fragments from a URL string.
// If url.Parse fails on a scheme://... input (e.g. malformed percent-escape or port),
// a fail-closed fallback strips userinfo, query parameters, and fragments so secrets never leak.
func URL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		if scrubbed, changed := redactMalformedURL(trimmed); changed {
			return scrubbed
		}
		return raw
	}
	if u.Scheme == "" {
		return raw
	}
	changed := false
	if u.User != nil {
		u.User = nil
		changed = true
	}
	if u.RawQuery != "" {
		u.RawQuery = "redacted"
		changed = true
	}
	if u.Fragment != "" {
		u.Fragment = ""
		changed = true
	}
	if !changed {
		return raw
	}
	return u.String()
}

func redactMalformedURL(trimmed string) (string, bool) {
	if !malformedURLSchemeRe.MatchString(trimmed) {
		return trimmed, false
	}
	out := malformedURLUserRe.ReplaceAllString(trimmed, "://")
	out = malformedURLQueryRe.ReplaceAllString(out, "?redacted")
	out = malformedURLFragRe.ReplaceAllString(out, "")
	return out, out != trimmed
}

// Text redacts credentials, query parameters, and fragments inside embedded URLs
// (http/https/ws/wss/socks5/socks5h, case-insensitive), sensitive relative query params,
// Authorization: Bearer/Basic headers, and inline Bearer tokens from text strings.
func Text(text string) string {
	if text == "" {
		return ""
	}
	scrubbed := embeddedURLRe.ReplaceAllStringFunc(text, func(match string) string {
		trimmed := strings.TrimRight(match, ",.;:")
		suffix := match[len(trimmed):]
		return URL(trimmed) + suffix
	})
	scrubbed = embeddedQuerySecRe.ReplaceAllString(scrubbed, "${1}[redacted]")
	scrubbed = embeddedAuthHeaderRe.ReplaceAllString(scrubbed, "${1}[redacted]")
	scrubbed = embeddedBearerRe.ReplaceAllString(scrubbed, "Bearer [redacted]")
	return scrubbed
}

// IsSensitiveFieldKey reports whether a structured field/header key name likely holds sensitive material.
func IsSensitiveFieldKey(key string) bool {
	norm := keyNormalizer.Replace(strings.ToLower(strings.TrimSpace(key)))
	if norm == "" {
		return false
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

// Any recursively scrubs sensitive keys and embedded secrets from arbitrary Go values.
func Any(v any) any {
	return anyDepth(v, 0)
}

func anyDepth(v any, depth int) any {
	if v == nil {
		return nil
	}
	if depth > 8 {
		return "[redacted:max-depth]"
	}
	switch val := v.(type) {
	case string:
		return Text(val)
	case []byte:
		if val == nil {
			return nil
		}
		return Text(string(val))
	case bool, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64,
		time.Time, time.Duration:
		return val
	case error:
		if val == nil {
			return nil
		}
		return Text(val.Error())
	case map[string]any:
		return mapDepth(val, depth+1)
	case map[string]string:
		if len(val) == 0 {
			return nil
		}
		cp := make(map[string]string, len(val))
		for k, s := range val {
			if IsSensitiveFieldKey(k) {
				cp[k] = "[redacted]"
				continue
			}
			cp[k] = Text(s)
		}
		return cp
	case http.Header:
		return scrubMultiMap(map[string][]string(val))
	case map[string][]string:
		return scrubMultiMap(val)
	case []string:
		if val == nil {
			return nil
		}
		cp := make([]string, len(val))
		for i, s := range val {
			cp[i] = Text(s)
		}
		return cp
	case []any:
		if val == nil {
			return nil
		}
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = anyDepth(elem, depth+1)
		}
		return cp
	case fmt.Stringer:
		return Text(val.String())
	default:
		if raw, err := json.Marshal(v); err == nil {
			var generic any
			if json.Unmarshal(raw, &generic) == nil {
				return anyDepth(generic, depth+1)
			}
		}
		return Text(fmt.Sprint(v))
	}
}

func scrubMultiMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	cp := make(map[string][]string, len(in))
	for k, list := range in {
		if IsSensitiveFieldKey(k) {
			cp[k] = []string{"[redacted]"}
			continue
		}
		vals := make([]string, len(list))
		for i, s := range list {
			vals[i] = Text(s)
		}
		cp[k] = vals
	}
	return cp
}

// Map clones and scrubs a structured field map.
func Map(in map[string]any) map[string]any {
	return mapDepth(in, 0)
}

func mapDepth(in map[string]any, depth int) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if IsSensitiveFieldKey(k) {
			out[k] = "[redacted]"
			continue
		}
		out[k] = anyDepth(v, depth+1)
	}
	return out
}
