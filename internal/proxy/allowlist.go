package proxy

import (
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

// Allowlist implements fail-closed MITM domain matching.
type Allowlist struct {
	allowAll  bool
	exact     map[string]bool
	wildcards []string // stored as ".example.com"
}

// NewAllowlist constructs a fail-closed matcher. When allowAll is false and entries is empty,
// zero domains are decrypted (all traffic tunnels untouched).
func NewAllowlist(allowAll bool, entries []string) *Allowlist {
	al := &Allowlist{
		allowAll: allowAll,
		exact:    make(map[string]bool, len(entries)),
	}
	for _, raw := range entries {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if d == "" || d == "*" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			suffix := d[1:] // ".example.com"
			if netguard.IsValidDNSName(d[2:]) {
				al.wildcards = append(al.wildcards, suffix)
			}
		} else if netguard.IsValidDNSName(d) {
			al.exact[d] = true
		}
	}
	return al
}

// Count returns the number of configured allowlist entries.
func (a *Allowlist) Count() int {
	if a == nil {
		return 0
	}
	return len(a.exact) + len(a.wildcards)
}

// Allowed returns true if host is a valid concrete DNS hostname permitted to be TLS-terminated by the MITM proxy.
func (a *Allowlist) Allowed(host string) bool {
	if a == nil {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	// Strictly require a valid RFC 1035 concrete hostname: rejects empty strings, wildcards,
	// raw IP literals, whitespace, control characters, and malformed labels even when allowAll=true.
	if !netguard.IsValidDNSName(host) {
		return false
	}
	if a.allowAll {
		return true
	}
	if a.exact[host] {
		return true
	}
	for _, suffix := range a.wildcards {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}
