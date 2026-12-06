package proxy

import (
	"crypto/x509"
	"os"
	"strings"
)

var linuxCABundlePaths = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
}

// loadCertPoolFromPaths loads CA certificates freshly from disk into a new x509.CertPool
// (avoiding Go's process-cached x509.SystemCertPool so live OS trust updates are reflected immediately).
func loadCertPoolFromPaths(paths []string) (*x509.CertPool, bool) {
	pool := x509.NewCertPool()
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) == 0 {
			continue
		}
		if pool.AppendCertsFromPEM(raw) {
			return pool, true
		}
	}
	return nil, false
}

// nssHasSSLTrustAttr parses `certutil -L` output and reports whether an exact nickname entry
// carries SSL CA trust attributes ('C' or 'T' without 'p' distrust) in the first trust triad.
// Requiring trailing horizontal whitespace immediately after nick and a single trailing trust
// attribute token prevents longer nicknames sharing the prefix from producing false positives.
func nssHasSSLTrustAttr(listOutput, nick string) bool {
	if nick == "" {
		return false
	}
	for _, line := range strings.Split(listOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, nick) {
			continue
		}
		rest := trimmed[len(nick):]
		if len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) != 1 {
			continue
		}
		trust := fields[0]
		sslPart := strings.Split(trust, ",")[0]
		if strings.ContainsAny(sslPart, "CT") && !strings.Contains(sslPart, "p") {
			return true
		}
	}
	return false
}
