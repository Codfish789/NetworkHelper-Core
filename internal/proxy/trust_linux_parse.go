package proxy

import (
	"crypto/x509"
	"fmt"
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

// certTrustedInBundle checks whether cert verifies against a freshly loaded PEM bundle on disk.
func certTrustedInBundle(cert *x509.Certificate, bundlePaths []string) (verified bool, bundleFound bool) {
	if cert == nil {
		return false, false
	}
	pool, ok := loadCertPoolFromPaths(bundlePaths)
	if !ok {
		return false, false
	}
	_, verr := cert.Verify(x509.VerifyOptions{Roots: pool})
	return verr == nil, true
}

// inspectLinuxAnchorAndBundle inspects both the Linux anchor file and compiled OS trust bundles,
// ensuring orphaned CA certs still active in the compiled bundle are reported as trusted even when
// the anchor file is absent or holds a different certificate.
func inspectLinuxAnchorAndBundle(anchor string, bundlePaths []string, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	raw, err := os.ReadFile(anchor)
	if err != nil {
		if pair != nil && pair.Cert != nil {
			if verified, _ := certTrustedInBundle(pair.Cert, bundlePaths); verified {
				if os.IsNotExist(err) {
					return true, false, fmt.Sprintf("Certificate is still active in compiled system trust bundle despite missing anchor %s (run ca remove or update-ca-certificates --fresh)", anchor)
				}
				return true, false, fmt.Sprintf("Certificate is active in compiled system trust bundle (anchor %s unreadable: %v)", anchor, err)
			}
		}
		if os.IsNotExist(err) {
			return false, false, "Not installed in Linux system CA anchors"
		}
		return false, false, fmt.Sprintf("Failed to inspect %s: %v", anchor, err)
	}
	if pair == nil || strings.TrimSpace(string(raw)) != strings.TrimSpace(string(pair.CertPEM)) {
		if pair != nil && pair.Cert != nil {
			if verified, _ := certTrustedInBundle(pair.Cert, bundlePaths); verified {
				return true, false, fmt.Sprintf("Certificate is still active in compiled system trust bundle despite anchor %s holding a different certificate", anchor)
			}
		}
		return false, false, fmt.Sprintf("Anchor %s holds a different certificate", anchor)
	}
	// Verify the anchor is actually compiled into the active OS certificate bundle on disk
	// (avoiding Go's process-cached x509.SystemCertPool so live install/rotate reflects immediately).
	if pair.Cert != nil {
		if verified, found := certTrustedInBundle(pair.Cert, bundlePaths); found && !verified {
			return false, false, fmt.Sprintf("Anchor %s exists on disk but is not active in system trust bundle (run update-ca-certificates/update-ca-trust)", anchor)
		}
	}
	return true, false, fmt.Sprintf("Installed and verified in system trust bundle (%s)", anchor)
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
