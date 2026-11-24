package proxy

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

// SNIStrategy selects which TLS ClientHello ServerName is sent upstream while ALWAYS
// verifying the peer certificate chain against the real requested hostname.
type SNIStrategy struct {
	mode     string // auto | real | random | empty
	insecure bool
	rootCAs  *x509.CertPool

	mu    sync.RWMutex
	cache map[string]string // domain -> last working mode ("real" | "random" | "empty")
}

// NewSNIStrategy constructs an adaptive upstream SNI strategy engine.
func NewSNIStrategy(mode string, insecure bool, rootCAs *x509.CertPool) *SNIStrategy {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "real", "random", "empty", "auto":
	default:
		mode = "auto"
	}
	return &SNIStrategy{
		mode:     mode,
		insecure: insecure,
		rootCAs:  rootCAs,
		cache:    make(map[string]string),
	}
}

// AttemptOrder returns the ordered SNI modes to try for realDomain.
// Under "auto", anti-SNI decoy/empty modes are tried before real SNI so SNI Guard
// actively prevents SNI DPI resets from the first handshake while still verifying realDomain certs.
func (s *SNIStrategy) AttemptOrder(realDomain string) []string {
	if s.mode != "auto" {
		return []string{s.mode}
	}
	key := strings.ToLower(strings.TrimSpace(realDomain))
	s.mu.RLock()
	cached := s.cache[key]
	s.mu.RUnlock()

	base := []string{"random", "empty", "real"}
	if cached == "" || cached == "random" {
		return base
	}
	out := []string{cached}
	for _, m := range base {
		if m != cached {
			out = append(out, m)
		}
	}
	return out
}

const maxSNICacheEntries = 512

// RecordSuccess remembers a working SNI mode for realDomain under auto mode.
func (s *SNIStrategy) RecordSuccess(realDomain, mode string) {
	if s.mode != "auto" {
		return
	}
	s.mu.Lock()
	if len(s.cache) >= maxSNICacheEntries {
		clear(s.cache)
	}
	s.cache[strings.ToLower(strings.TrimSpace(realDomain))] = mode
	s.mu.Unlock()
}

// RecordFailure clears a cached SNI mode so subsequent dials can fall back.
func (s *SNIStrategy) RecordFailure(realDomain string) {
	if s.mode != "auto" {
		return
	}
	s.mu.Lock()
	delete(s.cache, strings.ToLower(strings.TrimSpace(realDomain)))
	s.mu.Unlock()
}

// BuildTLSConfig constructs an upstream tls.Config for the given realDomain and attempt mode.
// Crucially, even in "random" or "empty" mode, peer certificates MUST still validate against
// the trusted Root CAs AND match realDomain via VerifyHostname(realDomain).
func (s *SNIStrategy) BuildTLSConfig(realDomain, mode string, nextProtos []string) *tls.Config {
	wireSNI := realDomain
	switch mode {
	case "random":
		wireSNI = randomDecoySNI()
	case "empty":
		wireSNI = ""
	}

	if s.insecure {
		return &tls.Config{
			ServerName:         wireSNI,
			InsecureSkipVerify: true,
			NextProtos:         nextProtos,
			MinVersion:         tls.VersionTLS12,
		}
	}

	if mode == "real" {
		return &tls.Config{
			ServerName: wireSNI,
			RootCAs:    s.rootCAs,
			NextProtos: nextProtos,
			MinVersion: tls.VersionTLS12,
		}
	}

	// Custom verification: skip Go's built-in ServerName match against decoy/empty SNI,
	// and instead perform full X.509 chain + hostname validation strictly against realDomain.
	return &tls.Config{
		ServerName:         wireSNI,
		InsecureSkipVerify: true,
		NextProtos:         nextProtos,
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("upstream presented no certificates")
			}
			certs := make([]*x509.Certificate, 0, len(rawCerts))
			for _, raw := range rawCerts {
				c, err := x509.ParseCertificate(raw)
				if err != nil {
					return fmt.Errorf("parse upstream cert: %w", err)
				}
				certs = append(certs, c)
			}
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			opts := x509.VerifyOptions{
				DNSName:       realDomain,
				Roots:         s.rootCAs,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			if _, err := certs[0].Verify(opts); err != nil {
				return fmt.Errorf("upstream certificate verification for %s failed: %w", realDomain, err)
			}
			return nil
		},
	}
}

func randomDecoySNI() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "edge-" + hex.EncodeToString(b[:]) + ".invalid"
}
