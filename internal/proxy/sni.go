package proxy

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxSNICacheEntries = 512
	sniCacheTTL        = 30 * time.Minute
)

type sniCacheEntry struct {
	mode      string
	expiresAt time.Time
}

// SNIStrategy selects which TLS ClientHello ServerName is sent upstream while ALWAYS
// verifying the peer certificate chain against the real requested hostname.
type SNIStrategy struct {
	mode     string // auto | real | random | empty | fragment | passthrough | ech
	insecure bool
	rootCAs  *x509.CertPool

	mu    sync.RWMutex
	cache map[string]sniCacheEntry // domain -> last working mode with TTL
}

// NewSNIStrategy constructs an adaptive upstream SNI strategy engine.
func NewSNIStrategy(mode string, insecure bool, rootCAs *x509.CertPool) *SNIStrategy {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "real", "random", "empty", "fragment", "passthrough", "ech", "auto":
	default:
		mode = "auto"
	}
	return &SNIStrategy{
		mode:     mode,
		insecure: insecure,
		rootCAs:  rootCAs,
		cache:    make(map[string]sniCacheEntry),
	}
}

// AttemptOrder returns the ordered SNI modes to try for realDomain using the strategy's default mode.
// Under "auto", anti-SNI decoy/empty modes are tried before real SNI so SNI Guard
// actively prevents SNI DPI resets from the first handshake while still verifying realDomain certs.
func (s *SNIStrategy) AttemptOrder(realDomain string) []string {
	return s.AttemptOrderForMode(realDomain, "", "", false)
}

// AttemptOrderForMode returns the ordered upstream SNI attempt modes for realDomain taking into
// account an optional per-rule SNI mode override and/or custom decoy SNI hostname.
func (s *SNIStrategy) AttemptOrderForMode(realDomain, overrideMode, customSNI string, hasExplicitMode bool) []string {
	mode := strings.ToLower(strings.TrimSpace(overrideMode))
	if mode == "" {
		mode = s.mode
	}
	switch mode {
	case "real", "random", "empty", "fragment", "passthrough", "ech", "auto":
	default:
		mode = "auto"
	}
	customSNI = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(customSNI)), ".")
	if customSNI != "" && !netguard.IsValidDNSName(customSNI) {
		customSNI = ""
	}
	if mode == "passthrough" {
		return []string{"fragment"}
	}
	if mode != "auto" {
		if customSNI != "" && (mode == "random" || (!hasExplicitMode && mode == "real")) {
			return []string{"custom"}
		}
		return []string{mode}
	}

	key := strings.ToLower(strings.TrimSpace(realDomain))
	now := time.Now()
	s.mu.RLock()
	ent, ok := s.cache[key]
	s.mu.RUnlock()
	cached := ""
	if ok && now.Before(ent.expiresAt) {
		cached = ent.mode
	}

	base := []string{"random", "empty", "fragment", "real"}
	if customSNI != "" {
		base = []string{"custom", "empty", "fragment", "real"}
		if cached == "random" {
			cached = ""
		}
	} else if cached == "custom" {
		cached = ""
	}
	if cached == "" || cached == base[0] {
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

// RecordSuccess remembers a working SNI mode for realDomain under auto mode.
func (s *SNIStrategy) RecordSuccess(realDomain, mode string) {
	s.RecordSuccessForMode(realDomain, s.mode, mode)
}

// RecordSuccessForMode remembers a working SNI mode when effectiveMode is "auto".
func (s *SNIStrategy) RecordSuccessForMode(realDomain, effectiveMode, usedMode string) {
	eff := strings.ToLower(strings.TrimSpace(effectiveMode))
	if eff == "" {
		eff = s.mode
	}
	if eff != "auto" {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if len(s.cache) >= maxSNICacheEntries {
		for k, v := range s.cache {
			if !now.Before(v.expiresAt) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= maxSNICacheEntries {
			clear(s.cache)
		}
	}
	s.cache[strings.ToLower(strings.TrimSpace(realDomain))] = sniCacheEntry{
		mode:      usedMode,
		expiresAt: now.Add(sniCacheTTL),
	}
	s.mu.Unlock()
}

// RecordFailure clears a cached SNI mode so subsequent dials can fall back.
func (s *SNIStrategy) RecordFailure(realDomain string) {
	s.RecordFailureForMode(realDomain, s.mode)
}

// RecordFailureForMode clears a cached SNI mode when effectiveMode is "auto".
func (s *SNIStrategy) RecordFailureForMode(realDomain, effectiveMode string) {
	eff := strings.ToLower(strings.TrimSpace(effectiveMode))
	if eff == "" {
		eff = s.mode
	}
	if eff != "auto" {
		return
	}
	s.mu.Lock()
	delete(s.cache, strings.ToLower(strings.TrimSpace(realDomain)))
	s.mu.Unlock()
}

// Clear removes all cached SNI strategy entries.
func (s *SNIStrategy) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	clear(s.cache)
	s.mu.Unlock()
}

// Snapshot returns all non-expired cached SNI strategy decisions sorted by host.
func (s *SNIStrategy) Snapshot() []v1.ProxySNICacheEntry {
	if s == nil {
		return []v1.ProxySNICacheEntry{}
	}
	now := time.Now()
	s.mu.RLock()
	out := make([]v1.ProxySNICacheEntry, 0, len(s.cache))
	for host, ent := range s.cache {
		if now.Before(ent.expiresAt) {
			out = append(out, v1.ProxySNICacheEntry{
				Host:      host,
				Mode:      ent.mode,
				ExpiresAt: ent.expiresAt.UTC(),
			})
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// CachedMode reports the non-expired cached SNI strategy for realDomain under auto mode, if any.
func (s *SNIStrategy) CachedMode(realDomain string) string {
	if s == nil {
		return ""
	}
	key := strings.ToLower(strings.TrimSpace(realDomain))
	now := time.Now()
	s.mu.RLock()
	ent, ok := s.cache[key]
	s.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		return ent.mode
	}
	return ""
}

// BuildECHTLSConfig constructs an upstream TLS 1.3 tls.Config with EncryptedClientHelloConfigList.
func (s *SNIStrategy) BuildECHTLSConfig(realDomain string, echConfigList []byte, nextProtos []string) *tls.Config {
	cfg := &tls.Config{
		ServerName:                     realDomain,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     nextProtos,
		EncryptedClientHelloConfigList: append([]byte(nil), echConfigList...),
	}
	if s.insecure {
		cfg.InsecureSkipVerify = true
	} else {
		cfg.RootCAs = s.rootCAs
	}
	return cfg
}

// BuildTLSConfig constructs an upstream tls.Config for the given realDomain and attempt mode.
// Crucially, even in "random", "custom", or "empty" mode, peer certificates MUST still validate
// against the trusted Root CAs AND match realDomain via VerifyHostname(realDomain).
func (s *SNIStrategy) BuildTLSConfig(realDomain, mode string, nextProtos []string) *tls.Config {
	return s.BuildTLSConfigWithCustomSNI(realDomain, mode, "", nextProtos)
}

// BuildTLSConfigWithCustomSNI constructs an upstream tls.Config supporting an optional custom
// decoy wire SNI hostname while strictly validating the server certificate against realDomain.
func (s *SNIStrategy) BuildTLSConfigWithCustomSNI(realDomain, mode, customSNI string, nextProtos []string) *tls.Config {
	wireSNI := realDomain
	switch mode {
	case "custom":
		if customSNI != "" {
			wireSNI = customSNI
		} else {
			wireSNI = randomDecoySNI()
		}
	case "random":
		if customSNI != "" {
			wireSNI = customSNI
		} else {
			wireSNI = randomDecoySNI()
		}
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

	if mode == "real" || mode == "fragment" {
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
		ServerName:            wireSNI,
		InsecureSkipVerify:    true,
		NextProtos:            nextProtos,
		MinVersion:            tls.VersionTLS12,
		VerifyPeerCertificate: netguard.VerifyPeerCertificateForHost(realDomain, s.rootCAs),
	}
}

func randomDecoySNI() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "edge-" + hex.EncodeToString(b[:]) + ".invalid"
}
