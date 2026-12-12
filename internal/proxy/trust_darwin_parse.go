package proxy

import "strings"

func normalizeHexFingerprint(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c)
		case c >= 'A' && c <= 'F':
			b.WriteByte(c + ('a' - 'A'))
		}
	}
	return b.String()
}

// darwinDumpHasDistrustedCert parses `security dump-trust-settings -d` output stanza by stanza
// (each certificate entry begins with a `Cert <N>:` header line). When sha1Hex or sha256Hex is
// supplied and a stanza contains fingerprint lines, fingerprint matching takes precedence over CN
// so an unrelated certificate sharing the same CN cannot trigger a false positive. When the dump
// stanza does not expose a hash line, it falls back to exact CN matching in the stanza header.
func darwinDumpHasDistrustedCert(dumpOut, certCN, sha1Hex, sha256Hex string) bool {
	targetCN := strings.ToLower(strings.TrimSpace(certCN))
	targetSHA1 := normalizeHexFingerprint(sha1Hex)
	targetSHA256 := normalizeHexFingerprint(sha256Hex)
	if targetCN == "" && targetSHA1 == "" && targetSHA256 == "" {
		return false
	}

	inStanza := false
	headerMatchesCN := false
	stanzaHasFingerprint := false
	fingerprintMatches := false
	hasDeny := false

	stanzaMatches := func() bool {
		if !inStanza || !hasDeny {
			return false
		}
		if (targetSHA1 != "" || targetSHA256 != "") && stanzaHasFingerprint {
			return fingerprintMatches
		}
		if fingerprintMatches {
			return true
		}
		return targetCN != "" && headerMatchesCN
	}

	for _, line := range strings.Split(dumpOut, "\n") {
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if colonIdx := strings.IndexByte(low, ':'); strings.HasPrefix(low, "cert ") && colonIdx > len("cert ") {
			idxStr := strings.TrimSpace(low[len("cert "):colonIdx])
			isCertIdx := len(idxStr) > 0
			for i := 0; i < len(idxStr); i++ {
				if idxStr[i] < '0' || idxStr[i] > '9' {
					isCertIdx = false
					break
				}
			}
			if isCertIdx {
				if stanzaMatches() {
					return true
				}
				inStanza = true
				headerCN := strings.TrimSpace(low[colonIdx+1:])
				headerMatchesCN = targetCN != "" && headerCN == targetCN
				stanzaHasFingerprint = false
				fingerprintMatches = false
				hasDeny = false
				continue
			}
		}
		if !inStanza {
			continue
		}
		if strings.Contains(low, "ksectrustsettingsresultdeny") {
			hasDeny = true
		}
		if strings.Contains(low, "sha-1") || strings.Contains(low, "sha1") ||
			strings.Contains(low, "sha-256") || strings.Contains(low, "sha256") ||
			strings.Contains(low, "fingerprint") || strings.Contains(low, "hash") {
			norm := normalizeHexFingerprint(trimmed)
			if len(norm) >= 40 {
				stanzaHasFingerprint = true
				if targetSHA1 != "" && strings.Contains(norm, targetSHA1) {
					fingerprintMatches = true
				}
				if targetSHA256 != "" && strings.Contains(norm, targetSHA256) {
					fingerprintMatches = true
				}
			}
		}
	}
	return stanzaMatches()
}
