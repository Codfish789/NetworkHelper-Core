//go:build darwin

package proxy

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const macSecurityBin = "/usr/bin/security"
const macSystemKeychain = "/Library/Keychains/System.keychain"

func darwinCertSHA1(pair *CAPair) string {
	if pair == nil || pair.Cert == nil || len(pair.Cert.Raw) == 0 {
		return ""
	}
	sum := sha1.Sum(pair.Cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func platformInspectSystemTrust(ctx context.Context, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	out, err := platform.RunCommand(ctx, macSecurityBin, "verify-cert", "-p", "ssl", "-c", pair.CertPath)
	if err == nil {
		if sha1Hex := darwinCertSHA1(pair); sha1Hex != "" {
			if findOut, ferr := platform.RunCommand(ctx, macSecurityBin, "find-certificate", "-a", "-Z", macSystemKeychain); ferr == nil &&
				!strings.Contains(strings.ToUpper(findOut), sha1Hex) {
				return true, false, "Trusted in macOS default keychain search list (not found in System.keychain; may reside in login keychain)"
			}
		}
		return true, false, "Trusted in macOS System Keychain"
	}
	certCN := "NetworkHelper Local Root CA"
	if pair != nil && pair.Cert != nil && strings.TrimSpace(pair.Cert.Subject.CommonName) != "" {
		certCN = pair.Cert.Subject.CommonName
	}
	sha1Hex := darwinCertSHA1(pair)
	var sha256Hex string
	if pair != nil {
		sha256Hex = pair.Fingerprint
	}
	// Distinguish explicit Admin/System distrust (kSecTrustSettingsResultDeny) within the matching cert stanza.
	if dumpOut, derr := platform.RunCommand(ctx, macSecurityBin, "dump-trust-settings", "-d"); derr == nil {
		if darwinDumpHasDistrustedCert(dumpOut, certCN, sha1Hex, sha256Hex) {
			return false, true, "Explicitly distrusted in macOS Admin Trust Settings"
		}
	}
	return false, false, fmt.Sprintf("Not trusted in macOS System/default keychain (%s)", strings.TrimSpace(out))
}

func platformInstallSystemTrust(ctx context.Context, pair *CAPair) error {
	out, err := platform.RunCommand(ctx, macSecurityBin, "add-trusted-cert", "-d", "-r", "trustRoot", "-k", macSystemKeychain, pair.CertPath)
	if err != nil {
		return fmt.Errorf("macOS keychain trust install failed: %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func platformRemoveSystemTrust(ctx context.Context, pair *CAPair) error {
	sha1Hex := darwinCertSHA1(pair)
	// Check whether the certificate is actually present in System.keychain or Admin trust settings first,
	// so rotating an un-installed CA does not fail spuriously while real removal failures fail closed.
	trusted, untrusted, _ := platformInspectSystemTrust(ctx, pair)
	presentInKeychain := false
	if sha1Hex != "" {
		if findOut, ferr := platform.RunCommand(ctx, macSecurityBin, "find-certificate", "-a", "-Z", macSystemKeychain); ferr == nil {
			presentInKeychain = strings.Contains(strings.ToUpper(findOut), sha1Hex)
		}
	}
	if !trusted && !untrusted && !presentInKeychain {
		return nil
	}

	rmOut, rmErr := platform.RunCommand(ctx, macSecurityBin, "remove-trusted-cert", "-d", pair.CertPath)
	// Always attempt SHA-1 deletion from System.keychain so orphaned certificates are removed even if trust settings were already absent.
	var delErr error
	var delOut string
	if sha1Hex != "" {
		delOut, delErr = platform.RunCommand(ctx, macSecurityBin, "delete-certificate", "-Z", sha1Hex, macSystemKeychain)
	}

	// Re-inspect after removal attempts instead of swallowing single-step partial failures.
	stillTrusted, stillUntrusted, inspectDetail := platformInspectSystemTrust(ctx, pair)
	stillInKeychain := false
	if sha1Hex != "" {
		if findOut, ferr := platform.RunCommand(ctx, macSecurityBin, "find-certificate", "-a", "-Z", macSystemKeychain); ferr == nil {
			stillInKeychain = strings.Contains(strings.ToUpper(findOut), sha1Hex)
		} else if delErr != nil {
			stillInKeychain = true
		}
	}
	if stillTrusted || stillUntrusted || stillInKeychain {
		return fmt.Errorf("macOS keychain CA removal incomplete (trusted=%v untrusted=%v inKeychain=%v detail=%s; remove-trusted-cert=%v [%s]; delete-certificate=%v [%s])",
			stillTrusted, stillUntrusted, stillInKeychain, inspectDetail,
			rmErr, strings.TrimSpace(rmOut), delErr, strings.TrimSpace(delOut))
	}
	return nil
}

func platformInspectNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) {
	return false, "macOS browsers use the macOS System Keychain"
}
func platformInstallNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }
func platformRemoveNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error  { return nil }
