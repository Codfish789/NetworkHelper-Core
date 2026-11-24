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

func platformInspectSystemTrust(ctx context.Context, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	out, err := platform.RunCommand(ctx, macSecurityBin, "verify-cert", "-p", "ssl", "-c", pair.CertPath)
	if err == nil {
		return true, false, "Trusted by macOS System Keychain"
	}
	// Distinguish explicit Admin/System distrust (kSecTrustSettingsResultDeny) from an uninstalled CA.
	if dumpOut, derr := platform.RunCommand(ctx, macSecurityBin, "dump-trust-settings", "-d"); derr == nil {
		lowDump := strings.ToLower(dumpOut)
		if strings.Contains(lowDump, "networkhelper local root ca") && strings.Contains(lowDump, "ksectrustsettingsresultdeny") {
			return false, true, "Explicitly distrusted in macOS Admin Trust Settings"
		}
	}
	return false, false, fmt.Sprintf("Not trusted in macOS Keychain (%s)", strings.TrimSpace(out))
}

func platformInstallSystemTrust(ctx context.Context, pair *CAPair) error {
	out, err := platform.RunCommand(ctx, macSecurityBin, "add-trusted-cert", "-d", "-r", "trustRoot", "-k", macSystemKeychain, pair.CertPath)
	if err != nil {
		return fmt.Errorf("macOS keychain trust install failed: %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func platformRemoveSystemTrust(ctx context.Context, pair *CAPair) error {
	rmOut, rmErr := platform.RunCommand(ctx, macSecurityBin, "remove-trusted-cert", "-d", pair.CertPath)
	// Always attempt SHA-1 deletion from System.keychain so orphaned certificates are removed even if trust settings were already absent.
	var delErr error
	var delOut string
	if pair != nil && pair.Cert != nil && len(pair.Cert.Raw) > 0 {
		sum := sha1.Sum(pair.Cert.Raw)
		sha1Hex := strings.ToUpper(hex.EncodeToString(sum[:]))
		delOut, delErr = platform.RunCommand(ctx, macSecurityBin, "delete-certificate", "-Z", sha1Hex, macSystemKeychain)
	}
	if rmErr != nil && delErr != nil {
		return fmt.Errorf("macOS keychain trust removal failed: %v (%s); delete-certificate: %v (%s)",
			rmErr, strings.TrimSpace(rmOut), delErr, strings.TrimSpace(delOut))
	}
	return nil
}

func platformInspectNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) {
	return false, "macOS browsers use the macOS System Keychain"
}
func platformInstallNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }
func platformRemoveNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error  { return nil }
