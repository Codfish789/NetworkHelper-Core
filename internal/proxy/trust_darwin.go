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
	out, err := platform.RunCommand(ctx, macSecurityBin, "verify-cert", "-c", pair.CertPath)
	if err == nil {
		return true, false, "Trusted by macOS System Keychain"
	}
	if strings.Contains(strings.ToLower(out), "distrust") || strings.Contains(strings.ToLower(out), "not trusted") {
		return false, true, fmt.Sprintf("Explicitly untrusted in macOS Keychain (%s)", strings.TrimSpace(out))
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
	out, err := platform.RunCommand(ctx, macSecurityBin, "remove-trusted-cert", "-d", pair.CertPath)
	if err != nil {
		return fmt.Errorf("macOS keychain trust removal failed: %w (%s)", err, strings.TrimSpace(out))
	}
	// Delete the certificate object from System.keychain by SHA-1 hash so no orphaned cert remains.
	if pair != nil && pair.Cert != nil && len(pair.Cert.Raw) > 0 {
		sum := sha1.Sum(pair.Cert.Raw)
		sha1Hex := strings.ToUpper(hex.EncodeToString(sum[:]))
		_, _ = platform.RunCommand(ctx, macSecurityBin, "delete-certificate", "-Z", sha1Hex, macSystemKeychain)
	}
	return nil
}

func platformInspectNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) {
	return false, "macOS browsers use the macOS System Keychain"
}
func platformInstallNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }
func platformRemoveNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error  { return nil }
