//go:build windows

package proxy

import (
	"context"
	"fmt"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func platformInspectSystemTrust(ctx context.Context, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	// Query both LocalMachine/CurrentUser Root AND Disallowed (Untrusted) stores by exact SHA-256 thumbprint/raw match.
	fp := strings.ToUpper(pair.Fingerprint)
	script := fmt.Sprintf(`
$target = '%s'
function Has-Cert($storeName, $loc) {
  try {
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, $loc)
    $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    foreach ($c in $s.Certificates) {
      $sha = [System.Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)
      $hex = ([BitConverter]::ToString($sha) -replace '-', '').ToUpperInvariant()
      if ($hex -eq $target) { $s.Close(); return $true }
    }
    $s.Close()
  } catch {}
  return $false
}
$rootLM = Has-Cert 'Root' 'LocalMachine'
$rootCU = Has-Cert 'Root' 'CurrentUser'
$disLM  = Has-Cert 'Disallowed' 'LocalMachine'
$disCU  = Has-Cert 'Disallowed' 'CurrentUser'
Write-Output ("ROOT=" + ($rootLM -or $rootCU) + ";DISALLOWED=" + ($disLM -or $disCU))
`, fp)

	out, err := platform.RunCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return false, false, fmt.Sprintf("Windows store query failed: %v", err)
	}
	hasRoot := strings.Contains(out, "ROOT=True")
	hasDis := strings.Contains(out, "DISALLOWED=True")
	if hasDis {
		return false, true, "Certificate is listed in Windows Disallowed (Untrusted) store"
	}
	if hasRoot {
		return true, false, "Trusted in Windows Root Certificate Store"
	}
	return false, false, "Not installed in Windows Root Certificate Store"
}

func platformInstallSystemTrust(ctx context.Context, pair *CAPair) error {
	out, err := platform.RunCommand(ctx, "certutil", "-addstore", "-f", "Root", pair.CertPath)
	if err != nil {
		return fmt.Errorf("Windows certutil install failed (Administrator privileges required): %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func platformRemoveSystemTrust(ctx context.Context, pair *CAPair) error {
	// Remove by certificate serial/fingerprint match across LocalMachine Root.
	fp := strings.ToUpper(pair.Fingerprint)
	script := fmt.Sprintf(`
$target = '%s'
$removed = 0
foreach ($loc in @('LocalMachine', 'CurrentUser')) {
  try {
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', $loc)
    $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $toDel = @()
    foreach ($c in $s.Certificates) {
      $sha = [System.Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)
      $hex = ([BitConverter]::ToString($sha) -replace '-', '').ToUpperInvariant()
      if ($hex -eq $target) { $toDel += $c }
    }
    foreach ($c in $toDel) { $s.Remove($c); $removed++ }
    $s.Close()
  } catch {}
}
Write-Output "REMOVED=$removed"
`, fp)
	out, err := platform.RunCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return fmt.Errorf("Windows CA removal failed: %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func platformInspectNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) {
	return false, "Windows browsers use the Windows OS certificate store (Firefox requires manual PEM import)"
}

func platformInstallNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }
func platformRemoveNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error  { return nil }
