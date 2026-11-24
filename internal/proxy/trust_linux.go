//go:build linux

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const nssNickname = "NetworkHelper-Local-Root-CA"

func linuxAnchorPath() (anchorPath, updateBin, updateName string) {
	if p, err := platform.ResolveSystemBinary("update-ca-certificates"); err == nil {
		return "/usr/local/share/ca-certificates/networkhelper-ca.crt", p, "update-ca-certificates"
	}
	if p, err := platform.ResolveSystemBinary("update-ca-trust"); err == nil {
		// Arch Linux uses /etc/ca-certificates/trust-source/anchors/; RHEL/Fedora use /etc/pki/ca-trust/source/anchors/.
		if info, err := os.Stat("/etc/ca-certificates/trust-source/anchors"); err == nil && info.IsDir() {
			return "/etc/ca-certificates/trust-source/anchors/networkhelper-ca.crt", p, "update-ca-trust"
		}
		return "/etc/pki/ca-trust/source/anchors/networkhelper-ca.pem", p, "update-ca-trust"
	}
	return "/usr/local/share/ca-certificates/networkhelper-ca.crt", "", ""
}

func platformInspectSystemTrust(_ context.Context, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	anchor, _, _ := linuxAnchorPath()
	raw, err := os.ReadFile(anchor)
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, "Not installed in Linux system CA anchors"
		}
		return false, false, fmt.Sprintf("Failed to inspect %s: %v", anchor, err)
	}
	if strings.TrimSpace(string(raw)) == strings.TrimSpace(string(pair.CertPEM)) {
		return true, false, fmt.Sprintf("Installed in %s", anchor)
	}
	return false, false, fmt.Sprintf("Anchor %s holds a different certificate", anchor)
}

func platformInstallSystemTrust(ctx context.Context, pair *CAPair) error {
	anchor, updateBin, updateName := linuxAnchorPath()
	if updateBin == "" {
		return fmt.Errorf("neither update-ca-certificates nor update-ca-trust found")
	}
	if err := atomic.WriteFile(anchor, pair.CertPEM, 0o644); err != nil {
		return fmt.Errorf("write anchor %s: %w", anchor, err)
	}
	var args []string
	if updateName == "update-ca-trust" {
		args = []string{"extract"}
	}
	out, err := platform.RunCommand(ctx, updateBin, args...)
	if err != nil {
		_ = os.Remove(anchor)
		return fmt.Errorf("%s failed: %w (%s)", updateName, err, strings.TrimSpace(out))
	}
	return nil
}

func platformRemoveSystemTrust(ctx context.Context, _ *CAPair) error {
	anchor, updateBin, updateName := linuxAnchorPath()
	if err := os.Remove(anchor); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove anchor %s: %w", anchor, err)
	}
	if updateBin == "" {
		return nil
	}
	var args []string
	if updateName == "update-ca-trust" {
		args = []string{"extract"}
	} else {
		args = []string{"--fresh"}
	}
	out, err := platform.RunCommand(ctx, updateBin, args...)
	if err != nil {
		return fmt.Errorf("%s failed: %w (%s)", updateName, err, strings.TrimSpace(out))
	}
	return nil
}

func resolveNSSDir(cfg v1.ProxyConfig) string {
	if strings.TrimSpace(cfg.NSSDataHome) != "" {
		return filepath.Join(cfg.NSSDataHome, "pki", "nssdb")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	homeNSS := filepath.Join(home, ".pki", "nssdb")
	if info, err := os.Stat(homeNSS); err == nil && info.IsDir() {
		return homeNSS
	}
	xdg := os.Getenv("XDG_DATA_HOME")
	if xdg == "" {
		xdg = filepath.Join(home, ".local", "share")
	}
	cand := filepath.Join(xdg, "pki", "nssdb")
	if info, err := os.Stat(cand); err == nil && info.IsDir() {
		return cand
	}
	return ""
}

func platformInspectNSSTrust(ctx context.Context, pair *CAPair, cfg v1.ProxyConfig) (bool, string) {
	certutilBin, err := platform.ResolveSystemBinary("certutil")
	if err != nil {
		return false, "certutil (libnss3-tools) not installed"
	}
	nssDir := resolveNSSDir(cfg)
	if nssDir == "" {
		return false, "no existing Chromium NSS database found"
	}
	out, err := platform.RunCommand(ctx, certutilBin, "-d", "sql:"+nssDir, "-L", "-n", nssNickname, "-a")
	if err != nil {
		return false, fmt.Sprintf("not installed in NSS db %s", nssDir)
	}
	if block, _ := pem.Decode([]byte(out)); block != nil {
		sum := sha256.Sum256(block.Bytes)
		if strings.EqualFold(hex.EncodeToString(sum[:]), pair.Fingerprint) {
			return true, fmt.Sprintf("verified in NSS db %s", nssDir)
		}
		return false, fmt.Sprintf("NSS db %s contains a different certificate under %s", nssDir, nssNickname)
	}
	return false, fmt.Sprintf("not verified in NSS db %s", nssDir)
}

func platformInstallNSSTrust(ctx context.Context, pair *CAPair, cfg v1.ProxyConfig) error {
	certutilBin, err := platform.ResolveSystemBinary("certutil")
	if err != nil {
		return nil
	}
	nssDir := resolveNSSDir(cfg)
	if nssDir == "" {
		return nil
	}
	_, err = platform.RunCommand(ctx, certutilBin, "-d", "sql:"+nssDir, "-A", "-t", "C,,", "-n", nssNickname, "-i", pair.CertPath)
	return err
}

func platformRemoveNSSTrust(ctx context.Context, _ *CAPair, cfg v1.ProxyConfig) error {
	certutilBin, err := platform.ResolveSystemBinary("certutil")
	if err != nil {
		return nil
	}
	nssDir := resolveNSSDir(cfg)
	if nssDir == "" {
		return nil
	}
	_, err = platform.RunCommand(ctx, certutilBin, "-d", "sql:"+nssDir, "-D", "-n", nssNickname)
	return err
}
