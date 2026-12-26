package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

const (
	caBundleFileName    = "ca-bundle.pem"
	maxCABundleFileSize = 8 << 20 // 8 MiB strict read/write cap for combined CA bundles
)

// systemRootCertsPEMFn returns PEM-encoded OS system root CA certificates (public certs only).
// Overridable in unit tests for deterministic combined CA bundle testing.
var systemRootCertsPEMFn = platformSystemRootCertsPEM

// CABundlePath returns the canonical combined CA bundle path inside caDir.
func CABundlePath(caDir string) string {
	return filepath.Join(caDir, caBundleFileName)
}

// extractPublicCertBlocks parses PEM bytes and returns strictly valid X.509 CERTIFICATE blocks,
// refusing or skipping private keys and corrupt blocks.
func extractPublicCertBlocks(raw []byte, strict bool) ([]*pem.Block, error) {
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		if strict {
			return nil, fmt.Errorf("refusing private key material in public CA certificate input")
		}
	}
	var blocks []*pem.Block
	rest := raw
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			if strict {
				return nil, fmt.Errorf("unexpected PEM block type %q (expected CERTIFICATE)", blk.Type)
			}
			continue
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			if strict {
				return nil, fmt.Errorf("invalid X.509 certificate in CA PEM: %w", err)
			}
			continue
		}
		blocks = append(blocks, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: append([]byte(nil), blk.Bytes...),
		})
	}
	if strict && len(blocks) == 0 {
		return nil, fmt.Errorf("no valid X.509 CERTIFICATE blocks found in CA PEM")
	}
	return blocks, nil
}

// EnsureCombinedCABundle builds a combined PEM bundle containing OS system root CAs (public
// certificates ONLY) plus caCertPEM, deduplicated by certificate SHA-256 fingerprint, and writes
// it atomically (0644, symlink/reparse-point safe) to bundlePath.
// If OS system roots are unavailable, falls back cleanly to caCertPEM alone.
func EnsureCombinedCABundle(caCertPEM []byte, bundlePath string) (string, error) {
	bundlePath = strings.TrimSpace(bundlePath)
	if bundlePath == "" {
		return "", fmt.Errorf("bundlePath is empty")
	}
	localBlocks, err := extractPublicCertBlocks(caCertPEM, true)
	if err != nil {
		return "", err
	}

	parentDir := filepath.Dir(bundlePath)
	if isLink, lerr := isSymlinkOrReparsePoint(parentDir); lerr != nil {
		return "", fmt.Errorf("inspect bundle parent dir %s: %w", parentDir, lerr)
	} else if isLink {
		return "", fmt.Errorf("%w: bundle parent directory %s is a symlink or reparse point", atomic.ErrUnsafeTarget, parentDir)
	}
	if isLink, lerr := isSymlinkOrReparsePoint(bundlePath); lerr != nil {
		return "", fmt.Errorf("inspect bundle path %s: %w", bundlePath, lerr)
	} else if isLink {
		return "", fmt.Errorf("%w: bundle path %s is a symlink or reparse point", atomic.ErrUnsafeTarget, bundlePath)
	}
	if verr := atomic.VerifySafeRegularOrAbsent(bundlePath); verr != nil {
		return "", verr
	}

	seen := make(map[[32]byte]bool)
	var out bytes.Buffer

	appendUnique := func(blocks []*pem.Block) {
		for _, blk := range blocks {
			sum := sha256.Sum256(blk.Bytes)
			if seen[sum] {
				continue
			}
			seen[sum] = true
			_ = pem.Encode(&out, blk)
		}
	}

	// Best-effort OS system root CAs first; always falls back cleanly to local CA alone.
	if sysPEM, serr := systemRootCertsPEMFn(); serr == nil && len(sysPEM) > 0 {
		if sysBlocks, berr := extractPublicCertBlocks(sysPEM, false); berr == nil {
			appendUnique(sysBlocks)
		}
	}
	// Always ensure our local NetworkHelper Root CA is present in the bundle.
	appendUnique(localBlocks)

	if int64(out.Len()) > maxCABundleFileSize {
		return "", fmt.Errorf("combined CA bundle size %d exceeds maximum %d bytes", out.Len(), maxCABundleFileSize)
	}
	if err := atomic.WriteFile(bundlePath, out.Bytes(), 0o644); err != nil {
		return "", fmt.Errorf("write combined CA bundle %s: %w", bundlePath, err)
	}
	return bundlePath, nil
}

// ReadCABundlePEM returns the combined CA bundle PEM bytes for caDir (public certificates only).
// If the CA is initialized and ca-bundle.pem does not yet exist on disk, it is generated on demand.
func ReadCABundlePEM(caDir string) ([]byte, error) {
	caCertPEM, err := ReadCACertPEM(caDir)
	if err != nil {
		return nil, err
	}
	bundlePath := CABundlePath(caDir)
	raw, rerr := atomic.ReadBoundedRegularFile(bundlePath, maxCABundleFileSize)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			if _, eerr := EnsureCombinedCABundle(caCertPEM, bundlePath); eerr != nil {
				return nil, eerr
			}
			raw, rerr = atomic.ReadBoundedRegularFile(bundlePath, maxCABundleFileSize)
		}
		if rerr != nil {
			return nil, fmt.Errorf("read combined CA bundle: %w", rerr)
		}
	}
	// Safety check: ensure our local CA cert is present (e.g. if bundle was stale before rotation).
	localBlocks, err := extractPublicCertBlocks(caCertPEM, true)
	if err == nil && len(localBlocks) > 0 {
		localPEM := pem.EncodeToMemory(localBlocks[0])
		if !bytes.Contains(raw, localPEM) {
			if _, eerr := EnsureCombinedCABundle(caCertPEM, bundlePath); eerr == nil {
				if refreshed, rerr2 := atomic.ReadBoundedRegularFile(bundlePath, maxCABundleFileSize); rerr2 == nil {
					raw = refreshed
				}
			}
		}
	}
	return raw, nil
}
