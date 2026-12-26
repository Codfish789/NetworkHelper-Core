//go:build darwin

package proxy

import (
	"context"
	"os"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
)

func platformSystemRootCertsPEM() ([]byte, error) {
	if raw, err := os.ReadFile("/etc/ssl/cert.pem"); err == nil && len(raw) > 0 {
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := platform.RunCommand(ctx, macSecurityBin, "find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain")
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}
