//go:build !windows && !linux && !darwin

package proxy

import (
	"context"
	"fmt"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func platformInspectSystemTrust(_ context.Context, _ *CAPair) (bool, bool, string) {
	return false, false, "automatic OS CA trust inspection unsupported on this platform"
}
func platformInstallSystemTrust(_ context.Context, _ *CAPair) error {
	return fmt.Errorf("automatic OS CA trust install unsupported on this platform")
}
func platformRemoveSystemTrust(_ context.Context, _ *CAPair) error {
	return fmt.Errorf("automatic OS CA trust removal unsupported on this platform")
}
func platformInspectNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) {
	return false, "unsupported"
}
func platformInstallNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }
func platformRemoveNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error  { return nil }
