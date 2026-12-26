//go:build !windows && !darwin && !linux

package sysdns

import "context"

type unsupportedBackend struct{}

func newPlatformBackend() Backend { return unsupportedBackend{} }

func (unsupportedBackend) PlatformName() string { return "other" }

func (unsupportedBackend) Capture(context.Context, string) (BackupState, error) {
	return BackupState{}, ErrUnsupportedPlatform
}

func (unsupportedBackend) Apply(context.Context, string, BackupState) error {
	return ErrUnsupportedPlatform
}

func (unsupportedBackend) Restore(context.Context, BackupState) error {
	return ErrUnsupportedPlatform
}

func (unsupportedBackend) DiscoverSystemDNS(context.Context) []string { return nil }
