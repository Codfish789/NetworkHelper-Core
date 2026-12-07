//go:build !linux

package redirect

import (
	"context"
	"fmt"
	"runtime"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func platformStatus(_ context.Context, cfg v1.Config) v1.RedirectStatus {
	ip, proxyHost, port, needed, err := ParseTarget(cfg)
	st := v1.RedirectStatus{
		Supported:  false,
		Needed:     needed,
		LoopbackIP: ip,
		TargetPort: port,
	}
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	switch runtime.GOOS {
	case "windows":
		st.Command = windowsNetshCommand(ip, proxyHost, port)
		st.Detail = fmt.Sprintf("Windows recommends binding proxy.listen directly to %s:443 in SYSTEM service mode (or applying netsh portproxy)", ip)
	case "darwin":
		st.Command = darwinPFCommand(ip, proxyHost, port)
		st.Detail = fmt.Sprintf("macOS recommends binding proxy.listen directly to %s:443 in LaunchDaemon service mode (or loading a scoped pf anchor)", ip)
	default:
		st.Detail = fmt.Sprintf("automatic 443 loopback redirect is Linux-only (current OS: %s); bind proxy.listen directly to %s:443", runtime.GOOS, ip)
	}
	return st
}

func platformInstall(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	return platformStatus(ctx, cfg), fmt.Errorf("%w: bind proxy.listen to :443 in service mode", ErrUnsupportedPlatform)
}

func platformRemove(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	return platformStatus(ctx, cfg), fmt.Errorf("%w", ErrUnsupportedPlatform)
}
