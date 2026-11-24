//go:build !linux

package redirect

import (
	"context"
	"fmt"
	"runtime"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func platformStatus(_ context.Context, cfg v1.Config) v1.RedirectStatus {
	ip, port, needed, err := ParseTarget(cfg)
	st := v1.RedirectStatus{
		Supported:  false,
		Needed:     needed,
		LoopbackIP: ip,
		TargetPort: port,
		Detail:     fmt.Sprintf("automatic 443 loopback redirect is Linux-only (current OS: %s); bind proxy.listen directly to %s:443", runtime.GOOS, ip),
	}
	if err != nil {
		st.Detail = err.Error()
	}
	return st
}

func platformInstall(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	return platformStatus(ctx, cfg), fmt.Errorf("loopback redirect is only supported on Linux")
}

func platformRemove(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	return platformStatus(ctx, cfg), fmt.Errorf("loopback redirect is only supported on Linux")
}
