//go:build !linux

package redirect

import (
	"context"
	"fmt"
	"net"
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
	}
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	switch runtime.GOOS {
	case "windows":
		v := "v4tov4"
		if p := net.ParseIP(ip); p != nil && p.To4() == nil {
			v = "v6tov6"
		}
		st.Command = fmt.Sprintf("netsh interface portproxy add %s listenaddress=%s listenport=443 connectaddress=%s connectport=%d", v, ip, ip, port)
		st.Detail = fmt.Sprintf("Windows recommends binding proxy.listen directly to %s:443 in SYSTEM service mode (or applying netsh portproxy)", ip)
	case "darwin":
		st.Command = fmt.Sprintf("echo \"rdr pass on lo0 inet proto tcp from any to %s port 443 -> %s port %d\" | sudo pfctl -a com.networkhelper/redirect -f -", ip, ip, port)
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
