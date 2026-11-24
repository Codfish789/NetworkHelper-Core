//go:build linux

package redirect

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func ruleArgs(action, loopbackIP string, targetPort int) []string {
	return []string{
		"-t", "nat", action, "OUTPUT",
		"-d", loopbackIP + "/32",
		"-p", "tcp", "--dport", "443",
		"-j", "REDIRECT", "--to-ports", strconv.Itoa(targetPort),
	}
}

func platformStatus(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
	ip, port, needed, err := ParseTarget(cfg)
	st := v1.RedirectStatus{
		Supported:  true,
		Needed:     needed,
		LoopbackIP: ip,
		TargetPort: port,
	}
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	st.Command = CommandString(ip, port)
	if _, lerr := exec.LookPath("iptables"); lerr != nil {
		st.Supported = false
		st.Detail = "iptables binary not found"
		return st
	}
	out, cerr := platform.RunCommand(ctx, "iptables", ruleArgs("-C", ip, port)...)
	if cerr == nil {
		st.Installed = true
		st.Detail = fmt.Sprintf("active (%s:443 -> %d)", ip, port)
		return st
	}
	low := strings.ToLower(out)
	if strings.Contains(low, "permission denied") || strings.Contains(low, "must be root") {
		st.Detail = "root privileges required to inspect iptables"
	} else {
		st.Detail = "not installed"
	}
	return st
}

func platformInstall(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	ip, port, needed, err := ParseTarget(cfg)
	if err != nil {
		return platformStatus(ctx, cfg), err
	}
	if !needed {
		return platformStatus(ctx, cfg), nil
	}
	if _, err := platform.RunCommand(ctx, "iptables", ruleArgs("-C", ip, port)...); err == nil {
		return platformStatus(ctx, cfg), nil
	}
	out, err := platform.RunCommand(ctx, "iptables", ruleArgs("-A", ip, port)...)
	if err != nil {
		return platformStatus(ctx, cfg), fmt.Errorf("iptables install failed: %w (%s)", err, strings.TrimSpace(out))
	}
	return platformStatus(ctx, cfg), nil
}

func platformRemove(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	ip, port, _, err := ParseTarget(cfg)
	if err != nil {
		return platformStatus(ctx, cfg), err
	}
	for i := 0; i < 4; i++ {
		if _, cerr := platform.RunCommand(ctx, "iptables", ruleArgs("-C", ip, port)...); cerr != nil {
			break
		}
		out, derr := platform.RunCommand(ctx, "iptables", ruleArgs("-D", ip, port)...)
		if derr != nil {
			return platformStatus(ctx, cfg), fmt.Errorf("iptables remove failed: %w (%s)", derr, strings.TrimSpace(out))
		}
	}
	return platformStatus(ctx, cfg), nil
}
