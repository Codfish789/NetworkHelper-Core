//go:build linux

package redirect

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const nftTableName = "networkhelper_redirect"

func isIPv6(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	return ip != nil && ip.To4() == nil
}

func iptablesBinary(ipv6 bool) (string, string, error) {
	name := "iptables"
	if ipv6 {
		name = "ip6tables"
	}
	bin, err := platform.ResolveSystemBinary(name)
	return name, bin, err
}

func ruleArgs(action, loopbackIP string, targetPort int) []string {
	cidr := loopbackIP + "/32"
	if isIPv6(loopbackIP) {
		cidr = loopbackIP + "/128"
	}
	return []string{
		"-t", "nat", action, "OUTPUT",
		"-d", cidr,
		"-p", "tcp", "--dport", "443",
		"-j", "REDIRECT", "--to-ports", strconv.Itoa(targetPort),
	}
}

func nftCommandString(loopbackIP string, targetPort int) string {
	family := "ip"
	if isIPv6(loopbackIP) {
		family = "ip6"
	}
	return fmt.Sprintf("nft add rule inet %s output %s daddr %s tcp dport 443 redirect to :%d", nftTableName, family, loopbackIP, targetPort)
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

	// Prefer iptables/ip6tables when present; fall back seamlessly to native nftables.
	name, iptBin, iptErr := iptablesBinary(isIPv6(ip))
	if iptErr == nil {
		st.Command = CommandString(ip, port)
		out, cerr := platform.RunCommand(ctx, iptBin, ruleArgs("-C", ip, port)...)
		if cerr == nil {
			st.Installed = true
			st.Detail = fmt.Sprintf("active via %s (%s:443 -> %d)", name, ip, port)
			return st
		}
		low := strings.ToLower(out)
		if strings.Contains(low, "permission denied") || strings.Contains(low, "must be root") {
			st.Detail = fmt.Sprintf("root privileges required to inspect %s", name)
		} else {
			st.Detail = "not installed"
		}
		return st
	}

	nftBin, nftErr := platform.ResolveSystemBinary("nft")
	if nftErr != nil {
		st.Supported = false
		st.Command = CommandString(ip, port)
		st.Detail = "neither iptables/ip6tables nor nft binary found in system directories"
		return st
	}
	st.Command = nftCommandString(ip, port)
	out, cerr := platform.RunCommand(ctx, nftBin, "list", "table", "inet", nftTableName)
	family := "ip"
	if isIPv6(ip) {
		family = "ip6"
	}
	rulePattern := regexp.MustCompile(fmt.Sprintf(`(?m)\b%s\s+daddr\s+%s\s+tcp\s+dport\s+443\s+redirect\s+to\s+:%d\b`, family, regexp.QuoteMeta(ip), port))
	if cerr == nil && rulePattern.MatchString(out) {
		st.Installed = true
		st.Detail = fmt.Sprintf("active via nftables (%s:443 -> %d)", ip, port)
		return st
	}
	low := strings.ToLower(out)
	if strings.Contains(low, "operation not permitted") || strings.Contains(low, "permission denied") {
		st.Detail = "root privileges required to inspect nftables"
	} else {
		st.Detail = "not installed"
	}
	return st
}

func wrapFirewallErr(prefix string, err error, out string) error {
	trimmed := strings.TrimSpace(out)
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "permission denied") || strings.Contains(low, "operation not permitted") || strings.Contains(low, "must be root") {
		return fmt.Errorf("%w: %s: %v (%s)", ErrPermissionDenied, prefix, err, trimmed)
	}
	return fmt.Errorf("%s: %w (%s)", prefix, err, trimmed)
}

func platformInstall(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	ip, port, needed, err := ParseTarget(cfg)
	if err != nil {
		return platformStatus(ctx, cfg), err
	}
	if !needed {
		return platformStatus(ctx, cfg), nil
	}

	if name, iptBin, iptErr := iptablesBinary(isIPv6(ip)); iptErr == nil {
		if _, err := platform.RunCommand(ctx, iptBin, ruleArgs("-C", ip, port)...); err == nil {
			return platformStatus(ctx, cfg), nil
		}
		out, err := platform.RunCommand(ctx, iptBin, ruleArgs("-A", ip, port)...)
		if err != nil {
			return platformStatus(ctx, cfg), wrapFirewallErr(name+" install failed", err, out)
		}
		return platformStatus(ctx, cfg), nil
	}

	nftBin, nftErr := platform.ResolveSystemBinary("nft")
	if nftErr != nil {
		return platformStatus(ctx, cfg), fmt.Errorf("%w: no supported Linux firewall binary (iptables/nft) found", ErrUnsupportedPlatform)
	}
	family := "ip"
	if isIPv6(ip) {
		family = "ip6"
	}
	script := fmt.Sprintf(
		"table inet %s\ndelete table inet %s\ntable inet %s {\n\tchain output {\n\t\ttype nat hook output priority -100; policy accept;\n\t\t%s daddr %s tcp dport 443 redirect to :%d\n\t}\n}\n",
		nftTableName, nftTableName, nftTableName, family, ip, port,
	)
	if out, err := platform.RunCommandWithStdin(ctx, script, nftBin, "-f", "-"); err != nil {
		return platformStatus(ctx, cfg), wrapFirewallErr("nftables install failed", err, out)
	}
	return platformStatus(ctx, cfg), nil
}

func platformRemove(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	ip, port, _, err := ParseTarget(cfg)
	if err != nil {
		return platformStatus(ctx, cfg), err
	}

	if name, iptBin, iptErr := iptablesBinary(isIPv6(ip)); iptErr == nil {
		for i := 0; i < 32; i++ {
			chkOut, cerr := platform.RunCommand(ctx, iptBin, ruleArgs("-C", ip, port)...)
			if cerr != nil {
				low := strings.ToLower(chkOut)
				if strings.Contains(low, "permission denied") || strings.Contains(low, "operation not permitted") || strings.Contains(low, "must be root") {
					return platformStatus(ctx, cfg), wrapFirewallErr(name+" check failed", cerr, chkOut)
				}
				break
			}
			out, derr := platform.RunCommand(ctx, iptBin, ruleArgs("-D", ip, port)...)
			if derr != nil {
				return platformStatus(ctx, cfg), wrapFirewallErr(name+" remove failed", derr, out)
			}
		}
		return platformStatus(ctx, cfg), nil
	}

	nftBin, nftErr := platform.ResolveSystemBinary("nft")
	if nftErr != nil {
		return platformStatus(ctx, cfg), nil
	}
	out, err := platform.RunCommand(ctx, nftBin, "delete", "table", "inet", nftTableName)
	if err != nil && !strings.Contains(strings.ToLower(out), "no such file") {
		return platformStatus(ctx, cfg), wrapFirewallErr("nftables remove failed", err, out)
	}
	return platformStatus(ctx, cfg), nil
}
