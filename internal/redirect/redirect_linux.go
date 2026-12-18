//go:build linux

package redirect

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

var linuxFirewallMu sync.Mutex

func runIptables(ctx context.Context, iptBin string, args ...string) (string, error) {
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, "-w", "5")
	fullArgs = append(fullArgs, args...)
	return platform.RunCommand(ctx, iptBin, fullArgs...)
}

func iptablesBinary(ipv6 bool) (string, string, error) {
	name := "iptables"
	if ipv6 {
		name = "ip6tables"
	}
	bin, err := platform.ResolveSystemBinary(name)
	return name, bin, err
}

func isPermissionErrorOut(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "permission denied") ||
		strings.Contains(low, "operation not permitted") ||
		strings.Contains(low, "must be root")
}

func isChainMissingOut(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "no chain/target/match") || strings.Contains(low, "does not exist")
}

func isChainExistsOut(out string) bool {
	return strings.Contains(strings.ToLower(out), "chain already exists")
}

func iptablesHookArgs(action string) []string {
	return []string{"-t", "nat", action, "OUTPUT", "-j", iptablesChainName}
}

func platformStatus(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
	ip, proxyHost, port, needed, err := ParseTarget(cfg)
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

	destLabel := fmt.Sprintf("%d", port)
	if useDNAT(proxyHost) {
		destLabel = net.JoinHostPort(proxyHost, strconv.Itoa(port))
	}

	// Prefer iptables/ip6tables when present; fall back seamlessly to native nftables.
	name, iptBin, iptErr := iptablesBinary(isIPv6(ip))
	if iptErr == nil {
		st.Command = CommandStringForTarget(ip, proxyHost, port)
		hookOut, hookErr := runIptables(ctx, iptBin, iptablesHookArgs("-C")...)
		if hookErr == nil {
			ruleOut, ruleErr := runIptables(ctx, iptBin, iptablesChainRuleArgs("-C", ip, proxyHost, port)...)
			if ruleErr == nil {
				st.Installed = true
				st.Detail = fmt.Sprintf("active via %s chain %s (%s:443 -> %s)", name, iptablesChainName, ip, destLabel)
				return st
			}
			if isPermissionErrorOut(ruleOut) {
				st.Detail = fmt.Sprintf("root privileges required to inspect %s", name)
				return st
			}
		} else if isPermissionErrorOut(hookOut) {
			st.Detail = fmt.Sprintf("root privileges required to inspect %s", name)
			return st
		}
		if !useDNAT(proxyHost) {
			legacyOut, legacyErr := runIptables(ctx, iptBin, legacyOutputRuleArgs("-C", ip, port)...)
			if legacyErr == nil {
				st.Installed = true
				st.Detail = fmt.Sprintf("active via legacy %s OUTPUT rule (%s:443 -> %s)", name, ip, destLabel)
				return st
			}
			if isPermissionErrorOut(legacyOut) {
				st.Detail = fmt.Sprintf("root privileges required to inspect %s", name)
				return st
			}
		}
		// If iptables is installed without a matching rule, still inspect nftables so an active
		// nftables table is not hidden when both binaries coexist on the same host.
		if nftBin, nftErr := platform.ResolveSystemBinary("nft"); nftErr == nil {
			out, cerr := platform.RunCommand(ctx, nftBin, "list", "table", "inet", nftTableName)
			if cerr == nil && nftRulePattern(ip, proxyHost, port).MatchString(out) {
				st.Installed = true
				st.Command = nftCommandString(ip, proxyHost, port)
				st.Detail = fmt.Sprintf("active via nftables (%s:443 -> %s)", ip, destLabel)
				return st
			}
		}
		st.Detail = "not installed"
		return st
	}

	nftBin, nftErr := platform.ResolveSystemBinary("nft")
	if nftErr != nil {
		st.Supported = false
		st.Command = CommandStringForTarget(ip, proxyHost, port)
		st.Detail = "neither iptables/ip6tables nor nft binary found in system directories"
		return st
	}
	st.Command = nftCommandString(ip, proxyHost, port)
	out, cerr := platform.RunCommand(ctx, nftBin, "list", "table", "inet", nftTableName)
	rulePattern := nftRulePattern(ip, proxyHost, port)
	if cerr == nil && rulePattern.MatchString(out) {
		st.Installed = true
		st.Detail = fmt.Sprintf("active via nftables (%s:443 -> %s)", ip, destLabel)
		return st
	}
	if isPermissionErrorOut(out) {
		st.Detail = "root privileges required to inspect nftables"
	} else {
		st.Detail = "not installed"
	}
	return st
}

func wrapFirewallErr(prefix string, err error, out string) error {
	trimmed := strings.TrimSpace(out)
	if isPermissionErrorOut(trimmed) {
		return fmt.Errorf("%w: %s: %v (%s)", ErrPermissionDenied, prefix, err, trimmed)
	}
	return fmt.Errorf("%s: %w (%s)", prefix, err, trimmed)
}

func cleanupIptablesChain(ctx context.Context, name, iptBin string) error {
	// Detach all OUTPUT -> NETWORKHELPER_REDIRECT jump rules first.
	for i := 0; i < 32; i++ {
		chkOut, cerr := runIptables(ctx, iptBin, iptablesHookArgs("-C")...)
		if cerr != nil {
			if isPermissionErrorOut(chkOut) {
				return wrapFirewallErr(name+" check failed", cerr, chkOut)
			}
			break
		}
		out, derr := runIptables(ctx, iptBin, iptablesHookArgs("-D")...)
		if derr != nil {
			return wrapFirewallErr(name+" detach chain failed", derr, out)
		}
	}
	// Flush and delete the dedicated custom chain regardless of prior config values.
	if out, ferr := runIptables(ctx, iptBin, "-t", "nat", "-F", iptablesChainName); ferr != nil && !isChainMissingOut(out) {
		return wrapFirewallErr(name+" flush chain failed", ferr, out)
	}
	if out, xerr := runIptables(ctx, iptBin, "-t", "nat", "-X", iptablesChainName); xerr != nil && !isChainMissingOut(out) {
		return wrapFirewallErr(name+" delete chain failed", xerr, out)
	}
	return nil
}

func cleanupLegacyOutputRules(ctx context.Context, name, iptBin, ip string, port int) error {
	for i := 0; i < 32; i++ {
		chkOut, cerr := runIptables(ctx, iptBin, legacyOutputRuleArgs("-C", ip, port)...)
		if cerr != nil {
			if isPermissionErrorOut(chkOut) {
				return wrapFirewallErr(name+" legacy check failed", cerr, chkOut)
			}
			break
		}
		out, derr := runIptables(ctx, iptBin, legacyOutputRuleArgs("-D", ip, port)...)
		if derr != nil {
			return wrapFirewallErr(name+" legacy remove failed", derr, out)
		}
	}
	return nil
}

func platformInstall(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	linuxFirewallMu.Lock()
	defer linuxFirewallMu.Unlock()

	ip, proxyHost, port, needed, err := ParseTarget(cfg)
	if err != nil {
		return platformStatus(ctx, cfg), err
	}
	if !needed {
		return platformStatus(ctx, cfg), nil
	}

	isV6 := isIPv6(ip)
	if name, iptBin, iptErr := iptablesBinary(isV6); iptErr == nil {
		// Create dedicated custom chain if absent.
		if out, cerr := runIptables(ctx, iptBin, "-t", "nat", "-N", iptablesChainName); cerr != nil && !isChainExistsOut(out) {
			return platformStatus(ctx, cfg), wrapFirewallErr(name+" create chain failed", cerr, out)
		}
		// Replace rules atomically inside the dedicated chain so config changes never leave orphan rules.
		if out, ferr := runIptables(ctx, iptBin, "-t", "nat", "-F", iptablesChainName); ferr != nil {
			return platformStatus(ctx, cfg), wrapFirewallErr(name+" flush chain failed", ferr, out)
		}
		if out, aerr := runIptables(ctx, iptBin, iptablesChainRuleArgs("-A", ip, proxyHost, port)...); aerr != nil {
			return platformStatus(ctx, cfg), wrapFirewallErr(name+" install rule failed", aerr, out)
		}
		// Idempotently ensure OUTPUT jumps to NETWORKHELPER_REDIRECT.
		if _, chkErr := runIptables(ctx, iptBin, iptablesHookArgs("-C")...); chkErr != nil {
			if out, herr := runIptables(ctx, iptBin, iptablesHookArgs("-A")...); herr != nil {
				return platformStatus(ctx, cfg), wrapFirewallErr(name+" hook OUTPUT failed", herr, out)
			}
		}
		// Clean up any legacy direct OUTPUT rule from previous Core versions.
		_ = cleanupLegacyOutputRules(ctx, name, iptBin, ip, port)
		// Best-effort cleanup of the opposite IP family's dedicated chain so v4<->v6 switches never leave stale redirects.
		if otherName, otherBin, otherErr := iptablesBinary(!isV6); otherErr == nil {
			_ = cleanupIptablesChain(ctx, otherName, otherBin)
		}
		return platformStatus(ctx, cfg), nil
	}

	nftBin, nftErr := platform.ResolveSystemBinary("nft")
	if nftErr != nil {
		return platformStatus(ctx, cfg), fmt.Errorf("%w: no supported Linux firewall binary (iptables/nft) found", ErrUnsupportedPlatform)
	}
	script := fmt.Sprintf(
		"table inet %s\ndelete table inet %s\ntable inet %s {\n\tchain output {\n\t\ttype nat hook output priority -100; policy accept;\n\t\t%s\n\t}\n}\n",
		nftTableName, nftTableName, nftTableName, nftRuleLine(ip, proxyHost, port),
	)
	if out, err := platform.RunCommandWithStdin(ctx, script, nftBin, "-f", "-"); err != nil {
		return platformStatus(ctx, cfg), wrapFirewallErr("nftables install failed", err, out)
	}
	return platformStatus(ctx, cfg), nil
}

func platformRemove(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	linuxFirewallMu.Lock()
	defer linuxFirewallMu.Unlock()

	ip, _, port, _, err := ParseTarget(cfg)
	if err != nil {
		return platformStatus(ctx, cfg), err
	}

	isV6 := isIPv6(ip)
	if name, iptBin, iptErr := iptablesBinary(isV6); iptErr == nil {
		if cerr := cleanupIptablesChain(ctx, name, iptBin); cerr != nil {
			return platformStatus(ctx, cfg), cerr
		}
		// Backward-compatible cleanup of any legacy direct OUTPUT rule matching current (loopbackIP, targetPort).
		if lerr := cleanupLegacyOutputRules(ctx, name, iptBin, ip, port); lerr != nil {
			return platformStatus(ctx, cfg), lerr
		}
		// Best-effort cleanup of the opposite IP family's dedicated chain in case config switched v4<->v6.
		if otherName, otherBin, otherErr := iptablesBinary(!isV6); otherErr == nil {
			_ = cleanupIptablesChain(ctx, otherName, otherBin)
		}
		// Best-effort cleanup of any leftover nftables table when both iptables and nft coexist.
		if nftBin, nftErr := platform.ResolveSystemBinary("nft"); nftErr == nil {
			_, _ = platform.RunCommand(ctx, nftBin, "delete", "table", "inet", nftTableName)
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
