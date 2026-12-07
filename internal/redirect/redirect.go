package redirect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	iptablesChainName = "NETWORKHELPER_REDIRECT"
	nftTableName      = "networkhelper_redirect"
)

// ErrUnsupportedPlatform indicates automatic OS firewall redirection is not available on this platform.
var ErrUnsupportedPlatform = errors.New("automatic loopback redirect is only supported on Linux")

// ErrPermissionDenied indicates insufficient OS privileges to modify firewall rules.
var ErrPermissionDenied = errors.New("root privileges required for firewall redirect")

func isIPv6(ipStr string) bool {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(ipStr), "[]"))
	return ip != nil && ip.To4() == nil
}

// useDNAT reports whether proxyHost is a specific non-primary loopback address
// (not empty, wildcard 0.0.0.0/::, or primary 127.0.0.1/::1), requiring DNAT instead of REDIRECT.
func useDNAT(proxyHost string) bool {
	switch strings.Trim(strings.TrimSpace(proxyHost), "[]") {
	case "", "0.0.0.0", "::", "127.0.0.1", "::1":
		return false
	default:
		return true
	}
}

// ParseTarget extracts and validates hosts.loopbackIP, proxy.listen host & port,
// requiring matching IP families and returning whether port-443 redirection is needed.
func ParseTarget(cfg v1.Config) (loopbackIP, proxyHost string, targetPort int, needed bool, err error) {
	loopbackIP = strings.TrimSpace(cfg.Hosts.LoopbackIP)
	if loopbackIP == "" {
		loopbackIP = "127.0.0.1"
	}
	parsedLB := net.ParseIP(loopbackIP)
	if parsedLB == nil || !parsedLB.IsLoopback() {
		return "", "", 0, false, fmt.Errorf("invalid loopbackIP %q", loopbackIP)
	}
	lbIsV6 := parsedLB.To4() == nil

	rawHost, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.Proxy.Listen))
	if err != nil {
		return "", "", 0, false, fmt.Errorf("invalid proxy.listen %q: %w", cfg.Proxy.Listen, err)
	}
	port, err := netguard.ParseValidPort(portStr, false)
	if err != nil {
		return "", "", 0, false, fmt.Errorf("invalid proxy port %q: %w", portStr, err)
	}

	cleanHost := strings.Trim(strings.TrimSpace(rawHost), "[]")
	switch {
	case cleanHost == "":
		proxyHost = ""
	case strings.EqualFold(cleanHost, "localhost"):
		if lbIsV6 {
			return "", "", 0, false, fmt.Errorf("IP family mismatch between hosts.loopbackIP %s and proxy.listen %s", parsedLB.String(), cfg.Proxy.Listen)
		}
		proxyHost = "127.0.0.1"
	case cleanHost == "0.0.0.0":
		if lbIsV6 {
			return "", "", 0, false, fmt.Errorf("IP family mismatch between hosts.loopbackIP %s and proxy.listen %s", parsedLB.String(), cfg.Proxy.Listen)
		}
		proxyHost = "0.0.0.0"
	case cleanHost == "::":
		if !lbIsV6 {
			return "", "", 0, false, fmt.Errorf("IP family mismatch between hosts.loopbackIP %s and proxy.listen %s", parsedLB.String(), cfg.Proxy.Listen)
		}
		proxyHost = "::"
	default:
		parsedProxy := net.ParseIP(cleanHost)
		if parsedProxy == nil || !parsedProxy.IsLoopback() {
			return "", "", 0, false, fmt.Errorf("invalid proxy.listen host %q: must be loopback", rawHost)
		}
		proxyIsV6 := parsedProxy.To4() == nil
		if proxyIsV6 != lbIsV6 {
			return "", "", 0, false, fmt.Errorf("IP family mismatch between hosts.loopbackIP %s and proxy.listen %s", parsedLB.String(), cfg.Proxy.Listen)
		}
		proxyHost = parsedProxy.String()
	}

	loopbackMode := cfg.Modes.SNIGuard || cfg.Hosts.Mode == "loopback"
	hostRedirectNeeded := proxyHost != "" && proxyHost != "0.0.0.0" && proxyHost != "::" && proxyHost != parsedLB.String()
	return parsedLB.String(), proxyHost, port, loopbackMode && (port != 443 || hostRedirectNeeded), nil
}

func iptablesChainRuleArgs(action, loopbackIP, proxyHost string, targetPort int) []string {
	cidr := loopbackIP + "/32"
	if isIPv6(loopbackIP) {
		cidr = loopbackIP + "/128"
	}
	args := []string{
		"-t", "nat", action, iptablesChainName,
		"-d", cidr,
		"-p", "tcp", "--dport", "443",
	}
	if useDNAT(proxyHost) {
		args = append(args, "-j", "DNAT", "--to-destination", net.JoinHostPort(proxyHost, strconv.Itoa(targetPort)))
	} else {
		args = append(args, "-j", "REDIRECT", "--to-ports", strconv.Itoa(targetPort))
	}
	return args
}

func legacyOutputRuleArgs(action, loopbackIP string, targetPort int) []string {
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

// CommandString renders the canonical Linux firewall redirect command (IPv4 or IPv6) for documentation/hints.
func CommandString(loopbackIP string, targetPort int) string {
	return CommandStringForTarget(loopbackIP, "", targetPort)
}

// CommandStringForTarget renders the canonical Linux iptables/ip6tables command using REDIRECT for
// primary/wildcard loopback listeners or DNAT for specific non-primary loopback listeners.
func CommandStringForTarget(loopbackIP, proxyHost string, targetPort int) string {
	bin := "iptables"
	if isIPv6(loopbackIP) {
		bin = "ip6tables"
	}
	return bin + " " + strings.Join(iptablesChainRuleArgs("-A", loopbackIP, proxyHost, targetPort), " ")
}

func nftRuleLine(loopbackIP, proxyHost string, targetPort int) string {
	family := "ip"
	if isIPv6(loopbackIP) {
		family = "ip6"
	}
	if useDNAT(proxyHost) {
		dest := net.JoinHostPort(proxyHost, strconv.Itoa(targetPort))
		return fmt.Sprintf("%s daddr %s tcp dport 443 dnat %s to %s", family, loopbackIP, family, dest)
	}
	return fmt.Sprintf("%s daddr %s tcp dport 443 redirect to :%d", family, loopbackIP, targetPort)
}

func nftCommandString(loopbackIP, proxyHost string, targetPort int) string {
	return fmt.Sprintf("nft add rule inet %s output %s", nftTableName, nftRuleLine(loopbackIP, proxyHost, targetPort))
}

func nftRulePattern(loopbackIP, proxyHost string, targetPort int) *regexp.Regexp {
	family := "ip"
	if isIPv6(loopbackIP) {
		family = "ip6"
	}
	if useDNAT(proxyHost) {
		dest := net.JoinHostPort(proxyHost, strconv.Itoa(targetPort))
		return regexp.MustCompile(fmt.Sprintf(`(?m)\b%s\s+daddr\s+%s\s+tcp\s+dport\s+443\s+dnat\s+(?:%s\s+)?to\s+%s\b`,
			family, regexp.QuoteMeta(loopbackIP), family, regexp.QuoteMeta(dest)))
	}
	return regexp.MustCompile(fmt.Sprintf(`(?m)\b%s\s+daddr\s+%s\s+tcp\s+dport\s+443\s+redirect\s+to\s+:%d\b`,
		family, regexp.QuoteMeta(loopbackIP), targetPort))
}

func effectiveConnectHost(loopbackIP, proxyHost string) string {
	if proxyHost == "" || proxyHost == "0.0.0.0" || proxyHost == "::" {
		return loopbackIP
	}
	return proxyHost
}

func windowsNetshCommand(loopbackIP, proxyHost string, targetPort int) string {
	v := "v4tov4"
	if isIPv6(loopbackIP) {
		v = "v6tov6"
	}
	connectHost := effectiveConnectHost(loopbackIP, proxyHost)
	return fmt.Sprintf("netsh interface portproxy add %s listenaddress=%s listenport=443 connectaddress=%s connectport=%d", v, loopbackIP, connectHost, targetPort)
}

func darwinPFCommand(loopbackIP, proxyHost string, targetPort int) string {
	af := "inet"
	if isIPv6(loopbackIP) {
		af = "inet6"
	}
	connectHost := effectiveConnectHost(loopbackIP, proxyHost)
	return fmt.Sprintf("echo \"rdr pass on lo0 %s proto tcp from any to %s port 443 -> %s port %d\" | sudo pfctl -a com.networkhelper/redirect -f -", af, loopbackIP, connectHost, targetPort)
}

// Status inspects loopback port redirection on the current OS.
func Status(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
	return platformStatus(ctx, cfg)
}

// Install idempotently adds the loopback redirection rule on supported platforms.
func Install(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	return platformInstall(ctx, cfg)
}

// Remove idempotently removes the loopback redirection rule on supported platforms.
func Remove(ctx context.Context, cfg v1.Config) (v1.RedirectStatus, error) {
	return platformRemove(ctx, cfg)
}
