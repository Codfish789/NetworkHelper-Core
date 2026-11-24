package redirect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// ErrUnsupportedPlatform indicates automatic OS firewall redirection is not available on this platform.
var ErrUnsupportedPlatform = errors.New("automatic loopback redirect is only supported on Linux")

// ErrPermissionDenied indicates insufficient OS privileges to modify firewall rules.
var ErrPermissionDenied = errors.New("root privileges required for firewall redirect")

// ParseTarget extracts the loopback IP and proxy port to determine if 443->targetPort redirection is needed.
func ParseTarget(cfg v1.Config) (loopbackIP string, targetPort int, needed bool, err error) {
	loopbackIP = strings.TrimSpace(cfg.Hosts.LoopbackIP)
	if loopbackIP == "" {
		loopbackIP = "127.0.0.1"
	}
	parsedIP := net.ParseIP(loopbackIP)
	if parsedIP == nil || !parsedIP.IsLoopback() {
		return "", 0, false, fmt.Errorf("invalid loopbackIP %q", loopbackIP)
	}
	_, portStr, err := net.SplitHostPort(cfg.Proxy.Listen)
	if err != nil {
		return "", 0, false, fmt.Errorf("invalid proxy.listen %q: %w", cfg.Proxy.Listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false, fmt.Errorf("invalid proxy port %q", portStr)
	}
	return parsedIP.String(), port, (cfg.Modes.SNIGuard || cfg.Hosts.Mode == "loopback") && port != 443, nil
}

// CommandString renders the canonical Linux firewall redirect command (IPv4 or IPv6) for documentation/hints.
func CommandString(loopbackIP string, targetPort int) string {
	ip := net.ParseIP(strings.TrimSpace(loopbackIP))
	if ip != nil && ip.To4() == nil {
		return fmt.Sprintf("ip6tables -t nat -A OUTPUT -d %s/128 -p tcp --dport 443 -j REDIRECT --to-ports %d", ip.String(), targetPort)
	}
	return fmt.Sprintf("iptables -t nat -A OUTPUT -d %s/32 -p tcp --dport 443 -j REDIRECT --to-ports %d", loopbackIP, targetPort)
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
