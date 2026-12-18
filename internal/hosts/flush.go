package hosts

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// FlushDNS executes multi-OS system DNS cache flushes using strictly resolved OS binaries
// (never passing user-controlled strings to an OS shell).
func FlushDNS(ctx context.Context, cfg v1.HostsConfig) v1.FlushResult {
	if !cfg.FlushDNS {
		return v1.FlushResult{Status: "skipped"}
	}
	times := cfg.FlushTimes
	if times <= 0 {
		times = 1
	}

	res := v1.FlushResult{Attempts: times}
	var lastErr string
	used := map[string]bool{}

	for i := 0; i < times; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		fCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		cmdDesc, err, unsupported := runSingleFlush(fCtx)
		cancel()

		if cmdDesc != "" && !used[cmdDesc] {
			used[cmdDesc] = true
			res.Commands = append(res.Commands, cmdDesc)
		}
		if unsupported {
			res.Status = "unsupported"
			res.Error = "no supported DNS cache service found on this host"
			return res
		}
		if err == nil {
			res.Successes++
		} else {
			lastErr = err.Error()
		}
	}

	if res.Successes > 0 {
		res.Status = "ok"
		if res.Successes < res.Attempts && lastErr != "" {
			res.Error = lastErr
		}
	} else {
		res.Status = "failed"
		res.Error = lastErr
	}
	return res
}

func runSingleFlush(ctx context.Context) (string, error, bool) {
	switch runtime.GOOS {
	case "windows":
		if ipcfg, err := platform.ResolveSystemBinary("ipconfig"); err == nil {
			out, rerr := platform.RunCommand(ctx, ipcfg, "/flushdns")
			if rerr == nil {
				return "ipconfig /flushdns", nil, false
			}
			if isWindowsDNSCacheStopped(out) {
				return "ipconfig /flushdns", nil, true
			}
		}
		psBin, err := platform.ResolveSystemBinary("powershell")
		if err != nil {
			return "Clear-DnsClientCache", err, false
		}
		out, rerr := platform.RunCommand(ctx, psBin, "-NoProfile", "-NonInteractive", "-Command", "Clear-DnsClientCache")
		if rerr != nil {
			if isWindowsDNSCacheStopped(out) {
				return "Clear-DnsClientCache", nil, true
			}
			return "Clear-DnsClientCache", fmt.Errorf("%w: %s", rerr, strings.TrimSpace(out)), false
		}
		return "Clear-DnsClientCache", nil, false

	case "darwin":
		dsc, err := platform.ResolveSystemBinary("dscacheutil")
		if err != nil {
			return "", nil, true
		}
		out1, err1 := platform.RunCommand(ctx, dsc, "-flushcache")
		if err1 != nil {
			return "dscacheutil -flushcache", fmt.Errorf("%w: %s", err1, strings.TrimSpace(out1)), false
		}
		if killall, kerr := platform.ResolveSystemBinary("killall"); kerr == nil {
			if out2, err2 := platform.RunCommand(ctx, killall, "-HUP", "mDNSResponder"); err2 != nil {
				return "dscacheutil -flushcache && killall -HUP mDNSResponder", fmt.Errorf("mDNSResponder HUP failed: %w: %s", err2, strings.TrimSpace(out2)), false
			}
		}
		return "dscacheutil -flushcache && killall -HUP mDNSResponder", nil, false

	case "linux":
		candidates := [][]string{
			{"resolvectl", "flush-caches"},
			{"systemd-resolve", "--flush-caches"},
			{"nscd", "-i", "hosts"},
			{"nmcli", "general", "reload", "dns-full"},
			{"pkill", "-x", "-HUP", "dnsmasq"},
		}
		anyPresent := false
		anyHardError := false
		var lastErr error
		var lastDesc string
		for _, argv := range candidates {
			binPath, err := platform.ResolveSystemBinary(argv[0])
			if err != nil {
				continue
			}
			anyPresent = true
			desc := strings.Join(argv, " ")
			out, rerr := platform.RunCommand(ctx, binPath, argv[1:]...)
			if rerr == nil {
				return desc, nil, false
			}
			if isLinuxDNSServiceInactive(argv[0], out) {
				continue
			}
			anyHardError = true
			lastDesc = desc
			lastErr = fmt.Errorf("%w: %s", rerr, strings.TrimSpace(out))
		}
		if !anyPresent || !anyHardError {
			return "", nil, true
		}
		return lastDesc, lastErr, false

	default:
		return "", nil, true
	}
}

func isWindowsDNSCacheStopped(out string) bool {
	low := strings.ToLower(out)
	if strings.Contains(low, "1062") || strings.Contains(low, "service has not been started") || strings.Contains(low, "dnscache") {
		return true
	}
	return strings.Contains(low, "not started") && (strings.Contains(low, "dns") || strings.Contains(low, "resolver") || strings.Contains(low, "service"))
}

func isLinuxDNSServiceInactive(bin, out string) bool {
	trimmed := strings.TrimSpace(out)
	if bin == "pkill" && trimmed == "" {
		// pkill exits 1 with empty output when no matching dnsmasq process exists.
		return true
	}
	low := strings.ToLower(trimmed)
	for _, needle := range []string{
		"not running",
		"not found",
		"no such file",
		"failed to connect to bus",
		"could not activate",
		"unit dbus",
		"system has not been booted with systemd",
		"serviceunknown",
		"connection refused",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}
