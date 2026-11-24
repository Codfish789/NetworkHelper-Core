package hosts

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// FlushDNS executes multi-OS system DNS cache flushes according to cfg.
func FlushDNS(ctx context.Context, cfg v1.HostsConfig) v1.FlushResult {
	if !cfg.FlushDNS {
		return v1.FlushResult{Status: "skipped"}
	}
	times := cfg.FlushTimes
	if times <= 0 {
		times = 3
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
		cmdDesc, err, unsupported := runSingleFlush(fCtx, cfg.FlushCommand)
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

func runSingleFlush(ctx context.Context, customCmd string) (string, error, bool) {
	customCmd = strings.TrimSpace(customCmd)
	if customCmd != "" {
		if runtime.GOOS == "windows" {
			out, err := platform.RunCommand(ctx, "cmd", "/c", customCmd)
			if err != nil {
				return "custom:" + customCmd, fmt.Errorf("%w: %s", err, strings.TrimSpace(out)), false
			}
			return "custom:" + customCmd, nil, false
		}
		out, err := platform.RunCommand(ctx, "sh", "-c", customCmd)
		if err != nil {
			return "custom:" + customCmd, fmt.Errorf("%w: %s", err, strings.TrimSpace(out)), false
		}
		return "custom:" + customCmd, nil, false
	}

	switch runtime.GOOS {
	case "windows":
		if _, err := platform.RunCommand(ctx, "ipconfig", "/flushdns"); err == nil {
			return "ipconfig /flushdns", nil, false
		}
		out, err := platform.RunCommand(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", "Clear-DnsClientCache")
		if err != nil {
			return "Clear-DnsClientCache", fmt.Errorf("%w: %s", err, strings.TrimSpace(out)), false
		}
		return "Clear-DnsClientCache", nil, false

	case "darwin":
		out1, err1 := platform.RunCommand(ctx, "dscacheutil", "-flushcache")
		_, _ = platform.RunCommand(ctx, "killall", "-HUP", "mDNSResponder")
		if err1 != nil {
			return "dscacheutil -flushcache", fmt.Errorf("%w: %s", err1, strings.TrimSpace(out1)), false
		}
		return "dscacheutil -flushcache && killall -HUP mDNSResponder", nil, false

	case "linux":
		candidates := [][]string{
			{"resolvectl", "flush-caches"},
			{"systemd-resolve", "--flush-caches"},
			{"nscd", "-i", "hosts"},
			{"nmcli", "general", "reload", "dns-full"},
			{"pkill", "-HUP", "dnsmasq"},
		}
		anyPresent := false
		var lastErr error
		var lastDesc string
		for _, argv := range candidates {
			if _, err := exec.LookPath(argv[0]); err != nil {
				continue
			}
			anyPresent = true
			desc := strings.Join(argv, " ")
			out, err := platform.RunCommand(ctx, argv[0], argv[1:]...)
			if err == nil {
				return desc, nil, false
			}
			lastDesc = desc
			lastErr = fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
		}
		if !anyPresent {
			return "", nil, true
		}
		return lastDesc, lastErr, false

	default:
		return "", nil, true
	}
}
