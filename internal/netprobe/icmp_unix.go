//go:build !windows

package netprobe

import (
	"context"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
)

// MeasureICMP invokes the resolved OS ping utility with LC_ALL=C and parses RTT in milliseconds.
// Returns 0, false if ping is unavailable, IP is invalid, or target is unreachable.
func MeasureICMP(ctx context.Context, ip string, timeout time.Duration) (float64, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return 0, false
	}
	isV6 := parsed.To4() == nil
	binName := "ping"
	if runtime.GOOS == "darwin" && isV6 {
		binName = "ping6"
	}
	pingBin, err := platform.ResolveSystemBinary(binName)
	if err != nil {
		return 0, false
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout+500*time.Millisecond)
	defer cancel()

	ms := int(timeout.Milliseconds())
	if ms < 200 {
		ms = 200
	}
	sec := int((timeout + time.Second - 1) / time.Second)
	if sec < 1 {
		sec = 1
	}

	var args []string
	if runtime.GOOS == "darwin" {
		if isV6 {
			// macOS ping6(8) uses -x <ms> for per-packet reply timeout.
			args = []string{"-c", "1", "-x", strconv.Itoa(ms), parsed.String()}
		} else {
			args = []string{"-c", "1", "-W", strconv.Itoa(ms), parsed.String()}
		}
	} else {
		if isV6 {
			args = []string{"-6", "-c", "1", "-W", strconv.Itoa(sec), parsed.String()}
		} else {
			args = []string{"-4", "-c", "1", "-W", strconv.Itoa(sec), parsed.String()}
		}
	}

	cmd := exec.CommandContext(pCtx, pingBin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	if err != nil && out == "" {
		return 0, false
	}
	return ParsePingOutput(out)
}
