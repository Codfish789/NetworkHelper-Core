package runtime

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	netWatchInterval      = 30 * time.Second
	netWatchWakeJumpLimit = 60 * time.Second
)

// networkWatcher periodically detects non-loopback network interface address changes and
// system sleep/wake wall-clock jumps, flushing stale idle connections and DNS caches and
// kicking any pending startup hosts restoration.
type networkWatcher struct {
	daemon *Daemon
	bg     bgLoop
}

func newNetworkWatcher(d *Daemon) *networkWatcher {
	return &networkWatcher{daemon: d}
}

func (w *networkWatcher) Start() {
	if w == nil || w.daemon == nil {
		return
	}
	w.bg.start(nil, func(ctx context.Context) {
		w.run(ctx)
	})
}

func (w *networkWatcher) Stop() {
	if w == nil {
		return
	}
	w.bg.stop(2*time.Second, nil)
}

func (w *networkWatcher) run(ctx context.Context) {
	lastFP := interfaceAddrsFingerprint()
	lastTick := time.Now()
	lastWall := lastTick.UnixNano()

	ticker := time.NewTicker(netWatchInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			wallDelta := time.Duration(now.UnixNano() - lastWall)
			monoDelta := now.Sub(lastTick)
			lastTick = now
			lastWall = now.UnixNano()

			jump := wallDelta - monoDelta
			if jump < 0 {
				jump = -jump
			}
			woke := jump > netWatchWakeJumpLimit || monoDelta > netWatchInterval+netWatchWakeJumpLimit

			fp := interfaceAddrsFingerprint()
			ifaceChanged := fp != "" && lastFP != "" && fp != lastFP
			if fp != "" {
				lastFP = fp
			}
			if !woke && !ifaceChanged {
				continue
			}

			reason := "interface_change"
			if woke && ifaceChanged {
				reason = "wake_and_interface_change"
			} else if woke {
				reason = "sleep_wake"
			}
			w.daemon.onNetworkChanged(reason)
		}
	}
}

func isIgnoredVirtualInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"veth", "docker", "br-", "cni", "flannel", "kube", "podman"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// normalizeFingerprintAddr normalizes an interface IP address for network-change detection:
// ignores loopback/link-local/multicast/unspecified addresses, and collapses global IPv6
// addresses (prefix >= /64, including RFC 4941 temporary privacy addresses) to their /64 prefix
// so routine temporary IPv6 address rotation does not trigger spurious socket/DNS cache flushes.
func normalizeFingerprintAddr(ipNet *net.IPNet) string {
	if ipNet == nil || ipNet.IP == nil {
		return ""
	}
	ip := ipNet.IP
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		ones, bits := ipNet.Mask.Size()
		if bits == 32 && ones > 0 {
			return (&net.IPNet{IP: v4, Mask: ipNet.Mask}).String()
		}
		return v4.String()
	}
	ones, bits := ipNet.Mask.Size()
	if bits == 128 && ones >= 64 {
		prefix64 := ip.Mask(net.CIDRMask(64, 128))
		return prefix64.String() + "/64"
	}
	return ipNet.String()
}

func interfaceAddrsFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	seen := make(map[string]bool)
	list := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isIgnoredVirtualInterface(iface.Name) {
			continue
		}
		addrs, aerr := iface.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			norm := normalizeFingerprintAddr(ipNet)
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			list = append(list, norm)
		}
	}
	sort.Strings(list)
	return strings.Join(list, ",")
}

func (d *Daemon) onNetworkChanged(reason string) {
	if d.proxySrv != nil {
		d.proxySrv.CloseIdleUpstreams()
	}
	if cas := d.currentResolver(); cas != nil {
		cas.ClearCache()
	}
	if directCas := d.currentDirectIPResolver(); directCas != nil {
		directCas.ClearCache()
	}
	d.logs.Info("network", "Detected network transition; cleared DNS cache and idle upstream sockets", map[string]any{
		"reason": reason,
	})
	d.KickStartupRestore()
}
