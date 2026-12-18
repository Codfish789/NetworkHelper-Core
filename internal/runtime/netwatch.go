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

func interfaceAddrsFingerprint() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	list := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() {
			continue
		}
		list = append(list, ipNet.String())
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
