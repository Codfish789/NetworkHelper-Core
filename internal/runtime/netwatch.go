package runtime

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	netWatchInterval      = 30 * time.Second
	netWatchWakeJumpLimit = 60 * time.Second
)

// Overridable in package tests for fast deterministic verification.
var (
	netWatchReprobeDebounce = 5 * time.Second
	netWatchReprobeCooldown = 60 * time.Second
	netWatchReprobeTimeout  = 5 * time.Minute
)

// networkWatcher periodically detects non-loopback network interface address changes and
// system sleep/wake wall-clock jumps, flushing stale idle connections and DNS caches,
// kicking any pending startup hosts restoration, and triggering a debounced cooldown-guarded
// background re-probe/apply when acceleration is active.
type networkWatcher struct {
	daemon *Daemon
	bg     bgLoop

	mu               sync.Mutex
	stopped          bool
	reprobeCtx       context.Context
	reprobeCancel    context.CancelFunc
	debounceTimer    *time.Timer
	lastReprobeAt    time.Time
	reprobeRunning   bool
	interfacePending bool
	reprobeWG        sync.WaitGroup
	reprobeFn        func(context.Context, string) // injectable hook for unit tests
}

func newNetworkWatcher(d *Daemon) *networkWatcher {
	ctx, cancel := context.WithCancel(context.Background())
	return &networkWatcher{
		daemon:        d,
		reprobeCtx:    ctx,
		reprobeCancel: cancel,
	}
}

func (w *networkWatcher) Start() {
	if w == nil || w.daemon == nil {
		return
	}
	w.mu.Lock()
	if w.stopped || w.reprobeCtx == nil || w.reprobeCtx.Err() != nil {
		w.reprobeCtx, w.reprobeCancel = context.WithCancel(context.Background())
		w.stopped = false
	}
	w.mu.Unlock()
	w.bg.start(nil, func(ctx context.Context) {
		w.run(ctx)
	})
}

func (w *networkWatcher) Stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.stopped = true
	w.interfacePending = false
	if w.debounceTimer != nil {
		w.debounceTimer.Stop()
		w.debounceTimer = nil
	}
	cancel := w.reprobeCancel
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	w.bg.stop(2*time.Second, nil)

	done := make(chan struct{})
	go func() {
		w.reprobeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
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
	if d.netWatch != nil && (reason == "interface_change" || reason == "wake_and_interface_change") {
		d.netWatch.scheduleReprobe(reason)
	}
}

func (w *networkWatcher) scheduleReprobe(reason string) {
	if w == nil || w.daemon == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	if reason == "outbound_interface" {
		w.interfacePending = true
	}
	if w.reprobeRunning {
		return
	}
	if !w.interfacePending && !w.lastReprobeAt.IsZero() && time.Since(w.lastReprobeAt) < netWatchReprobeCooldown {
		return
	}
	if w.debounceTimer != nil {
		w.debounceTimer.Stop()
	}
	baseCtx := w.reprobeCtx
	if baseCtx == nil || baseCtx.Err() != nil {
		return
	}
	debounce := netWatchReprobeDebounce
	if debounce < 0 {
		debounce = 0
	}
	w.debounceTimer = time.AfterFunc(debounce, func() {
		w.fireReprobe(baseCtx, reason)
	})
}

func (w *networkWatcher) fireReprobe(baseCtx context.Context, reason string) {
	if w == nil || w.daemon == nil || baseCtx.Err() != nil {
		return
	}
	w.mu.Lock()
	if w.stopped || w.reprobeRunning {
		w.mu.Unlock()
		return
	}
	if w.debounceTimer != nil {
		w.debounceTimer.Stop()
		w.debounceTimer = nil
	}
	if w.interfacePending {
		reason = "outbound_interface"
	} else if !w.lastReprobeAt.IsZero() && time.Since(w.lastReprobeAt) < netWatchReprobeCooldown {
		w.mu.Unlock()
		return
	}
	// Applied dynamic routes can be active without any concrete hosts entries.
	cfg, _ := w.daemon.cfgStore.Snapshot()
	hSt := w.daemon.hostsMgr.Inspect(cfg.Hosts)
	if hSt.EntryCount <= 0 && !w.daemon.hasDynamicRoutes() {
		w.interfacePending = false
		w.mu.Unlock()
		return
	}
	if activeJob, _ := w.daemon.jobs.CurrentState(); activeJob != nil {
		if w.interfacePending {
			// A user-selected adapter change must be retried after the manual
			// job drains. Its old-interface result cannot be applied.
			w.debounceTimer = time.AfterFunc(max(time.Second, netWatchReprobeDebounce), func() {
				w.fireReprobe(baseCtx, "outbound_interface")
			})
		}
		w.mu.Unlock()
		w.daemon.logs.Debug("network", "Skipped network-change auto re-probe because a job is already active", map[string]any{
			"reason": reason,
			"jobId":  activeJob.JobID,
		})
		return
	}
	fn := w.reprobeFn
	w.interfacePending = false
	w.reprobeRunning = true
	w.lastReprobeAt = time.Now()
	w.reprobeWG.Add(1)
	w.mu.Unlock()

	defer func() {
		w.mu.Lock()
		w.reprobeRunning = false
		pending := w.interfacePending
		w.mu.Unlock()
		w.reprobeWG.Done()
		if pending {
			w.scheduleReprobe("outbound_interface")
		}
	}()

	runCtx, cancel := context.WithTimeout(baseCtx, netWatchReprobeTimeout)
	defer cancel()
	if fn != nil {
		fn(runCtx, reason)
		return
	}
	w.runReprobe(runCtx, reason)
}

func (w *networkWatcher) runReprobe(ctx context.Context, reason string) {
	d := w.daemon
	cfg, _ := d.cfgStore.Snapshot()
	allRules, _, _ := d.ruleStore.Snapshot()
	if !anyRulesUseOptimization(allRules, cfg) {
		return
	}
	var ids []string
	if reason == "outbound_interface" {
		// An adapter change refreshes the applied scope. Enabling another
		// catalog rule alone must not activate it as a side effect.
		ids = d.appliedOptimizationIDs(allRules, cfg)
		if len(ids) == 0 {
			return
		}
	}
	if activeJob, _ := d.jobs.CurrentState(); activeJob != nil {
		if reason == "outbound_interface" {
			w.scheduleReprobe(reason)
		}
		return
	}
	d.logs.Info("network", "Starting debounced background re-probe after network interface change", map[string]any{
		"reason": reason,
	})
	out, err := d.directApplyWithOptions(ctx, v1.ProbeJobRequest{
		RuleIDs: ids,
		Fresh:   true,
		Source:  "netwatch",
	}, applyOptions{background: true, preserveHealthy: len(ids) > 0}, nil)
	if err != nil {
		if ctx.Err() == nil {
			d.logs.Warn("network", fmt.Sprintf("Network-change background re-probe failed: %v", err), map[string]any{
				"reason": reason,
				"error":  err.Error(),
			})
		}
		return
	}
	d.logs.Info("network", fmt.Sprintf("Network-change auto re-probe applied %d hosts entries", out.EntryCount), map[string]any{
		"reason":  reason,
		"entries": out.EntryCount,
	})
}
