package runtime

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/audit"
	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/i18n"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	"github.com/Codfish789/NetworkHelper-Core/internal/proxy"
	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/state"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

var (
	daemonCloseCoordTimeout   = 5 * time.Second
	daemonCloseRestoreTimeout = 5 * time.Second
	startupRestoreTimeout     = 10 * time.Minute
)

// DaemonOptions configures a NetworkHelper-Core Daemon runtime.
type DaemonOptions struct {
	DataDir    string
	HostsPath  string // empty = OS default
	IPCAddress string
	Mode       string // "user" | "service"
	LogMirror  io.Writer
	OnShutdown func()
}

// Daemon is the top-level runtime facade owning all Core subsystems cleanly via dependency injection.
type Daemon struct {
	dataDir    string
	ipcAddr    string
	mode       string
	startedAt  time.Time
	onShutdown func()

	cfgStore    *config.Store
	ruleStore   *catalog.Store
	subStore    *catalog.SubscriptionStore
	stateStore  *state.Store
	hostsMgr    *hosts.Manager
	cfPool      *netprobe.CloudflarePool
	bus         *EventBus
	logs        *LogRing
	auditLog    *audit.Logger
	coordinator *MutationCoordinator
	jobs        *JobManager
	planner     *PlanRegistry
	proxySrv    *proxy.Server
	scheduler   *Scheduler
	subMgr      *SubscriptionManager
	ipUpdater   *IPUpdater
	speedSched  *SpeedTestScheduler

	configPatchMu           sync.Mutex
	proxyOpMu               sync.Mutex
	stateSaveMu             sync.Mutex
	startupMu               sync.Mutex
	startupCancel           context.CancelFunc
	startupDone             chan struct{}
	fullProbeSem            chan struct{}
	icmpSem                 chan struct{}
	snapMu                  sync.RWMutex
	secretConfigured        bool
	dnsCascade              *resolver.Cascade
	directIPCascade         *resolver.Cascade
	restoreNetguardFallback func()
	limiter                 *netprobe.Limiter
	lastResults             []v1.RuleProbeResult
	activeEntries           []v1.HostsEntry
	optimizedUpstreams      map[string][]string
	lastAppliedAt           time.Time
	restoreOnStartup        bool

	// Injectable hooks for deterministic unit tests (nil/zero in production).
	redirectStatusFn             func(context.Context, v1.Config) v1.RedirectStatus
	healthProxyProbeFn           func(context.Context, string, time.Duration) (bool, float64)
	healthCandidatesFn           func(context.Context, string) ([]string, error)
	healthTLSRootCAs             *x509.CertPool
	healthUpstreamPort           int
	healthAllowLoopbackUpstreams bool
	measureSeedBatchFn           func(context.Context, []candSeed, int) []v1.CandidateMetric
}

// NewDaemon initializes and wires all Core subsystems for dataDir.
func NewDaemon(opts DaemonOptions) (*Daemon, error) {
	if opts.DataDir == "" {
		return nil, fmt.Errorf("dataDir is required")
	}
	if err := atomicfs.EnsurePrivateDir(opts.DataDir); err != nil {
		return nil, fmt.Errorf("create dataDir: %w", err)
	}
	if opts.Mode == "" {
		opts.Mode = "user"
	}
	if opts.Mode == "service" {
		for _, name := range []string{"config.yaml", "rules.yaml", "subscriptions.yaml"} {
			p := filepath.Join(opts.DataDir, name)
			if cerr := atomicfs.CheckPrivateFile(p); cerr != nil && !os.IsNotExist(cerr) {
				return nil, fmt.Errorf("unsafe %s in service mode: %w", name, cerr)
			}
		}
	}

	cfgStore, err := config.OpenStore(filepath.Join(opts.DataDir, "config.yaml"))
	if err != nil {
		return nil, err
	}
	_ = cfgStore.SaveInitial(context.Background())

	ruleStore, err := catalog.OpenStore(filepath.Join(opts.DataDir, "rules.yaml"))
	if err != nil {
		return nil, err
	}

	subStore, err := catalog.OpenSubscriptionStore(filepath.Join(opts.DataDir, "subscriptions.yaml"))
	if err != nil {
		return nil, err
	}

	stateStore := state.NewStore(filepath.Join(opts.DataDir, "state.json"))
	stateDoc, corrupt, serr := stateStore.Load()

	bus := NewEventBus()
	initCfg, _ := cfgStore.Snapshot()
	logs := NewLogRingWithFile(bus, opts.LogMirror, filepath.Join(opts.DataDir, "logs"), initCfg.Logging)
	if serr != nil {
		logs.Warn("state", fmt.Sprintf("State load failed (%v); preserving existing state.json on disk and starting with empty cached state", serr), map[string]any{"error": serr.Error()})
	} else if corrupt {
		logs.Warn("state", "Corrupt state.json detected; preserving existing file on disk and starting with empty cached state", nil)
	}

	cfPool := netprobe.NewCloudflarePool(filepath.Join(opts.DataDir, "cloudflare-ip.txt"))
	// Hydrate persisted subscription custom IPs & IP feeds so restarts + 304 Not Modified never drop them.
	if subs, _ := subStore.Snapshot(); len(subs) > 0 {
		for _, sub := range subs {
			if !sub.Enabled {
				continue
			}
			if len(sub.CachedCustomIPs) > 0 {
				cfPool.SetSubscriptionIPs(sub.ID, sub.CachedCustomIPs)
			}
			if len(sub.CachedIPFeeds) > 0 {
				cfPool.SetSubscriptionFeeds(sub.ID, sub.CachedIPFeeds)
			}
		}
	}

	d := &Daemon{
		dataDir:            opts.DataDir,
		ipcAddr:            opts.IPCAddress,
		mode:               opts.Mode,
		startedAt:          time.Now().UTC(),
		onShutdown:         opts.OnShutdown,
		cfgStore:           cfgStore,
		ruleStore:          ruleStore,
		subStore:           subStore,
		stateStore:         stateStore,
		hostsMgr:           hosts.NewManager(opts.HostsPath, opts.DataDir),
		cfPool:             cfPool,
		bus:                bus,
		logs:               logs,
		auditLog:           audit.NewLogger(filepath.Join(opts.DataDir, "audit.jsonl")),
		coordinator:        NewMutationCoordinator(),
		fullProbeSem:       make(chan struct{}, 1),
		icmpSem:            make(chan struct{}, maxConcurrentICMPProbes),
		jobs:               NewJobManager(bus),
		planner:            NewPlanRegistry(DefaultPlanTTL),
		lastResults:        stateDoc.LastResults,
		activeEntries:      append([]v1.HostsEntry(nil), stateDoc.ActiveEntries...),
		optimizedUpstreams: cloneUpstreamsMap(stateDoc.OptimizedUpstreams),
		lastAppliedAt:      stateDoc.LastAppliedAt,
		restoreOnStartup:   stateDoc.RestoreOnStartup,
	}
	d.jobs.SetLogs(logs)

	d.proxySrv = proxy.NewServer(proxy.ServerOptions{
		UpstreamResolver: d,
		OnLog: func(level, msg string, fields map[string]any) {
			switch level {
			case "debug":
				d.logs.Debug("proxy", msg, fields)
			case "warn":
				d.logs.Warn("proxy", msg, fields)
			case "error":
				d.logs.Error("proxy", msg, fields)
			default:
				d.logs.Info("proxy", msg, fields)
			}
		},
	})
	d.scheduler = NewScheduler(d)
	d.subMgr = NewSubscriptionManager(d)
	d.ipUpdater = NewIPUpdater(d)
	d.speedSched = NewSpeedTestScheduler(d)
	d.rebuildRuntimeSnapshot()
	// Register a raw-IP-only DNS cascade (DoT/UDP literal IPs, never hostnames) so
	// outbound HTTP fetches (CDN public IP lists, subscriptions, DoH) can bypass local
	// TUN Fake-IP (198.18.0.0/15) DNS hijacking without any recursion risk.
	d.restoreNetguardFallback = netguard.SetFallbackResolver(func(ctx context.Context, _, host string) ([]netip.Addr, error) {
		cas := d.currentDirectIPResolver()
		if cas == nil {
			return nil, nil
		}
		res, err := cas.Resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(res.IPs))
		for _, raw := range res.IPs {
			if addr, perr := netip.ParseAddr(strings.TrimSpace(raw)); perr == nil {
				out = append(out, addr.Unmap())
			}
		}
		return out, nil
	})

	cfg, _ := cfgStore.Snapshot()
	if cfg.Proxy.Enabled || cfg.Modes.SNIGuard {
		if perr := d.StartProxy(); perr != nil {
			logs.Warn("proxy", fmt.Sprintf("Auto-start local proxy failed: %v", perr), map[string]any{"error": perr.Error()})
		}
	}
	if cfg.Scheduler.AutoStart {
		if _, scErr := d.scheduler.Start(v1.SchedulerStartRequest{}); scErr != nil {
			logs.Warn("scheduler", fmt.Sprintf("Auto-start scheduler failed: %v", scErr), map[string]any{"error": scErr.Error()})
		}
	}
	d.subMgr.Start()
	if cfg.IPAutoUpdate.Enabled {
		d.ipUpdater.Start()
	}
	if cfg.SpeedTestSchedule.Enabled {
		d.speedSched.Start()
	}
	schedulerWillRefresh := cfg.Scheduler.AutoStart && cfg.Scheduler.RefreshOnStartup
	if stateDoc.RestoreOnStartup && cfg.Modes.SNIGuard && d.proxySrv.Status().Running && !schedulerWillRefresh {
		d.startStartupRestore()
	} else if stateDoc.RestoreOnStartup && (!cfg.Modes.SNIGuard || config.EffectiveMode(cfg.Modes) == "disabled") {
		d.setRestoreOnStartup(false)
		if perr := d.persistState(context.Background(), false, false, nil); perr != nil {
			logs.Warn("state", fmt.Sprintf("Failed to clear stale restoreOnStartup flag: %v", perr), map[string]any{"error": perr.Error()})
		}
	}

	rulesSnap, _, _ := ruleStore.Snapshot()
	logs.Info("daemon", fmt.Sprintf("NetworkHelper-Core %s initialized", buildinfo.Version), map[string]any{
		"version":     buildinfo.Version,
		"instanceId":  bus.InstanceID(),
		"mode":        opts.Mode,
		"dataDir":     opts.DataDir,
		"logLevel":    cfg.Logging.Level,
		"fileLogging": cfg.Logging.FileEnabled,
		"rules":       len(rulesSnap),
	})
	return d, nil
}

// Close gracefully shuts down schedulers, drains jobs, closes DNS transports & event bus,
// and stops the proxy (restoring loopback hosts if active).
func (d *Daemon) Close(ctx context.Context) error {
	d.logs.Info("daemon", "Shutting down NetworkHelper-Core", map[string]any{
		"uptimeSec": int64(time.Since(d.startedAt).Seconds()),
	})
	d.bus.Close()
	d.speedSched.Stop()
	d.ipUpdater.Stop()
	d.subMgr.Stop()
	d.scheduler.Stop()
	d.stopStartupRestore(daemonCloseCoordTimeout)
	d.jobs.WaitAll(5 * time.Second)
	baseCtx := context.WithoutCancel(ctx)
	coordCtx, coordCancel := context.WithTimeout(baseCtx, daemonCloseCoordTimeout)
	defer coordCancel()

	restoreLoopbackHosts := func(phase string) {
		cfg, _ := d.cfgStore.Snapshot()
		if !d.hasLoopbackHostsEntries(cfg) {
			return
		}
		restoreCtx, restoreCancel := context.WithTimeout(baseCtx, daemonCloseRestoreTimeout)
		defer restoreCancel()
		if _, rerr := d.restoreHostsLocked(restoreCtx, false, "", "shutdown", true); rerr != nil {
			d.logs.Error("daemon", fmt.Sprintf("Failed to restore loopback hosts during shutdown (%s): %v", phase, rerr), map[string]any{
				"phase": phase,
				"error": rerr.Error(),
			})
		}
	}

	if err := d.coordinator.Do(coordCtx, "daemon:close", func() error {
		// Restore loopback hosts with a fresh dedicated budget BEFORE waiting on proxy
		// connection drains so active sockets cannot starve hosts cleanup and strand domains
		// pointing at loopback on daemon exit.
		restoreLoopbackHosts("coordinator")

		d.proxyOpMu.Lock()
		if d.proxySrv.Status().Running {
			_ = d.proxySrv.Stop()
		}
		d.proxyOpMu.Unlock()
		return nil
	}); err != nil {
		d.logs.Warn("daemon", fmt.Sprintf("Shutdown coordinator acquisition failed (%v); running fallback proxy stop and loopback hosts cleanup", err), map[string]any{
			"error": err.Error(),
		})
		// Ensure proxy listeners still close AND loopback hosts are still cleaned up if coordinator timed out.
		d.proxyOpMu.Lock()
		if d.proxySrv.Status().Running {
			_ = d.proxySrv.Stop()
		}
		d.proxyOpMu.Unlock()

		restoreLoopbackHosts("fallback")
	}
	if d.restoreNetguardFallback != nil {
		d.restoreNetguardFallback()
	}
	if cas := d.currentResolver(); cas != nil {
		cas.Close()
	}
	if directCas := d.currentDirectIPResolver(); directCas != nil {
		directCas.Close()
	}
	_ = d.logs.Close()
	return nil
}

// SetSecretConfigured records whether an effective control-plane bearer secret is active.
func (d *Daemon) SetSecretConfigured(configured bool) {
	d.snapMu.Lock()
	d.secretConfigured = configured
	d.snapMu.Unlock()
}

func (d *Daemon) isSecretConfigured() bool {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.secretConfigured
}

// ConfigResponse returns the current versioned configuration with runtime control-secret status populated.
func (d *Daemon) ConfigResponse() v1.ConfigResponse {
	cfg, ver := d.cfgStore.Snapshot()
	cfg.Control.SecretConfigured = d.isSecretConfigured() || strings.TrimSpace(cfg.Control.Secret) != ""
	return v1.ConfigResponse{Version: ver, Config: cfg}
}

func (d *Daemon) hasLoopbackHostsEntries(cfg v1.Config) bool {
	hSt := d.hostsMgr.Inspect(cfg.Hosts)
	for _, e := range hSt.Entries {
		if ip := net.ParseIP(strings.TrimSpace(e.IP)); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return false
}

// SetIPCAddress updates the effective IPC listener address reported by Info() and Snapshot().
func (d *Daemon) SetIPCAddress(addr string) {
	d.snapMu.Lock()
	d.ipcAddr = strings.TrimSpace(addr)
	d.snapMu.Unlock()
}

func (d *Daemon) ipcAddress() string {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.ipcAddr
}

// RecordAudit writes a structured audit entry to the daemon audit log.
func (d *Daemon) RecordAudit(action, actor, status, detail string, meta map[string]any) {
	d.auditLog.Record(action, actor, status, detail, meta)
}

// TriggerShutdown invokes the daemon's shutdown callback (used by POST /api/v1/shutdown).
func (d *Daemon) TriggerShutdown() {
	if d.onShutdown != nil {
		go d.onShutdown()
	}
}

func (d *Daemon) setRestoreOnStartup(v bool) {
	d.snapMu.Lock()
	d.restoreOnStartup = v
	d.snapMu.Unlock()
}

func (d *Daemon) startStartupRestore() {
	sctx, cancel := context.WithTimeout(context.Background(), startupRestoreTimeout)
	done := make(chan struct{})
	d.startupMu.Lock()
	if d.startupCancel != nil {
		d.startupCancel()
	}
	d.startupCancel = cancel
	d.startupDone = done
	d.startupMu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		out, err := d.DirectApply(sctx, v1.ProbeJobRequest{Fresh: false, Source: "startup-restore"}, nil)
		if err != nil {
			if sctx.Err() != nil {
				d.logs.Debug("daemon", "Startup loopback hosts restore canceled", map[string]any{"error": err.Error()})
				return
			}
			d.logs.Warn("daemon", fmt.Sprintf("Startup loopback hosts restore failed: %v", err), map[string]any{"error": err.Error()})
			var apiErr *v1.APIError
			if errors.As(err, &apiErr) && apiErr.Code == v1.ErrCodeValidationFailed {
				d.setRestoreOnStartup(false)
				pCtx, pCancel := context.WithTimeout(sctx, 5*time.Second)
				_ = d.persistState(pCtx, false, false, nil)
				pCancel()
			}
			return
		}
		d.logs.Info("daemon", fmt.Sprintf("Restored %d loopback hosts entries on startup", out.EntryCount), map[string]any{
			"entries":            out.EntryCount,
			"skippedNoCandidate": out.SkippedNoCandidate,
		})
	}()
}

func (d *Daemon) cancelStartupRestore() {
	d.startupMu.Lock()
	cancel := d.startupCancel
	d.startupMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (d *Daemon) stopStartupRestore(timeout time.Duration) {
	d.startupMu.Lock()
	cancel := d.startupCancel
	done := d.startupDone
	d.startupMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		}
	}
}

// CandidatesForDomain implements proxy.UpstreamResolver.
//   - Combined mode (HostsOptimize + SNIGuard): returns probed optimized IPs plus configured
//     static IPs immediately without blocking on live DNS when at least one is available.
//   - SNI Guard only (!HostsOptimize): skips optimization overrides and uses configured static
//     IPs immediately when present, otherwise resolves DNS concurrently.
func (d *Daemon) CandidatesForDomain(ctx context.Context, domain string) ([]string, error) {
	return d.collectCandidatesForDomain(ctx, domain, false)
}

// FreshCandidatesForDomain implements proxy.FreshUpstreamResolver by resolving live DNS
// candidates concurrently (used by the proxy only when cached/static candidates fail).
func (d *Daemon) FreshCandidatesForDomain(ctx context.Context, domain string) ([]string, error) {
	return d.collectCandidatesForDomain(ctx, domain, true)
}

func (d *Daemon) collectCandidatesForDomain(ctx context.Context, domain string, forceDNS bool) ([]string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	cfg, _ := d.cfgStore.Snapshot()
	seen := map[string]bool{}
	var ips []string
	add := func(ip string) {
		norm, ok := netguard.ParseRoutablePublicIP(ip)
		if !ok {
			return
		}
		if !seen[norm] {
			seen[norm] = true
			ips = append(ips, norm)
		}
	}

	if !forceDNS && cfg.Modes.HostsOptimize && cfg.Modes.SNIGuard {
		d.snapMu.RLock()
		optIPs := append([]string(nil), d.optimizedUpstreams[domain]...)
		d.snapMu.RUnlock()
		for _, ip := range optIPs {
			add(ip)
		}
	}

	rules, _, _ := d.ruleStore.Snapshot()
	var resolveDoms []string
	seenResolve := map[string]bool{}
	addResolveDom := func(rd string) {
		rd = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rd)), ".")
		if rd == "" || seenResolve[rd] {
			return
		}
		seenResolve[rd] = true
		resolveDoms = append(resolveDoms, rd)
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		matched := false
		for _, dom := range r.Domains {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(dom), "."), domain) {
				matched = true
				break
			}
		}
		if matched {
			if !forceDNS {
				for _, sip := range r.StaticIPs {
					add(sip)
				}
			}
			for _, rd := range r.ResolveDomains {
				addResolveDom(rd)
			}
		}
	}
	if !forceDNS && len(ips) > 0 {
		return ips, nil
	}
	if len(resolveDoms) == 0 {
		addResolveDom(domain)
	}

	cas := d.currentResolver()
	if cas != nil {
		if len(resolveDoms) == 1 {
			if res, err := cas.Resolve(ctx, resolveDoms[0]); err == nil {
				for _, ip := range res.IPs {
					add(ip)
				}
			}
		} else {
			resolved := make([][]string, len(resolveDoms))
			var wg sync.WaitGroup
			for i, rd := range resolveDoms {
				wg.Add(1)
				go func(idx int, target string) {
					defer wg.Done()
					if ctx.Err() != nil {
						return
					}
					if res, err := cas.Resolve(ctx, target); err == nil {
						resolved[idx] = res.IPs
					}
				}(i, rd)
			}
			wg.Wait()
			for _, list := range resolved {
				for _, ip := range list {
					add(ip)
				}
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no upstream IPs available for %s", domain)
	}
	return ips, nil
}

func (d *Daemon) setOptimizedUpstreams(m map[string][]string) {
	next := cloneUpstreamsMap(m)
	d.snapMu.Lock()
	changed := !upstreamsMapsEqual(d.optimizedUpstreams, next)
	d.optimizedUpstreams = next
	d.snapMu.Unlock()
	if changed && d.proxySrv != nil {
		d.proxySrv.CloseIdleUpstreams()
	}
}

func upstreamsMapsEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !equalStringSlices(va, vb) {
			return false
		}
	}
	return true
}

func cloneUpstreamsMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return make(map[string][]string)
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func dnsConfigChanged(a, b v1.Config) bool {
	if a.FallbackToSystem != b.FallbackToSystem ||
		a.Probe.ResolveConcurrency != b.Probe.ResolveConcurrency ||
		a.Probe.ResolveTimeoutMs != b.Probe.ResolveTimeoutMs ||
		a.Probe.ResolveEarlyExitMs != b.Probe.ResolveEarlyExitMs ||
		len(a.Resolvers) != len(b.Resolvers) {
		return true
	}
	for i := range a.Resolvers {
		ra, rb := a.Resolvers[i], b.Resolvers[i]
		if ra.Type != rb.Type || ra.Address != rb.Address || ra.ServerName != rb.ServerName || ra.Name != rb.Name {
			return true
		}
		enA := ra.Enabled == nil || *ra.Enabled
		enB := rb.Enabled == nil || *rb.Enabled
		if enA != enB {
			return true
		}
	}
	return false
}

func (d *Daemon) buildDNSResolvers(cfg v1.Config) (*resolver.Cascade, *resolver.Cascade) {
	cas := resolver.NewCascade(resolver.Options{
		Resolvers:        cfg.Resolvers,
		FallbackToSystem: cfg.FallbackToSystem,
		Concurrency:      cfg.Probe.ResolveConcurrency,
		NodeTimeout:      time.Duration(cfg.Probe.ResolveTimeoutMs) * time.Millisecond,
		EarlyExit:        time.Duration(cfg.Probe.ResolveEarlyExitMs) * time.Millisecond,
	})
	directCas := resolver.NewCascade(resolver.Options{
		Resolvers:        directIPResolversFromConfig(cfg.Resolvers),
		FallbackToSystem: false,
		Concurrency:      6,
		NodeTimeout:      2500 * time.Millisecond,
		EarlyExit:        800 * time.Millisecond,
	})
	return cas, directCas
}

func (d *Daemon) rebuildRuntimeSnapshot() {
	cfg, _ := d.cfgStore.Snapshot()
	cas, directCas := d.buildDNSResolvers(cfg)
	lim := netprobe.NewLimiter(cfg.Probe.Concurrency)

	d.snapMu.Lock()
	oldCascade := d.dnsCascade
	oldDirect := d.directIPCascade
	d.dnsCascade = cas
	d.directIPCascade = directCas
	d.limiter = lim
	d.snapMu.Unlock()

	if oldCascade != nil {
		oldCascade.CloseIdle()
	}
	if oldDirect != nil {
		oldDirect.CloseIdle()
	}
}

// reconcileRuntimeSnapshot selectively rebuilds only the DNS cascades or probe limiter
// affected by a live config update, releasing idle sockets on replaced cascades without
// aborting in-flight proxy DNS lookups.
func (d *Daemon) reconcileRuntimeSnapshot(before, updated v1.Config) {
	needDNS := dnsConfigChanged(before, updated)
	needLim := before.Probe.Concurrency != updated.Probe.Concurrency
	if !needDNS && !needLim {
		return
	}
	var cas, directCas *resolver.Cascade
	if needDNS {
		cas, directCas = d.buildDNSResolvers(updated)
	}
	var lim *netprobe.Limiter
	if needLim {
		lim = netprobe.NewLimiter(updated.Probe.Concurrency)
	}

	d.snapMu.Lock()
	var oldCascade, oldDirect *resolver.Cascade
	if needDNS {
		oldCascade = d.dnsCascade
		oldDirect = d.directIPCascade
		d.dnsCascade = cas
		d.directIPCascade = directCas
	}
	if needLim {
		d.limiter = lim
	}
	d.snapMu.Unlock()

	if oldCascade != nil {
		oldCascade.CloseIdle()
	}
	if oldDirect != nil {
		oldDirect.CloseIdle()
	}
}

func (d *Daemon) currentResolver() *resolver.Cascade {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.dnsCascade
}

func (d *Daemon) currentDirectIPResolver() *resolver.Cascade {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.directIPCascade
}

// directIPResolversFromConfig extracts enabled resolvers whose upstream endpoint is already
// a literal routable public IP (so resolving through them can never recurse into hostname DNS),
// ensuring encrypted raw-IP DoT upstreams are always available to bypass port-53 Fake-IP hijacking.
func directIPResolversFromConfig(configured []v1.ResolverConfig) []v1.ResolverConfig {
	seen := make(map[string]bool)
	var out []v1.ResolverConfig
	hasEncrypted := false

	addIfLiteralIP := func(r v1.ResolverConfig) {
		if r.Enabled != nil && !*r.Enabled {
			return
		}
		typ := strings.ToLower(strings.TrimSpace(r.Type))
		addr := strings.TrimSpace(r.Address)
		if addr == "" {
			return
		}
		var host string
		switch typ {
		case "dot", "udp":
			if h, _, err := net.SplitHostPort(addr); err == nil {
				host = h
			} else {
				host = addr
			}
		case "doh":
			u, err := url.Parse(addr)
			if err != nil {
				return
			}
			host = u.Hostname()
		default:
			return
		}
		if _, ok := netguard.ParseRoutablePublicIP(host); !ok {
			return
		}
		key := typ + "|" + strings.ToLower(addr)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, r)
		if typ == "dot" || typ == "doh" {
			hasEncrypted = true
		}
	}

	for _, r := range configured {
		addIfLiteralIP(r)
	}
	if !hasEncrypted {
		for _, r := range config.DefaultResolvers() {
			if strings.EqualFold(r.Type, "dot") {
				addIfLiteralIP(r)
			}
		}
	}
	if len(out) == 0 {
		for _, r := range config.DefaultResolvers() {
			addIfLiteralIP(r)
		}
	}
	return out
}

func (d *Daemon) currentLimiter() *netprobe.Limiter {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.limiter
}

// Accessors for Control Plane handlers
func (d *Daemon) Bus() *EventBus                          { return d.bus }
func (d *Daemon) Logs() *LogRing                          { return d.logs }
func (d *Daemon) Jobs() *JobManager                       { return d.jobs }
func (d *Daemon) Planner() *PlanRegistry                  { return d.planner }
func (d *Daemon) Scheduler() *Scheduler                   { return d.scheduler }
func (d *Daemon) Subscriptions() *SubscriptionManager     { return d.subMgr }
func (d *Daemon) IPUpdater() *IPUpdater                   { return d.ipUpdater }
func (d *Daemon) SpeedTestScheduler() *SpeedTestScheduler { return d.speedSched }
func (d *Daemon) ConfigStore() *config.Store              { return d.cfgStore }
func (d *Daemon) RuleStore() *catalog.Store               { return d.ruleStore }

// Info returns Core metadata and host capabilities.
func (d *Daemon) Info() v1.CoreInfo {
	cfg, _ := d.cfgStore.Snapshot()
	return d.infoWithHostsWritable(cfg, d.hostsMgr.CanWrite() == nil)
}

func (d *Daemon) infoWithHostsWritable(cfg v1.Config, hostsWritable bool) v1.CoreInfo {
	caDir, _ := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	return v1.CoreInfo{
		Version:            buildinfo.Version,
		Commit:             buildinfo.Commit,
		BuildDate:          buildinfo.BuildDate,
		ProtocolVersion:    buildinfo.ProtocolVersion,
		MinProtocolVersion: buildinfo.MinCompatibleClientVersion,
		InstanceID:         d.bus.InstanceID(),
		Generation:         d.bus.Generation(),
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		PID:                os.Getpid(),
		StartedAt:          d.startedAt,
		Mode:               d.mode,
		Capabilities: v1.Capabilities{
			HostsWritable:   hostsWritable,
			ProxySupported:  true,
			CATrustManage:   runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "darwin",
			RedirectSupport: runtime.GOOS == "linux",
			ICMPSupport:     true,
		},
		Paths: v1.RuntimePaths{
			DataDir:    d.dataDir,
			ConfigFile: d.cfgStore.Path(),
			RulesFile:  d.ruleStore.Path(),
			StateFile:  d.stateStore.Path(),
			CADir:      caDir,
			HostsFile:  d.hostsMgr.Path(),
			IPCAddress: d.ipcAddress(),
		},
	}
}

// Locales returns the active and supported BCP-47 internationalization locales.
func (d *Daemon) Locales(explicitLang, acceptLang string) v1.LocalesResponse {
	cfg, _ := d.cfgStore.Snapshot()
	active := i18n.Resolve(cfg.Language, explicitLang, acceptLang)
	return v1.LocalesResponse{
		Configured: cfg.Language,
		Active:     string(active),
		Default:    string(i18n.EnUS),
		Supported:  i18n.Supported(),
	}
}

// Snapshot builds the complete atomic operational projection.
func (d *Daemon) Snapshot(ctx context.Context) v1.Snapshot {
	cfg, cfgVer := d.cfgStore.Snapshot()
	cfg.Control.SecretConfigured = d.isSecretConfigured() || strings.TrimSpace(cfg.Control.Secret) != ""
	rules, groups, rulesVer := d.ruleStore.Snapshot()
	subs, _ := d.subStore.Snapshot()
	activeJob, lastJob := d.jobs.CurrentState()

	d.snapMu.RLock()
	lastRes := append([]v1.RuleProbeResult(nil), d.lastResults...)
	lastApplied := d.lastAppliedAt
	d.snapMu.RUnlock()

	hostsStatus := d.hostsMgr.Inspect(cfg.Hosts)
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	return v1.Snapshot{
		Info:              d.infoWithHostsWritable(cfg, hostsStatus.Writable),
		ActiveLocale:      string(i18n.Resolve(cfg.Language, "", "")),
		Modes:             config.ModeStatus(cfg.Modes),
		ConfigVersion:     cfgVer,
		RulesVersion:      rulesVer,
		EventCursor:       d.bus.Cursor(),
		Config:            cfg,
		Rules:             rules,
		Groups:            groups,
		Hosts:             hostsStatus,
		Proxy:             d.proxySrv.Status(),
		CA:                proxy.InspectCA(ctx, caDir, proxyCfg),
		Redirect:          d.checkRedirectStatus(ctx, cfg),
		Scheduler:         d.scheduler.Status(),
		IPAutoUpdate:      d.ipUpdater.Status(),
		SpeedTestSchedule: d.speedSched.Status(),
		Subscriptions:     subs,
		Cloudflare:        d.cfPool.Status(cfg.Probe),
		Logging:           d.logs.Status(),
		ActiveJob:         activeJob,
		LastJob:           lastJob,
		LastResults:       lastRes,
		LastAppliedAt:     lastApplied,
	}
}

// UpdateConfig transactionally updates config.yaml, refreshes runtime snapshots,
// invalidates preview plans, and reconciles local proxy lifecycle / restartRequired flags.
// Serialized by configPatchMu so concurrent config patches cannot interleave proxy restarts,
// rollback mutations, or config.updated SSE notifications.
func (d *Daemon) UpdateConfig(ctx context.Context, req v1.ConfigPatchRequest) (v1.ConfigResponse, error) {
	d.configPatchMu.Lock()
	defer d.configPatchMu.Unlock()

	var before v1.Config
	updated, ver, err := d.cfgStore.Update(ctx, req.ExpectedVersion, func(c *v1.Config) error {
		before = config.Clone(*c)
		if req.Language != nil {
			c.Language = *req.Language
		}
		if req.HostsMode != nil {
			mode := strings.ToLower(strings.TrimSpace(*req.HostsMode))
			if mode != "ip" && mode != "direct" && mode != "loopback" {
				return fmt.Errorf("invalid hostsMode %q (expected ip, direct, or loopback)", *req.HostsMode)
			}
			c.Hosts.Mode = mode
			c.Modes.SNIGuard = (mode == "loopback")
		}
		if req.HostsOptimize != nil {
			c.Modes.HostsOptimize = *req.HostsOptimize
		}
		if req.SNIGuard != nil {
			c.Modes.SNIGuard = *req.SNIGuard
		}
		if req.LoopbackIP != nil {
			c.Hosts.LoopbackIP = *req.LoopbackIP
		}
		if req.RefreshSec != nil {
			c.Scheduler.RefreshIntervalSec = *req.RefreshSec
		}
		if req.HealthSec != nil {
			c.Scheduler.HealthCheckSec = *req.HealthSec
		}
		if req.RefreshStartup != nil {
			c.Scheduler.RefreshOnStartup = *req.RefreshStartup
		}
		if req.AutoStart != nil {
			c.Scheduler.AutoStart = *req.AutoStart
		}
		if req.ProxyEnabled != nil {
			c.Proxy.Enabled = *req.ProxyEnabled
		}
		if req.ProxyListen != nil {
			c.Proxy.Listen = *req.ProxyListen
		}
		if req.ProxyHTTPListen != nil {
			c.Proxy.HTTPListen = *req.ProxyHTTPListen
		}
		if req.ProxySNIMode != nil {
			c.Proxy.SNIMode = *req.ProxySNIMode
		}
		if req.ProxyAllowAll != nil {
			c.Proxy.AllowAll = *req.ProxyAllowAll
		}
		if req.ProxyAllowed != nil {
			c.Proxy.AllowedDomains = append([]string(nil), (*req.ProxyAllowed)...)
		}
		if req.ControlAllowedOrigins != nil {
			c.Control.AllowedOrigins = append([]string(nil), (*req.ControlAllowedOrigins)...)
		}
		if req.CFOptimize != nil {
			c.Probe.CloudflareOptimize = *req.CFOptimize
		}
		var hasCFInMap bool
		var cfFromMap []string
		if req.CDNCustomIPs != nil {
			keys := make([]string, 0, len(*req.CDNCustomIPs))
			for k := range *req.CDNCustomIPs {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			nextMap := make(map[string][]string, len(keys))
			seenProvider := make(map[string]string, len(keys))
			for _, k := range keys {
				pid, ok := netprobe.NormalizeCDNProviderID(k)
				if !ok {
					return fmt.Errorf("unsupported CDN provider %q in cdnCustomIPs (supported: %s)", k, strings.Join(netprobe.CDNProviderOrder(), ", "))
				}
				if prev, dup := seenProvider[pid]; dup {
					return fmt.Errorf("duplicate CDN provider key %q conflicts with %q in cdnCustomIPs", k, prev)
				}
				seenProvider[pid] = k
				cp := append([]string(nil), (*req.CDNCustomIPs)[k]...)
				nextMap[k] = cp
				if pid == netprobe.CDNProviderCloudflare {
					hasCFInMap = true
					cfFromMap = cp
				}
			}
			c.Probe.CDNCustomIPs = nextMap
			if req.CFCustomIPs == nil {
				c.Probe.CloudflareCustomIPs = append([]string(nil), cfFromMap...)
			}
		}
		if req.CFCustomIPs != nil {
			cfCopy := append([]string(nil), (*req.CFCustomIPs)...)
			if hasCFInMap {
				for _, rawIP := range cfCopy {
					if _, ok := netguard.ParseRoutablePublicIP(rawIP); !ok {
						return fmt.Errorf("invalid or non-public IP %q in cloudflareCustomIPs", rawIP)
					}
				}
				for _, rawIP := range cfFromMap {
					if _, ok := netguard.ParseRoutablePublicIP(rawIP); !ok {
						return fmt.Errorf("invalid or non-public IP %q in cdnCustomIPs[cloudflare]", rawIP)
					}
				}
				if !equalStringSlices(netprobe.SanitizeCustomIPs(cfCopy), netprobe.SanitizeCustomIPs(cfFromMap)) {
					return fmt.Errorf("conflicting cloudflareCustomIPs and cdnCustomIPs[cloudflare] in the same config patch")
				}
			}
			c.Probe.CloudflareCustomIPs = cfCopy
			if c.Probe.CDNCustomIPs == nil {
				c.Probe.CDNCustomIPs = map[string][]string{}
			}
			for k := range c.Probe.CDNCustomIPs {
				if strings.EqualFold(strings.TrimSpace(k), netprobe.CDNProviderCloudflare) && k != netprobe.CDNProviderCloudflare {
					delete(c.Probe.CDNCustomIPs, k)
				}
			}
			if len(cfCopy) == 0 {
				delete(c.Probe.CDNCustomIPs, netprobe.CDNProviderCloudflare)
			} else {
				c.Probe.CDNCustomIPs[netprobe.CDNProviderCloudflare] = append([]string(nil), cfCopy...)
			}
		}
		if req.CDNSources != nil {
			keys := make([]string, 0, len(*req.CDNSources))
			for k := range *req.CDNSources {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			nextSources := make(map[string]string, len(keys))
			seenProvider := make(map[string]string, len(keys))
			for _, k := range keys {
				pid, ok := netprobe.NormalizeCDNProviderID(k)
				if !ok {
					return fmt.Errorf("unsupported CDN provider %q in cdnSources (supported: %s)", k, strings.Join(netprobe.CDNProviderOrder(), ", "))
				}
				if prev, dup := seenProvider[pid]; dup {
					return fmt.Errorf("duplicate CDN provider key %q conflicts with %q in cdnSources", k, prev)
				}
				seenProvider[pid] = k
				nextSources[k] = (*req.CDNSources)[k]
			}
			c.Probe.CDNSources = nextSources
		}
		if req.SpeedEnabled != nil {
			c.Speed.Enabled = *req.SpeedEnabled
		}
		if req.PreferFamily != nil {
			c.Probe.PreferFamily = *req.PreferFamily
		}
		if req.IPAutoUpdate != nil {
			p := req.IPAutoUpdate
			if p.Enabled != nil {
				c.IPAutoUpdate.Enabled = *p.Enabled
			}
			if p.IntervalSec != nil {
				if *p.IntervalSec < 60 || *p.IntervalSec > 604800 {
					return fmt.Errorf("ipAutoUpdate.intervalSec must be between 60 and 604800 seconds")
				}
				c.IPAutoUpdate.IntervalSec = *p.IntervalSec
			}
			if p.AttemptsPerInterval != nil {
				c.IPAutoUpdate.AttemptsPerInterval = *p.AttemptsPerInterval
			}
			if p.RetryBackoffSec != nil {
				c.IPAutoUpdate.RetryBackoffSec = *p.RetryBackoffSec
			}
			if p.RefreshCloudflarePool != nil {
				c.IPAutoUpdate.RefreshCloudflarePool = *p.RefreshCloudflarePool
			}
			if p.ProbeOnUpdate != nil {
				c.IPAutoUpdate.ProbeOnUpdate = *p.ProbeOnUpdate
			}
			if p.ApplyOnUpdate != nil {
				c.IPAutoUpdate.ApplyOnUpdate = *p.ApplyOnUpdate
			}
			if p.CustomFeedURLs != nil {
				c.IPAutoUpdate.CustomFeedURLs = append([]string(nil), (*p.CustomFeedURLs)...)
			}
		}
		if req.SpeedTestSchedule != nil {
			sp := req.SpeedTestSchedule
			if sp.Enabled != nil {
				c.SpeedTestSchedule.Enabled = *sp.Enabled
			}
			if sp.IntervalSec != nil {
				c.SpeedTestSchedule.IntervalSec = *sp.IntervalSec
			}
			if sp.ApplyOnSuccess != nil {
				c.SpeedTestSchedule.ApplyOnSuccess = *sp.ApplyOnSuccess
			}
		}
		if req.LogLevel != nil {
			lvl := strings.ToLower(strings.TrimSpace(*req.LogLevel))
			if _, _, ok := ParseLogLevel(lvl); !ok {
				return fmt.Errorf("invalid logLevel %q (expected debug, info, warn, or error)", *req.LogLevel)
			}
			c.Logging.Level = lvl
		}
		if req.LogFileEnabled != nil {
			c.Logging.FileEnabled = *req.LogFileEnabled
		}
		if req.LogMaxFileMB != nil {
			c.Logging.MaxFileMB = *req.LogMaxFileMB
		}
		if req.LogMaxBackups != nil {
			c.Logging.MaxBackups = *req.LogMaxBackups
		}
		if c.Modes.SNIGuard {
			c.Proxy.Enabled = true
			if strings.EqualFold(strings.TrimSpace(c.Proxy.SNIMode), "real") {
				c.Proxy.SNIMode = "auto"
			}
		} else if before.Modes.SNIGuard && req.ProxyEnabled == nil {
			c.Proxy.Enabled = false
		}
		return nil
	})
	if err != nil {
		if isVersionConflict(err) {
			var details map[string]any
			var vcErr *config.VersionConflictError
			if errors.As(err, &vcErr) {
				details = map[string]any{
					"expected": vcErr.Expected,
					"actual":   vcErr.Actual,
				}
			}
			return v1.ConfigResponse{}, v1.NewAPIError(v1.ErrCodeVersionConflict, err.Error(), true, details)
		}
		return v1.ConfigResponse{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}

	d.reconcileRuntimeSnapshot(before, updated)
	d.planner.InvalidateAll()
	var changedCDNProviders []string
	for _, pid := range netprobe.CDNProviderOrder() {
		if netprobe.EffectiveProviderSource(pid, before.Probe) != netprobe.EffectiveProviderSource(pid, updated.Probe) {
			changedCDNProviders = append(changedCDNProviders, pid)
		}
	}
	if len(changedCDNProviders) > 0 {
		d.cfPool.InvalidateProviders(changedCDNProviders...)
	}
	if updated.Modes.SNIGuard {
		proxyTriggered := !before.Modes.SNIGuard || proxyConfigChanged(before.Proxy, updated.Proxy)
		if !d.proxySrv.Status().Running {
			if perr := d.StartProxy(); perr != nil {
				d.logs.Warn("proxy", fmt.Sprintf("Auto-start SNI Proxy for SNI Guard failed: %v", perr), nil)
				if proxyTriggered {
					rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
					defer cancel()
					if _, _, rbErr := d.cfgStore.Update(rollbackCtx, &ver, func(c *v1.Config) error {
						*c = config.Clone(before)
						return nil
					}); rbErr != nil {
						d.logs.Error("config", fmt.Sprintf("Failed to roll back config after SNI Proxy auto-start failure: %v", rbErr), map[string]any{
							"version": ver,
							"error":   rbErr.Error(),
						})
					}
					d.reconcileRuntimeSnapshot(updated, before)
					d.SyncProxyAllowlist()
					d.auditLog.Record("config.patch", "api", "error", fmt.Sprintf("proxy auto-start failed: %v", perr), nil)
					return v1.ConfigResponse{}, v1.NewAPIError(v1.ErrCodeProxyNotReady, fmt.Sprintf("failed to start SNI Proxy for SNI Guard: %v", perr), false, nil)
				}
			}
		} else if proxyTriggered {
			if perr := d.RestartProxy(); perr != nil {
				d.logs.Warn("proxy", fmt.Sprintf("Auto-restart SNI Proxy for SNI Guard failed: %v", perr), nil)
				rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				defer cancel()
				if _, _, rbErr := d.cfgStore.Update(rollbackCtx, &ver, func(c *v1.Config) error {
					*c = config.Clone(before)
					return nil
				}); rbErr != nil {
					d.logs.Error("config", fmt.Sprintf("Failed to roll back config after SNI Proxy auto-restart failure: %v", rbErr), map[string]any{
						"version": ver,
						"error":   rbErr.Error(),
					})
				}
				d.reconcileRuntimeSnapshot(updated, before)
				if !d.proxySrv.Status().Running {
					if rerr := d.StartProxy(); rerr != nil {
						d.logs.Error("proxy", fmt.Sprintf("Failed to restore previous SNI Proxy listener after rollback: %v", rerr), map[string]any{
							"error": rerr.Error(),
						})
					}
				}
				d.proxySrv.SetLastError(perr.Error())
				d.SyncProxyAllowlist()
				d.auditLog.Record("config.patch", "api", "error", fmt.Sprintf("proxy auto-restart failed: %v", perr), nil)
				return v1.ConfigResponse{}, v1.NewAPIError(v1.ErrCodeProxyNotReady, fmt.Sprintf("failed to restart SNI Proxy for SNI Guard: %v", perr), false, nil)
			}
		}
	} else if !updated.Proxy.Enabled && d.proxySrv.Status().Running {
		if serr := d.StopProxy(ctx); serr != nil {
			d.logs.Warn("proxy", fmt.Sprintf("Failed to stop local proxy after disabling SNI Guard/proxy: %v", serr), map[string]any{
				"error": serr.Error(),
			})
			if d.proxySrv.Status().Running {
				d.proxySrv.MarkRestartRequired()
			}
		}
	} else if proxyConfigChanged(before.Proxy, updated.Proxy) || before.Modes.SNIGuard != updated.Modes.SNIGuard {
		d.proxySrv.MarkRestartRequired()
	}
	d.SyncProxyAllowlist()
	if ipAutoUpdateConfigChanged(before.IPAutoUpdate, updated.IPAutoUpdate) {
		d.ipUpdater.Reconfigure(updated.IPAutoUpdate)
	}
	if before.SpeedTestSchedule != updated.SpeedTestSchedule {
		d.speedSched.Reconfigure(updated.SpeedTestSchedule)
	}
	if before.Logging != updated.Logging {
		d.logs.Configure(updated.Logging)
	}
	updated.Control.SecretConfigured = d.isSecretConfigured() || strings.TrimSpace(updated.Control.Secret) != ""
	resp := v1.ConfigResponse{Version: ver, Config: updated}
	d.auditLog.Record("config.patch", "api", "ok", fmt.Sprintf("version=%d mode=%s", ver, config.EffectiveMode(updated.Modes)), nil)
	d.bus.Publish("config.updated", "", resp)
	d.logs.Info("config", "Configuration updated", map[string]any{
		"version":     ver,
		"mode":        config.EffectiveMode(updated.Modes),
		"logLevel":    updated.Logging.Level,
		"fileLogging": updated.Logging.FileEnabled,
		"maxFileMB":   updated.Logging.MaxFileMB,
		"maxBackups":  updated.Logging.MaxBackups,
	})
	return resp, nil
}

func (d *Daemon) cachedResultsByRuleID() map[string]v1.RuleProbeResult {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	m := make(map[string]v1.RuleProbeResult, len(d.lastResults))
	for _, r := range d.lastResults {
		m[r.RuleID] = r
	}
	return m
}

func (d *Daemon) mergeLastResults(fresh []v1.RuleProbeResult, withSpeed, background bool) {
	allRules, _, _ := d.ruleStore.Snapshot()
	validRuleIDs := make(map[string]bool, len(allRules))
	for _, r := range allRules {
		validRuleIDs[r.ID] = true
	}

	d.snapMu.Lock()
	defer d.snapMu.Unlock()
	byID := make(map[string]v1.RuleProbeResult, len(d.lastResults)+len(fresh))
	order := make([]string, 0, len(d.lastResults)+len(fresh))
	for _, r := range d.lastResults {
		if !validRuleIDs[r.RuleID] {
			continue
		}
		byID[r.RuleID] = r
		order = append(order, r.RuleID)
	}
	for _, r := range fresh {
		if !validRuleIDs[r.RuleID] {
			continue
		}
		prev, exists := byID[r.RuleID]
		prevHealthy := exists && (prev.Status == "ok" || prev.Status == "reused")
		if background && prevHealthy && (r.Status == "no_candidate" || r.Status == "failed") {
			// Preserve previously verified healthy probe results during transient background outages.
			continue
		}
		if !withSpeed && prevHealthy && r.Status == "ok" && prev.SpeedKBps > 0 && r.SpeedKBps == 0 &&
			r.SelectedIP == prev.SelectedIP && r.SelectedIPv6 == prev.SelectedIPv6 {
			r.SpeedKBps = prev.SpeedKBps
			if len(r.Selections) > 0 && len(prev.Selections) > 0 {
				prevSelByDom := make(map[string]v1.DomainSelection, len(prev.Selections))
				for _, ps := range prev.Selections {
					prevSelByDom[strings.ToLower(ps.Domain)] = ps
				}
				sels := append([]v1.DomainSelection(nil), r.Selections...)
				for i := range sels {
					if ps, ok := prevSelByDom[strings.ToLower(sels[i].Domain)]; ok &&
						ps.SpeedKBps > 0 && sels[i].SpeedKBps == 0 &&
						sels[i].IPv4 == ps.IPv4 && sels[i].IPv6 == ps.IPv6 {
						sels[i].SpeedKBps = ps.SpeedKBps
					}
				}
				r.Selections = sels
			}
		}
		if !exists {
			order = append(order, r.RuleID)
		}
		byID[r.RuleID] = r
	}
	merged := make([]v1.RuleProbeResult, 0, len(order))
	for _, id := range order {
		merged = append(merged, byID[id])
	}
	d.lastResults = merged
}

func (d *Daemon) persistState(ctx context.Context, updateApplied bool, updateActiveEntries bool, activeEntries []v1.HostsEntry) error {
	d.stateSaveMu.Lock()
	defer d.stateSaveMu.Unlock()

	var validRuleIDs map[string]bool
	if d.ruleStore != nil {
		allRules, _, _ := d.ruleStore.Snapshot()
		validRuleIDs = make(map[string]bool, len(allRules))
		for _, r := range allRules {
			validRuleIDs[r.ID] = true
		}
	}

	d.snapMu.Lock()
	if updateApplied {
		d.lastAppliedAt = time.Now().UTC()
	}
	if updateActiveEntries {
		d.activeEntries = append([]v1.HostsEntry(nil), activeEntries...)
	}
	var resultsCopy []v1.RuleProbeResult
	if len(d.lastResults) > 0 {
		resultsCopy = make([]v1.RuleProbeResult, 0, len(d.lastResults))
		for _, r := range d.lastResults {
			if validRuleIDs != nil && !validRuleIDs[r.RuleID] {
				continue
			}
			resultsCopy = append(resultsCopy, r)
		}
		if len(resultsCopy) != len(d.lastResults) {
			d.lastResults = append([]v1.RuleProbeResult(nil), resultsCopy...)
		}
	}
	doc := state.Document{
		LastAppliedAt:      d.lastAppliedAt,
		RestoreOnStartup:   d.restoreOnStartup,
		ActiveEntries:      append([]v1.HostsEntry(nil), d.activeEntries...),
		OptimizedUpstreams: cloneUpstreamsMap(d.optimizedUpstreams),
		LastResults:        resultsCopy,
	}
	d.snapMu.Unlock()
	return d.stateStore.Save(ctx, doc)
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isVersionConflict(err error) bool {
	return errors.Is(err, config.ErrVersionConflict)
}

func proxyConfigChanged(a, b v1.ProxyConfig) bool {
	// AllowAll and AllowedDomains are hot-reloaded live via SyncProxyAllowlist and do not require restart.
	return a.Enabled != b.Enabled || a.Listen != b.Listen || a.HTTPListen != b.HTTPListen || a.CADir != b.CADir ||
		a.SNIMode != b.SNIMode || a.InsecureUpstream != b.InsecureUpstream ||
		a.IdleTimeoutSec != b.IdleTimeoutSec || a.MaxConnections != b.MaxConnections
}

func ipAutoUpdateConfigChanged(a, b v1.IPAutoUpdateConfig) bool {
	if a.Enabled != b.Enabled || a.IntervalSec != b.IntervalSec ||
		a.AttemptsPerInterval != b.AttemptsPerInterval || a.RetryBackoffSec != b.RetryBackoffSec ||
		a.RefreshCloudflarePool != b.RefreshCloudflarePool || a.ProbeOnUpdate != b.ProbeOnUpdate ||
		a.ApplyOnUpdate != b.ApplyOnUpdate || len(a.CustomFeedURLs) != len(b.CustomFeedURLs) {
		return true
	}
	for i := range a.CustomFeedURLs {
		if a.CustomFeedURLs[i] != b.CustomFeedURLs[i] {
			return true
		}
	}
	return false
}
