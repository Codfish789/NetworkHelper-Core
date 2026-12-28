package runtime

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/audit"
	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/localdns"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/sysdns"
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
	startupRestoreNudgeSettle = 5 * time.Second
)

// DaemonOptions configures a NetworkHelper-Core Daemon runtime.
type DaemonOptions struct {
	DataDir           string
	HostsPath         string // empty = OS default
	IPCAddress        string
	Mode              string // "user" | "service"
	LogMirror         io.Writer
	OnShutdown        func()
	SysDNSBackend     sysdns.Backend // optional test backend override (nil = host OS backend)
	FirefoxPolicyPath string         // optional test override for Firefox policies.json path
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
	dnsSrv      *localdns.Server
	sysdnsMgr   *sysdns.Manager
	netWatch    *networkWatcher
	scheduler   *Scheduler
	subMgr      *SubscriptionManager
	ipUpdater   *IPUpdater
	speedSched  *SpeedTestScheduler
	history     *HistoryRing
	alerts      *AlertManager

	configPatchMu                sync.Mutex
	manualHostsVersion           atomic.Uint64
	matchMu                      sync.Mutex
	matchIndex                   atomic.Pointer[ruleIndex]
	proxyOpMu                    sync.Mutex
	stateSaveMu                  sync.Mutex
	startupMu                    sync.Mutex
	startupCancel                context.CancelFunc
	startupDone                  chan struct{}
	startupNudge                 chan struct{}
	startupActive                bool
	caCacheMu                    sync.Mutex
	caCacheKey                   string
	caCacheVal                   v1.CAStatus
	caCacheAt                    time.Time
	fullProbeSem                 chan struct{}
	icmpSem                      chan struct{}
	snapMu                       sync.RWMutex
	secretConfigured             bool
	dnsCascade                   *resolver.Cascade
	directIPCascade              *resolver.Cascade
	dnsCacheHitsAcc              int64
	dnsCacheMissesAcc            int64
	restoreNetguardFallback      func()
	restoreNetguardLoopback      func()
	restoreNetguardOutboundIface func()
	restoreNetguardBindWarn      func()
	limiter                      *netprobe.Limiter
	lastResults                  []v1.RuleProbeResult
	activeEntries                []v1.HostsEntry
	optimizedUpstreams           map[string][]string
	optimizedInterface           string
	optimizedRuleSignatures      map[string]string
	activeDynamicDomains         map[string]string
	activeStaticDomains          map[string]string
	lastAppliedAt                time.Time
	restoreOnStartup             bool

	// Injectable hooks for deterministic unit tests (nil/zero in production).
	redirectStatusFn             func(context.Context, v1.Config) v1.RedirectStatus
	healthProxyProbeFn           func(context.Context, string, time.Duration) (bool, float64)
	healthCandidatesFn           func(context.Context, string) ([]string, error)
	healthTLSRootCAs             *x509.CertPool
	healthUpstreamPort           int
	healthAllowLoopbackUpstreams bool
	measureSeedBatchFn           func(context.Context, []candSeed, int) []v1.CandidateMetric
	measureThroughputFn          func(context.Context, string, int, string, string, time.Duration) float64
	diagnoseResolveFn            func(context.Context, string, bool) ([]string, error)
	diagnoseTCPFn                func(context.Context, string, int, time.Duration) netprobe.TCPMeasurement
	diagnoseStrategyFn           func(context.Context, string, int, string, string, string, time.Duration) netprobe.TLSResult
	diagnoseECHFn                func(context.Context, string) bool
	diagnoseECHConfigFn          func(context.Context, string) ([]byte, error)
	diagnoseAllowLoopback        bool
	firefoxPolicyPath            string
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
			if len(sub.CachedCDNCustomIPs) > 0 {
				cfPool.SetSubscriptionCDNIPs(sub.ID, sub.CachedCDNCustomIPs)
			}
			if len(sub.CachedIPFeeds) > 0 {
				cfPool.SetSubscriptionFeeds(sub.ID, sub.CachedIPFeeds)
			}
		}
	}

	d := &Daemon{
		dataDir:                 opts.DataDir,
		ipcAddr:                 opts.IPCAddress,
		mode:                    opts.Mode,
		startedAt:               time.Now().UTC(),
		onShutdown:              opts.OnShutdown,
		cfgStore:                cfgStore,
		ruleStore:               ruleStore,
		subStore:                subStore,
		stateStore:              stateStore,
		hostsMgr:                hosts.NewManager(opts.HostsPath, opts.DataDir),
		cfPool:                  cfPool,
		bus:                     bus,
		logs:                    logs,
		auditLog:                audit.NewLogger(filepath.Join(opts.DataDir, "audit.jsonl")),
		coordinator:             NewMutationCoordinator(),
		fullProbeSem:            make(chan struct{}, 1),
		icmpSem:                 make(chan struct{}, maxConcurrentICMPProbes),
		jobs:                    NewJobManager(bus),
		planner:                 NewPlanRegistry(DefaultPlanTTL),
		history:                 NewHistoryRing(maxProbeHistoryPoints),
		lastResults:             stateDoc.LastResults,
		activeEntries:           append([]v1.HostsEntry(nil), stateDoc.ActiveEntries...),
		optimizedUpstreams:      cloneUpstreamsMap(stateDoc.OptimizedUpstreams),
		optimizedInterface:      stateDoc.OptimizedInterface,
		optimizedRuleSignatures: maps.Clone(stateDoc.OptimizedRuleSignatures),
		activeDynamicDomains:    maps.Clone(stateDoc.ActiveDynamicDomains),
		activeStaticDomains:     entryOwners(stateDoc.ActiveEntries),
		lastAppliedAt:           stateDoc.LastAppliedAt,
		restoreOnStartup:        stateDoc.RestoreOnStartup,
		firefoxPolicyPath:       strings.TrimSpace(opts.FirefoxPolicyPath),
	}
	d.loadRoutingState(initCfg)
	if opts.SysDNSBackend != nil {
		d.sysdnsMgr = sysdns.NewManagerWithBackend(opts.DataDir, opts.SysDNSBackend)
	} else {
		d.sysdnsMgr = sysdns.NewManager(opts.DataDir)
	}
	d.history.Load(stateDoc.ProbeHistory)
	d.alerts = NewAlertManager(d)
	d.jobs.SetLogs(logs)

	d.proxySrv = proxy.NewServer(proxy.ServerOptions{
		UpstreamResolver:  d,
		OutboundInterface: initCfg.OutboundInterface,
		ECHLookup: func(ctx context.Context, domain string) ([]byte, error) {
			if cas := d.currentResolver(); cas != nil {
				return cas.LookupECHConfig(ctx, domain)
			}
			return nil, nil
		},
		ECHUpdate: func(domain string, retryConfigList []byte, ttl time.Duration) {
			if cas := d.currentResolver(); cas != nil {
				cas.UpdateECHConfig(domain, retryConfigList, ttl)
			}
		},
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
	d.dnsSrv = localdns.NewServer(localdns.Options{
		Lookup:   d.LookupLocalDNS,
		Resolver: d.currentResolver,
		PrivateUpstreams: func(ctx context.Context) ([]string, bool) {
			if d.sysdnsMgr == nil {
				return nil, false
			}
			st := d.sysdnsMgr.Status()
			if st.Active {
				return st.OriginalServers, true
			}
			return d.sysdnsMgr.DiscoverSystemDNSServers(ctx), false
		},
		AllowPrivateForward: initCfg.DNSServer.AllowPrivateForward,
		PrivateDomains:      initCfg.DNSServer.PrivateDomains,
		OnLog: func(level, msg string, fields map[string]any) {
			switch level {
			case "debug":
				d.logs.Debug("localdns", msg, fields)
			case "warn":
				d.logs.Warn("localdns", msg, fields)
			case "error":
				d.logs.Error("localdns", msg, fields)
			default:
				d.logs.Info("localdns", msg, fields)
			}
		},
	})
	d.netWatch = newNetworkWatcher(d)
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
	d.restoreNetguardLoopback = netguard.SetManagedLoopbackHostChecker(d.isManagedLoopbackHost)
	d.restoreNetguardBindWarn = netguard.SetInterfaceBindWarningHandler(func(iface, msg string) {
		d.logs.Warn("netguard", msg, map[string]any{"outboundInterface": iface})
	})
	d.restoreNetguardOutboundIface = netguard.SetDefaultOutboundInterface(initCfg.OutboundInterface)
	if initCfg.OutboundInterface != "" {
		d.warnIfOutboundInterfaceUnavailable(initCfg.OutboundInterface)
	}

	cfg, _ := cfgStore.Snapshot()
	// Crash recovery: if a prior crash left sysdns_backup.json on disk while local DNS or
	// system DNS auto-configure is disabled, restore OS DNS immediately so the host is never stranded.
	if d.sysdnsMgr != nil && d.sysdnsMgr.HasBackup() && (!cfg.DNSServer.Enabled || !cfg.DNSServer.AutoConfigureSystemDNS) {
		rCtx, rCancel := context.WithTimeout(context.Background(), 10*time.Second)
		res, rerr := d.sysdnsMgr.Restore(rCtx)
		rCancel()
		if rerr != nil {
			logs.Warn("sysdns", fmt.Sprintf("Startup crash recovery failed to restore system DNS: %v", rerr), map[string]any{"error": rerr.Error()})
			d.auditLog.Record("dns.system_recover", "startup", "error", rerr.Error(), nil)
		} else if res.Restored {
			logs.Info("sysdns", "Recovered orphaned system DNS backup on startup", map[string]any{"interfaces": res.Interfaces})
			d.auditLog.Record("dns.system_recover", "startup", "ok", res.Message, nil)
		}
	}
	rulesSnap, _, _ := ruleStore.Snapshot()
	restoreLoopback := anyRulesNeedLoopback(rulesSnap, cfg) && config.EffectiveMode(cfg.Modes) != "disabled"
	if cfg.Proxy.Enabled || cfg.Modes.SNIGuard || (stateDoc.RestoreOnStartup && restoreLoopback) {
		// Defer restoration until startup has assigned responsibility to the
		// scheduler or the retry loop. A later manual proxy start may retry.
		d.proxyOpMu.Lock()
		perr := d.startProxyLocked()
		d.proxyOpMu.Unlock()
		if perr != nil {
			logs.Warn("proxy", fmt.Sprintf("Auto-start local proxy failed: %v", perr), map[string]any{"error": perr.Error()})
		}
	}
	d.dnsSrv.ApplyConfig(cfg.DNSServer)
	if cfg.DNSServer.Enabled {
		if derr := d.dnsSrv.Start(cfg.DNSServer.Listen); derr != nil {
			logs.Warn("localdns", fmt.Sprintf("Auto-start local DNS forwarder failed: %v", derr), map[string]any{"listen": cfg.DNSServer.Listen, "error": derr.Error()})
			if d.sysdnsMgr != nil && d.sysdnsMgr.HasBackup() {
				rCtx, rCancel := context.WithTimeout(context.Background(), 10*time.Second)
				_, _ = d.sysdnsMgr.Restore(rCtx)
				rCancel()
			}
		} else if cfg.DNSServer.AutoConfigureSystemDNS && d.sysdnsMgr != nil {
			aCtx, aCancel := context.WithTimeout(context.Background(), 15*time.Second)
			res, aerr := d.sysdnsMgr.Apply(aCtx, cfg.DNSServer.Listen)
			aCancel()
			if aerr != nil {
				logs.Warn("sysdns", fmt.Sprintf("Auto-configure system DNS failed: %v", aerr), map[string]any{"listen": cfg.DNSServer.Listen, "error": aerr.Error()})
				d.auditLog.Record("dns.system_apply", "startup", "error", aerr.Error(), nil)
			} else {
				logs.Info("sysdns", res.Message, map[string]any{"interfaces": res.Interfaces})
				d.auditLog.Record("dns.system_apply", "startup", "ok", res.Message, nil)
			}
		}
	}
	d.netWatch.Start()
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
	if cfg.Alerts.Enabled {
		d.checkCAExpiryAlert(context.Background())
	}
	schedulerWillRefresh := cfg.Scheduler.AutoStart && cfg.Scheduler.RefreshOnStartup
	if stateDoc.RestoreOnStartup && restoreLoopback && d.proxySrv.Status().Running && !schedulerWillRefresh {
		d.startStartupRestore()
	} else if stateDoc.RestoreOnStartup && !restoreLoopback {
		d.setRestoreOnStartup(false)
		if perr := d.persistState(context.Background(), false, false, nil); perr != nil {
			logs.Warn("state", fmt.Sprintf("Failed to clear stale restoreOnStartup flag: %v", perr), map[string]any{"error": perr.Error()})
		}
	}

	if !schedulerWillRefresh && !stateDoc.RestoreOnStartup && (d.hasDynamicRoutes() || len(stateDoc.ActiveEntries) > 0) &&
		(stateDoc.OptimizedInterface != cfg.OutboundInterface || d.routingNeedsRefresh(cfg)) {
		d.netWatch.scheduleReprobe("outbound_interface")
	}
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

	// Stop all background loops and pending startup restore in parallel, reserving >= 2s for
	// loopback hosts cleanup whenever the caller supplies a tight deadline.
	stopBudget := daemonCloseCoordTimeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl) - 2*time.Second; rem > 200*time.Millisecond && rem < stopBudget {
			stopBudget = rem
		} else if rem <= 200*time.Millisecond {
			stopBudget = 200 * time.Millisecond
		}
	}
	// Always restore OS system DNS before stopping localdns so clients never experience a blackhole.
	if d.sysdnsMgr != nil && (d.sysdnsMgr.Active() || d.sysdnsMgr.HasBackup()) {
		rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), daemonCloseRestoreTimeout)
		if res, rerr := d.sysdnsMgr.Restore(rCtx); rerr != nil {
			d.logs.Error("sysdns", fmt.Sprintf("Failed to restore system DNS during shutdown: %v", rerr), map[string]any{"error": rerr.Error()})
		} else if res.Restored {
			d.logs.Info("sysdns", "Restored system DNS during shutdown", map[string]any{"interfaces": res.Interfaces})
		}
		rCancel()
	}

	var stopWG sync.WaitGroup
	stopOne := func(fn func()) {
		stopWG.Add(1)
		go func() {
			defer stopWG.Done()
			fn()
		}()
	}
	stopOne(func() { d.speedSched.Stop() })
	stopOne(func() { d.ipUpdater.Stop() })
	stopOne(func() { d.subMgr.Stop() })
	stopOne(func() { d.scheduler.Stop() })
	stopOne(func() { d.netWatch.Stop() })
	stopOne(func() { d.dnsSrv.Stop() })
	stopOne(func() { d.alerts.Close() })
	stopOne(func() { d.stopStartupRestore(stopBudget) })
	stopWG.Wait()

	d.jobs.WaitAll(stopBudget)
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
		d.logs.Warn("daemon", fmt.Sprintf("Shutdown coordinator acquisition failed (%v); running fallback loopback hosts cleanup and proxy stop", err), map[string]any{
			"error": err.Error(),
		})
		// Restore loopback hosts BEFORE stopping the proxy in fallback so domains are never stranded
		// pointing at a dead loopback port, and use TryLock to avoid hanging forever on proxyOpMu.
		restoreLoopbackHosts("fallback")

		if d.proxyOpMu.TryLock() {
			if d.proxySrv.Status().Running {
				_ = d.proxySrv.Stop()
			}
			d.proxyOpMu.Unlock()
		} else if d.proxySrv.Status().Running {
			_ = d.proxySrv.Stop()
		}
	}
	if d.restoreNetguardOutboundIface != nil {
		d.restoreNetguardOutboundIface()
	}
	if d.restoreNetguardBindWarn != nil {
		d.restoreNetguardBindWarn()
	}
	if d.restoreNetguardLoopback != nil {
		d.restoreNetguardLoopback()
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

// NetworkInterfaces enumerates eligible non-loopback host network interfaces along with the
// currently configured outboundInterface.
func (d *Daemon) NetworkInterfaces() v1.NetworkInterfacesResponse {
	cfg, _ := d.cfgStore.Snapshot()
	ifaces, err := netguard.ListNetworkInterfaces()
	if err != nil {
		d.logs.Warn("netguard", fmt.Sprintf("Failed to enumerate network interfaces: %v", err), map[string]any{"error": err.Error()})
		ifaces = []v1.NetworkInterfaceInfo{}
	}
	if ifaces == nil {
		ifaces = []v1.NetworkInterfaceInfo{}
	}
	return v1.NetworkInterfacesResponse{
		Interfaces: ifaces,
		Configured: cfg.OutboundInterface,
	}
}

func (d *Daemon) warnIfOutboundInterfaceUnavailable(ifaceName string) {
	name := strings.TrimSpace(ifaceName)
	if name == "" {
		return
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		d.logs.Warn("netguard", fmt.Sprintf("Configured outboundInterface %q is currently not present; outbound dials will fail until it is available", name), map[string]any{
			"outboundInterface": name,
			"error":             err.Error(),
		})
		return
	}
	if iface.Flags&net.FlagUp == 0 {
		d.logs.Warn("netguard", fmt.Sprintf("Configured outboundInterface %q is currently down", name), map[string]any{
			"outboundInterface": name,
			"index":             iface.Index,
		})
	}
}

func (d *Daemon) applyOutboundInterface(iface string) {
	d.snapMu.Lock()
	if d.restoreNetguardOutboundIface != nil {
		d.restoreNetguardOutboundIface()
	}
	d.restoreNetguardOutboundIface = netguard.SetDefaultOutboundInterface(iface)
	d.snapMu.Unlock()
	if d.proxySrv != nil {
		d.proxySrv.SetOutboundInterface(iface)
		d.proxySrv.CloseIdleUpstreams()
	}
	if strings.TrimSpace(iface) != "" {
		d.warnIfOutboundInterfaceUnavailable(iface)
	}
}

// ConfigResponse returns the current versioned configuration with runtime secret status populated
// and URL credentials redacted for safe API responses.
func (d *Daemon) ConfigResponse() v1.ConfigResponse {
	cfg, ver := d.cfgStore.Snapshot()
	cfg.Control.SecretConfigured = d.isSecretConfigured() || strings.TrimSpace(cfg.Control.Secret) != ""
	cfg.Alerts.TokenConfigured = strings.TrimSpace(cfg.Alerts.Token) != ""
	cfg.Alerts.URL = scrubURLSecrets(cfg.Alerts.URL)
	return v1.ConfigResponse{Version: ver, Config: cfg}
}

// DiagnosticsHistory returns recent probe/apply/speedtest/health summary points.
func (d *Daemon) DiagnosticsHistory(limit int) v1.DiagnosticsHistoryResponse {
	return v1.DiagnosticsHistoryResponse{
		Points: d.history.Recent(limit),
	}
}

// Alerts returns the daemon's headless AlertManager.
func (d *Daemon) Alerts() *AlertManager {
	return d.alerts
}

func (d *Daemon) checkCAExpiryAlert(ctx context.Context) {
	if d == nil || d.alerts == nil {
		return
	}
	cfg, _ := d.cfgStore.Snapshot()
	if !cfg.Alerts.Enabled {
		return
	}
	ca := d.CAStatus(ctx)
	if !ca.Exists || !ca.Valid || ca.NotAfter.IsZero() {
		return
	}
	rem := time.Until(ca.NotAfter)
	if rem < 30*24*time.Hour {
		days := int(rem.Hours() / 24)
		d.alerts.Notify(
			"ca_expiring",
			ca.FingerprintSHA256,
			"Local Root CA Expiring Soon",
			fmt.Sprintf("Local Root CA (%s) expires at %s (~%d day(s) remaining). Rotate the CA via /api/v1/ca/rotate.", shortFingerprint(ca.FingerprintSHA256), ca.NotAfter.Format(time.RFC3339), days),
			map[string]any{"fingerprint": shortFingerprint(ca.FingerprintSHA256), "notAfter": ca.NotAfter.Format(time.RFC3339)},
		)
	}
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

func (d *Daemon) isRestoreOnStartup() bool {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.restoreOnStartup
}

// OptimizedUpstreams returns a cloned copy of the active domain -> upstream IP map.
func (d *Daemon) OptimizedUpstreams() map[string][]string {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	// The v1 endpoint is keyed by domain. Fallbacks depend on the concrete
	// host and remain available via the per-host diagnostic report.
	out := make(map[string][]string, len(d.optimizedUpstreams))
	for key, ips := range d.optimizedUpstreams {
		if !strings.ContainsRune(key, '\x00') {
			out[key] = append([]string(nil), ips...)
		}
	}
	return out
}

// UpstreamPortForDomain implements proxy.UpstreamPortResolver using enabled rules' configured ports.
func (d *Daemon) UpstreamPortForDomain(domain string) int {
	if r, _, ok := d.currentRuleIndex().match(domain); ok {
		return catalog.EffectivePort(r)
	}
	return 443
}

// DomainPolicyForDomain implements proxy.DomainPolicyResolver supplying per-rule SNI mode
// and optional decoy customSNI overrides (honoring wildcard patterns and excludeDomains).
func (d *Daemon) DomainPolicyForDomain(domain string) proxy.DomainPolicy {
	if r, _, ok := d.currentRuleIndex().match(domain); ok {
		return proxy.DomainPolicy{
			SNIMode:   strings.ToLower(strings.TrimSpace(r.SNIMode)),
			CustomSNI: effectiveRuleCustomSNI(r),
		}
	}
	return proxy.DomainPolicy{}
}

// LookupLocalDNS answers accelerated exact and wildcard rule domains for the optional loopback DNS forwarder,
// honoring per-rule excludeDomains and per-rule mode overrides.
func (d *Daemon) LookupLocalDNS(domain string) ([]netip.Addr, bool) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" {
		return nil, false
	}
	idx := d.currentRuleIndex()
	matchedRule, matchedPat, ok := idx.match(dom)
	if !ok {
		return nil, false
	}
	cfg, _ := d.cfgStore.Snapshot()
	active, ips := d.routeFor(idx, matchedRule, matchedPat, cfg)
	if !active {
		return nil, false
	}
	effMode := effectiveRuleMode(matchedRule, cfg)
	if effMode == "disabled" {
		return nil, false
	}
	if effMode == "sni_guard" || effMode == "combined" {
		if !d.proxySrv.Status().Running {
			return nil, false
		}
		lb := strings.TrimSpace(cfg.Hosts.LoopbackIP)
		if lb == "" {
			lb = "127.0.0.1"
		}
		if addr, err := netip.ParseAddr(lb); err == nil {
			addrs := []netip.Addr{addr.Unmap()}
			if cfg.Hosts.DualStackLoopback && addr.Unmap().Is4() {
				addrs = append(addrs, netip.MustParseAddr("::1"))
			}
			return addrs, true
		}
	}
	if len(ips) == 0 {
		return nil, false
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, rawIP := range ips {
		if addr, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil {
			out = append(out, addr.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// FlushHostsDNS flushes the OS DNS resolver cache once (even when hosts.flushDns is false,
// because the caller explicitly requested an immediate flush).
func (d *Daemon) FlushHostsDNS(ctx context.Context) v1.FlushResult {
	cfg, _ := d.cfgStore.Snapshot()
	hCfg := cfg.Hosts
	hCfg.FlushDNS = true
	if hCfg.FlushTimes <= 0 {
		hCfg.FlushTimes = 1
	}
	res := hosts.FlushDNS(ctx, hCfg)
	d.auditLog.Record("hosts.flush", "api", res.Status, res.Error, nil)
	return res
}

// ReadHostsBackup returns the raw content and metadata of a retained hosts backup snapshot.
func (d *Daemon) ReadHostsBackup(backupID string) (v1.HostsBackupDocument, error) {
	doc, err := d.hostsMgr.ReadBackupByID(backupID)
	if err != nil {
		if errors.Is(err, hosts.ErrNoBackup) {
			return v1.HostsBackupDocument{}, v1.NewAPIError(v1.ErrCodeNotFound, err.Error(), false, nil)
		}
		if strings.Contains(err.Error(), "invalid backup ID") {
			return v1.HostsBackupDocument{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
		}
		return v1.HostsBackupDocument{}, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	return doc, nil
}

// ResolveDNS resolves domain through Core's active DNS cascade (optionally bypassing cache).
func (d *Daemon) ResolveDNS(ctx context.Context, domain string, fresh bool) (v1.DNSResolveResponse, error) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" || !netguard.IsValidDNSName(dom) {
		return v1.DNSResolveResponse{}, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid domain %q", domain), false, nil)
	}
	cas := d.currentResolver()
	if cas == nil {
		return v1.DNSResolveResponse{}, v1.NewAPIError(v1.ErrCodeInternalError, "DNS resolver is unavailable", false, nil)
	}
	start := time.Now()
	var (
		res resolver.Result
		err error
	)
	if fresh {
		res, err = cas.ResolveFresh(ctx, dom)
	} else {
		res, err = cas.Resolve(ctx, dom)
	}
	durMs := time.Since(start).Milliseconds()
	if err != nil && len(res.Stats) == 0 {
		return v1.DNSResolveResponse{}, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	ips := res.IPs
	if ips == nil {
		ips = []string{}
	}
	return v1.DNSResolveResponse{
		Domain:         dom,
		IPs:            ips,
		SystemFallback: res.SystemFallback,
		Stats:          res.Stats,
		DurationMs:     durMs,
	}, nil
}

// ClearDNSCache purges cached positive and negative DNS entries from both resolver cascades.
func (d *Daemon) ClearDNSCache() {
	if cas := d.currentResolver(); cas != nil {
		cas.ClearCache()
	}
	if directCas := d.currentDirectIPResolver(); directCas != nil {
		directCas.ClearCache()
	}
	d.auditLog.Record("dns.cache_clear", "api", "ok", "cleared DNS resolver caches", nil)
	d.logs.Info("dns", "Cleared DNS resolver cache", nil)
}

// MergeImportedPackPools merges optional cloudflareCustomIPs, cdnCustomIPs, and ipFeeds from an
// imported rule pack into config.yaml (deduplicated) and refreshes the CDN pool accordingly.
func (d *Daemon) MergeImportedPackPools(ctx context.Context, pack catalog.CloudPack) (customIPsAdded int, ipFeedsAdded int, warnings []string) {
	if len(pack.CloudflareCustomIPs) == 0 && len(pack.CDNCustomIPs) == 0 && len(pack.IPFeeds) == 0 {
		return 0, 0, nil
	}
	var changedProviders []string
	_, _, err := d.cfgStore.Update(ctx, nil, func(c *v1.Config) error {
		seenCF := make(map[string]bool, len(c.Probe.CloudflareCustomIPs))
		for _, ip := range c.Probe.CloudflareCustomIPs {
			seenCF[ip] = true
		}
		if c.Probe.CDNCustomIPs != nil {
			for _, ip := range c.Probe.CDNCustomIPs[netprobe.CDNProviderCloudflare] {
				if !seenCF[ip] {
					seenCF[ip] = true
					c.Probe.CloudflareCustomIPs = append(c.Probe.CloudflareCustomIPs, ip)
				}
			}
		}
		cfChanged := false
		for _, ip := range pack.CloudflareCustomIPs {
			if !seenCF[ip] && len(c.Probe.CloudflareCustomIPs) < netprobe.MaxCDNCustomIPsPerProvider {
				seenCF[ip] = true
				c.Probe.CloudflareCustomIPs = append(c.Probe.CloudflareCustomIPs, ip)
				customIPsAdded++
				cfChanged = true
			}
		}
		if len(pack.CDNCustomIPs) > 0 {
			if c.Probe.CDNCustomIPs == nil {
				c.Probe.CDNCustomIPs = make(map[string][]string)
			}
			rawKeys := make([]string, 0, len(pack.CDNCustomIPs))
			for rawPID := range pack.CDNCustomIPs {
				rawKeys = append(rawKeys, rawPID)
			}
			sort.Strings(rawKeys)
			for _, rawPID := range rawKeys {
				list := pack.CDNCustomIPs[rawPID]
				pid, ok := netprobe.NormalizeCDNProviderID(rawPID)
				if !ok {
					warnings = append(warnings, fmt.Sprintf("ignored unsupported cdnCustomIPs provider %q", rawPID))
					continue
				}
				if pid == netprobe.CDNProviderCloudflare {
					for _, ip := range list {
						if !seenCF[ip] && len(c.Probe.CloudflareCustomIPs) < netprobe.MaxCDNCustomIPsPerProvider {
							seenCF[ip] = true
							c.Probe.CloudflareCustomIPs = append(c.Probe.CloudflareCustomIPs, ip)
							customIPsAdded++
							cfChanged = true
						}
					}
					continue
				}
				seen := make(map[string]bool, len(c.Probe.CDNCustomIPs[pid]))
				for _, ip := range c.Probe.CDNCustomIPs[pid] {
					seen[ip] = true
				}
				provChanged := false
				for _, ip := range list {
					if !seen[ip] && len(c.Probe.CDNCustomIPs[pid]) < netprobe.MaxCDNCustomIPsPerProvider {
						seen[ip] = true
						c.Probe.CDNCustomIPs[pid] = append(c.Probe.CDNCustomIPs[pid], ip)
						customIPsAdded++
						provChanged = true
					}
				}
				if provChanged {
					changedProviders = append(changedProviders, pid)
				}
			}
		}
		if cfChanged {
			if c.Probe.CDNCustomIPs == nil {
				c.Probe.CDNCustomIPs = make(map[string][]string)
			}
			c.Probe.CDNCustomIPs[netprobe.CDNProviderCloudflare] = append([]string(nil), c.Probe.CloudflareCustomIPs...)
			changedProviders = append(changedProviders, netprobe.CDNProviderCloudflare)
		}
		if len(pack.IPFeeds) > 0 {
			seenFeed := make(map[string]bool, len(c.IPAutoUpdate.CustomFeedURLs))
			for _, u := range c.IPAutoUpdate.CustomFeedURLs {
				seenFeed[u] = true
			}
			for _, u := range pack.IPFeeds {
				if !seenFeed[u] {
					seenFeed[u] = true
					c.IPAutoUpdate.CustomFeedURLs = append(c.IPAutoUpdate.CustomFeedURLs, u)
					ipFeedsAdded++
				}
			}
		}
		return nil
	})
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("failed to persist imported IP pool hints: %v", err))
		return 0, 0, warnings
	}
	if len(changedProviders) > 0 {
		d.cfPool.InvalidateProviders(changedProviders...)
	}
	return customIPsAdded, ipFeedsAdded, warnings
}

// ResetState resets in-memory cached state and backs up/recreates state.json on disk.
func (d *Daemon) ResetState(ctx context.Context) (v1.StateResetResponse, error) {
	d.cancelStartupRestore()
	d.stateSaveMu.Lock()
	defer d.stateSaveMu.Unlock()

	backupPath, err := d.stateStore.Reset(ctx)
	if err != nil {
		return v1.StateResetResponse{}, v1.NewAPIError(v1.ErrCodeInternalError, fmt.Sprintf("reset state.json: %v", err), false, nil)
	}
	d.snapMu.Lock()
	d.lastResults = nil
	d.activeEntries = nil
	d.optimizedUpstreams = make(map[string][]string)
	d.optimizedRuleSignatures = nil
	d.activeDynamicDomains = nil
	d.activeStaticDomains = nil
	d.lastAppliedAt = time.Time{}
	d.restoreOnStartup = false
	d.snapMu.Unlock()
	if d.history != nil {
		d.history.Reset()
	}
	if d.proxySrv != nil {
		d.proxySrv.CloseIdleUpstreams()
	}
	d.auditLog.Record("state.reset", "api", "ok", backupPath, nil)
	d.logs.Info("state", "Reset persisted state.json", map[string]any{"backupPath": backupPath})
	return v1.StateResetResponse{Reset: true, BackupPath: backupPath}, nil
}

// isManagedLoopbackHost reports whether host is routed to loopback by NetworkHelper itself
// (either present as a loopback entry in activeEntries or currently allowed by SNI Guard proxy).
func (d *Daemon) isManagedLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if d.proxySrv != nil && d.proxySrv.Status().Running && d.proxySrv.IsDomainAllowed(h) {
		return true
	}
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	for _, e := range d.activeEntries {
		if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(e.Domain), "."), h) {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(e.IP)); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return false
}

// KickStartupRestore launches startup loopback hosts restoration if a restore is still pending
// (e.g. after boot-time offline failure and subsequent network recovery), or nudges an active
// backoff wait so restoration retries shortly after network interfaces settle.
func (d *Daemon) KickStartupRestore() {
	if !d.isRestoreOnStartup() {
		return
	}
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	if config.EffectiveMode(cfg.Modes) == "disabled" || !anyRulesNeedLoopback(rules, cfg) || !d.proxySrv.Status().Running {
		return
	}
	d.startupMu.Lock()
	active := d.startupActive
	nudge := d.startupNudge
	d.startupMu.Unlock()
	if active {
		if nudge != nil {
			select {
			case nudge <- struct{}{}:
			default:
			}
		}
		return
	}
	d.startStartupRestore()
}

var startupRestoreBackoffs = []time.Duration{
	30 * time.Second,
	60 * time.Second,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
}

func (d *Daemon) startStartupRestore() {
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	nudge := make(chan struct{}, 1)
	d.startupMu.Lock()
	if d.startupCancel != nil {
		d.startupCancel()
	}
	d.startupCancel = cancel
	d.startupDone = done
	d.startupNudge = nudge
	d.startupActive = true
	d.startupMu.Unlock()

	go func() {
		defer func() {
			d.startupMu.Lock()
			if d.startupDone == done {
				d.startupActive = false
				d.startupNudge = nil
			}
			d.startupMu.Unlock()
			close(done)
			cancel()
		}()
		attempt := 0
		for {
			if sctx.Err() != nil {
				return
			}
			// Drain any stale network-change nudge before launching a new probe attempt.
			select {
			case <-nudge:
			default:
			}
			finalAttempt := attempt >= len(startupRestoreBackoffs)
			attemptCtx, attemptCancel := context.WithTimeout(sctx, startupRestoreTimeout)
			out, err := d.DirectApply(attemptCtx, v1.ProbeJobRequest{
				Fresh:  false,
				Force:  finalAttempt,
				Source: "startup-restore",
			}, nil)
			attemptCancel()
			if err == nil {
				d.logs.Info("daemon", fmt.Sprintf("Restored %d loopback hosts entries on startup", out.EntryCount), map[string]any{
					"entries":            out.EntryCount,
					"skippedNoCandidate": out.SkippedNoCandidate,
					"attempt":            attempt + 1,
					"forcedFinal":        finalAttempt,
				})
				return
			}
			if sctx.Err() != nil {
				d.logs.Debug("daemon", "Startup loopback hosts restore canceled", map[string]any{"error": err.Error()})
				return
			}
			d.logs.Warn("daemon", fmt.Sprintf("Startup loopback hosts restore failed (attempt %d): %v", attempt+1, err), map[string]any{
				"error":   err.Error(),
				"attempt": attempt + 1,
			})
			var apiErr *v1.APIError
			if errors.As(err, &apiErr) && apiErr.Code == v1.ErrCodeValidationFailed {
				d.setRestoreOnStartup(false)
				pCtx, pCancel := context.WithTimeout(sctx, 5*time.Second)
				_ = d.persistState(pCtx, false, false, nil)
				pCancel()
				return
			}
			if finalAttempt {
				// Preserve restoreOnStartup=true so a later network-change event or restart can retry.
				return
			}
			wait := startupRestoreBackoffs[attempt]
			attempt++
			timer := time.NewTimer(wait)
			select {
			case <-sctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			case <-nudge:
				timer.Stop()
				// Coalesce rapid interface_change bursts (DHCP/IPv6 stabilization) before retrying.
				settle := startupRestoreNudgeSettle
				if settle > 0 {
					settleTimer := time.NewTimer(settle)
					select {
					case <-sctx.Done():
						settleTimer.Stop()
						return
					case <-settleTimer.C:
					}
				}
			}
		}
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
	idx := d.currentRuleIndex()
	matchedRule, matchedPat, hasMatchedRule := idx.match(domain)
	family := effectiveRulePreferFamily(matchedRule, cfg)
	ctx = resolver.WithPreferFamily(ctx, family)
	seen := map[string]bool{}
	var ips []string
	add := func(ip string) {
		norm, ok := netguard.ParseRoutablePublicIP(ip)
		if !ok || !familyAllows(family, norm) {
			return
		}
		if !seen[norm] {
			seen[norm] = true
			ips = append(ips, norm)
		}
	}

	if !forceDNS && hasMatchedRule && effectiveRuleMode(matchedRule, cfg) == "combined" {
		_, optIPs := d.routeFor(idx, matchedRule, matchedPat, cfg)
		for _, ip := range optIPs {
			add(ip)
		}
	}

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
	// Port, per-domain SNI policy and candidates must come from the same rule.
	if hasMatchedRule {
		if !forceDNS {
			for _, sip := range matchedRule.StaticIPs {
				add(sip)
			}
		}
		for _, rd := range matchedRule.ResolveDomains {
			addResolveDom(rd)
		}
	}
	if !forceDNS && len(ips) > 0 {
		return ips, nil
	}
	if len(resolveDoms) == 0 {
		addResolveDom(domain)
	}

	cas := d.currentResolver()
	resolveOne := func(rctx context.Context, target string) (resolver.Result, error) {
		if forceDNS {
			return cas.ResolveFresh(rctx, target)
		}
		return cas.Resolve(rctx, target)
	}
	if cas != nil {
		if len(resolveDoms) == 1 {
			if res, err := resolveOne(ctx, resolveDoms[0]); err == nil {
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
					if res, err := resolveOne(ctx, target); err == nil {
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
	if forceDNS && cfg.Probe.CloudflareOptimize && d.cfPool != nil {
		// Append backup edge IPs from detected CDN provider pools (excluding Akamai unless custom/configured).
		seenProv := map[string]bool{}
		for _, ip := range ips {
			if pid := d.cfPool.DetectCDNProvider(ip); pid != "" {
				seenProv[pid] = true
			}
		}
		if pid := effectiveRuleCDNProvider(matchedRule); pid != "" {
			seenProv[pid] = true
		}
		for _, pid := range netprobe.CDNProviderOrder() {
			if !seenProv[pid] {
				continue
			}
			if pid == netprobe.CDNProviderAkamai &&
				len(netprobe.CDNProviderCustomIPs(cfg.Probe, pid)) == 0 &&
				netprobe.EffectiveProviderSource(pid, cfg.Probe) == "" {
				continue
			}
			for _, cip := range d.cfPool.CandidatesForProvider(ctx, pid, cfg.Probe, false) {
				add(cip)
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
	d.optimizedRuleSignatures = nil
	if m == nil {
		d.activeDynamicDomains = nil
		d.activeStaticDomains = nil
	}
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
	if a.OutboundInterface != b.OutboundInterface ||
		a.FallbackToSystem != b.FallbackToSystem ||
		a.Probe.PreferFamily != b.Probe.PreferFamily ||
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
		Resolvers:         cfg.Resolvers,
		FallbackToSystem:  cfg.FallbackToSystem,
		PreferFamily:      cfg.Probe.PreferFamily,
		Concurrency:       cfg.Probe.ResolveConcurrency,
		NodeTimeout:       time.Duration(cfg.Probe.ResolveTimeoutMs) * time.Millisecond,
		EarlyExit:         time.Duration(cfg.Probe.ResolveEarlyExitMs) * time.Millisecond,
		OutboundInterface: cfg.OutboundInterface,
	})
	directCas := resolver.NewCascade(resolver.Options{
		Resolvers:         directIPResolversFromConfig(cfg.Resolvers),
		FallbackToSystem:  false,
		Concurrency:       6,
		NodeTimeout:       2500 * time.Millisecond,
		EarlyExit:         800 * time.Millisecond,
		OutboundInterface: cfg.OutboundInterface,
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
	if oldCascade != nil {
		h, m := oldCascade.CacheStats()
		d.dnsCacheHitsAcc += h
		d.dnsCacheMissesAcc += m
	}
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
		if oldCascade != nil {
			h, m := oldCascade.CacheStats()
			d.dnsCacheHitsAcc += h
			d.dnsCacheMissesAcc += m
		}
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

func (d *Daemon) dnsCacheStats() (hits, misses int64) {
	d.snapMu.RLock()
	hits = d.dnsCacheHitsAcc
	misses = d.dnsCacheMissesAcc
	cas := d.dnsCascade
	d.snapMu.RUnlock()
	if cas != nil {
		ch, cm := cas.CacheStats()
		hits += ch
		misses += cm
	}
	return hits, misses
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
	cfg.Alerts.TokenConfigured = strings.TrimSpace(cfg.Alerts.Token) != ""
	cfg.Alerts.URL = scrubURLSecrets(cfg.Alerts.URL)
	rules, groups, rulesVer := d.ruleStore.Snapshot()
	subs, _ := d.subStore.Snapshot()
	activeJob, lastJob := d.jobs.CurrentState()

	d.snapMu.RLock()
	lastRes := append([]v1.RuleProbeResult(nil), d.lastResults...)
	lastApplied := d.lastAppliedAt
	d.snapMu.RUnlock()

	hostsStatus := d.hostsMgr.Inspect(cfg.Hosts)
	proxyStatus := d.proxySrv.Status()
	hostsStatus.DynamicEntryCount = d.dynamicEntryCount(cfg, proxyStatus.Running)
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
		Proxy:             proxyStatus,
		DNSServer:         d.DNSServerStatus(),
		Alerts:            d.alerts.Status(),
		CA:                d.CAStatus(ctx),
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
	locked := true
	unlock := func() {
		if locked {
			locked = false
			d.configPatchMu.Unlock()
		}
	}
	defer unlock()

	var before v1.Config
	updated, ver, err := d.cfgStore.Update(ctx, req.ExpectedVersion, func(c *v1.Config) error {
		before = config.Clone(*c)
		if req.Language != nil {
			c.Language = *req.Language
		}
		if req.OutboundInterface != nil {
			c.OutboundInterface = *req.OutboundInterface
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
		if req.ProxyForwardListen != nil {
			c.Proxy.ForwardListen = *req.ProxyForwardListen
		}
		if req.ProxyExtraPorts != nil {
			c.Proxy.ExtraPorts = append([]int(nil), (*req.ProxyExtraPorts)...)
		}
		if req.ProxyBlockQUIC != nil {
			c.Proxy.BlockQUIC = *req.ProxyBlockQUIC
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
				pid, ok := netprobe.NormalizeConfigurableCDNProviderID(k)
				if !ok {
					return fmt.Errorf("invalid CDN provider %q in cdnCustomIPs (use built-in %s or custom ID matching ^[a-z0-9][a-z0-9-]{1,31}$)", k, strings.Join(netprobe.CDNProviderOrder(), ", "))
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
				pid, ok := netprobe.NormalizeConfigurableCDNProviderID(k)
				if !ok {
					return fmt.Errorf("invalid CDN provider %q in cdnSources (use built-in %s or custom ID matching ^[a-z0-9][a-z0-9-]{1,31}$)", k, strings.Join(netprobe.CDNProviderOrder(), ", "))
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
				if *sp.IntervalSec != 0 && (*sp.IntervalSec < 60 || *sp.IntervalSec > 86400) {
					return fmt.Errorf("speedTestSchedule.intervalSec must be 0 or between 60 and 86400 seconds")
				}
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
			if *req.LogMaxFileMB != 0 && (*req.LogMaxFileMB < 1 || *req.LogMaxFileMB > 100) {
				return fmt.Errorf("logMaxFileMB must be 0 (default 10) or between 1 and 100")
			}
			c.Logging.MaxFileMB = *req.LogMaxFileMB
		}
		if req.LogMaxBackups != nil {
			if *req.LogMaxBackups != 0 && (*req.LogMaxBackups < 1 || *req.LogMaxBackups > 20) {
				return fmt.Errorf("logMaxBackups must be 0 (default 5) or between 1 and 20")
			}
			c.Logging.MaxBackups = *req.LogMaxBackups
		}
		if req.Resolvers != nil {
			c.Resolvers = append([]v1.ResolverConfig(nil), (*req.Resolvers)...)
		}
		if req.FallbackToSystem != nil {
			c.FallbackToSystem = *req.FallbackToSystem
		}
		if req.Probe != nil {
			pp := req.Probe
			if pp.TimeoutMs != nil {
				c.Probe.TimeoutMs = *pp.TimeoutMs
			}
			if pp.Concurrency != nil {
				c.Probe.Concurrency = *pp.Concurrency
			}
			if pp.Samples != nil {
				c.Probe.Samples = *pp.Samples
			}
			if pp.Rounds != nil {
				c.Probe.Rounds = *pp.Rounds
			}
			if pp.ResolveConcurrency != nil {
				c.Probe.ResolveConcurrency = *pp.ResolveConcurrency
			}
			if pp.ResolveTimeoutMs != nil {
				c.Probe.ResolveTimeoutMs = *pp.ResolveTimeoutMs
			}
			if pp.ResolveEarlyExitMs != nil {
				c.Probe.ResolveEarlyExitMs = *pp.ResolveEarlyExitMs
			}
			if pp.ICMP != nil {
				c.Probe.ICMP = *pp.ICMP
			}
			if pp.ICMPTimeoutMs != nil {
				c.Probe.ICMPTimeoutMs = *pp.ICMPTimeoutMs
			}
			if pp.TLSCheck != nil {
				c.Probe.TLSCheck = *pp.TLSCheck
			}
			if pp.MaxCandidatesPerRule != nil {
				c.Probe.MaxCandidatesPerRule = *pp.MaxCandidatesPerRule
			}
			if pp.MaxTLSProbes != nil {
				c.Probe.MaxTLSProbes = *pp.MaxTLSProbes
			}
			if pp.SNIRescue != nil {
				c.Probe.SNIRescue = *pp.SNIRescue
			}
			if pp.MaxRescueTLSProbes != nil {
				c.Probe.MaxRescueTLSProbes = *pp.MaxRescueTLSProbes
			}
			if pp.PreferFamily != nil {
				c.Probe.PreferFamily = *pp.PreferFamily
			}
			if pp.ReuseWithinMinutes != nil {
				c.Probe.ReuseWithinMinutes = *pp.ReuseWithinMinutes
			}
			if pp.CloudflareOptimize != nil {
				c.Probe.CloudflareOptimize = *pp.CloudflareOptimize
			}
			if pp.CloudflareSource != nil {
				c.Probe.CloudflareSource = *pp.CloudflareSource
			}
			if pp.CloudflareCacheDays != nil {
				c.Probe.CloudflareCacheDays = *pp.CloudflareCacheDays
			}
		}
		if req.Speed != nil {
			if req.Speed.Enabled != nil {
				c.Speed.Enabled = *req.Speed.Enabled
			}
			if req.Speed.Seconds != nil {
				c.Speed.Seconds = *req.Speed.Seconds
			}
			if req.Speed.MaxBytes != nil {
				c.Speed.MaxBytes = *req.Speed.MaxBytes
			}
			if req.Speed.ProbeURL != nil {
				c.Speed.ProbeURL = *req.Speed.ProbeURL
			}
		}
		if req.Score != nil {
			if req.Score.LatencyWeight != nil {
				c.Score.LatencyWeight = *req.Score.LatencyWeight
			}
			if req.Score.SpeedWeight != nil {
				c.Score.SpeedWeight = *req.Score.SpeedWeight
			}
		}
		if req.Hosts != nil {
			if req.Hosts.LoopbackIP != nil {
				c.Hosts.LoopbackIP = *req.Hosts.LoopbackIP
			}
			if req.Hosts.DualStackLoopback != nil {
				c.Hosts.DualStackLoopback = *req.Hosts.DualStackLoopback
			}
			if req.Hosts.Tag != nil {
				c.Hosts.Tag = *req.Hosts.Tag
			}
			if req.Hosts.FlushDNS != nil {
				c.Hosts.FlushDNS = *req.Hosts.FlushDNS
			}
			if req.Hosts.FlushTimes != nil {
				c.Hosts.FlushTimes = *req.Hosts.FlushTimes
			}
			if req.Hosts.Backup != nil {
				c.Hosts.Backup = *req.Hosts.Backup
			}
		}
		if req.ProxyIdleTimeoutSec != nil {
			c.Proxy.IdleTimeoutSec = *req.ProxyIdleTimeoutSec
		}
		if req.ProxyMaxConnections != nil {
			c.Proxy.MaxConnections = *req.ProxyMaxConnections
		}
		if req.ProxyResponseHeaderTimeoutSec != nil {
			if *req.ProxyResponseHeaderTimeoutSec < 0 || *req.ProxyResponseHeaderTimeoutSec > 3600 {
				return fmt.Errorf("proxyResponseHeaderTimeoutSec must be between 0 (unlimited) and 3600 seconds")
			}
			c.Proxy.ResponseHeaderTimeoutSec = *req.ProxyResponseHeaderTimeoutSec
		}
		if req.DNSServer != nil {
			if req.DNSServer.Enabled != nil {
				c.DNSServer.Enabled = *req.DNSServer.Enabled
			}
			if req.DNSServer.Listen != nil {
				c.DNSServer.Listen = *req.DNSServer.Listen
			}
			if req.DNSServer.AutoConfigureSystemDNS != nil {
				c.DNSServer.AutoConfigureSystemDNS = *req.DNSServer.AutoConfigureSystemDNS
			}
			if req.DNSServer.AllowPrivateForward != nil {
				c.DNSServer.AllowPrivateForward = *req.DNSServer.AllowPrivateForward
			}
			if req.DNSServer.PrivateDomains != nil {
				c.DNSServer.PrivateDomains = append([]string(nil), (*req.DNSServer.PrivateDomains)...)
			}
		}
		if req.Alerts != nil {
			ap := req.Alerts
			if ap.Enabled != nil {
				c.Alerts.Enabled = *ap.Enabled
			}
			if ap.Provider != nil {
				c.Alerts.Provider = *ap.Provider
			}
			if ap.URL != nil {
				c.Alerts.URL = *ap.URL
			}
			if ap.Token != nil {
				c.Alerts.Token = *ap.Token
			}
			if ap.ChatID != nil {
				c.Alerts.ChatID = *ap.ChatID
			}
			if ap.Events != nil {
				c.Alerts.Events = append([]string(nil), (*ap.Events)...)
			}
			if ap.CooldownSec != nil {
				c.Alerts.CooldownSec = *ap.CooldownSec
			}
		}
		if before.Modes.SNIGuard && req.SNIGuard == nil && req.HostsMode == nil && req.ProxyEnabled != nil && !*req.ProxyEnabled {
			return fmt.Errorf("proxyEnabled cannot be set to false while sniGuard mode is active")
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
	if before.OutboundInterface != updated.OutboundInterface {
		d.applyOutboundInterface(updated.OutboundInterface)
	}
	d.planner.InvalidateAll()
	var changedCDNProviders []string
	cdnCheckSet := make(map[string]bool)
	for _, pid := range netprobe.CDNProviderOrder() {
		cdnCheckSet[pid] = true
	}
	for k := range before.Probe.CDNSources {
		cdnCheckSet[k] = true
	}
	for k := range updated.Probe.CDNSources {
		cdnCheckSet[k] = true
	}
	for pid := range cdnCheckSet {
		if netprobe.EffectiveProviderSource(pid, before.Probe) != netprobe.EffectiveProviderSource(pid, updated.Probe) {
			changedCDNProviders = append(changedCDNProviders, pid)
		}
	}
	sort.Strings(changedCDNProviders)
	proxyCfgMutated := proxyConfigChanged(before.Proxy, updated.Proxy) || before.Hosts.DualStackLoopback != updated.Hosts.DualStackLoopback
	if updated.Modes.SNIGuard {
		proxyTriggered := !before.Modes.SNIGuard || proxyCfgMutated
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
					if before.OutboundInterface != updated.OutboundInterface {
						d.applyOutboundInterface(before.OutboundInterface)
					}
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
				if before.OutboundInterface != updated.OutboundInterface {
					d.applyOutboundInterface(before.OutboundInterface)
				}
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
	} else if before.Modes.SNIGuard && !updated.Modes.SNIGuard && !d.proxySrv.Status().Running && d.hasLoopbackHostsEntries(updated) {
		if rerr := d.coordinator.Do(ctx, "proxy:cleanup", func() error {
			_, err := d.restoreHostsLocked(ctx, false, "", "proxy", false)
			return err
		}); rerr != nil {
			d.logs.Warn("proxy", fmt.Sprintf("Failed to restore leftover loopback hosts after disabling SNI Guard: %v", rerr), map[string]any{
				"error": rerr.Error(),
			})
		}
	} else if proxyCfgMutated || before.Modes.SNIGuard != updated.Modes.SNIGuard {
		d.proxySrv.MarkRestartRequired()
	}
	if before.OutboundInterface != updated.OutboundInterface {
		d.invalidateInterfaceRoutes(ctx, updated.OutboundInterface)
	}
	if len(changedCDNProviders) > 0 {
		d.cfPool.InvalidateProviders(changedCDNProviders...)
	}
	if before.Proxy.CADir != updated.Proxy.CADir || before.Proxy.NSSUser != updated.Proxy.NSSUser || before.Proxy.NSSDataHome != updated.Proxy.NSSDataHome {
		d.invalidateCACache()
	}
	d.SyncProxyAllowlist()
	if before.Logging != updated.Logging {
		d.logs.Configure(updated.Logging)
	}
	schedChanged := before.Scheduler != updated.Scheduler
	ipChanged := ipAutoUpdateConfigChanged(before.IPAutoUpdate, updated.IPAutoUpdate)
	speedChanged := before.SpeedTestSchedule != updated.SpeedTestSchedule
	dnsSrvChanged := dnsServerConfigChanged(before.DNSServer, updated.DNSServer)
	updated.Control.SecretConfigured = d.isSecretConfigured() || strings.TrimSpace(updated.Control.Secret) != ""
	updated.Alerts.TokenConfigured = strings.TrimSpace(updated.Alerts.Token) != ""
	updated.Alerts.URL = scrubURLSecrets(updated.Alerts.URL)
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
	// Release configPatchMu before reconfiguring background loops so slow draining loops cannot stall other config patches.
	unlock()
	if schedChanged {
		d.scheduler.Reconfigure(updated.Scheduler)
	}
	if ipChanged {
		d.ipUpdater.Reconfigure(updated.IPAutoUpdate)
	}
	if speedChanged {
		d.speedSched.Reconfigure(updated.SpeedTestSchedule)
	}
	if dnsSrvChanged {
		if (!updated.DNSServer.Enabled || !updated.DNSServer.AutoConfigureSystemDNS) && d.sysdnsMgr != nil && (d.sysdnsMgr.Active() || d.sysdnsMgr.HasBackup()) {
			rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if res, rerr := d.sysdnsMgr.Restore(rCtx); rerr != nil {
				d.logs.Warn("sysdns", fmt.Sprintf("Failed to restore system DNS after config change: %v", rerr), map[string]any{"error": rerr.Error()})
			} else if res.Restored {
				d.logs.Info("sysdns", res.Message, map[string]any{"interfaces": res.Interfaces})
			}
			rCancel()
		}
		if derr := d.dnsSrv.Reconfigure(updated.DNSServer); derr != nil {
			d.logs.Warn("localdns", fmt.Sprintf("Failed to reconfigure local DNS forwarder: %v", derr), map[string]any{"listen": updated.DNSServer.Listen, "error": derr.Error()})
		} else if updated.DNSServer.Enabled && updated.DNSServer.AutoConfigureSystemDNS && d.sysdnsMgr != nil {
			aCtx, aCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			if res, aerr := d.sysdnsMgr.Apply(aCtx, updated.DNSServer.Listen); aerr != nil {
				d.logs.Warn("sysdns", fmt.Sprintf("Failed to auto-configure system DNS: %v", aerr), map[string]any{"listen": updated.DNSServer.Listen, "error": aerr.Error()})
			} else {
				d.logs.Info("sysdns", res.Message, map[string]any{"interfaces": res.Interfaces})
			}
			aCancel()
		}
		d.bus.Publish("dns.updated", "", d.DNSServerStatus())
	}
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
		prevHealthy := exists && prev.Signature == r.Signature && (prev.Status == "ok" || prev.Status == "reused")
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
		d.activeStaticDomains = entryOwners(activeEntries)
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
		LastAppliedAt:           d.lastAppliedAt,
		RestoreOnStartup:        d.restoreOnStartup,
		ActiveEntries:           append([]v1.HostsEntry(nil), d.activeEntries...),
		OptimizedUpstreams:      cloneUpstreamsMap(d.optimizedUpstreams),
		OptimizedInterface:      d.optimizedInterface,
		OptimizedRuleSignatures: maps.Clone(d.optimizedRuleSignatures),
		ActiveDynamicDomains:    maps.Clone(d.activeDynamicDomains),
		LastResults:             resultsCopy,
		ProbeHistory:            d.history.Snapshot(),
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

func equalIntSlices(a, b []int) bool {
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

func proxyConfigChanged(a, b v1.ProxyConfig) bool {
	// AllowAll and AllowedDomains are hot-reloaded live via SyncProxyAllowlist and do not require restart.
	return a.Enabled != b.Enabled || a.Listen != b.Listen || a.HTTPListen != b.HTTPListen ||
		a.ForwardListen != b.ForwardListen || !equalIntSlices(a.ExtraPorts, b.ExtraPorts) ||
		a.BlockQUIC != b.BlockQUIC || a.CADir != b.CADir ||
		a.SNIMode != b.SNIMode || a.InsecureUpstream != b.InsecureUpstream ||
		a.IdleTimeoutSec != b.IdleTimeoutSec || a.MaxConnections != b.MaxConnections ||
		a.ResponseHeaderTimeoutSec != b.ResponseHeaderTimeoutSec
}

func dnsServerConfigChanged(a, b v1.DNSServerConfig) bool {
	return a.Enabled != b.Enabled ||
		a.Listen != b.Listen ||
		a.AutoConfigureSystemDNS != b.AutoConfigureSystemDNS ||
		a.AllowPrivateForward != b.AllowPrivateForward ||
		!equalStringSlices(a.PrivateDomains, b.PrivateDomains)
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
