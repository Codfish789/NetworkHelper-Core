package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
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
	"github.com/Codfish789/NetworkHelper-Core/internal/redirect"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/state"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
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

	proxyOpMu          sync.Mutex
	snapMu             sync.RWMutex
	secretConfigured   bool
	dnsCascade         *resolver.Cascade
	limiter            *netprobe.Limiter
	lastResults        []v1.RuleProbeResult
	optimizedUpstreams map[string][]string
	lastAppliedAt      time.Time
}

// NewDaemon initializes and wires all Core subsystems for dataDir.
func NewDaemon(opts DaemonOptions) (*Daemon, error) {
	if opts.DataDir == "" {
		return nil, fmt.Errorf("dataDir is required")
	}
	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create dataDir: %w", err)
	}
	if opts.Mode == "" {
		opts.Mode = "user"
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
	logs := NewLogRing(bus, opts.LogMirror)
	if serr != nil {
		logs.Warn("state", fmt.Sprintf("State load warning: %v", serr), nil)
	} else if corrupt {
		logs.Warn("state", "Corrupt state.json detected; starting with empty cached results", nil)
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
		cfPool:             netprobe.NewCloudflarePool(filepath.Join(opts.DataDir, "cloudflare-ip.txt")),
		bus:                bus,
		logs:               logs,
		auditLog:           audit.NewLogger(filepath.Join(opts.DataDir, "audit.jsonl")),
		coordinator:        NewMutationCoordinator(),
		jobs:               NewJobManager(bus),
		planner:            NewPlanRegistry(DefaultPlanTTL),
		lastResults:        stateDoc.LastResults,
		optimizedUpstreams: cloneUpstreamsMap(stateDoc.OptimizedUpstreams),
		lastAppliedAt:      stateDoc.LastAppliedAt,
	}

	d.proxySrv = proxy.NewServer(proxy.ServerOptions{UpstreamResolver: d})
	d.scheduler = NewScheduler(d)
	d.subMgr = NewSubscriptionManager(d)
	d.ipUpdater = NewIPUpdater(d)
	d.rebuildRuntimeSnapshot()

	cfg, _ := cfgStore.Snapshot()
	if cfg.Proxy.Enabled {
		if perr := d.StartProxy(); perr != nil {
			logs.Warn("proxy", fmt.Sprintf("Auto-start local proxy failed: %v", perr), nil)
		}
	}
	if cfg.Scheduler.AutoStart {
		if _, scErr := d.scheduler.Start(v1.SchedulerStartRequest{}); scErr != nil {
			logs.Warn("scheduler", fmt.Sprintf("Auto-start scheduler failed: %v", scErr), nil)
		}
	}
	d.subMgr.Start()
	if cfg.IPAutoUpdate.Enabled {
		d.ipUpdater.Start()
	}

	logs.Info("daemon", fmt.Sprintf("NetworkHelper-Core %s initialized (instance=%s, dataDir=%s)", buildinfo.Version, bus.InstanceID(), opts.DataDir), nil)
	return d, nil
}

// Close gracefully shuts down schedulers, drains jobs, stops proxy (restoring loopback hosts if active).
func (d *Daemon) Close(ctx context.Context) error {
	d.logs.Info("daemon", "Shutting down NetworkHelper-Core", nil)
	d.ipUpdater.Stop()
	d.subMgr.Stop()
	d.scheduler.Stop()
	d.jobs.WaitAll(5 * time.Second)
	d.proxyOpMu.Lock()
	if d.proxySrv.Status().Running {
		cfg, _ := d.cfgStore.Snapshot()
		needRestore := cfg.Hosts.Mode == "loopback" || d.hasLoopbackHostsEntries(cfg)
		_ = d.proxySrv.Stop()
		d.proxyOpMu.Unlock()
		if needRestore {
			// Prevent stranding hosts at 127.0.0.1 when proxy exits, even if caller ctx is already canceled.
			restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_, _ = d.RestoreHosts(restoreCtx, false)
		}
	} else {
		d.proxyOpMu.Unlock()
	}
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

// SyncProxyAllowlist hot-reloads the running proxy's effective MITM allowlist after rule or config changes.
func (d *Daemon) SyncProxyAllowlist() {
	if !d.proxySrv.Status().Running {
		return
	}
	cfg, _ := d.cfgStore.Snapshot()
	allowed := d.effectiveProxyAllowlist(cfg)
	d.proxySrv.UpdateAllowlist(cfg.Proxy.AllowAll, allowed)
}

// TriggerShutdown invokes the daemon's shutdown callback (used by POST /api/v1/shutdown).
func (d *Daemon) TriggerShutdown() {
	if d.onShutdown != nil {
		go d.onShutdown()
	}
}

// CandidatesForDomain implements proxy.UpstreamResolver.
//   - Combined mode (HostsOptimize + SNIGuard): prioritizes probed fastest IPs first, then static/DNS fallback.
//   - SNI Guard only (!HostsOptimize): skips optimization overrides and uses standard DNS/static IPs only.
func (d *Daemon) CandidatesForDomain(ctx context.Context, domain string) ([]string, error) {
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

	if cfg.Modes.HostsOptimize && cfg.Modes.SNIGuard {
		d.snapMu.RLock()
		optIPs := append([]string(nil), d.optimizedUpstreams[domain]...)
		d.snapMu.RUnlock()
		for _, ip := range optIPs {
			add(ip)
		}
	}

	rules, _, _ := d.ruleStore.Snapshot()
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		for _, dom := range r.Domains {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(dom), "."), domain) {
				for _, sip := range r.StaticIPs {
					add(sip)
				}
			}
		}
	}

	if res, err := d.currentResolver().Resolve(ctx, domain); err == nil {
		for _, ip := range res.IPs {
			add(ip)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no upstream IPs available for %s", domain)
	}
	return ips, nil
}

func (d *Daemon) setOptimizedUpstreams(m map[string][]string) {
	d.snapMu.Lock()
	d.optimizedUpstreams = cloneUpstreamsMap(m)
	d.snapMu.Unlock()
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

func (d *Daemon) rebuildRuntimeSnapshot() {
	cfg, _ := d.cfgStore.Snapshot()
	cas := resolver.NewCascade(resolver.Options{
		Resolvers:        cfg.Resolvers,
		FallbackToSystem: cfg.FallbackToSystem,
		Concurrency:      cfg.Probe.ResolveConcurrency,
		NodeTimeout:      time.Duration(cfg.Probe.ResolveTimeoutMs) * time.Millisecond,
		EarlyExit:        time.Duration(cfg.Probe.ResolveEarlyExitMs) * time.Millisecond,
	})
	lim := netprobe.NewLimiter(cfg.Probe.Concurrency)

	d.snapMu.Lock()
	d.dnsCascade = cas
	d.limiter = lim
	d.snapMu.Unlock()
}

func (d *Daemon) currentResolver() *resolver.Cascade {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.dnsCascade
}

func (d *Daemon) currentLimiter() *netprobe.Limiter {
	d.snapMu.RLock()
	defer d.snapMu.RUnlock()
	return d.limiter
}

// Accessors for Control Plane handlers
func (d *Daemon) Bus() *EventBus                      { return d.bus }
func (d *Daemon) Logs() *LogRing                      { return d.logs }
func (d *Daemon) Jobs() *JobManager                   { return d.jobs }
func (d *Daemon) Planner() *PlanRegistry              { return d.planner }
func (d *Daemon) Scheduler() *Scheduler               { return d.scheduler }
func (d *Daemon) Subscriptions() *SubscriptionManager { return d.subMgr }
func (d *Daemon) IPUpdater() *IPUpdater               { return d.ipUpdater }
func (d *Daemon) ConfigStore() *config.Store          { return d.cfgStore }
func (d *Daemon) RuleStore() *catalog.Store           { return d.ruleStore }

// Info returns Core metadata and host capabilities.
func (d *Daemon) Info() v1.CoreInfo {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, _ := d.effectiveCAProxyConfig(cfg)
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
			HostsWritable:   d.hostsMgr.CanWrite() == nil,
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

	caDir, proxyCfg := d.effectiveCAProxyConfig(cfg)
	return v1.Snapshot{
		Info:          d.Info(),
		ActiveLocale:  string(i18n.Resolve(cfg.Language, "", "")),
		Modes:         config.ModeStatus(cfg.Modes),
		ConfigVersion: cfgVer,
		RulesVersion:  rulesVer,
		EventCursor:   d.bus.Cursor(),
		Config:        cfg,
		Rules:         rules,
		Groups:        groups,
		Hosts:         d.hostsMgr.Inspect(cfg.Hosts),
		Proxy:         d.proxySrv.Status(),
		CA:            proxy.InspectCA(ctx, caDir, proxyCfg),
		Redirect:      redirect.Status(ctx, cfg),
		Scheduler:     d.scheduler.Status(),
		IPAutoUpdate:  d.ipUpdater.Status(),
		Subscriptions: subs,
		Cloudflare:    d.cfPool.Status(cfg.Probe),
		ActiveJob:     activeJob,
		LastJob:       lastJob,
		LastResults:   lastRes,
		LastAppliedAt: lastApplied,
	}
}

// UpdateConfig transactionally updates config.yaml, refreshes runtime snapshots,
// invalidates preview plans, and marks proxy restartRequired when proxy listeners/CA/SNI/allowlist changed.
func (d *Daemon) UpdateConfig(ctx context.Context, req v1.ConfigPatchRequest) (v1.ConfigResponse, error) {
	before, _ := d.cfgStore.Snapshot()
	updated, ver, err := d.cfgStore.Update(ctx, req.ExpectedVersion, func(c *v1.Config) error {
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
		if req.CFCustomIPs != nil {
			c.Probe.CloudflareCustomIPs = append([]string(nil), (*req.CFCustomIPs)...)
		}
		if req.SpeedEnabled != nil {
			c.Speed.Enabled = *req.SpeedEnabled
		}
		if req.PreferFamily != nil {
			c.Probe.PreferFamily = *req.PreferFamily
		}
		if req.IPAutoUpdate != nil {
			cp := *req.IPAutoUpdate
			cp.CustomFeedURLs = append([]string(nil), req.IPAutoUpdate.CustomFeedURLs...)
			c.IPAutoUpdate = cp
		}
		return nil
	})
	if err != nil {
		if err.Error() != "" && isVersionConflict(err) {
			return v1.ConfigResponse{}, v1.NewAPIError(v1.ErrCodeVersionConflict, err.Error(), true, nil)
		}
		return v1.ConfigResponse{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}

	d.rebuildRuntimeSnapshot()
	d.planner.InvalidateAll()
	if proxyConfigChanged(before.Proxy, updated.Proxy) || before.Modes.SNIGuard != updated.Modes.SNIGuard {
		d.proxySrv.MarkRestartRequired()
	}
	d.SyncProxyAllowlist()
	if ipAutoUpdateConfigChanged(before.IPAutoUpdate, updated.IPAutoUpdate) {
		d.ipUpdater.Reconfigure(updated.IPAutoUpdate)
	}
	updated.Control.SecretConfigured = d.isSecretConfigured() || strings.TrimSpace(updated.Control.Secret) != ""
	resp := v1.ConfigResponse{Version: ver, Config: updated}
	d.auditLog.Record("config.patch", "api", "ok", fmt.Sprintf("version=%d mode=%s", ver, config.EffectiveMode(updated.Modes)), nil)
	d.bus.Publish("config.updated", "", resp)
	return resp, nil
}

// StartProxy launches the local reverse proxy with the effective domain allowlist.
func (d *Daemon) StartProxy() error {
	d.proxyOpMu.Lock()
	defer d.proxyOpMu.Unlock()
	return d.startProxyLocked()
}

func (d *Daemon) startProxyLocked() error {
	cfg, _ := d.cfgStore.Snapshot()
	if d.proxySrv.Status().Running {
		if d.proxySrv.Status().RestartRequired {
			return v1.NewAPIError(v1.ErrCodeProxyRestartRequired, "proxy is running with stale config; call restart", false, nil)
		}
		return nil
	}
	allowed := d.effectiveProxyAllowlist(cfg)
	caDir, proxyCfg := d.effectiveCAProxyConfig(cfg)
	// When SNI Guard is enabled, never allow plain "real" SNI; default to active anti-SNI evasion.
	if cfg.Modes.SNIGuard && proxyCfg.SNIMode == "real" {
		proxyCfg.SNIMode = "auto"
	}
	if err := d.proxySrv.Start(proxyCfg, caDir, allowed); err != nil {
		return v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	st := d.proxySrv.Status()
	d.logs.Info("proxy", fmt.Sprintf("Local proxy started on %s (SNI=%s, allowlist=%d)", st.Listen, st.SNIMode, st.AllowedCount), nil)
	d.bus.Publish("proxy.started", "", st)
	return nil
}

// StopProxy halts the local reverse proxy and safely restores loopback hosts if active.
func (d *Daemon) StopProxy(ctx context.Context) error {
	d.proxyOpMu.Lock()
	cfg, _ := d.cfgStore.Snapshot()
	needRestore := cfg.Hosts.Mode == "loopback" || d.hasLoopbackHostsEntries(cfg)
	if err := d.proxySrv.Stop(); err != nil {
		d.proxyOpMu.Unlock()
		return err
	}
	st := d.proxySrv.Status()
	d.proxyOpMu.Unlock()

	if needRestore {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_, _ = d.RestoreHosts(restoreCtx, false)
	}
	d.logs.Info("proxy", "Local proxy stopped", nil)
	d.bus.Publish("proxy.stopped", "", st)
	return nil
}

// RestartProxy stops and immediately starts the local reverse proxy with current config.
func (d *Daemon) RestartProxy() error {
	d.proxyOpMu.Lock()
	defer d.proxyOpMu.Unlock()
	_ = d.proxySrv.Stop()
	return d.startProxyLocked()
}

func (d *Daemon) ProxyStatus() v1.ProxyStatus { return d.proxySrv.Status() }

func (d *Daemon) effectiveCAProxyConfig(cfg v1.Config) (string, v1.ProxyConfig) {
	proxyCfg := cfg.Proxy
	if d.mode == "service" {
		// In privileged service mode, lock CA and NSS paths strictly to server-owned defaults.
		proxyCfg.CADir = ""
		proxyCfg.NSSDataHome = ""
		proxyCfg.NSSUser = ""
	}
	return config.ResolveCADir(d.dataDir, v1.Config{Proxy: proxyCfg}), proxyCfg
}

func (d *Daemon) CAStatus(ctx context.Context) v1.CAStatus {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := d.effectiveCAProxyConfig(cfg)
	return proxy.InspectCA(ctx, caDir, proxyCfg)
}

func (d *Daemon) CAInit(ctx context.Context) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, _ := d.effectiveCAProxyConfig(cfg)
	if _, err := proxy.InitCA(caDir); err != nil {
		d.auditLog.Record("ca.init", "api", "error", err.Error(), nil)
		return d.CAStatus(ctx), v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	st := d.CAStatus(ctx)
	d.auditLog.Record("ca.init", "api", "ok", st.FingerprintSHA256, nil)
	d.bus.Publish("ca.updated", "", st)
	return st, nil
}

func (d *Daemon) CAInstall(ctx context.Context) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := d.effectiveCAProxyConfig(cfg)
	st, err := proxy.InstallCATrust(ctx, caDir, proxyCfg)
	if err != nil {
		d.auditLog.Record("ca.install", "api", "error", err.Error(), nil)
		return st, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	d.auditLog.Record("ca.install", "api", "ok", st.FingerprintSHA256, nil)
	d.bus.Publish("ca.updated", "", st)
	return st, nil
}

func (d *Daemon) CARemove(ctx context.Context) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := d.effectiveCAProxyConfig(cfg)
	st, err := proxy.RemoveCATrust(ctx, caDir, proxyCfg)
	if err != nil {
		d.auditLog.Record("ca.remove", "api", "error", err.Error(), nil)
		return st, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	d.auditLog.Record("ca.remove", "api", "ok", st.FingerprintSHA256, nil)
	d.bus.Publish("ca.updated", "", st)
	return st, nil
}

func (d *Daemon) CARotate(ctx context.Context, reinstallTrust bool) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := d.effectiveCAProxyConfig(cfg)
	st, err := proxy.RotateCA(ctx, caDir, proxyCfg, reinstallTrust)
	if err != nil {
		d.auditLog.Record("ca.rotate", "api", "error", err.Error(), nil)
		return st, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	if d.proxySrv.Status().Running {
		d.proxySrv.MarkRestartRequired()
	}
	d.auditLog.Record("ca.rotate", "api", "ok", fmt.Sprintf("fp=%s reinstall=%v", st.FingerprintSHA256, reinstallTrust), nil)
	d.bus.Publish("ca.updated", "", st)
	return st, nil
}

func (d *Daemon) RedirectStatus(ctx context.Context) v1.RedirectStatus {
	cfg, _ := d.cfgStore.Snapshot()
	return redirect.Status(ctx, cfg)
}

func mapRedirectAPIError(err error) error {
	switch {
	case errors.Is(err, redirect.ErrUnsupportedPlatform):
		return v1.NewAPIError(v1.ErrCodeUnsupportedPlatform, err.Error(), false, nil)
	case errors.Is(err, redirect.ErrPermissionDenied):
		return v1.NewAPIError(v1.ErrCodeHostsPermissionDenied, err.Error(), false, nil)
	default:
		return v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
}

func (d *Daemon) RedirectInstall(ctx context.Context) (v1.RedirectStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	st, err := redirect.Install(ctx, cfg)
	if err != nil {
		d.auditLog.Record("redirect.install", "api", "error", err.Error(), nil)
		return st, mapRedirectAPIError(err)
	}
	d.auditLog.Record("redirect.install", "api", "ok", st.Detail, nil)
	return st, nil
}

func (d *Daemon) RedirectRemove(ctx context.Context) (v1.RedirectStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	st, err := redirect.Remove(ctx, cfg)
	if err != nil {
		d.auditLog.Record("redirect.remove", "api", "error", err.Error(), nil)
		return st, mapRedirectAPIError(err)
	}
	d.auditLog.Record("redirect.remove", "api", "ok", st.Detail, nil)
	return st, nil
}

// AuditEntries returns recent structured privileged audit records.
func (d *Daemon) AuditEntries(limit int) []v1.AuditEntry {
	if limit <= 0 {
		limit = 100
	}
	return d.auditLog.Recent(limit)
}

// ListHostsBackups returns retained hosts backups available for point-in-time rollback.
func (d *Daemon) ListHostsBackups() []v1.HostsBackupInfo {
	cfg, _ := d.cfgStore.Snapshot()
	return d.hostsMgr.ListBackups(cfg.Hosts.Tag)
}

func scrubURLSecrets(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return raw
	}
	changed := false
	if u.User != nil {
		u.User = nil
		changed = true
	}
	if u.RawQuery != "" {
		u.RawQuery = "redacted"
		changed = true
	}
	if u.Fragment != "" {
		u.Fragment = ""
		changed = true
	}
	if !changed {
		return raw
	}
	return u.String()
}

// SupportBundle produces a secret-redacted diagnostic bundle for enterprise troubleshooting.
func (d *Daemon) SupportBundle(ctx context.Context) map[string]any {
	snap := d.Snapshot(ctx)
	snap.Config.Control.Secret = ""
	snap.Config.Speed.ProbeURL = scrubURLSecrets(snap.Config.Speed.ProbeURL)
	snap.Config.Probe.CloudflareSource = scrubURLSecrets(snap.Config.Probe.CloudflareSource)
	for i, u := range snap.Config.IPAutoUpdate.CustomFeedURLs {
		snap.Config.IPAutoUpdate.CustomFeedURLs[i] = scrubURLSecrets(u)
	}
	for i, r := range snap.Config.Resolvers {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Address)), "http") {
			snap.Config.Resolvers[i].Address = scrubURLSecrets(r.Address)
		}
	}
	for i, u := range snap.IPAutoUpdate.CustomFeedURLs {
		snap.IPAutoUpdate.CustomFeedURLs[i] = scrubURLSecrets(u)
	}
	for i := range snap.Subscriptions {
		snap.Subscriptions[i].URL = scrubURLSecrets(snap.Subscriptions[i].URL)
	}
	return map[string]any{
		"generatedAt":   time.Now().UTC(),
		"info":          snap.Info,
		"modes":         snap.Modes,
		"config":        snap.Config,
		"hosts":         snap.Hosts,
		"proxy":         snap.Proxy,
		"ca":            snap.CA,
		"redirect":      snap.Redirect,
		"scheduler":     snap.Scheduler,
		"ipAutoUpdate":  snap.IPAutoUpdate,
		"subscriptions": snap.Subscriptions,
		"cloudflare":    snap.Cloudflare,
		"doctor":        d.RunDoctor(ctx),
		"recentLogs":    d.logs.Query("", 100, 0),
		"recentAudit":   d.auditLog.Recent(100),
	}
}

// RenderMetrics renders Prometheus/OpenMetrics text exposition metrics for Core observability.
func (d *Daemon) RenderMetrics(ctx context.Context) string {
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	subs, _ := d.subStore.Snapshot()
	hSt := d.hostsMgr.Inspect(cfg.Hosts)
	pSt := d.proxySrv.Status()
	scSt := d.scheduler.Status()
	ipSt := d.ipUpdater.Status()
	cfSt := d.cfPool.Status(cfg.Probe)

	enabledRules := 0
	for _, r := range rules {
		if r.Enabled {
			enabledRules++
		}
	}
	proxyUp := 0
	if pSt.Running {
		proxyUp = 1
	}
	return fmt.Sprintf(
		"# HELP networkhelper_core_uptime_seconds Core daemon uptime in seconds.\n"+
			"# TYPE networkhelper_core_uptime_seconds gauge\n"+
			"networkhelper_core_uptime_seconds %.2f\n"+
			"# HELP networkhelper_rules_total Total configured acceleration rules.\n"+
			"# TYPE networkhelper_rules_total gauge\n"+
			"networkhelper_rules_total %d\n"+
			"# HELP networkhelper_rules_enabled Enabled acceleration rules.\n"+
			"# TYPE networkhelper_rules_enabled gauge\n"+
			"networkhelper_rules_enabled %d\n"+
			"# HELP networkhelper_subscriptions_total Configured cloud subscriptions.\n"+
			"# TYPE networkhelper_subscriptions_total gauge\n"+
			"networkhelper_subscriptions_total %d\n"+
			"# HELP networkhelper_hosts_entries Managed hosts entries currently active.\n"+
			"# TYPE networkhelper_hosts_entries gauge\n"+
			"networkhelper_hosts_entries %d\n"+
			"# HELP networkhelper_proxy_up Whether the local anti-SNI reverse proxy is running.\n"+
			"# TYPE networkhelper_proxy_up gauge\n"+
			"networkhelper_proxy_up %d\n"+
			"# HELP networkhelper_proxy_active_connections Current active proxy connections.\n"+
			"# TYPE networkhelper_proxy_active_connections gauge\n"+
			"networkhelper_proxy_active_connections %d\n"+
			"# HELP networkhelper_proxy_https_requests_total Total MITM HTTPS requests proxied.\n"+
			"# TYPE networkhelper_proxy_https_requests_total counter\n"+
			"networkhelper_proxy_https_requests_total %d\n"+
			"# HELP networkhelper_proxy_http_requests_total Total plain HTTP requests proxied.\n"+
			"# TYPE networkhelper_proxy_http_requests_total counter\n"+
			"networkhelper_proxy_http_requests_total %d\n"+
			"# HELP networkhelper_proxy_tunneled_connections_total Total non-allowlisted raw TLS tunnels.\n"+
			"# TYPE networkhelper_proxy_tunneled_connections_total counter\n"+
			"networkhelper_proxy_tunneled_connections_total %d\n"+
			"# HELP networkhelper_cloudflare_pool_size Active edge pool candidate count.\n"+
			"# TYPE networkhelper_cloudflare_pool_size gauge\n"+
			"networkhelper_cloudflare_pool_size %d\n"+
			"# HELP networkhelper_scheduler_runs_total Total scheduler refresh cycles.\n"+
			"# TYPE networkhelper_scheduler_runs_total counter\n"+
			"networkhelper_scheduler_runs_total %d\n"+
			"# HELP networkhelper_ip_update_attempts_total Total scheduled IP-list update attempts.\n"+
			"# TYPE networkhelper_ip_update_attempts_total counter\n"+
			"networkhelper_ip_update_attempts_total %d\n"+
			"# HELP networkhelper_audit_write_errors_total Total disk persistence failures in audit log.\n"+
			"# TYPE networkhelper_audit_write_errors_total counter\n"+
			"networkhelper_audit_write_errors_total %d\n",
		time.Since(d.startedAt).Seconds(),
		len(rules),
		enabledRules,
		len(subs),
		hSt.EntryCount,
		proxyUp,
		pSt.ActiveConns,
		pSt.HTTPSRequests,
		pSt.HTTPRequests,
		pSt.TunneledConns,
		cfSt.PoolSize,
		scSt.RunCount,
		ipSt.TotalAttempts,
		d.auditLog.WriteErrors(),
	)
}

func (d *Daemon) CloudflareStatus() v1.CloudflarePoolStatus {
	cfg, _ := d.cfgStore.Snapshot()
	return d.cfPool.Status(cfg.Probe)
}

func (d *Daemon) CloudflareRefresh(ctx context.Context) v1.CloudflarePoolStatus {
	cfg, _ := d.cfgStore.Snapshot()
	_ = d.cfPool.Candidates(ctx, cfg.Probe, true)
	return d.cfPool.Status(cfg.Probe)
}

func (d *Daemon) BenchmarkResolvers(ctx context.Context, domain string) []v1.ResolverNodeResult {
	return d.currentResolver().Benchmark(ctx, domain)
}

func (d *Daemon) effectiveProxyAllowlist(cfg v1.Config) []string {
	if len(cfg.Proxy.AllowedDomains) > 0 {
		return cfg.Proxy.AllowedDomains
	}
	rules, _, _ := d.ruleStore.Snapshot()
	var out []string
	for _, r := range rules {
		if r.Enabled {
			out = append(out, r.Domains...)
		}
	}
	return out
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

func (d *Daemon) mergeLastResults(fresh []v1.RuleProbeResult) {
	d.snapMu.Lock()
	defer d.snapMu.Unlock()
	byID := make(map[string]v1.RuleProbeResult, len(d.lastResults)+len(fresh))
	order := make([]string, 0, len(d.lastResults)+len(fresh))
	for _, r := range d.lastResults {
		byID[r.RuleID] = r
		order = append(order, r.RuleID)
	}
	for _, r := range fresh {
		if _, exists := byID[r.RuleID]; !exists {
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

func (d *Daemon) persistState(ctx context.Context, updateApplied bool, activeEntries []v1.HostsEntry) error {
	d.snapMu.Lock()
	if updateApplied {
		d.lastAppliedAt = time.Now().UTC()
	}
	doc := state.Document{
		LastAppliedAt:      d.lastAppliedAt,
		ActiveEntries:      activeEntries,
		OptimizedUpstreams: cloneUpstreamsMap(d.optimizedUpstreams),
		LastResults:        append([]v1.RuleProbeResult(nil), d.lastResults...),
	}
	d.snapMu.Unlock()
	return d.stateStore.Save(ctx, doc)
}

func isVersionConflict(err error) bool {
	return errors.Is(err, config.ErrVersionConflict)
}

func proxyConfigChanged(a, b v1.ProxyConfig) bool {
	// AllowAll and AllowedDomains are hot-reloaded live via SyncProxyAllowlist and do not require restart.
	return a.Listen != b.Listen || a.HTTPListen != b.HTTPListen || a.CADir != b.CADir ||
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
