package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	"github.com/Codfish789/NetworkHelper-Core/internal/proxy"
	"github.com/Codfish789/NetworkHelper-Core/internal/redirect"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// resolveEffectiveCA computes the effective CA directory and ProxyConfig while enforcing
// service-mode confinement (shared by Daemon and read-only Doctor diagnostics).
func resolveEffectiveCA(mode, dataDir string, cfg v1.Config) (string, v1.ProxyConfig) {
	proxyCfg := cfg.Proxy
	if mode == "service" {
		// In privileged service mode, lock CA and NSS paths strictly to server-owned defaults.
		proxyCfg.CADir = ""
		proxyCfg.NSSDataHome = ""
		proxyCfg.NSSUser = ""
	}
	return config.ResolveCADir(dataDir, v1.Config{Proxy: proxyCfg}), proxyCfg
}

// SyncProxyAllowlist hot-reloads the running proxy's effective MITM allowlist after rule or config changes.
func (d *Daemon) SyncProxyAllowlist() {
	if !d.proxySrv.Status().Running {
		return
	}
	cfg, _ := d.cfgStore.Snapshot()
	explicit, ruleEntries := d.effectiveProxyAllowlistSpec(cfg)
	d.proxySrv.UpdateAllowlistRules(cfg.Proxy.AllowAll, explicit, ruleEntries)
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
	explicit, ruleEntries := d.effectiveProxyAllowlistSpec(cfg)
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	// Never allow plain "real" SNI when SNI Guard is enabled.
	if cfg.Modes.SNIGuard && proxyCfg.SNIMode == "real" {
		proxyCfg.SNIMode = "auto"
	}
	d.proxySrv.SetDualStackLoopback(cfg.Hosts.DualStackLoopback)
	if err := d.proxySrv.StartWithRules(proxyCfg, caDir, explicit, ruleEntries); err != nil {
		return v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	st := d.proxySrv.Status()
	d.logs.Info("proxy", fmt.Sprintf("Local proxy started on %s", st.Listen), map[string]any{
		"listen":         st.Listen,
		"httpListen":     st.HTTPListen,
		"sniMode":        st.SNIMode,
		"allowlistCount": st.AllowedCount,
		"allowAll":       st.AllowAll,
	})
	d.bus.Publish("proxy.started", "", st)
	return nil
}

// StopProxy halts the local reverse proxy and safely restores loopback hosts if active.
// Serializes via coordinator -> proxyOpMu so a concurrent loopback apply cannot race with stop.
// Refuses stopping the proxy while SNI Guard mode is enabled.
func (d *Daemon) StopProxy(ctx context.Context) error {
	return d.coordinator.Do(ctx, "proxy:stop", func() error {
		d.proxyOpMu.Lock()
		cfg, _ := d.cfgStore.Snapshot()
		if cfg.Modes.SNIGuard {
			d.proxyOpMu.Unlock()
			return v1.NewAPIError(v1.ErrCodeValidationFailed, "SNI Proxy cannot be turned off while SNI Guard mode is active", false, nil)
		}
		needRestore := cfg.Hosts.Mode == "loopback" || d.hasLoopbackHostsEntries(cfg)
		if err := d.proxySrv.Stop(); err != nil {
			d.proxyOpMu.Unlock()
			return err
		}
		st := d.proxySrv.Status()
		d.proxyOpMu.Unlock()

		if needRestore {
			restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if _, rerr := d.restoreHostsLocked(restoreCtx, false, "", "proxy", false); rerr != nil {
				d.logs.Error("proxy", fmt.Sprintf("Failed to restore loopback hosts after stopping proxy: %v", rerr), map[string]any{
					"error": rerr.Error(),
				})
			}
		}
		d.logs.Info("proxy", "Local proxy stopped", map[string]any{
			"listen":         st.Listen,
			"httpListen":     st.HTTPListen,
			"sniMode":        st.SNIMode,
			"allowlistCount": st.AllowedCount,
			"restoredHosts":  needRestore,
		})
		d.bus.Publish("proxy.stopped", "", st)
		return nil
	})
}

// RestartProxy validates target config/CA, then stops and immediately starts the local reverse proxy.
// If an active listener was stopped and re-binding fails, publishes "proxy.stopped" and preserves LastError.
func (d *Daemon) RestartProxy() error {
	d.proxyOpMu.Lock()
	defer d.proxyOpMu.Unlock()

	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	if err := proxy.ValidateStartConfig(proxyCfg, caDir); err != nil {
		d.proxySrv.SetLastError(err.Error())
		return v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}

	wasRunning := d.proxySrv.Status().Running
	d.logs.Info("proxy", "Restarting local proxy", map[string]any{
		"listen":     proxyCfg.Listen,
		"httpListen": proxyCfg.HTTPListen,
		"sniMode":    proxyCfg.SNIMode,
		"wasRunning": wasRunning,
	})
	_ = d.proxySrv.Stop()
	if err := d.startProxyLocked(); err != nil {
		d.proxySrv.SetLastError(err.Error())
		if wasRunning {
			st := d.proxySrv.Status()
			d.logs.Warn("proxy", fmt.Sprintf("Local proxy stopped after failed restart: %v", err), map[string]any{
				"listen":     proxyCfg.Listen,
				"httpListen": proxyCfg.HTTPListen,
				"sniMode":    proxyCfg.SNIMode,
				"error":      err.Error(),
			})
			d.bus.Publish("proxy.stopped", "", st)
		}
		return err
	}
	return nil
}

func (d *Daemon) ProxyStatus() v1.ProxyStatus { return d.proxySrv.Status() }

// ProxySNICache returns all non-expired cached SNI evasion strategy entries from the active proxy.
func (d *Daemon) ProxySNICache() []v1.ProxySNICacheEntry { return d.proxySrv.SNICache() }

// ProxyStats returns per-domain real-time proxy traffic telemetry and aggregate counters.
func (d *Daemon) ProxyStats(limit int) v1.ProxyDomainStatsResponse {
	return d.proxySrv.TrafficStats(limit)
}

// ResetProxyStats resets per-domain and aggregate proxy traffic telemetry counters.
func (d *Daemon) ResetProxyStats() {
	d.proxySrv.ResetTrafficStats()
	d.auditLog.Record("proxy.stats_reset", "api", "ok", "reset proxy traffic stats", nil)
}

// CAFirefoxPolicy returns a ready-to-use Firefox Enterprise policies.json template for the effective Root CA.
func (d *Daemon) CAFirefoxPolicy() v1.FirefoxPolicyResponse {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, _ := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	certPath, _ := proxy.CAPaths(caDir)
	return proxy.BuildFirefoxPolicy(certPath)
}

// CARootCertPEM reads the public Root CA certificate PEM bytes from the effective CA directory.
func (d *Daemon) CARootCertPEM() ([]byte, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, _ := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	pemBytes, err := proxy.ReadCACertPEM(caDir)
	if err != nil {
		if errors.Is(err, proxy.ErrCANotInitialized) {
			return nil, v1.NewAPIError(v1.ErrCodeNotFound, err.Error(), false, nil)
		}
		return nil, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	return pemBytes, nil
}

const caStatusCacheTTL = 10 * time.Second

func (d *Daemon) invalidateCACache() {
	d.caCacheMu.Lock()
	d.caCacheAt = time.Time{}
	d.caCacheKey = ""
	d.caCacheMu.Unlock()
}

func (d *Daemon) CAStatus(ctx context.Context) v1.CAStatus {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	key := caDir + "\x00" + proxyCfg.NSSUser + "\x00" + proxyCfg.NSSDataHome
	d.caCacheMu.Lock()
	if !d.caCacheAt.IsZero() && d.caCacheKey == key && time.Since(d.caCacheAt) < caStatusCacheTTL {
		cached := d.caCacheVal
		d.caCacheMu.Unlock()
		return cached
	}
	d.caCacheMu.Unlock()

	st := proxy.InspectCA(ctx, caDir, proxyCfg)
	d.caCacheMu.Lock()
	d.caCacheKey = key
	d.caCacheVal = st
	d.caCacheAt = time.Now()
	d.caCacheMu.Unlock()
	return st
}

func (d *Daemon) CAInit(ctx context.Context) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, _ := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	if _, err := proxy.InitCA(caDir); err != nil {
		d.invalidateCACache()
		d.auditLog.Record("ca.init", "api", "error", err.Error(), nil)
		d.logs.Warn("ca", fmt.Sprintf("Local Root CA init failed: %v", err), map[string]any{"action": "init", "error": err.Error()})
		return d.CAStatus(ctx), v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	d.invalidateCACache()
	st := d.CAStatus(ctx)
	d.auditLog.Record("ca.init", "api", "ok", st.FingerprintSHA256, nil)
	d.bus.Publish("ca.updated", "", st)
	d.logs.Info("ca", "Local Root CA initialized", map[string]any{
		"action":      "init",
		"fingerprint": st.FingerprintSHA256,
		"valid":       st.Valid,
	})
	return st, nil
}

func (d *Daemon) CAInstall(ctx context.Context) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	st, err := proxy.InstallCATrust(ctx, caDir, proxyCfg)
	d.invalidateCACache()
	if err != nil {
		d.auditLog.Record("ca.install", "api", "error", err.Error(), nil)
		d.logs.Warn("ca", fmt.Sprintf("Local Root CA trust install failed: %v", err), map[string]any{"action": "install", "error": err.Error()})
		return st, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	d.auditLog.Record("ca.install", "api", "ok", st.FingerprintSHA256, nil)
	d.bus.Publish("ca.updated", "", st)
	d.logs.Info("ca", "Local Root CA installed into trust store", map[string]any{
		"action":        "install",
		"fingerprint":   st.FingerprintSHA256,
		"systemTrusted": st.SystemTrusted,
		"nssTrusted":    st.NSSTrusted,
	})
	return st, nil
}

func (d *Daemon) CARemove(ctx context.Context) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	st, err := proxy.RemoveCATrust(ctx, caDir, proxyCfg)
	d.invalidateCACache()
	if err != nil {
		d.auditLog.Record("ca.remove", "api", "error", err.Error(), nil)
		d.logs.Warn("ca", fmt.Sprintf("Local Root CA trust removal failed: %v", err), map[string]any{"action": "remove", "error": err.Error()})
		return st, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	d.auditLog.Record("ca.remove", "api", "ok", st.FingerprintSHA256, nil)
	d.bus.Publish("ca.updated", "", st)
	d.logs.Info("ca", "Local Root CA removed from trust store", map[string]any{
		"action":        "remove",
		"fingerprint":   st.FingerprintSHA256,
		"systemTrusted": st.SystemTrusted,
		"nssTrusted":    st.NSSTrusted,
	})
	return st, nil
}

func (d *Daemon) CARotate(ctx context.Context, reinstallTrust bool) (v1.CAStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	caDir, proxyCfg := resolveEffectiveCA(d.mode, d.dataDir, cfg)
	st, err := proxy.RotateCA(ctx, caDir, proxyCfg, reinstallTrust)
	d.invalidateCACache()
	if err != nil {
		if d.proxySrv.Status().Running && st.Exists && st.Valid {
			if rerr := d.proxySrv.ReloadCA(caDir); rerr != nil {
				d.proxySrv.MarkRestartRequired()
			}
			d.bus.Publish("ca.updated", "", st)
		}
		d.auditLog.Record("ca.rotate", "api", "error", err.Error(), nil)
		d.logs.Warn("ca", fmt.Sprintf("Local Root CA rotation failed: %v", err), map[string]any{"action": "rotate", "reinstallTrust": reinstallTrust, "error": err.Error()})
		return st, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
	}
	if d.proxySrv.Status().Running {
		if rerr := d.proxySrv.ReloadCA(caDir); rerr != nil {
			d.logs.Warn("ca", fmt.Sprintf("Hot-reload of rotated CA into running proxy failed; restart required: %v", rerr), map[string]any{"error": rerr.Error()})
			d.proxySrv.MarkRestartRequired()
		}
	}
	d.auditLog.Record("ca.rotate", "api", "ok", fmt.Sprintf("fp=%s reinstall=%v", st.FingerprintSHA256, reinstallTrust), nil)
	d.bus.Publish("ca.updated", "", st)
	d.logs.Info("ca", "Local Root CA rotated", map[string]any{
		"action":         "rotate",
		"fingerprint":    st.FingerprintSHA256,
		"reinstallTrust": reinstallTrust,
		"systemTrusted":  st.SystemTrusted,
	})
	return st, nil
}

func (d *Daemon) effectiveRedirectConfig(cfg v1.Config) v1.Config {
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.Proxy.Listen)); err == nil && portStr == "0" {
		if st := d.proxySrv.Status(); st.Running && strings.TrimSpace(st.Listen) != "" {
			cfg.Proxy.Listen = st.Listen
		}
	}
	return cfg
}

func (d *Daemon) checkRedirectStatus(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
	cfg = d.effectiveRedirectConfig(cfg)
	if d.redirectStatusFn != nil {
		return d.redirectStatusFn(ctx, cfg)
	}
	return redirect.Status(ctx, cfg)
}

func (d *Daemon) RedirectStatus(ctx context.Context) v1.RedirectStatus {
	cfg, _ := d.cfgStore.Snapshot()
	return d.checkRedirectStatus(ctx, cfg)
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
	cfg = d.effectiveRedirectConfig(cfg)
	st, err := redirect.Install(ctx, cfg)
	if err != nil {
		d.auditLog.Record("redirect.install", "api", "error", err.Error(), nil)
		return st, mapRedirectAPIError(err)
	}
	d.auditLog.Record("redirect.install", "api", "ok", st.Detail, nil)
	d.bus.Publish("redirect.updated", "", st)
	return st, nil
}

func (d *Daemon) RedirectRemove(ctx context.Context) (v1.RedirectStatus, error) {
	cfg, _ := d.cfgStore.Snapshot()
	cfg = d.effectiveRedirectConfig(cfg)
	st, err := redirect.Remove(ctx, cfg)
	if err != nil {
		d.auditLog.Record("redirect.remove", "api", "error", err.Error(), nil)
		return st, mapRedirectAPIError(err)
	}
	d.auditLog.Record("redirect.remove", "api", "ok", st.Detail, nil)
	d.bus.Publish("redirect.updated", "", st)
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

func (d *Daemon) CloudflareStatus() v1.CloudflarePoolStatus {
	cfg, _ := d.cfgStore.Snapshot()
	return d.cfPool.Status(cfg.Probe)
}

// CloudflareRefresh force-refreshes either a single specified CDN provider or all public CDN providers.
func (d *Daemon) CloudflareRefresh(ctx context.Context, providerID string) (v1.CloudflarePoolStatus, error) {
	start := time.Now()
	cfg, _ := d.cfgStore.Snapshot()
	providerID = strings.TrimSpace(providerID)
	target := "all"
	var st v1.CloudflarePoolStatus
	if providerID != "" {
		pid, ok := netprobe.NormalizeConfigurableCDNProviderID(providerID)
		_, isBuiltin := netprobe.NormalizeCDNProviderID(providerID)
		_, hasCustomSrc := cfg.Probe.CDNSources[pid]
		_, hasCustomIPs := cfg.Probe.CDNCustomIPs[pid]
		if !ok || (!isBuiltin && !hasCustomSrc && !hasCustomIPs) {
			return v1.CloudflarePoolStatus{}, v1.NewAPIError(
				v1.ErrCodeValidationFailed,
				fmt.Sprintf("unknown or unconfigured CDN provider %q (use built-in %s or configure it in cdnSources/cdnCustomIPs first)", providerID, strings.Join(netprobe.CDNProviderOrder(), ", ")),
				false,
				nil,
			)
		}
		target = pid
		st = d.cfPool.RefreshProvider(ctx, pid, cfg.Probe)
	} else {
		st = d.cfPool.RefreshAllProviders(ctx, cfg.Probe)
	}
	fields := map[string]any{
		"provider":   target,
		"origin":     st.Origin,
		"poolSize":   st.PoolSize,
		"durationMs": time.Since(start).Milliseconds(),
	}
	d.bus.Publish("cloudflare.updated", "", st)
	if st.LastError != "" {
		fields["error"] = st.LastError
		d.logs.Warn("cdn", fmt.Sprintf("CDN pool refresh completed with warnings (%s)", target), fields)
	} else {
		d.logs.Info("cdn", fmt.Sprintf("Refreshed CDN edge pool (%s)", target), fields)
	}
	return st, nil
}

func (d *Daemon) BenchmarkResolvers(ctx context.Context, domain string) []v1.ResolverNodeResult {
	return d.currentResolver().Benchmark(ctx, domain)
}

func (d *Daemon) effectiveProxyAllowlistSpec(cfg v1.Config) ([]string, []proxy.AllowlistRule) {
	if len(cfg.Proxy.AllowedDomains) > 0 {
		return cfg.Proxy.AllowedDomains, nil
	}
	rules, _, _ := d.ruleStore.Snapshot()
	out := make([]proxy.AllowlistRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		out = append(out, proxy.AllowlistRule{
			Domains:        r.Domains,
			ExcludeDomains: r.ExcludeDomains,
		})
	}
	return nil, out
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
