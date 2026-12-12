package runtime

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/redact"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func scrubURLSecrets(raw string) string {
	return redact.URL(raw)
}

func scrubTextSecrets(text string) string {
	return redact.Text(text)
}

func scrubMapSecrets(in map[string]any) map[string]any {
	return redact.Map(in)
}

// SupportBundle produces a secret-redacted diagnostic bundle for enterprise troubleshooting.
func (d *Daemon) SupportBundle(ctx context.Context) map[string]any {
	snap := d.Snapshot(ctx)
	snap.Config.Control.Secret = ""
	snap.Config.Speed.ProbeURL = scrubURLSecrets(snap.Config.Speed.ProbeURL)
	snap.Config.Probe.CloudflareSource = scrubURLSecrets(snap.Config.Probe.CloudflareSource)
	if len(snap.Config.Probe.CDNSources) > 0 {
		scrubbedSources := make(map[string]string, len(snap.Config.Probe.CDNSources))
		for k, u := range snap.Config.Probe.CDNSources {
			scrubbedSources[k] = scrubURLSecrets(u)
		}
		snap.Config.Probe.CDNSources = scrubbedSources
	}
	for i, u := range snap.Config.IPAutoUpdate.CustomFeedURLs {
		snap.Config.IPAutoUpdate.CustomFeedURLs[i] = scrubURLSecrets(u)
	}
	for i, r := range snap.Config.Resolvers {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Address)), "http") {
			snap.Config.Resolvers[i].Address = scrubURLSecrets(r.Address)
		}
	}

	snap.Cloudflare.Source = scrubURLSecrets(snap.Cloudflare.Source)
	snap.Cloudflare.LastError = scrubTextSecrets(snap.Cloudflare.LastError)
	for i := range snap.Cloudflare.Providers {
		snap.Cloudflare.Providers[i].Source = scrubURLSecrets(snap.Cloudflare.Providers[i].Source)
		snap.Cloudflare.Providers[i].LastError = scrubTextSecrets(snap.Cloudflare.Providers[i].LastError)
	}

	snap.Proxy.LastError = scrubTextSecrets(snap.Proxy.LastError)
	snap.Hosts.WriteError = scrubTextSecrets(snap.Hosts.WriteError)
	snap.CA.Error = scrubTextSecrets(snap.CA.Error)
	snap.CA.SystemTrustDetail = scrubTextSecrets(snap.CA.SystemTrustDetail)
	snap.CA.NSSDetail = scrubTextSecrets(snap.CA.NSSDetail)
	snap.Redirect.Command = scrubTextSecrets(snap.Redirect.Command)
	snap.Redirect.Detail = scrubTextSecrets(snap.Redirect.Detail)

	snap.Scheduler.LastError = scrubTextSecrets(snap.Scheduler.LastError)
	for i := range snap.Scheduler.RecentEvents {
		snap.Scheduler.RecentEvents[i].Message = scrubTextSecrets(snap.Scheduler.RecentEvents[i].Message)
	}

	snap.IPAutoUpdate.LastError = scrubTextSecrets(snap.IPAutoUpdate.LastError)
	for i, u := range snap.IPAutoUpdate.CustomFeedURLs {
		snap.IPAutoUpdate.CustomFeedURLs[i] = scrubURLSecrets(u)
	}
	for i := range snap.IPAutoUpdate.RecentEvents {
		snap.IPAutoUpdate.RecentEvents[i].Message = scrubTextSecrets(snap.IPAutoUpdate.RecentEvents[i].Message)
	}

	snap.SpeedTestSchedule.LastError = scrubTextSecrets(snap.SpeedTestSchedule.LastError)
	for i := range snap.SpeedTestSchedule.RecentEvents {
		snap.SpeedTestSchedule.RecentEvents[i].Message = scrubTextSecrets(snap.SpeedTestSchedule.RecentEvents[i].Message)
	}
	snap.Logging.LastError = scrubTextSecrets(snap.Logging.LastError)

	for i := range snap.Subscriptions {
		snap.Subscriptions[i].URL = scrubURLSecrets(snap.Subscriptions[i].URL)
		snap.Subscriptions[i].LastError = scrubTextSecrets(snap.Subscriptions[i].LastError)
		for j, feed := range snap.Subscriptions[i].CachedIPFeeds {
			snap.Subscriptions[i].CachedIPFeeds[j] = scrubURLSecrets(feed)
		}
	}

	doc := d.runDoctorWithHostsStatus(ctx, &snap.Hosts)
	for i := range doc.Items {
		doc.Items[i].Detail = scrubTextSecrets(doc.Items[i].Detail)
		doc.Items[i].Hint = scrubTextSecrets(doc.Items[i].Hint)
	}

	rawLogs := d.logs.Query("", 250, 0)
	scrubbedLogs := make([]v1.LogEntry, len(rawLogs))
	for i, entry := range rawLogs {
		entry.Message = scrubTextSecrets(entry.Message)
		entry.Fields = scrubMapSecrets(entry.Fields)
		scrubbedLogs[i] = entry
	}

	rawAudit := d.auditLog.Recent(100)
	scrubbedAudit := make([]v1.AuditEntry, len(rawAudit))
	for i, entry := range rawAudit {
		entry.Detail = scrubTextSecrets(entry.Detail)
		entry.Meta = scrubMapSecrets(entry.Meta)
		scrubbedAudit[i] = entry
	}

	return map[string]any{
		"generatedAt":       time.Now().UTC(),
		"info":              snap.Info,
		"modes":             snap.Modes,
		"config":            snap.Config,
		"logging":           snap.Logging,
		"hosts":             snap.Hosts,
		"proxy":             snap.Proxy,
		"ca":                snap.CA,
		"redirect":          snap.Redirect,
		"scheduler":         snap.Scheduler,
		"ipAutoUpdate":      snap.IPAutoUpdate,
		"speedTestSchedule": snap.SpeedTestSchedule,
		"subscriptions":     snap.Subscriptions,
		"cloudflare":        snap.Cloudflare,
		"doctor":            doc,
		"recentLogs":        scrubbedLogs,
		"recentAudit":       scrubbedAudit,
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
	logSt := d.logs.Status()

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
			"networkhelper_audit_write_errors_total %d\n"+
			"# HELP networkhelper_logs_total Total structured log entries emitted by Core.\n"+
			"# TYPE networkhelper_logs_total counter\n"+
			"networkhelper_logs_total %d\n",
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
		logSt.TotalLogged,
	)
}
