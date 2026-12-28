package runtime

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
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
	snap.Config.Alerts.Token = ""
	snap.Config.Alerts.URL = scrubURLSecrets(snap.Config.Alerts.URL)
	snap.Alerts.LastError = scrubTextSecrets(snap.Alerts.LastError)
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
	snap.DNSServer.LastError = scrubTextSecrets(snap.DNSServer.LastError)
	snap.DNSServer.SystemDNSError = scrubTextSecrets(snap.DNSServer.SystemDNSError)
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
		"dnsServer":         snap.DNSServer,
		"alerts":            snap.Alerts,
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

func escapePromLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// RenderMetrics renders Prometheus/OpenMetrics text exposition metrics for Core observability.
func (d *Daemon) RenderMetrics(ctx context.Context) string {
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	subs, _ := d.subStore.Snapshot()
	hSt := d.hostsMgr.Inspect(cfg.Hosts)
	pSt := d.proxySrv.Status()
	dnsSrvSt := d.DNSServerStatus()
	scSt := d.scheduler.Status()
	ipSt := d.ipUpdater.Status()
	cfSt := d.cfPool.Status(cfg.Probe)
	logSt := d.logs.Status()
	bytesIn, bytesOut := d.proxySrv.TotalBytes()
	sniHits := d.proxySrv.SNIHits()
	dnsCacheHits, dnsCacheMisses := d.dnsCacheStats()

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

	var b strings.Builder
	fmt.Fprintf(&b,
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
			"# HELP networkhelper_proxy_bytes_in_total Total bytes sent from local clients through proxy.\n"+
			"# TYPE networkhelper_proxy_bytes_in_total counter\n"+
			"networkhelper_proxy_bytes_in_total %d\n"+
			"# HELP networkhelper_proxy_bytes_out_total Total bytes returned from upstreams through proxy.\n"+
			"# TYPE networkhelper_proxy_bytes_out_total counter\n"+
			"networkhelper_proxy_bytes_out_total %d\n"+
			"# HELP networkhelper_proxy_forward_conns_total Total connections handled by the loopback forward proxy.\n"+
			"# TYPE networkhelper_proxy_forward_conns_total counter\n"+
			"networkhelper_proxy_forward_conns_total %d\n"+
			"# HELP networkhelper_proxy_quic_blocked_total Total local UDP QUIC packets dropped on the HTTPS port.\n"+
			"# TYPE networkhelper_proxy_quic_blocked_total counter\n"+
			"networkhelper_proxy_quic_blocked_total %d\n"+
			"# HELP networkhelper_proxy_sni_strategy_hits_total Total successful upstream connections per SNI evasion strategy.\n"+
			"# TYPE networkhelper_proxy_sni_strategy_hits_total counter\n",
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
		bytesIn,
		bytesOut,
		pSt.ForwardConns,
		pSt.QUICBlockedCount,
	)
	if len(sniHits) > 0 {
		strategies := make([]string, 0, len(sniHits))
		for k := range sniHits {
			strategies = append(strategies, k)
		}
		sort.Strings(strategies)
		for _, strat := range strategies {
			fmt.Fprintf(&b, "networkhelper_proxy_sni_strategy_hits_total{strategy=%q} %d\n", escapePromLabelValue(strat), sniHits[strat])
		}
		fmt.Fprintf(&b, "# HELP networkhelper_proxy_sni_hits_total Total successful upstream connections per SNI strategy.\n"+
			"# TYPE networkhelper_proxy_sni_hits_total counter\n")
		for _, strat := range strategies {
			fmt.Fprintf(&b, "networkhelper_proxy_sni_hits_total{strategy=%q} %d\n", escapePromLabelValue(strat), sniHits[strat])
		}
	}
	fmt.Fprintf(&b,
		"# HELP networkhelper_dns_cache_hits_total Total DNS resolver cache hits.\n"+
			"# TYPE networkhelper_dns_cache_hits_total counter\n"+
			"networkhelper_dns_cache_hits_total %d\n"+
			"# HELP networkhelper_dns_cache_misses_total Total DNS resolver cache misses.\n"+
			"# TYPE networkhelper_dns_cache_misses_total counter\n"+
			"networkhelper_dns_cache_misses_total %d\n"+
			"# HELP networkhelper_localdns_queries_total Total queries handled by the local DNS forwarder.\n"+
			"# TYPE networkhelper_localdns_queries_total counter\n"+
			"networkhelper_localdns_queries_total %d\n"+
			"# HELP networkhelper_localdns_rule_hits_total Total local DNS queries answered directly from rules.\n"+
			"# TYPE networkhelper_localdns_rule_hits_total counter\n"+
			"networkhelper_localdns_rule_hits_total %d\n"+
			"# HELP networkhelper_localdns_https_suppressed_total Total HTTPS/SVCB QUIC upgrade records suppressed by local DNS.\n"+
			"# TYPE networkhelper_localdns_https_suppressed_total counter\n"+
			"networkhelper_localdns_https_suppressed_total %d\n"+
			"# HELP networkhelper_localdns_private_forwarded_total Total private/LAN DNS queries forwarded without public-IP stripping.\n"+
			"# TYPE networkhelper_localdns_private_forwarded_total counter\n"+
			"networkhelper_localdns_private_forwarded_total %d\n"+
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
		dnsCacheHits,
		dnsCacheMisses,
		dnsSrvSt.Queries,
		dnsSrvSt.RuleHits,
		dnsSrvSt.HTTPSSuppressed,
		dnsSrvSt.PrivateForwarded,
		cfSt.PoolSize,
		scSt.RunCount,
		ipSt.TotalAttempts,
		d.auditLog.WriteErrors(),
		logSt.TotalLogged,
	)
	return b.String()
}

const (
	diagnoseMaxTimeout       = 12 * time.Second
	diagnoseDNSTimeout       = 5000 * time.Millisecond
	diagnoseECHTimeout       = 1500 * time.Millisecond
	diagnoseTCPTimeout       = 1800 * time.Millisecond
	diagnoseStrategyTimeout  = 3000 * time.Millisecond
	diagnoseMaxTCPCandidates = 4
)

var diagnoseStrategyOrder = []string{"real", "random", "empty", "fragment", "passthrough"}

func (d *Daemon) echProbeOptions() netprobe.ECHOptions {
	if d == nil {
		return netprobe.ECHOptions{}
	}
	return netprobe.ECHOptions{
		Lookup: func(ctx context.Context, domain string) ([]byte, error) {
			if cas := d.currentResolver(); cas != nil {
				return cas.LookupECHConfig(ctx, domain)
			}
			return nil, nil
		},
		Update: func(domain string, retryConfigList []byte, ttl time.Duration) {
			if cas := d.currentResolver(); cas != nil {
				cas.UpdateECHConfig(domain, retryConfigList, ttl)
			}
		},
	}
}

type domainECHLookupResult struct {
	configList []byte
	supported  bool
}

func (d *Daemon) lookupDomainECH(ctx context.Context, domain string) domainECHLookupResult {
	echCtx, cancel := context.WithTimeout(ctx, diagnoseECHTimeout)
	defer cancel()
	if d.diagnoseECHConfigFn != nil {
		cfg, err := d.diagnoseECHConfigFn(echCtx, domain)
		if err == nil && len(cfg) > 0 {
			return domainECHLookupResult{configList: cfg, supported: true}
		}
		return domainECHLookupResult{}
	}
	if d.diagnoseECHFn != nil {
		return domainECHLookupResult{supported: d.diagnoseECHFn(echCtx, domain)}
	}
	cas := d.currentResolver()
	if cas == nil {
		return domainECHLookupResult{}
	}
	cfg, err := cas.LookupECHConfig(echCtx, domain)
	if err != nil || len(cfg) == 0 {
		return domainECHLookupResult{}
	}
	return domainECHLookupResult{configList: cfg, supported: true}
}

// DiagnoseDomain executes a bounded (~8s max) end-to-end single-domain diagnostic:
// rule matching, hosts state inspection, DNS resolution, TCP reachability, and concurrent
// SNI evasion strategy probing (real, random, empty, fragment, passthrough).
func (d *Daemon) DiagnoseDomain(ctx context.Context, req v1.DomainDiagnoseRequest) (v1.DomainDiagnoseReport, error) {
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Domain)), ".")
	if dom == "" || net.ParseIP(dom) != nil {
		return v1.DomainDiagnoseReport{}, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid domain %q: expected a public DNS hostname", req.Domain), false, nil)
	}
	if err := catalog.ValidateExactDomain(dom); err != nil {
		return v1.DomainDiagnoseReport{}, v1.NewAPIError(v1.ErrCodeValidationFailed, fmt.Sprintf("invalid domain %q: %v", req.Domain, err), false, nil)
	}

	start := time.Now()
	diagCtx, cancel := context.WithTimeout(ctx, diagnoseMaxTimeout)
	defer cancel()

	cfg, _ := d.cfgStore.Snapshot()
	diagCtx = netguard.WithOutboundInterface(diagCtx, cfg.OutboundInterface)
	idx := d.currentRuleIndex()
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)

	report := v1.DomainDiagnoseReport{
		Domain:           dom,
		EffectiveMode:    config.EffectiveMode(cfg.Modes),
		EffectiveSNIMode: strings.ToLower(strings.TrimSpace(cfg.Proxy.SNIMode)),
		ResolvedIPs:      []string{},
		Strategies:       []v1.DomainStrategyCheck{},
	}
	if report.EffectiveSNIMode == "" {
		report.EffectiveSNIMode = "auto"
	}

	port := 443
	customSNI := ""
	matchedRule, matchedPat, hasRule := idx.match(dom)
	family := effectiveRulePreferFamily(matchedRule, cfg)
	diagCtx = resolver.WithPreferFamily(diagCtx, family)
	if hasRule {
		_, report.AppliedIPs = d.routeFor(idx, matchedRule, matchedPat, cfg)
		report.MatchedRuleID = matchedRule.ID
		report.MatchedRuleName = matchedRule.Name
		report.EffectiveMode = effectiveRuleMode(matchedRule, cfg)
		report.EffectiveSNIMode = effectiveRuleSNIMode(matchedRule, cfg)
		port = catalog.EffectivePort(matchedRule)
		customSNI = effectiveRuleCustomSNI(matchedRule)
	}
	if d.healthUpstreamPort > 0 {
		port = d.healthUpstreamPort
	}

	for _, ent := range hStatus.Entries {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(ent.Domain), "."), dom) {
			report.HostsMappedIP = ent.IP
			break
		}
	}

	// Run best-effort DNS HTTPS(65) ECH inspection concurrently with DNS/TCP checks (1500ms budget).
	echDone := make(chan domainECHLookupResult, 1)
	go func() {
		echDone <- d.lookupDomainECH(diagCtx, dom)
	}()
	var echResult domainECHLookupResult
	echCollected := false
	collectECH := func(wait time.Duration) {
		if echCollected {
			return
		}
		echCollected = true
		select {
		case res := <-echDone:
			echResult = res
			report.ECHSupported = res.supported
		case <-time.After(wait):
		case <-diagCtx.Done():
		}
	}

	// 1. Resolve candidate IPs (bounded 5s sub-timeout).
	seenIP := make(map[string]bool)
	var candidateIPs []string
	addIP := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		var norm string
		if pub, ok := netguard.ParseRoutablePublicIP(raw); ok {
			norm = pub
		} else if d.diagnoseAllowLoopback {
			if parsed := net.ParseIP(raw); parsed != nil && parsed.IsLoopback() {
				norm = parsed.String()
			}
		}
		if norm == "" || seenIP[norm] || !familyAllows(family, norm) {
			return
		}
		seenIP[norm] = true
		candidateIPs = append(candidateIPs, norm)
	}

	dnsCtx, dnsCancel := context.WithTimeout(diagCtx, diagnoseDNSTimeout)
	var dnsErr error
	if d.diagnoseResolveFn != nil {
		ips, err := d.diagnoseResolveFn(dnsCtx, dom, req.Fresh)
		dnsErr = err
		for _, ip := range ips {
			addIP(ip)
		}
	} else if cas := d.currentResolver(); cas != nil {
		if req.Fresh {
			if res, err := cas.ResolveFresh(dnsCtx, dom); err == nil {
				for _, ip := range res.IPs {
					addIP(ip)
				}
			} else {
				dnsErr = err
			}
		} else {
			if res, err := cas.Resolve(dnsCtx, dom); err == nil {
				for _, ip := range res.IPs {
					addIP(ip)
				}
			} else {
				dnsErr = err
			}
		}
	}
	dnsCancel()

	// Fallback to cached optimized upstreams for this domain (or matching wildcard pattern)
	// before reporting dns_failed (mitigates transient DNS failures right after daemon startup).
	if len(candidateIPs) == 0 {
		for _, cip := range report.AppliedIPs {
			addIP(cip)
		}
	}

	// Supplement with matched rule static IPs if DNS and cache yielded none.
	if len(candidateIPs) == 0 && hasRule {
		for _, sip := range matchedRule.StaticIPs {
			addIP(sip)
		}
	}
	report.ResolvedIPs = candidateIPs

	if len(candidateIPs) == 0 {
		collectECH(200 * time.Millisecond)
		if dnsErr != nil {
			report.Verdict = "dns_failed"
			report.RecommendedAction = "check_network"
			report.Summary = fmt.Sprintf("DNS resolution failed for %s: %s", dom, scrubTextSecrets(dnsErr.Error()))
		} else {
			report.Verdict = "no_candidate"
			report.RecommendedAction = "check_network"
			report.Summary = fmt.Sprintf("No routable public IP addresses resolved for %s", dom)
		}
		report.DurationMs = time.Since(start).Milliseconds()
		return report, nil
	}

	// 2. TCP probe top candidate IPs concurrently to select fastest reachable edge IP.
	probeList := candidateIPs
	if len(probeList) > diagnoseMaxTCPCandidates {
		probeList = probeList[:diagnoseMaxTCPCandidates]
	}
	lim := d.currentLimiter()
	tcpResults := make([]netprobe.TCPMeasurement, len(probeList))
	var tcpWG sync.WaitGroup
	for i, ip := range probeList {
		tcpWG.Add(1)
		go func(idx int, targetIP string) {
			defer tcpWG.Done()
			if diagCtx.Err() != nil {
				return
			}
			if d.diagnoseTCPFn != nil {
				tcpResults[idx] = d.diagnoseTCPFn(diagCtx, targetIP, port, diagnoseTCPTimeout)
				return
			}
			tcpResults[idx] = netprobe.MeasureTCP(diagCtx, lim, targetIP, port, 2, 1, diagnoseTCPTimeout)
		}(i, ip)
	}
	tcpWG.Wait()

	bestIdx := -1
	for i, tr := range tcpResults {
		if !tr.Reachable {
			continue
		}
		if bestIdx < 0 || tr.MedianMs < tcpResults[bestIdx].MedianMs {
			bestIdx = i
		}
	}

	isCDN := hasRule && effectiveRuleCDNProvider(matchedRule) != ""
	if !isCDN && d.cfPool != nil {
		for _, ip := range candidateIPs {
			if d.cfPool.DetectCDNProvider(ip) != "" {
				isCDN = true
				break
			}
		}
	}

	if bestIdx < 0 {
		collectECH(200 * time.Millisecond)
		report.Verdict = "tcp_unreachable"
		if isCDN {
			report.RecommendedAction = "refresh_cdn_pool"
		} else {
			report.RecommendedAction = "check_network"
		}
		report.Summary = fmt.Sprintf("TCP port %d unreachable on all %d tested IP(s) for %s", port, len(probeList), dom)
		report.DurationMs = time.Since(start).Milliseconds()
		return report, nil
	}

	report.SelectedIP = probeList[bestIdx]
	report.TCPLatencyMs = tcpResults[bestIdx].MedianMs

	// Collect ECHConfigList before launching strategy probes so "ech" runs concurrently when supported.
	collectECH(400 * time.Millisecond)

	// 3. Probe SNI strategies concurrently against the selected IP (including "ech" when ECHSupported).
	stratList := append([]string(nil), diagnoseStrategyOrder...)
	if report.ECHSupported && (len(echResult.configList) > 0 || d.diagnoseStrategyFn != nil) {
		stratList = append(stratList, "ech")
	}
	stratBudget := diagnoseStrategyTimeout
	if dl, ok := diagCtx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < stratBudget {
			stratBudget = rem
		}
	}
	stratCtx, stratCancel := context.WithTimeout(diagCtx, stratBudget)
	defer stratCancel()

	stratRes := make([]netprobe.TLSResult, len(stratList))
	var stratWG sync.WaitGroup
	for i, strat := range stratList {
		stratWG.Add(1)
		go func(idx int, strategy string) {
			defer stratWG.Done()
			if stratCtx.Err() != nil {
				stratRes[idx] = netprobe.TLSResult{Kind: netprobe.TLSKindTimeout, Error: stratCtx.Err().Error()}
				return
			}
			if d.diagnoseStrategyFn != nil {
				stratRes[idx] = d.diagnoseStrategyFn(stratCtx, report.SelectedIP, port, dom, strategy, customSNI, stratBudget)
				return
			}
			onECHRetry := func(retry []byte) {
				if cas := d.currentResolver(); cas != nil {
					cas.UpdateECHConfig(dom, retry, 5*time.Minute)
				}
			}
			stratRes[idx] = netprobe.ProbeSingleStrategyWithECH(stratCtx, lim, report.SelectedIP, port, dom, strategy, customSNI, echResult.configList, onECHRetry, stratBudget, d.healthTLSRootCAs)
		}(i, strat)
	}
	stratWG.Wait()

	checks := make([]v1.DomainStrategyCheck, len(stratList))
	okByStrat := make(map[string]bool, len(stratList))
	anyHTTPErr := false
	httpErrStatus := 0
	okHTTPStatus := 0
	var workingEvasions []string

	for i, strat := range stratList {
		tr := stratRes[i]
		checks[i] = v1.DomainStrategyCheck{
			Strategy:  strat,
			OK:        tr.OK,
			LatencyMs: tr.LatencyMs,
			ErrorKind: string(tr.Kind),
			Error:     scrubTextSecrets(tr.Error),
		}
		okByStrat[strat] = tr.OK
		if tr.OK {
			if strat != "real" {
				workingEvasions = append(workingEvasions, strat)
			}
			if okHTTPStatus == 0 && tr.HTTPStatus > 0 {
				okHTTPStatus = tr.HTTPStatus
			}
		} else if tr.Kind == netprobe.TLSKindHTTP {
			anyHTTPErr = true
			if httpErrStatus == 0 && tr.HTTPStatus > 0 {
				httpErrStatus = tr.HTTPStatus
			}
		}
	}
	report.Strategies = checks
	if okHTTPStatus > 0 {
		report.HTTPStatus = okHTTPStatus
	} else if httpErrStatus > 0 {
		report.HTTPStatus = httpErrStatus
	}

	// 4. Compute deterministic verdict and machine-readable recommendedAction.
	switch {
	case okByStrat["real"]:
		report.Verdict = "healthy"
		report.RecommendedAction = "none"
		report.Summary = fmt.Sprintf("%s is directly reachable via %s (TCP %.1fms, TLS OK)", dom, report.SelectedIP, report.TCPLatencyMs)

	case len(workingEvasions) > 0:
		report.Verdict = "sni_blocked"
		sniGuardActive := cfg.Modes.SNIGuard || (hasRule && ruleNeedsLoopback(matchedRule, cfg))
		switch {
		case okByStrat["ech"]:
			report.RecommendedAction = "use_ech"
		case !sniGuardActive:
			report.RecommendedAction = "enable_sni_guard"
		case okByStrat["passthrough"]:
			report.RecommendedAction = "use_passthrough"
		case okByStrat["fragment"]:
			report.RecommendedAction = "use_fragment"
		default:
			report.RecommendedAction = "enable_sni_guard"
		}
		report.Summary = fmt.Sprintf("Real SNI blocked on %s (%s), but evasion succeeded with: %s",
			dom, report.SelectedIP, strings.Join(workingEvasions, ", "))

	case anyHTTPErr:
		report.Verdict = "http_error"
		if isCDN {
			report.RecommendedAction = "refresh_cdn_pool"
		} else {
			report.RecommendedAction = "check_network"
		}
		report.Summary = fmt.Sprintf("TLS connected to %s for %s, but upstream returned HTTP %d", report.SelectedIP, dom, report.HTTPStatus)

	default:
		report.Verdict = "no_candidate"
		if isCDN {
			report.RecommendedAction = "refresh_cdn_pool"
		} else {
			report.RecommendedAction = "check_network"
		}
		report.Summary = fmt.Sprintf("TCP connected to %s (%.1fms) for %s, but all TLS/SNI strategies failed", report.SelectedIP, report.TCPLatencyMs, dom)
	}

	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}
