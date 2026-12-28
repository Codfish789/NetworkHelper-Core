package runtime

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxLoopbackUpstreamHealthCandidates = 4
	maxConcurrentHealthChecks           = 16
)

func filterAndOrderHealthCandidates(raw []string, preferFamily string, allowLoopback bool, maxCount int) []string {
	seen := make(map[string]bool, len(raw))
	var v4, v6 []string
	for _, rawIP := range raw {
		var norm string
		if pub, ok := netguard.ParseRoutablePublicIP(rawIP); ok {
			norm = pub
		} else if allowLoopback {
			if parsed := net.ParseIP(strings.TrimSpace(rawIP)); parsed != nil && parsed.IsLoopback() {
				norm = parsed.String()
			}
		}
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		if netprobe.IPFamily(norm) == "ipv6" {
			v6 = append(v6, norm)
		} else {
			v4 = append(v4, norm)
		}
	}
	var ordered []string
	switch preferFamily {
	case "ipv4_only":
		ordered = v4
	case "ipv6_only":
		ordered = v6
	case "ipv4":
		ordered = append(v4, v6...)
	case "ipv6":
		ordered = append(v6, v4...)
	default: // dual: preserve original preference while keeping both families represented
		for i := 0; i < len(v4) || i < len(v6); i++ {
			if i < len(v4) {
				ordered = append(ordered, v4[i])
			}
			if i < len(v6) {
				ordered = append(ordered, v6[i])
			}
		}
	}
	if maxCount > 0 && len(ordered) > maxCount {
		ordered = ordered[:maxCount]
	}
	return ordered
}

func resolveProxyListenInfo(runningListen, cfgListen string) (dialAddr, listenHost string, port int) {
	for _, addr := range []string{runningListen, cfgListen} {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		p, perr := netguard.ParseValidPort(portStr, false)
		if perr != nil {
			continue
		}
		cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
		switch {
		case cleanHost == "":
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), "", p
		case cleanHost == "0.0.0.0":
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), "0.0.0.0", p
		case cleanHost == "::":
			return net.JoinHostPort("::1", strconv.Itoa(p)), "::", p
		case strings.EqualFold(cleanHost, "localhost"):
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), "localhost", p
		default:
			if ip := net.ParseIP(cleanHost); ip != nil && ip.IsLoopback() {
				norm := ip.String()
				return net.JoinHostPort(norm, strconv.Itoa(p)), norm, p
			}
		}
	}
	return "127.0.0.1:443", "127.0.0.1", 443
}

func resolveProxyDialTarget(runningListen, cfgListen string) (string, int) {
	dialAddr, _, port := resolveProxyListenInfo(runningListen, cfgListen)
	return dialAddr, port
}

func resolveProxyListenPort(runningListen, cfgListen string) int {
	_, _, port := resolveProxyListenInfo(runningListen, cfgListen)
	return port
}

func probeLoopbackProxyTCP(ctx context.Context, addr string, timeout time.Duration) (bool, float64) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false, 0
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	if ip == nil || !ip.IsLoopback() {
		return false, 0
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, 0
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.Close()
	return true, elapsed
}

func proxyHostMatchesFamily(proxyListenHost string, entIsV6 bool) bool {
	switch proxyListenHost {
	case "":
		return true
	case "0.0.0.0", "localhost":
		return !entIsV6
	case "::":
		return entIsV6
	default:
		pip := net.ParseIP(proxyListenHost)
		return pip != nil && (pip.To4() == nil) == entIsV6
	}
}

func proxyHostDirectlyServes(proxyListenHost string, entIP net.IP) bool {
	entIsV6 := entIP.To4() == nil
	switch proxyListenHost {
	case "":
		return true
	case "0.0.0.0":
		return !entIsV6
	case "::":
		return entIsV6
	case "localhost":
		return entIP.Equal(net.ParseIP("127.0.0.1"))
	default:
		pip := net.ParseIP(proxyListenHost)
		return pip != nil && pip.Equal(entIP)
	}
}

func checkLoopbackDataPath(entIP net.IP, proxyListenHost string, proxyPort int, redirectSt v1.RedirectStatus) (bool, string) {
	return checkLoopbackDataPathWithDualStack(entIP, proxyListenHost, proxyPort, redirectSt, false)
}

func checkLoopbackDataPathWithDualStack(entIP net.IP, proxyListenHost string, proxyPort int, redirectSt v1.RedirectStatus, dualStackV6Active bool) (bool, string) {
	if dualStackV6Active && entIP.Equal(net.IPv6loopback) && proxyPort == 443 {
		return true, ""
	}
	entIsV6 := entIP.To4() == nil
	if !proxyHostMatchesFamily(proxyListenHost, entIsV6) {
		return false, fmt.Sprintf("IP family mismatch between loopback hosts entry %s and proxy listener %s:%d", entIP.String(), proxyListenHost, proxyPort)
	}
	if proxyPort == 443 && proxyHostDirectlyServes(proxyListenHost, entIP) {
		return true, ""
	}
	if redirectSt.Installed {
		redIP := net.ParseIP(strings.TrimSpace(redirectSt.LoopbackIP))
		if redIP != nil && redIP.Equal(entIP) && redirectSt.TargetPort == proxyPort {
			return true, ""
		}
		return false, fmt.Sprintf("active OS redirect (%s:443 -> %d) does not match loopback entry %s and proxy port %d", redirectSt.LoopbackIP, redirectSt.TargetPort, entIP.String(), proxyPort)
	}
	if proxyPort != 443 {
		return false, fmt.Sprintf("proxy listens on port %d instead of 443 and OS port-443 redirect is not active (bind proxy to :443 or install redirect)", proxyPort)
	}
	return false, fmt.Sprintf("loopback hosts IP %s does not match proxy listener %s:443 and OS redirect is not active (align hosts.loopbackIP or proxy.listen)", entIP.String(), proxyListenHost)
}

func effectiveHealthSNIMode(proxySNIMode, cfgSNIMode string) string {
	for _, raw := range []string{proxySNIMode, cfgSNIMode} {
		m := strings.ToLower(strings.TrimSpace(raw))
		if m != "" {
			return m
		}
	}
	return "auto"
}

func (d *Daemon) healthCandidatesForDomain(ctx context.Context, domain string) ([]string, error) {
	if d.healthCandidatesFn != nil {
		return d.healthCandidatesFn(ctx, domain)
	}
	return d.CandidatesForDomain(ctx, domain)
}

// RunHealthCheck probes every currently active managed hosts entry per-(domain, ip, port).
// Loopback entries verify the local reverse proxy listener ONCE per check (avoiding N concurrent
// dials), validate port-443 / redirect data-path alignment and proxy allowlist membership, and
// probe upstream reachability (TCP + SNI-mode-compatible TLS verification) under the shared Limiter.
func (d *Daemon) RunHealthCheck(ctx context.Context, rep JobReporter) (v1.HealthReport, error) {
	cfg, _ := d.cfgStore.Snapshot()
	ctx = netguard.WithOutboundInterface(ctx, cfg.OutboundInterface)
	rules, _, _ := d.ruleStore.Snapshot()
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)
	proxySt := d.proxySrv.Status()
	proxyDialAddr, proxyListenHost, proxyPort := resolveProxyListenInfo(proxySt.Listen, cfg.Proxy.Listen)
	sniMode := effectiveHealthSNIMode(proxySt.SNIMode, cfg.Proxy.SNIMode)

	ruleByID := rulesByIDMap(rules)
	portByRule := make(map[string]int, len(rules))
	for _, r := range rules {
		portByRule[r.ID] = catalog.EffectivePort(r)
	}
	ruleForEntry := func(ent v1.HostsEntry) v1.Rule {
		if r, ok := ruleByID[ent.RuleID]; ok {
			return r
		}
		if r, _, ok := d.currentRuleIndex().match(ent.Domain); ok {
			return r
		}
		return v1.Rule{}
	}

	entries := hStatus.Entries
	report := v1.HealthReport{
		CheckedAt: time.Now().UTC(),
		Total:     len(entries),
		Items:     make([]v1.HealthCheckItem, len(entries)),
	}
	if len(entries) == 0 {
		return report, nil
	}

	lim := d.currentLimiter()
	timeout := time.Duration(cfg.Probe.TimeoutMs) * time.Millisecond

	// Inspect loopback entries upfront so the local proxy listener and OS redirect status
	// are each probed AT MOST ONCE per RunHealthCheck call rather than N times concurrently.
	hasLoopback := false
	needRedirectCheck := false
	dualStackV6Active := d.proxySrv.DualStackV6Active()
	for _, ent := range entries {
		if ip := net.ParseIP(strings.TrimSpace(ent.IP)); ip != nil && ip.IsLoopback() {
			hasLoopback = true
			if proxyPort != 443 || (!proxyHostDirectlyServes(proxyListenHost, ip) && !(dualStackV6Active && ip.Equal(net.IPv6loopback))) {
				needRedirectCheck = true
			}
		}
	}

	var (
		proxyTCPOK     bool
		proxyLatencyMs float64
		redirectSt     v1.RedirectStatus
	)
	if hasLoopback && proxySt.Running {
		probeFn := probeLoopbackProxyTCP
		if d.healthProxyProbeFn != nil {
			probeFn = d.healthProxyProbeFn
		}
		proxyTCPOK, proxyLatencyMs = probeFn(ctx, proxyDialAddr, timeout)
		if needRedirectCheck {
			redirectSt = d.checkRedirectStatus(ctx, cfg)
		}
	}

	type tcpKey struct {
		ip   string
		port int
	}
	type tcpCall struct {
		done chan struct{}
		res  netprobe.TCPMeasurement
	}
	var (
		tcpMu    sync.Mutex
		tcpCache = make(map[tcpKey]*tcpCall)
	)
	probeTCPOnce := func(ip string, port int) netprobe.TCPMeasurement {
		k := tcpKey{ip: ip, port: port}
		tcpMu.Lock()
		if call, ok := tcpCache[k]; ok {
			tcpMu.Unlock()
			select {
			case <-call.done:
				return call.res
			case <-ctx.Done():
				return netprobe.TCPMeasurement{}
			}
		}
		call := &tcpCall{done: make(chan struct{})}
		tcpCache[k] = call
		tcpMu.Unlock()

		call.res = netprobe.MeasureTCP(ctx, lim, ip, port, 2, 1, timeout)
		close(call.done)
		return call.res
	}

	var done atomic.Int32
	markDone := func(idx int, item v1.HealthCheckItem, label string) {
		report.Items[idx] = item
		c := int(done.Add(1))
		if rep != nil {
			rep.Progress("health", c, len(entries), label)
		}
	}

	sem := make(chan struct{}, maxConcurrentHealthChecks)
	type pendingLoopback struct {
		idx         int
		ent         v1.HostsEntry
		probePort   int
		tlsCheck    bool
		sniMode     string
		customSNI   string
		cands       []string
		anyTCP      bool
		bestLatency float64
		lastErr     string
	}
	type pendingDirect struct {
		idx       int
		ent       v1.HostsEntry
		port      int
		customSNI string
		tcpRes    netprobe.TCPMeasurement
	}
	var (
		pendMu        sync.Mutex
		loopbackPend  []*pendingLoopback
		directTLSPend []*pendingDirect
		wg            sync.WaitGroup
	)

	// Phase 1: classify entries, resolve loopback upstream candidates (bounded concurrency,
	// checking ctx.Err()), and run deduplicated TCP checks for direct entries.
	for i, e := range entries {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, ent v1.HostsEntry) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			rule := ruleForEntry(ent)
			ruleTLSCheck := effectiveRuleTLSCheck(rule, cfg)
			ruleFamily := effectiveRulePreferFamily(rule, cfg)
			ruleCustomSNI := effectiveRuleCustomSNI(rule)
			ruleSNIMode := sniMode
			if override := strings.ToLower(strings.TrimSpace(rule.SNIMode)); override != "" {
				ruleSNIMode = override
			}
			upstreamPort := portByRule[ent.RuleID]
			if upstreamPort <= 0 && rule.ID != "" {
				upstreamPort = catalog.EffectivePort(rule)
			}
			if upstreamPort <= 0 {
				upstreamPort = 443
			}
			port := upstreamPort
			ipParsed := net.ParseIP(strings.TrimSpace(ent.IP))
			isLoopback := ipParsed != nil && ipParsed.IsLoopback()
			if isLoopback {
				port = proxyPort
			}

			item := v1.HealthCheckItem{
				Domain:       ent.Domain,
				RuleID:       ent.RuleID,
				IP:           ent.IP,
				Port:         port,
				LoopbackOnly: isLoopback,
			}

			if isLoopback {
				switch {
				case !proxySt.Running:
					item.Healthy = false
					item.Error = "local reverse proxy is stopped"
					markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
				case !proxyTCPOK:
					item.Healthy = false
					item.TCPReachable = false
					item.Error = "local reverse proxy TCP connection failed"
					markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
				default:
					if aligned, alignErr := checkLoopbackDataPathWithDualStack(ipParsed, proxyListenHost, proxyPort, redirectSt, dualStackV6Active); !aligned {
						item.Healthy = false
						item.TCPReachable = true
						item.LatencyMs = proxyLatencyMs
						item.Error = alignErr
						markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
					} else if !d.proxySrv.IsDomainAllowed(ent.Domain) {
						item.Healthy = false
						item.TCPReachable = true
						item.LatencyMs = proxyLatencyMs
						item.Error = "domain not in active proxy allowlist"
						markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
					} else {
						if ctx.Err() != nil {
							return
						}
						probePort := upstreamPort
						if d.healthUpstreamPort > 0 {
							probePort = d.healthUpstreamPort
						}
						rawCands, cerr := d.healthCandidatesForDomain(ctx, ent.Domain)
						var cands []string
						if cerr == nil {
							cands = filterAndOrderHealthCandidates(rawCands, ruleFamily, d.healthAllowLoopbackUpstreams, maxLoopbackUpstreamHealthCandidates)
						}
						if len(cands) == 0 {
							item.Healthy = false
							item.TCPReachable = false
							item.Error = "no routable upstream IP candidates"
							markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
							return
						}
						report.Items[idx] = item
						pendMu.Lock()
						loopbackPend = append(loopbackPend, &pendingLoopback{
							idx:       idx,
							ent:       ent,
							probePort: probePort,
							tlsCheck:  ruleTLSCheck,
							sniMode:   ruleSNIMode,
							customSNI: ruleCustomSNI,
							cands:     cands,
							lastErr:   "upstream TCP connection failed",
						})
						pendMu.Unlock()
					}
				}
				return
			}

			if _, pubOK := netguard.ParseRoutablePublicIP(ent.IP); !pubOK {
				item.Healthy = false
				item.Error = "non-public or unroutable IP rejected"
				markDone(idx, item, fmt.Sprintf("Skipped %s (%s)", ent.Domain, ent.IP))
				return
			}

			tcpRes := probeTCPOnce(ent.IP, port)
			item.TCPReachable = tcpRes.Reachable
			item.LatencyMs = tcpRes.MedianMs
			if !tcpRes.Reachable {
				item.Healthy = false
				item.Error = "TCP connection failed"
				markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
			} else if ruleTLSCheck {
				report.Items[idx] = item
				pendMu.Lock()
				directTLSPend = append(directTLSPend, &pendingDirect{
					idx:       idx,
					ent:       ent,
					port:      port,
					customSNI: ruleCustomSNI,
					tcpRes:    tcpRes,
				})
				pendMu.Unlock()
			} else {
				item.Healthy = true
				markDone(idx, item, fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
			}
		}(i, e)
	}
	wg.Wait()

	// Phase 2: batch direct-mode TLS checks per (IP, port, customSNI) so SAN-sharing domains reuse handshakes.
	if len(directTLSPend) > 0 && ctx.Err() == nil {
		type directTLSKey struct {
			ip        string
			port      int
			customSNI string
		}
		groups := make(map[directTLSKey][]*pendingDirect)
		for _, pd := range directTLSPend {
			k := directTLSKey{ip: pd.ent.IP, port: pd.port, customSNI: pd.customSNI}
			groups[k] = append(groups[k], pd)
		}
		var dwg sync.WaitGroup
		for k, list := range groups {
			dwg.Add(1)
			go func(key directTLSKey, items []*pendingDirect) {
				defer dwg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				doms := make([]string, len(items))
				for i, pd := range items {
					doms[i] = pd.ent.Domain
				}
				var tlsResults []netprobe.TLSResult
				if len(doms) == 1 && key.customSNI == "" {
					tlsResults = []netprobe.TLSResult{netprobe.VerifyTLS(ctx, lim, key.ip, key.port, doms[0], timeout, d.healthTLSRootCAs)}
				} else {
					tlsResults = netprobe.VerifyTLSBatchWithSNIEvasionCustom(ctx, lim, key.ip, key.port, doms, "real", key.customSNI, timeout, d.healthTLSRootCAs)
				}
				for i, pd := range items {
					item := report.Items[pd.idx]
					var tr netprobe.TLSResult
					if i < len(tlsResults) {
						tr = tlsResults[i]
					}
					item.TLSValid = tr.OK
					item.Healthy = tr.OK
					if tr.OK {
						item.LatencyMs = netprobe.EffectiveLatencyMs(v1.CandidateMetric{
							IP:           key.ip,
							TCPReachable: pd.tcpRes.Reachable,
							TCPLatencyMs: pd.tcpRes.MedianMs,
							TLSChecked:   true,
							TLSValid:     true,
							TLSLatencyMs: tr.LatencyMs,
						})
					} else {
						item.Error = tr.Error
					}
					markDone(pd.idx, item, fmt.Sprintf("Checked %s (%s)", pd.ent.Domain, pd.ent.IP))
				}
			}(k, list)
		}
		dwg.Wait()
	}

	// Phase 3: probe loopback upstream candidates rank-by-rank (0..max-1), grouping domains that
	// share a candidate (IP, port) so SAN-covered domains share one TCP probe + one TLS handshake.
	active := loopbackPend
	for rank := 0; rank < maxLoopbackUpstreamHealthCandidates && len(active) > 0 && ctx.Err() == nil; rank++ {
		groups := make(map[tcpKey][]*pendingLoopback)
		var nextActive []*pendingLoopback
		var exhausted []*pendingLoopback
		for _, pl := range active {
			if rank >= len(pl.cands) {
				exhausted = append(exhausted, pl)
				continue
			}
			k := tcpKey{ip: pl.cands[rank], port: pl.probePort}
			groups[k] = append(groups[k], pl)
		}
		for _, pl := range exhausted {
			item := report.Items[pl.idx]
			item.Healthy = false
			item.TCPReachable = pl.anyTCP
			item.LatencyMs = pl.bestLatency
			item.Error = pl.lastErr
			markDone(pl.idx, item, fmt.Sprintf("Checked %s (%s)", pl.ent.Domain, pl.ent.IP))
		}
		var (
			nextMu sync.Mutex
			rwg    sync.WaitGroup
		)
		for k, list := range groups {
			rwg.Add(1)
			go func(key tcpKey, items []*pendingLoopback) {
				defer rwg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				tcpRes := probeTCPOnce(key.ip, key.port)
				if !tcpRes.Reachable {
					nextMu.Lock()
					for _, pl := range items {
						pl.lastErr = "upstream TCP connection failed"
						nextActive = append(nextActive, pl)
					}
					nextMu.Unlock()
					return
				}
				for _, pl := range items {
					if !pl.anyTCP || (tcpRes.MedianMs > 0 && (pl.bestLatency == 0 || tcpRes.MedianMs < pl.bestLatency)) {
						pl.bestLatency = tcpRes.MedianMs
					}
					pl.anyTCP = true
				}
				type sniGroupKey struct {
					sniMode   string
					customSNI string
				}
				tlsGroups := make(map[sniGroupKey][]*pendingLoopback)
				for _, pl := range items {
					if !pl.tlsCheck {
						item := report.Items[pl.idx]
						item.TCPReachable = true
						item.Healthy = true
						item.LatencyMs = tcpRes.MedianMs
						markDone(pl.idx, item, fmt.Sprintf("Checked %s (%s)", pl.ent.Domain, pl.ent.IP))
						continue
					}
					gk := sniGroupKey{sniMode: pl.sniMode, customSNI: pl.customSNI}
					tlsGroups[gk] = append(tlsGroups[gk], pl)
				}
				if len(tlsGroups) == 0 {
					return
				}
				var retry []*pendingLoopback
				for gk, groupItems := range tlsGroups {
					// Deduplicate domain names in this (IP, port, sniMode, customSNI) batch.
					sort.Slice(groupItems, func(i, j int) bool { return groupItems[i].ent.Domain < groupItems[j].ent.Domain })
					domSet := make(map[string]int, len(groupItems))
					doms := make([]string, 0, len(groupItems))
					for _, pl := range groupItems {
						norm := strings.ToLower(strings.TrimSpace(pl.ent.Domain))
						if _, ok := domSet[norm]; !ok {
							domSet[norm] = len(doms)
							doms = append(doms, pl.ent.Domain)
						}
					}
					tlsResults := netprobe.VerifyTLSBatchWithSNIEvasionCustom(ctx, lim, key.ip, key.port, doms, gk.sniMode, gk.customSNI, timeout, d.healthTLSRootCAs)
					for _, pl := range groupItems {
						norm := strings.ToLower(strings.TrimSpace(pl.ent.Domain))
						dIdx := domSet[norm]
						var tr netprobe.TLSResult
						if dIdx < len(tlsResults) {
							tr = tlsResults[dIdx]
						}
						if tr.OK {
							item := report.Items[pl.idx]
							item.TCPReachable = true
							item.TLSValid = true
							item.Healthy = true
							item.LatencyMs = netprobe.EffectiveLatencyMs(v1.CandidateMetric{
								IP:           key.ip,
								TCPReachable: true,
								TCPLatencyMs: tcpRes.MedianMs,
								TLSChecked:   true,
								TLSValid:     true,
								TLSLatencyMs: tr.LatencyMs,
							})
							markDone(pl.idx, item, fmt.Sprintf("Checked %s (%s)", pl.ent.Domain, pl.ent.IP))
						} else {
							pl.lastErr = "upstream TLS check failed: " + tr.Error
							retry = append(retry, pl)
						}
					}
				}
				if len(retry) > 0 {
					nextMu.Lock()
					nextActive = append(nextActive, retry...)
					nextMu.Unlock()
				}
			}(k, list)
		}
		rwg.Wait()
		active = nextActive
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	for _, pl := range active {
		item := report.Items[pl.idx]
		item.Healthy = false
		item.TCPReachable = pl.anyTCP
		item.LatencyMs = pl.bestLatency
		item.Error = pl.lastErr
		markDone(pl.idx, item, fmt.Sprintf("Checked %s (%s)", pl.ent.Domain, pl.ent.IP))
	}
	for _, it := range report.Items {
		if it.Healthy {
			report.Healthy++
		} else {
			report.Unhealthy++
		}
	}
	if d.history != nil && report.Total > 0 {
		d.history.Add(historyPointFromHealth(report))
	}
	return report, nil
}
