package runtime

import (
	"context"
	"fmt"
	"net"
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

func resolveProxyListenPort(runningListen, cfgListen string) int {
	for _, addr := range []string{runningListen, cfgListen} {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		_, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 443
}

// RunHealthCheck probes every currently active managed hosts entry per-(domain, ip, port).
// Loopback entries probe the active/configured local reverse proxy listen port instead of hardcoded :443.
func (d *Daemon) RunHealthCheck(ctx context.Context, rep JobReporter) (v1.HealthReport, error) {
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)
	proxySt := d.proxySrv.Status()
	proxyPort := resolveProxyListenPort(proxySt.Listen, cfg.Proxy.Listen)

	portByRule := make(map[string]int, len(rules))
	for _, r := range rules {
		portByRule[r.ID] = catalog.EffectivePort(r)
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
	var done atomic.Int32
	var wg sync.WaitGroup

	for i, e := range entries {
		wg.Add(1)
		go func(idx int, ent v1.HostsEntry) {
			defer wg.Done()
			port := portByRule[ent.RuleID]
			if port <= 0 {
				port = 443
			}
			ipParsed := net.ParseIP(ent.IP)
			isLoopback := ipParsed != nil && ipParsed.IsLoopback()
			if isLoopback {
				port = proxyPort
			}

			item := v1.HealthCheckItem{
				Domain:       ent.Domain,
				IP:           ent.IP,
				Port:         port,
				LoopbackOnly: isLoopback,
			}

			if !isLoopback {
				if _, pubOK := netguard.ParseRoutablePublicIP(ent.IP); !pubOK {
					item.Healthy = false
					item.Error = "non-public or unroutable IP rejected"
					report.Items[idx] = item
					c := int(done.Add(1))
					if rep != nil {
						rep.Progress("health", c, len(entries), fmt.Sprintf("Skipped %s (%s)", ent.Domain, ent.IP))
					}
					return
				}
			}

			tcpRes := netprobe.MeasureTCP(ctx, lim, ent.IP, port, 1, 1, timeout)
			item.TCPReachable = tcpRes.Reachable
			item.LatencyMs = tcpRes.MedianMs

			if !tcpRes.Reachable {
				item.Healthy = false
				item.Error = "TCP connection failed"
			} else if isLoopback {
				// Loopback entries reflect local proxy listener health on cfg.Proxy.Listen port.
				item.Healthy = d.proxySrv.Status().Running
				if !item.Healthy {
					item.Error = "local reverse proxy is stopped"
				}
			} else if cfg.Probe.TLSCheck {
				tlsRes := netprobe.VerifyTLS(ctx, lim, ent.IP, port, ent.Domain, timeout, nil)
				item.TLSValid = tlsRes.OK
				item.Healthy = tlsRes.OK
				if tlsRes.OK {
					item.LatencyMs = netprobe.EffectiveLatencyMs(v1.CandidateMetric{
						IP:           ent.IP,
						TCPReachable: tcpRes.Reachable,
						TCPLatencyMs: tcpRes.MedianMs,
						TLSChecked:   true,
						TLSValid:     true,
						TLSLatencyMs: tlsRes.LatencyMs,
					})
				} else {
					item.Error = tlsRes.Error
				}
			} else {
				item.Healthy = true
			}

			report.Items[idx] = item
			c := int(done.Add(1))
			if rep != nil {
				rep.Progress("health", c, len(entries), fmt.Sprintf("Checked %s (%s)", ent.Domain, ent.IP))
			}
		}(i, e)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return report, err
	}
	for _, it := range report.Items {
		if it.Healthy {
			report.Healthy++
		} else {
			report.Unhealthy++
		}
	}
	return report, nil
}
