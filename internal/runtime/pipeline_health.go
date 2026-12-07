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

func resolveProxyDialTarget(runningListen, cfgListen string) (string, int) {
	for _, addr := range []string{runningListen, cfgListen} {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p <= 0 || p > 65535 {
			continue
		}
		host = strings.TrimSpace(host)
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return net.JoinHostPort(host, strconv.Itoa(p)), p
		}
	}
	return "127.0.0.1:443", 443
}

func resolveProxyListenPort(runningListen, cfgListen string) int {
	_, port := resolveProxyDialTarget(runningListen, cfgListen)
	return port
}

func probeLoopbackProxyTCP(ctx context.Context, addr string, timeout time.Duration) (bool, float64) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false, 0
	}
	ip := net.ParseIP(strings.TrimSpace(host))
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

// RunHealthCheck probes every currently active managed hosts entry per-(domain, ip, port).
// Loopback entries probe the active/configured local reverse proxy listener address directly
// rather than routing loopback targets through the public-IP outbound netguard.
func (d *Daemon) RunHealthCheck(ctx context.Context, rep JobReporter) (v1.HealthReport, error) {
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)
	proxySt := d.proxySrv.Status()
	proxyDialAddr, proxyPort := resolveProxyDialTarget(proxySt.Listen, cfg.Proxy.Listen)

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

			if isLoopback {
				if !d.proxySrv.Status().Running {
					item.Healthy = false
					item.Error = "local reverse proxy is stopped"
				} else {
					ok, ms := probeLoopbackProxyTCP(ctx, proxyDialAddr, timeout)
					item.TCPReachable = ok
					item.LatencyMs = ms
					if !ok {
						item.Healthy = false
						item.Error = "TCP connection failed"
					} else {
						item.Healthy = true
					}
				}
			} else {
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

				tcpRes := netprobe.MeasureTCP(ctx, lim, ent.IP, port, 1, 1, timeout)
				item.TCPReachable = tcpRes.Reachable
				item.LatencyMs = tcpRes.MedianMs

				if !tcpRes.Reachable {
					item.Healthy = false
					item.Error = "TCP connection failed"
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
