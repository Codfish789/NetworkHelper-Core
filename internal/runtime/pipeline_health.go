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

const maxLoopbackUpstreamHealthCandidates = 3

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
	rules, _, _ := d.ruleStore.Snapshot()
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)
	proxySt := d.proxySrv.Status()
	proxyDialAddr, proxyListenHost, proxyPort := resolveProxyListenInfo(proxySt.Listen, cfg.Proxy.Listen)
	sniMode := effectiveHealthSNIMode(proxySt.SNIMode, cfg.Proxy.SNIMode)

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

	// Inspect loopback entries upfront so the local proxy listener and OS redirect status
	// are each probed AT MOST ONCE per RunHealthCheck call rather than N times concurrently.
	hasLoopback := false
	needRedirectCheck := false
	for _, ent := range entries {
		if ip := net.ParseIP(strings.TrimSpace(ent.IP)); ip != nil && ip.IsLoopback() {
			hasLoopback = true
			if proxyPort != 443 || !proxyHostDirectlyServes(proxyListenHost, ip) {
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

	var done atomic.Int32
	var wg sync.WaitGroup

	for i, e := range entries {
		wg.Add(1)
		go func(idx int, ent v1.HostsEntry) {
			defer wg.Done()
			upstreamPort := portByRule[ent.RuleID]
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
				case !proxyTCPOK:
					item.Healthy = false
					item.TCPReachable = false
					item.Error = "local reverse proxy TCP connection failed"
				default:
					if aligned, alignErr := checkLoopbackDataPath(ipParsed, proxyListenHost, proxyPort, redirectSt); !aligned {
						item.Healthy = false
						item.TCPReachable = true
						item.LatencyMs = proxyLatencyMs
						item.Error = alignErr
					} else if !d.proxySrv.IsDomainAllowed(ent.Domain) {
						item.Healthy = false
						item.TCPReachable = true
						item.LatencyMs = proxyLatencyMs
						item.Error = "domain not in active proxy allowlist"
					} else {
						probePort := upstreamPort
						if d.healthUpstreamPort > 0 {
							probePort = d.healthUpstreamPort
						}
						rawCands, cerr := d.healthCandidatesForDomain(ctx, ent.Domain)
						var cands []string
						if cerr == nil {
							for _, rawIP := range rawCands {
								if pub, ok := netguard.ParseRoutablePublicIP(rawIP); ok {
									cands = append(cands, pub)
									continue
								}
								if d.healthAllowLoopbackUpstreams {
									if parsed := net.ParseIP(strings.TrimSpace(rawIP)); parsed != nil && parsed.IsLoopback() {
										cands = append(cands, parsed.String())
									}
								}
							}
						}
						if len(cands) == 0 {
							item.Healthy = false
							item.TCPReachable = false
							item.Error = "no routable upstream IP candidates"
						} else {
							if len(cands) > maxLoopbackUpstreamHealthCandidates {
								cands = cands[:maxLoopbackUpstreamHealthCandidates]
							}
							var (
								anyTCP      bool
								bestLatency float64
								lastErr     = "upstream TCP connection failed"
							)
							for _, candIP := range cands {
								if ctx.Err() != nil {
									break
								}
								tcpRes := netprobe.MeasureTCP(ctx, lim, candIP, probePort, 2, 1, timeout)
								if !tcpRes.Reachable {
									lastErr = "upstream TCP connection failed"
									continue
								}
								anyTCP = true
								bestLatency = tcpRes.MedianMs
								if cfg.Probe.TLSCheck {
									tlsRes := netprobe.VerifyTLSWithSNIEvasion(ctx, lim, candIP, probePort, ent.Domain, sniMode, timeout, d.healthTLSRootCAs)
									if tlsRes.OK {
										item.TCPReachable = true
										item.TLSValid = true
										item.Healthy = true
										item.LatencyMs = netprobe.EffectiveLatencyMs(v1.CandidateMetric{
											IP:           candIP,
											TCPReachable: true,
											TCPLatencyMs: tcpRes.MedianMs,
											TLSChecked:   true,
											TLSValid:     true,
											TLSLatencyMs: tlsRes.LatencyMs,
										})
										break
									}
									lastErr = "upstream TLS check failed: " + tlsRes.Error
									continue
								}
								item.TCPReachable = true
								item.Healthy = true
								item.LatencyMs = tcpRes.MedianMs
								break
							}
							if !item.Healthy {
								item.TCPReachable = anyTCP
								item.LatencyMs = bestLatency
								item.Error = lastErr
							}
						}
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

				tcpRes := netprobe.MeasureTCP(ctx, lim, ent.IP, port, 2, 1, timeout)
				item.TCPReachable = tcpRes.Reachable
				item.LatencyMs = tcpRes.MedianMs

				if !tcpRes.Reachable {
					item.Healthy = false
					item.Error = "TCP connection failed"
				} else if cfg.Probe.TLSCheck {
					tlsRes := netprobe.VerifyTLS(ctx, lim, ent.IP, port, ent.Domain, timeout, d.healthTLSRootCAs)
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
