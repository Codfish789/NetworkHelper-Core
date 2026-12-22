package netprobe

import (
	"math"
	"net/netip"
	"sort"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// SyntheticLocalTCP reports whether TCPLatencyMs appears to come from a local TCP SYN-ACK
// (for example, a local TUN adapter or transparent proxy stack) rather than true remote RTT,
// evidenced by a tiny TCP handshake paired with a much slower remote TLS handshake.
func SyntheticLocalTCP(c v1.CandidateMetric) bool {
	if !c.TLSValid || c.TLSLatencyMs <= 0 || c.TCPLatencyMs <= 0 {
		return false
	}
	// Very fast local TUN SYN-ACK paired with a nearby edge PoP (e.g., <2ms TCP / >=8ms TLS).
	if c.TCPLatencyMs < 2 && c.TLSLatencyMs >= 8 && c.TLSLatencyMs >= c.TCPLatencyMs*6 {
		return true
	}
	// Standard local TUN SYN-ACK (<10ms) with remote TLS >= 15ms and >= 4x TCP RTT.
	if c.TCPLatencyMs < 10 && c.TLSLatencyMs >= 15 && c.TLSLatencyMs >= c.TCPLatencyMs*4 {
		return true
	}
	// Queued local TUN SYN-ACK (<15ms) with high remote TLS (>=60ms and >=5x TCP RTT),
	// bounded strictly below 15ms so legitimate 15-30ms direct connections are never inverted.
	return c.TCPLatencyMs < 15 && c.TLSLatencyMs >= 60 && c.TLSLatencyMs >= c.TCPLatencyMs*5
}

// EffectiveLatencyMs returns the latency metric used for candidate scoring and UI display.
// Under direct connections this is TCPLatencyMs; when local synthetic TCP handshakes are
// detected, TLSLatencyMs is used so rankings and displayed latencies reflect real remote RTT.
func EffectiveLatencyMs(c v1.CandidateMetric) float64 {
	if SyntheticLocalTCP(c) {
		return c.TLSLatencyMs
	}
	if c.TCPLatencyMs <= 0 && c.TLSValid && c.TLSLatencyMs > 0 {
		return c.TLSLatencyMs
	}
	return c.TCPLatencyMs
}

// ScoreCandidate calculates a deterministic composite cost (lower is better), incorporating
// effective RTT, jitter, packet loss penalty (+ loss * 250.0), real ICMP gentle tie-breaker,
// and normalized throughput penalty when speedEnabled is true.
// Unreachable candidates return 0 (never +Inf/NaN) so CandidateMetric remains strictly JSON-serializable;
// SelectBestForDomain enforces TCPReachable before considering Score.
func ScoreCandidate(c v1.CandidateMetric, cfg v1.ScoreConfig, speedEnabled bool) float64 {
	if !c.TCPReachable {
		return 0
	}
	lat := EffectiveLatencyMs(c)
	if math.IsNaN(lat) || math.IsInf(lat, 0) || lat <= 0 {
		lat = 9999
	}
	jitter := c.JitterMs
	if math.IsNaN(jitter) || math.IsInf(jitter, 0) || jitter < 0 {
		jitter = 0
	}
	// Small jitter penalty breaks ties toward stable routes.
	baseLat := lat + jitter*0.15

	// Strong packet loss penalty ensures flaky IPs (e.g. 1/6 TCP successes) never beat stable IPs.
	loss := c.PacketLoss
	if math.IsNaN(loss) || math.IsInf(loss, 0) || loss < 0 {
		loss = 0
	}
	if loss == 0 && c.TCPAttempts > 0 && c.TCPSuccesses < c.TCPAttempts {
		loss = float64(c.TCPAttempts-c.TCPSuccesses) / float64(c.TCPAttempts)
	}
	if loss > 1 {
		loss = 1
	}
	lossPenalty := loss * 250.0

	// Gentle ICMP tie-breaker when ICMP RTT is positive and appears real (not synthetic local TUN).
	icmpPenalty := 0.0
	if !SyntheticLocalTCP(c) && !math.IsNaN(c.ICMPLatencyMs) && !math.IsInf(c.ICMPLatencyMs, 0) && c.ICMPLatencyMs >= 1.0 {
		syntheticICMP := c.TCPLatencyMs >= 20 && c.ICMPLatencyMs < c.TCPLatencyMs*0.25
		if !syntheticICMP {
			icmpPenalty = c.ICMPLatencyMs * 0.10
		}
	}

	if !speedEnabled || cfg.SpeedWeight <= 0 {
		cost := baseLat + icmpPenalty + lossPenalty
		if math.IsNaN(cost) || math.IsInf(cost, 0) || cost < 0 {
			return 9999
		}
		return cost
	}

	// Normalize latency against a 200ms reference scale (0..100+ comparable to speed penalty 0..100)
	// so speed meaningfully breaks close latency ties without blowing out scale.
	const refLatencyMs = 200.0
	latNorm := ((baseLat + icmpPenalty) / refLatencyMs) * 100.0

	// Normalize speed into a 0..100 penalty (10 MB/s -> 0 penalty, 0 B/s -> 100 penalty).
	const refBytesPerSec = 10.0 * 1024 * 1024
	speedPenalty := 100.0
	if !math.IsNaN(c.SpeedBytesSec) && !math.IsInf(c.SpeedBytesSec, 0) && c.SpeedBytesSec > 0 {
		ratio := c.SpeedBytesSec / refBytesPerSec
		if ratio > 1 {
			ratio = 1
		}
		speedPenalty = (1.0 - ratio) * 100.0
	}
	score := cfg.LatencyWeight*latNorm + cfg.SpeedWeight*speedPenalty + lossPenalty
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 {
		return 9999
	}
	return score
}

// SanitizeCandidateMetric replaces any non-finite (NaN/Inf) float64 fields with 0 so
// CandidateMetric is always safe for JSON/SSE serialization and state persistence.
func SanitizeCandidateMetric(c *v1.CandidateMetric) {
	if c == nil {
		return
	}
	clean := func(v float64) float64 {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0
		}
		return v
	}
	c.TCPLatencyMs = clean(c.TCPLatencyMs)
	c.TLSLatencyMs = clean(c.TLSLatencyMs)
	c.ICMPLatencyMs = clean(c.ICMPLatencyMs)
	c.JitterMs = clean(c.JitterMs)
	c.PacketLoss = clean(c.PacketLoss)
	if c.PacketLoss > 1 {
		c.PacketLoss = 1
	}
	c.SpeedBytesSec = clean(c.SpeedBytesSec)
	c.Score = clean(c.Score)
}

// DetectSNIBlocking returns true when >=3 candidates were TLS-probed, none succeeded,
// and >=70% failed with reset/timeout (ruling out plain certificate errors).
func DetectSNIBlocking(candidates []v1.CandidateMetric) bool {
	probed := 0
	passed := 0
	blockLike := 0
	for _, c := range candidates {
		if !c.TLSChecked {
			continue
		}
		probed++
		if c.TLSValid {
			passed++
			continue
		}
		if c.TLSErrorKind == string(TLSKindReset) || c.TLSErrorKind == string(TLSKindTimeout) {
			blockLike++
		}
	}
	if probed < 3 || passed > 0 {
		return false
	}
	return float64(blockLike)/float64(probed) >= 0.70
}

// SelectBestForDomain picks the optimal IPv4 and/or IPv6 candidates for a specific domain.
// When requireTLS is true, only candidates verified for that domain are eligible.
func SelectBestForDomain(domain string, candidates []v1.CandidateMetric, preferFamily string, requireTLS bool) v1.DomainSelection {
	eligible := make([]v1.CandidateMetric, 0, len(candidates))
	for _, c := range candidates {
		if !c.TCPReachable || math.IsInf(c.Score, 0) || math.IsNaN(c.Score) {
			continue
		}
		if requireTLS {
			if c.DomainTLSValid != nil {
				if !c.DomainTLSValid[domain] {
					continue
				}
			} else if !c.TLSValid {
				continue
			}
		}
		eligible = append(eligible, c)
	}

	sort.SliceStable(eligible, func(i, j int) bool {
		if eligible[i].Score != eligible[j].Score {
			return eligible[i].Score < eligible[j].Score
		}
		li, lj := EffectiveLatencyMs(eligible[i]), EffectiveLatencyMs(eligible[j])
		if li != lj {
			return li < lj
		}
		if eligible[i].TLSValid != eligible[j].TLSValid {
			return eligible[i].TLSValid
		}
		return eligible[i].IP < eligible[j].IP
	})

	sel := v1.DomainSelection{Domain: domain}
	var bestV4, bestV6 *v1.CandidateMetric
	for i := range eligible {
		c := &eligible[i]
		fam := IPFamily(c.IP)
		if fam == "ipv4" && bestV4 == nil {
			bestV4 = c
		} else if fam == "ipv6" && bestV6 == nil {
			bestV6 = c
		}
	}

	var primary *v1.CandidateMetric
	switch preferFamily {
	case "ipv4":
		if bestV4 != nil {
			sel.IPv4 = bestV4.IP
			primary = bestV4
		} else if bestV6 != nil {
			sel.IPv6 = bestV6.IP
			primary = bestV6
		}
	case "ipv4_only":
		if bestV4 != nil {
			sel.IPv4 = bestV4.IP
			primary = bestV4
		}
	case "ipv6":
		if bestV6 != nil {
			sel.IPv6 = bestV6.IP
			primary = bestV6
		} else if bestV4 != nil {
			sel.IPv4 = bestV4.IP
			primary = bestV4
		}
	case "ipv6_only":
		if bestV6 != nil {
			sel.IPv6 = bestV6.IP
			primary = bestV6
		}
	default: // dual
		if bestV4 != nil {
			sel.IPv4 = bestV4.IP
			primary = bestV4
		}
		if bestV6 != nil {
			sel.IPv6 = bestV6.IP
			if primary == nil {
				primary = bestV6
			}
		}
	}

	if primary != nil {
		sel.LatencyMs = EffectiveLatencyMs(*primary)
		sel.JitterMs = primary.JitterMs
		sel.SpeedKBps = primary.SpeedBytesSec / 1024.0
		sel.TLSVerified = primary.TLSValid
		sel.Source = primary.Source
	}
	return sel
}

// IPFamily returns "ipv4", "ipv6", or "" for an IP literal.
func IPFamily(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return "ipv4"
	}
	if addr.Is6() {
		return "ipv6"
	}
	return ""
}
