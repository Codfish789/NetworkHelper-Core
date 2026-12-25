package proxy

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/redact"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const maxDomainStatEntries = 512

type domainStatEntry struct {
	stat         v1.DomainTrafficStat
	latencySumMs float64
	latencyCount int64
}

// TrafficStats maintains thread-safe bounded per-domain proxy telemetry, aggregate byte totals,
// and SNI strategy hit counters.
type TrafficStats struct {
	totalBytesIn  atomic.Int64
	totalBytesOut atomic.Int64

	mu      sync.Mutex
	domains map[string]*domainStatEntry
	sniHits map[string]int64
}

// NewTrafficStats creates an empty bounded TrafficStats tracker.
func NewTrafficStats() *TrafficStats {
	return &TrafficStats{
		domains: make(map[string]*domainStatEntry),
		sniHits: make(map[string]int64),
	}
}

func normalizeStatHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func (t *TrafficStats) getOrCreateLocked(host string, now time.Time) *domainStatEntry {
	ent, ok := t.domains[host]
	if ok {
		return ent
	}
	if len(t.domains) >= maxDomainStatEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, v := range t.domains {
			if oldestKey == "" || v.stat.LastSeenAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.stat.LastSeenAt
			}
		}
		if oldestKey != "" {
			delete(t.domains, oldestKey)
		}
	}
	ent = &domainStatEntry{
		stat: v1.DomainTrafficStat{
			Host:       host,
			LastSeenAt: now,
		},
	}
	t.domains[host] = ent
	return ent
}

// Record records a completed or failed proxied request/tunnel for host.
func (t *TrafficStats) Record(
	host string,
	success bool,
	bytesIn int64,
	bytesOut int64,
	latencyMs float64,
	sniMode string,
	upstreamIP string,
	status int,
	lastErr string,
) {
	if t == nil {
		return
	}
	if bytesIn > 0 {
		t.totalBytesIn.Add(bytesIn)
	}
	if bytesOut > 0 {
		t.totalBytesOut.Add(bytesOut)
	}
	norm := normalizeStatHost(host)
	if norm == "" {
		return
	}
	now := time.Now().UTC()

	t.mu.Lock()
	ent := t.getOrCreateLocked(norm, now)
	ent.stat.Requests++
	if success {
		ent.stat.Successes++
	} else {
		ent.stat.Errors++
	}
	if bytesIn > 0 {
		ent.stat.BytesIn += bytesIn
	}
	if bytesOut > 0 {
		ent.stat.BytesOut += bytesOut
	}
	if latencyMs > 0 {
		ent.stat.LastLatencyMs = latencyMs
		ent.latencySumMs += latencyMs
		ent.latencyCount++
		ent.stat.AvgLatencyMs = ent.latencySumMs / float64(ent.latencyCount)
	}
	if m := strings.ToLower(strings.TrimSpace(sniMode)); m != "" {
		ent.stat.LastSNIMode = m
	}
	if ip := strings.TrimSpace(upstreamIP); ip != "" {
		ent.stat.LastUpstreamIP = ip
	}
	if status > 0 {
		ent.stat.LastStatus = status
	}
	if lastErr != "" {
		ent.stat.LastError = redact.Text(lastErr)
	} else if success {
		ent.stat.LastError = ""
	}
	ent.stat.LastSeenAt = now
	t.mu.Unlock()
}

// RecordCATrustError increments the client-side CA trust rejection counter for host.
func (t *TrafficStats) RecordCATrustError(host, lastErr string) {
	if t == nil {
		return
	}
	norm := normalizeStatHost(host)
	if norm == "" {
		return
	}
	now := time.Now().UTC()
	t.mu.Lock()
	ent := t.getOrCreateLocked(norm, now)
	ent.stat.Errors++
	ent.stat.CATrustErrors++
	if lastErr != "" {
		ent.stat.LastError = redact.Text(lastErr)
	}
	ent.stat.LastSeenAt = now
	t.mu.Unlock()
}

// RecordSNIHit increments the counter for a successful upstream SNI evasion strategy.
func (t *TrafficStats) RecordSNIHit(strategy string) {
	if t == nil {
		return
	}
	s := strings.ToLower(strings.TrimSpace(strategy))
	if s == "" {
		return
	}
	t.mu.Lock()
	t.sniHits[s]++
	t.mu.Unlock()
}

// AddTotalBytes adds aggregate byte counts without mutating per-domain entries.
func (t *TrafficStats) AddTotalBytes(bytesIn, bytesOut int64) {
	if t == nil {
		return
	}
	if bytesIn > 0 {
		t.totalBytesIn.Add(bytesIn)
	}
	if bytesOut > 0 {
		t.totalBytesOut.Add(bytesOut)
	}
}

// Totals returns proxy-wide total ingress (client->upstream) and egress (upstream->client) bytes.
func (t *TrafficStats) Totals() (bytesIn, bytesOut int64) {
	if t == nil {
		return 0, 0
	}
	return t.totalBytesIn.Load(), t.totalBytesOut.Load()
}

// SNIHits returns a cloned map of successful SNI strategy hit counts.
func (t *TrafficStats) SNIHits() map[string]int64 {
	if t == nil {
		return map[string]int64{}
	}
	t.mu.Lock()
	out := make(map[string]int64, len(t.sniHits))
	for k, v := range t.sniHits {
		out[k] = v
	}
	t.mu.Unlock()
	return out
}

// Snapshot returns per-domain telemetry (sorted by Requests desc, then LastSeenAt desc),
// aggregate byte totals, and SNI hit counts.
func (t *TrafficStats) Snapshot(limit int) v1.ProxyDomainStatsResponse {
	if t == nil {
		return v1.ProxyDomainStatsResponse{
			Items:   []v1.DomainTrafficStat{},
			SNIHits: map[string]int64{},
		}
	}
	t.mu.Lock()
	items := make([]v1.DomainTrafficStat, 0, len(t.domains))
	for _, ent := range t.domains {
		items = append(items, ent.stat)
	}
	hits := make(map[string]int64, len(t.sniHits))
	for k, v := range t.sniHits {
		hits[k] = v
	}
	t.mu.Unlock()

	sort.Slice(items, func(i, j int) bool {
		if items[i].Requests != items[j].Requests {
			return items[i].Requests > items[j].Requests
		}
		if !items[i].LastSeenAt.Equal(items[j].LastSeenAt) {
			return items[i].LastSeenAt.After(items[j].LastSeenAt)
		}
		return items[i].Host < items[j].Host
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return v1.ProxyDomainStatsResponse{
		Items:         items,
		TotalBytesIn:  t.totalBytesIn.Load(),
		TotalBytesOut: t.totalBytesOut.Load(),
		SNIHits:       hits,
	}
}

// Reset zeroes all per-domain, aggregate byte, and SNI strategy counters.
func (t *TrafficStats) Reset() {
	if t == nil {
		return
	}
	t.totalBytesIn.Store(0)
	t.totalBytesOut.Store(0)
	t.mu.Lock()
	clear(t.domains)
	clear(t.sniHits)
	t.mu.Unlock()
}
