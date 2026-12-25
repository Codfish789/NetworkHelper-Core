package runtime

import (
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const maxProbeHistoryPoints = 200

// HistoryRing stores a bounded chronological ring of probe/apply/speedtest/health summary samples.
type HistoryRing struct {
	mu     sync.RWMutex
	cap    int
	points []v1.ProbeHistoryPoint
}

// NewHistoryRing creates a HistoryRing bounded to capacity (defaults to 200).
func NewHistoryRing(capacity int) *HistoryRing {
	if capacity <= 0 {
		capacity = maxProbeHistoryPoints
	}
	return &HistoryRing{
		cap:    capacity,
		points: make([]v1.ProbeHistoryPoint, 0, capacity),
	}
}

// Load hydrates persisted points from state.json, keeping the most recent entries up to capacity.
func (h *HistoryRing) Load(pts []v1.ProbeHistoryPoint) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(pts) > h.cap {
		pts = pts[len(pts)-h.cap:]
	}
	h.points = append(make([]v1.ProbeHistoryPoint, 0, h.cap), pts...)
}

// Add appends a new summary point, evicting the oldest point when capacity is reached.
func (h *HistoryRing) Add(pt v1.ProbeHistoryPoint) {
	if h == nil {
		return
	}
	if pt.Timestamp.IsZero() {
		pt.Timestamp = time.Now().UTC()
	}
	h.mu.Lock()
	if len(h.points) >= h.cap {
		copy(h.points, h.points[len(h.points)-h.cap+1:])
		h.points = h.points[:h.cap-1]
	}
	h.points = append(h.points, pt)
	h.mu.Unlock()
}

// Recent returns up to limit most recent points in chronological order (oldest -> newest).
// When limit <= 0, all retained points (up to capacity) are returned.
func (h *HistoryRing) Recent(limit int) []v1.ProbeHistoryPoint {
	if h == nil {
		return []v1.ProbeHistoryPoint{}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := len(h.points)
	if n == 0 {
		return []v1.ProbeHistoryPoint{}
	}
	start := 0
	if limit > 0 && limit < n {
		start = n - limit
	}
	out := make([]v1.ProbeHistoryPoint, n-start)
	copy(out, h.points[start:])
	return out
}

// Snapshot returns a full copy of retained points for state.json persistence.
func (h *HistoryRing) Snapshot() []v1.ProbeHistoryPoint {
	return h.Recent(0)
}

// Reset clears all retained history points.
func (h *HistoryRing) Reset() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.points = h.points[:0]
	h.mu.Unlock()
}

func historyPointFromResults(kind string, results []v1.RuleProbeResult, entryCount int) v1.ProbeHistoryPoint {
	pt := v1.ProbeHistoryPoint{
		Timestamp:  time.Now().UTC(),
		Kind:       kind,
		TotalRules: len(results),
		EntryCount: entryCount,
	}
	var latSum, speedSum float64
	var latCnt, speedCnt int
	for _, r := range results {
		switch r.Status {
		case "ok", "reused":
			pt.OKRules++
		case "no_candidate", "sni_blocked", "failed":
			pt.NoCandidate++
		}
		if r.BestLatencyMs > 0 {
			latSum += r.BestLatencyMs
			latCnt++
		}
		if r.SpeedKBps > 0 {
			speedSum += r.SpeedKBps
			speedCnt++
		}
	}
	if latCnt > 0 {
		pt.AvgLatencyMs = latSum / float64(latCnt)
	}
	if speedCnt > 0 {
		pt.AvgSpeedKBps = speedSum / float64(speedCnt)
	}
	return pt
}

func historyPointFromHealth(rep v1.HealthReport) v1.ProbeHistoryPoint {
	pt := v1.ProbeHistoryPoint{
		Timestamp:   rep.CheckedAt,
		Kind:        "health",
		TotalRules:  rep.Total,
		OKRules:     rep.Healthy,
		NoCandidate: rep.Unhealthy,
		EntryCount:  rep.Total,
	}
	if pt.Timestamp.IsZero() {
		pt.Timestamp = time.Now().UTC()
	}
	var latSum float64
	var latCnt int
	for _, it := range rep.Items {
		if it.Healthy && it.LatencyMs > 0 {
			latSum += it.LatencyMs
			latCnt++
		}
	}
	if latCnt > 0 {
		pt.AvgLatencyMs = latSum / float64(latCnt)
	}
	return pt
}
