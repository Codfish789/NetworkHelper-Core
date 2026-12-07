package control

import (
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	maxRateLimiterKeys    = 4096
	globalExternalAuthKey = "__external_global__"
)

// RateLimitConfig tunes per-client control-plane rate limits.
// Zero values fall back to safe production defaults.
type RateLimitConfig struct {
	AuthFailureBurst      int
	AuthFailureWindow     time.Duration
	LocalAuthFailureDelay time.Duration
	SSETicketBurst        int
	SSETicketWindow       time.Duration
	MutationBurst         int
	MutationWindow        time.Duration
	DisableRateLimiting   bool
}

func defaultRateLimitConfig(in RateLimitConfig) RateLimitConfig {
	if in.AuthFailureBurst <= 0 {
		in.AuthFailureBurst = 15
	}
	if in.AuthFailureWindow <= 0 {
		in.AuthFailureWindow = 60 * time.Second
	}
	if in.LocalAuthFailureDelay <= 0 {
		in.LocalAuthFailureDelay = 200 * time.Millisecond
	}
	if in.SSETicketBurst <= 0 {
		in.SSETicketBurst = 20
	}
	if in.SSETicketWindow <= 0 {
		in.SSETicketWindow = 60 * time.Second
	}
	if in.MutationBurst <= 0 {
		in.MutationBurst = 30
	}
	if in.MutationWindow <= 0 {
		in.MutationWindow = 60 * time.Second
	}
	return in
}

type windowBucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

// keyedLimiter implements a bounded per-client-IP token-bucket rate limiter.
type keyedLimiter struct {
	mu         sync.Mutex
	capacity   float64
	refillRate float64 // tokens per second
	buckets    map[string]*windowBucket
}

func newKeyedLimiter(burst int, window time.Duration) *keyedLimiter {
	if burst < 1 {
		burst = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	return &keyedLimiter{
		capacity:   float64(burst),
		refillRate: float64(burst) / window.Seconds(),
		buckets:    make(map[string]*windowBucket),
	}
}

func (l *keyedLimiter) getLocked(key string, now time.Time) *windowBucket {
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxRateLimiterKeys {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range l.buckets {
				if oldestKey == "" || v.lastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.lastSeen
				}
			}
			if oldestKey != "" {
				delete(l.buckets, oldestKey)
			}
		}
		b = &windowBucket{
			tokens:   l.capacity,
			lastRef:  now,
			lastSeen: now,
		}
		l.buckets[key] = b
		return b
	}
	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(l.capacity, b.tokens+elapsed*l.refillRate)
		b.lastRef = now
	}
	b.lastSeen = now
	return b
}

// allow consumes 1 token if available, returning (allowed, retryAfterSeconds).
func (l *keyedLimiter) allow(key string) (bool, int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.getLocked(key, now)
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	needed := (1.0 - b.tokens) / l.refillRate
	secs := int(math.Ceil(needed))
	if secs < 1 {
		secs = 1
	}
	return false, secs
}

// isBlocked reports whether key currently has <1 token left without consuming a token.
func (l *keyedLimiter) isBlocked(key string) (bool, int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return false, 0
	}
	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(l.capacity, b.tokens+elapsed*l.refillRate)
		b.lastRef = now
	}
	b.lastSeen = now
	if b.tokens >= 1.0 {
		return false, 0
	}
	needed := (1.0 - b.tokens) / l.refillRate
	secs := int(math.Ceil(needed))
	if secs < 1 {
		secs = 1
	}
	return true, secs
}

// recordPenalty consumes 1 token on a failed authentication attempt. When already
// exhausted (<1 token), any partial fractional refill is cleared so sustained brute-force
// traffic cannot gradually refill a free unthrottled attempt.
func (l *keyedLimiter) recordPenalty(key string) (blocked bool, retryAfter int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.getLocked(key, now)
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return false, 0
	}
	b.tokens = 0
	needed := 1.0 / l.refillRate
	secs := int(math.Ceil(needed))
	if secs < 1 {
		secs = 1
	}
	return true, secs
}

func isIPCRemoteAddr(addr string) bool {
	return addr == "" || addr == "@" || strings.HasPrefix(strings.ToLower(addr), `\\.\pipe\`)
}

func clientRateKey(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if isIPCRemoteAddr(addr) {
		return "ipc"
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			ip = ip.WithZone("")
			if pfx, perr := ip.Prefix(64); perr == nil {
				return pfx.String()
			}
		}
		return ip.String()
	}
	return host
}

func isLoopbackOrIPCRemote(remoteAddr string) bool {
	addr := strings.TrimSpace(remoteAddr)
	if isIPCRemoteAddr(addr) {
		return true
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}
