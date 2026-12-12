package netprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
)

// Limiter bounds global probe concurrency across all concurrent rule evaluations.
type Limiter struct {
	sem chan struct{}
}

// NewLimiter creates a context-aware concurrency limiter.
func NewLimiter(capacity int) *Limiter {
	if capacity <= 0 {
		capacity = 32
	}
	return &Limiter{sem: make(chan struct{}, capacity)}
}

// Acquire blocks until a slot is available or ctx is canceled.
func (l *Limiter) Acquire(ctx context.Context) error {
	select {
	case l.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Release frees one concurrency slot.
func (l *Limiter) Release() {
	<-l.sem
}

// TCPMeasurement summarizes multi-round TCP handshake latencies.
type TCPMeasurement struct {
	Reachable bool
	MedianMs  float64
	JitterMs  float64
	Successes int
	Attempts  int
}

// MeasureTCP performs rounds x samples TCP dials to ip:port concurrently per round
// (bounded by lim). Each round keeps its best (minimum) latency; if the first round
// finds the endpoint completely unreachable, subsequent rounds are skipped immediately
// to avoid wasting timeout budgets on dead candidates.
func MeasureTCP(ctx context.Context, lim *Limiter, ip string, port, samples, rounds int, timeout time.Duration) TCPMeasurement {
	if samples <= 0 {
		samples = 3
	}
	if rounds <= 0 {
		rounds = 2
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	var roundMins []float64
	var totalSuccess atomic.Int32
	var totalAttempts atomic.Int32

	for r := 0; r < rounds; r++ {
		if ctx.Err() != nil {
			break
		}
		latencies := make([]float64, samples)
		for i := range latencies {
			latencies[i] = -1
		}
		var wg sync.WaitGroup
		for s := 0; s < samples; s++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if ctx.Err() != nil {
					return
				}
				if lim != nil {
					if err := lim.Acquire(ctx); err != nil {
						return
					}
					defer lim.Release()
				}
				totalAttempts.Add(1)
				d := net.Dialer{Timeout: timeout}
				start := time.Now()
				conn, err := d.DialContext(ctx, "tcp", addr)
				elapsed := float64(time.Since(start).Microseconds()) / 1000.0
				if err == nil {
					_ = conn.Close()
					totalSuccess.Add(1)
					latencies[idx] = elapsed
				}
			}(s)
		}
		wg.Wait()

		var best float64 = -1
		for _, elapsed := range latencies {
			if elapsed >= 0 && (best < 0 || elapsed < best) {
				best = elapsed
			}
		}
		if best >= 0 {
			roundMins = append(roundMins, best)
		} else if r == 0 {
			// Early exit: unreachable across all parallel samples in round 0.
			break
		}
	}
	if len(roundMins) == 0 {
		return TCPMeasurement{Reachable: false, Attempts: int(totalAttempts.Load())}
	}
	sort.Float64s(roundMins)
	var median float64
	mid := len(roundMins) / 2
	if len(roundMins)%2 == 1 {
		median = roundMins[mid]
	} else {
		median = (roundMins[mid-1] + roundMins[mid]) / 2.0
	}
	jitter := roundMins[len(roundMins)-1] - roundMins[0]
	return TCPMeasurement{
		Reachable: true,
		MedianMs:  median,
		JitterMs:  jitter,
		Successes: int(totalSuccess.Load()),
		Attempts:  int(totalAttempts.Load()),
	}
}

// TLSErrorKind classifies TLS handshake failures for SNI-blocking diagnosis.
type TLSErrorKind string

const (
	TLSKindNone    TLSErrorKind = ""
	TLSKindReset   TLSErrorKind = "reset"
	TLSKindTimeout TLSErrorKind = "timeout"
	TLSKindCert    TLSErrorKind = "cert"
	TLSKindAlert   TLSErrorKind = "alert"
	TLSKindRefused TLSErrorKind = "refused"
	TLSKindOther   TLSErrorKind = "other"
)

func isStrictSNIAlertMessage(errMsg string) bool {
	low := strings.ToLower(errMsg)
	return strings.Contains(low, "unrecognized name") ||
		strings.Contains(low, "internal error") ||
		strings.Contains(low, "handshake failure")
}

func isSNIRejectionError(res TLSResult) bool {
	return res.Kind == TLSKindCert || res.Kind == TLSKindAlert || isStrictSNIAlertMessage(res.Error)
}

// TLSResult reports the outcome of a single TLS handshake verification.
type TLSResult struct {
	OK        bool
	Kind      TLSErrorKind
	LatencyMs float64
	Error     string
}

// VerifyTLS connects to ip:port and performs a full TLS handshake with SNI=domain
// validating certificate chain and hostname match.
func VerifyTLS(ctx context.Context, lim *Limiter, ip string, port int, domain string, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	return dialTLS(ctx, lim, ip, port, domain, false, timeout, rootCAs)
}

// ProbeTLSWithoutSNI performs a TLS handshake with empty ServerName (skipping cert verification)
// to confirm whether a peer is reachable when SNI is omitted (diagnostic signal for SNI DPI blocking).
func ProbeTLSWithoutSNI(ctx context.Context, lim *Limiter, ip string, port int, timeout time.Duration) TLSResult {
	return dialTLS(ctx, lim, ip, port, "", true, timeout, nil)
}

// VerifyTLSWithSNIEvasion connects to ip:port using anti-SNI evasion (decoy or empty ServerName)
// while STILL strictly verifying the peer certificate chain and hostname against realDomain.
// The total wall-clock budget across fallback modes is partitioned within timeout, while
// ensuring SNI-based virtual hosts that answer decoy SNI with a default fallback cert
// (TLSKindCert) immediately try real SNI with sufficient handshake budget.
func VerifyTLSWithSNIEvasion(ctx context.Context, lim *Limiter, ip string, port int, realDomain, sniMode string, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	autoMode := false
	order := []string{"random", "empty", "real"}
	switch strings.ToLower(strings.TrimSpace(sniMode)) {
	case "empty", "none":
		order = []string{"empty"}
	case "random", "fake":
		order = []string{"random"}
	case "real":
		order = []string{"real"}
	default:
		autoMode = true
	}
	deadline := time.Now().Add(timeout)
	var last TLSResult
	for idx := 0; idx < len(order); idx++ {
		mode := order[idx]
		rem := time.Until(deadline)
		if ctx.Err() != nil {
			if last.Error == "" {
				last = TLSResult{OK: false, Kind: TLSKindTimeout, Error: ctx.Err().Error()}
			}
			break
		}
		if rem <= 0 {
			// If a prior anti-SNI attempt completed a real TLS exchange and failed only due to
			// fallback cert mismatch or a strict-SNI TLS alert (e.g., Akamai unrecognized_name /
			// internal_error), the edge is alive and requires real SNI; do not starve "real".
			if mode == "real" && isSNIRejectionError(last) {
				rem = min(timeout, 1500*time.Millisecond)
			} else {
				if last.Error == "" {
					last = TLSResult{OK: false, Kind: TLSKindTimeout, Error: context.DeadlineExceeded.Error()}
				}
				break
			}
		}
		modesLeft := len(order) - idx
		modeTimeout := rem
		if modesLeft > 1 {
			if idx == 0 && len(order) == 3 {
				// Give the primary anti-SNI attempt half the total timeout (e.g. 1000ms of 2000ms)
				// instead of 1/3 (666ms), so 300-450ms RTT edges do not time out on every slice.
				modeTimeout = rem / 2
			} else {
				modeTimeout = rem / time.Duration(modesLeft)
			}
			if modeTimeout < 200*time.Millisecond && rem >= 200*time.Millisecond {
				modeTimeout = 200 * time.Millisecond
			}
		}
		if mode == "real" && isSNIRejectionError(last) {
			minReal := min(timeout, 1500*time.Millisecond)
			if modeTimeout < minReal {
				modeTimeout = minReal
			}
		}
		var res TLSResult
		if mode == "real" {
			res = VerifyTLS(ctx, lim, ip, port, realDomain, modeTimeout, rootCAs)
		} else {
			wireSNI := ""
			if mode == "random" {
				wireSNI = "edge-probe.invalid"
			}
			res = dialTLSCustomVerify(ctx, lim, ip, port, wireSNI, realDomain, modeTimeout, rootCAs)
		}
		if res.OK {
			return res
		}
		last = res
		// Under "auto", if decoy SNI ("random") completed TLS cleanly without DPI reset/timeout
		// and returned a default fallback cert or strict-SNI TLS alert, try "real" before "empty"
		// so SNI-selected virtual-host CDNs (e.g. Akamai *.steampowered.com / *.steamstatic.com) succeed immediately.
		if autoMode && idx == 0 && mode == "random" && isSNIRejectionError(res) && len(order) == 3 {
			order = []string{"random", "real", "empty"}
		}
	}
	return last
}

func dialTLSCustomVerify(ctx context.Context, lim *Limiter, ip string, port int, wireSNI, realDomain string, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			return TLSResult{OK: false, Kind: TLSKindOther, Error: err.Error()}
		}
		defer lim.Release()
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var netDialer net.Dialer
	rawConn, err := netDialer.DialContext(dCtx, "tcp", addr)
	if err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	defer rawConn.Close()
	if dl, ok := dCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsCfg := &tls.Config{
		ServerName:            wireSNI,
		InsecureSkipVerify:    true,
		MinVersion:            tls.VersionTLS12,
		VerifyPeerCertificate: netguard.VerifyPeerCertificateForHost(realDomain, rootCAs),
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	// Measure only the TLS handshake itself so local TUN/SYN proxies that synthesize
	// sub-millisecond local TCP SYN-ACKs cannot mask the real remote handshake RTT.
	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	return TLSResult{
		OK:        true,
		LatencyMs: float64(time.Since(tlsStart).Microseconds()) / 1000.0,
	}
}

func dialTLS(ctx context.Context, lim *Limiter, ip string, port int, sni string, skipVerify bool, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			return TLSResult{OK: false, Kind: TLSKindOther, Error: err.Error()}
		}
		defer lim.Release()
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var netDialer net.Dialer
	rawConn, err := netDialer.DialContext(dCtx, "tcp", addr)
	if err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	defer rawConn.Close()
	if dl, ok := dCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: skipVerify,
		RootCAs:            rootCAs,
		MinVersion:         tls.VersionTLS12,
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	// Measure only the TLS handshake itself so synthetic local TCP SYN-ACKs from
	// local TUN / transparent proxy adapters do not distort remote latency.
	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	return TLSResult{
		OK:        true,
		LatencyMs: float64(time.Since(tlsStart).Microseconds()) / 1000.0,
	}
}

// ClassifyTLSError categorizes handshake errors to separate SNI DPI resets/timeouts from cert errors.
func ClassifyTLSError(err error) TLSErrorKind {
	if err == nil {
		return TLSKindNone
	}
	var uaErr x509.UnknownAuthorityError
	var hnErr x509.HostnameError
	var ciErr x509.CertificateInvalidError
	if errors.As(err, &uaErr) || errors.As(err, &hnErr) || errors.As(err, &ciErr) {
		return TLSKindCert
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return TLSKindTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return TLSKindTimeout
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return TLSKindReset
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "certificate") || strings.Contains(msg, "x509"):
		return TLSKindCert
	case isStrictSNIAlertMessage(msg):
		return TLSKindAlert
	case strings.Contains(msg, "refused"):
		return TLSKindRefused
	case strings.Contains(msg, "reset") ||
		strings.Contains(msg, "aborted") ||
		strings.Contains(msg, "wsaeconnaborted") ||
		strings.Contains(msg, "wsaeconnreset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "unexpected eof"):
		return TLSKindReset
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") || strings.Contains(msg, "deadline"):
		return TLSKindTimeout
	default:
		return TLSKindOther
	}
}

// MeasureThroughputWithSNI measures HTTPS download throughput against ip:port while optionally
// applying anti-SNI evasion (decoy/empty wire SNI with strict X.509 verification against domain)
// so throughput probing succeeds on SNI-blocked targets in combined mode.
func MeasureThroughputWithSNI(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	domain, probeURL string,
	budget time.Duration,
	maxBytes int64,
	useSNIEvasion bool,
	sniMode string,
	rootCAs *x509.CertPool,
) float64 {
	if probeURL == "" {
		probeURL = "https://{domain}/favicon.ico"
	}
	cleanIP := strings.Trim(strings.TrimSpace(ip), "[]")
	parsedIP, ipErr := netip.ParseAddr(cleanIP)
	if ipErr != nil || parsedIP.Zone() != "" {
		return 0
	}
	cleanIP = parsedIP.Unmap().String()
	// Defensively verify pinned IP satisfies outbound public-IP policy (loopback allowed only under test override).
	if _, err := netguard.ValidateOutboundURL("https://"+net.JoinHostPort(cleanIP, strconv.Itoa(port)), false); err != nil {
		return 0
	}
	targetURL := strings.ReplaceAll(probeURL, "{domain}", domain)
	if _, err := netguard.ValidateOutboundURL(targetURL, false); err != nil {
		return 0
	}
	if budget <= 0 {
		budget = 3 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			return 0
		}
		defer lim.Release()
	}

	autoMode := false
	modes := []string{"real"}
	if useSNIEvasion {
		switch strings.ToLower(strings.TrimSpace(sniMode)) {
		case "empty":
			modes = []string{"empty"}
		case "random":
			modes = []string{"random"}
		case "real":
			modes = []string{"real"}
		default:
			autoMode = true
			modes = []string{"random", "empty", "real"}
		}
	}

	pinnedAddr := net.JoinHostPort(cleanIP, strconv.Itoa(port))
	deadline := time.Now().Add(budget)

	for idx := 0; idx < len(modes); idx++ {
		mode := modes[idx]
		rem := time.Until(deadline)
		if rem <= 0 || ctx.Err() != nil {
			break
		}
		modesLeft := len(modes) - idx
		modeBudget := rem
		if modesLeft > 1 {
			modeBudget = rem / time.Duration(modesLeft)
			if modeBudget < 200*time.Millisecond && rem >= 200*time.Millisecond {
				modeBudget = 200 * time.Millisecond
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, modeBudget)
		var tlsCfg *tls.Config
		if mode == "real" {
			tlsCfg = &tls.Config{
				ServerName: domain,
				RootCAs:    rootCAs,
				MinVersion: tls.VersionTLS12,
			}
		} else {
			wireSNI := ""
			if mode == "random" {
				wireSNI = "edge-probe.invalid"
			}
			tlsCfg = &tls.Config{
				ServerName:            wireSNI,
				InsecureSkipVerify:    true,
				MinVersion:            tls.VersionTLS12,
				VerifyPeerCertificate: netguard.VerifyPeerCertificateForHost(domain, rootCAs),
			}
		}

		safeDial := netguard.SafeDialContext(modeBudget)
		tr := &http.Transport{
			Proxy:                 nil,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   modeBudget,
			ResponseHeaderTimeout: modeBudget,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return safeDial(ctx, "tcp", pinnedAddr)
			},
			TLSClientConfig: tlsCfg,
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			tr.CloseIdleConnections()
			cancel()
			return 0
		}
		req.Host = domain
		req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)

		start := time.Now()
		client := &http.Client{
			Transport: tr,
			Timeout:   modeBudget,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Do(req)
		if err != nil {
			tr.CloseIdleConnections()
			cancel()
			if autoMode && idx == 0 && mode == "random" && len(modes) == 3 {
				kind := ClassifyTLSError(err)
				if kind == TLSKindCert || kind == TLSKindAlert || isStrictSNIAlertMessage(err.Error()) {
					modes = []string{"random", "real", "empty"}
				}
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			_ = resp.Body.Close()
			tr.CloseIdleConnections()
			cancel()
			continue
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
		cancel()
		elapsed := time.Since(start).Seconds()
		if elapsed > 0 && n > 0 {
			return float64(n) / elapsed
		}
	}
	return 0
}

var icmpRTTRegex = regexp.MustCompile(`(?i)(?:time|时间|時間|zeit|temps)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms`)

// MeasureICMP invokes the resolved OS ping utility (hidden window on Windows) and parses RTT in milliseconds.
// Returns 0, false if ping is unavailable, IP is invalid, or target is unreachable.
func MeasureICMP(ctx context.Context, ip string, timeout time.Duration) (float64, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return 0, false
	}
	isV6 := parsed.To4() == nil
	binName := "ping"
	if runtime.GOOS == "darwin" && isV6 {
		binName = "ping6"
	}
	pingBin, err := platform.ResolveSystemBinary(binName)
	if err != nil {
		return 0, false
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout+500*time.Millisecond)
	defer cancel()

	ms := int(timeout.Milliseconds())
	if ms < 200 {
		ms = 200
	}
	sec := int((timeout + time.Second - 1) / time.Second)
	if sec < 1 {
		sec = 1
	}

	var args []string
	switch runtime.GOOS {
	case "windows":
		if isV6 {
			args = []string{"-6", "-n", "1", "-w", strconv.Itoa(ms), parsed.String()}
		} else {
			args = []string{"-4", "-n", "1", "-w", strconv.Itoa(ms), parsed.String()}
		}
	case "darwin":
		if isV6 {
			// macOS ping6(8) uses -x <ms> for per-packet reply timeout (-i is send interval, unused with -c 1).
			args = []string{"-c", "1", "-x", strconv.Itoa(ms), parsed.String()}
		} else {
			args = []string{"-c", "1", "-W", strconv.Itoa(ms), parsed.String()}
		}
	default:
		if isV6 {
			args = []string{"-6", "-c", "1", "-W", strconv.Itoa(sec), parsed.String()}
		} else {
			args = []string{"-4", "-c", "1", "-W", strconv.Itoa(sec), parsed.String()}
		}
	}

	out, err := platform.RunCommand(pCtx, pingBin, args...)
	if err != nil && out == "" {
		return 0, false
	}
	return ParsePingOutput(out)
}

// ParsePingOutput extracts RTT in ms from multilingual ping outputs (English, Chinese, German, French).
func ParsePingOutput(output string) (float64, bool) {
	m := icmpRTTRegex.FindStringSubmatch(output)
	if len(m) < 2 {
		return 0, false
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val < 0 {
		return 0, false
	}
	return val, true
}
