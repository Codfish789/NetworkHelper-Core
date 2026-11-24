package netprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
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

// MeasureTCP performs rounds x samples TCP dials to ip:port.
// Each round keeps its best (minimum) latency; final latency is the median across rounds
// and jitter is (maxRoundMin - minRoundMin).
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
	totalSuccess := 0
	totalAttempts := 0

	for r := 0; r < rounds; r++ {
		var best float64 = -1
		for s := 0; s < samples; s++ {
			if ctx.Err() != nil {
				break
			}
			if lim != nil {
				if err := lim.Acquire(ctx); err != nil {
					break
				}
			}
			totalAttempts++
			d := net.Dialer{Timeout: timeout}
			start := time.Now()
			conn, err := d.DialContext(ctx, "tcp", addr)
			elapsed := float64(time.Since(start).Microseconds()) / 1000.0
			if lim != nil {
				lim.Release()
			}
			if err == nil {
				_ = conn.Close()
				totalSuccess++
				if best < 0 || elapsed < best {
					best = elapsed
				}
			}
		}
		if best >= 0 {
			roundMins = append(roundMins, best)
		}
	}
	if len(roundMins) == 0 {
		return TCPMeasurement{Reachable: false, Attempts: totalAttempts}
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
		Successes: totalSuccess,
		Attempts:  totalAttempts,
	}
}

// TLSErrorKind classifies TLS handshake failures for SNI-blocking diagnosis.
type TLSErrorKind string

const (
	TLSKindNone    TLSErrorKind = ""
	TLSKindReset   TLSErrorKind = "reset"
	TLSKindTimeout TLSErrorKind = "timeout"
	TLSKindCert    TLSErrorKind = "cert"
	TLSKindRefused TLSErrorKind = "refused"
	TLSKindOther   TLSErrorKind = "other"
)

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
// Used when both Hosts Optimize and SNI Guard are active together.
func VerifyTLSWithSNIEvasion(ctx context.Context, lim *Limiter, ip string, port int, realDomain, sniMode string, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	order := []string{"random", "empty", "real"}
	switch strings.ToLower(strings.TrimSpace(sniMode)) {
	case "empty":
		order = []string{"empty"}
	case "random":
		order = []string{"random"}
	case "real":
		order = []string{"real"}
	}
	var last TLSResult
	for _, mode := range order {
		if mode == "real" {
			res := VerifyTLS(ctx, lim, ip, port, realDomain, timeout, rootCAs)
			if res.OK {
				return res
			}
			last = res
			continue
		}
		wireSNI := ""
		if mode == "random" {
			wireSNI = "edge-probe.invalid"
		}
		res := dialTLSCustomVerify(ctx, lim, ip, port, wireSNI, realDomain, timeout, rootCAs)
		if res.OK {
			return res
		}
		last = res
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

	start := time.Now()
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
		ServerName:         wireSNI,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			certs := make([]*x509.Certificate, 0, len(rawCerts))
			for _, raw := range rawCerts {
				c, perr := x509.ParseCertificate(raw)
				if perr != nil {
					return perr
				}
				certs = append(certs, c)
			}
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			_, verr := certs[0].Verify(x509.VerifyOptions{
				DNSName:       realDomain,
				Roots:         rootCAs,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return verr
		},
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	return TLSResult{
		OK:        true,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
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

	start := time.Now()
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
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	return TLSResult{
		OK:        true,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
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

// MeasureThroughput downloads up to maxBytes within budget from probeURL (replacing {domain}),
// forcing TCP connections to ip:port while preserving domain SNI and Host header and disabling redirects.
func MeasureThroughput(ctx context.Context, lim *Limiter, ip string, port int, domain, probeURL string, budget time.Duration, maxBytes int64) float64 {
	if probeURL == "" {
		probeURL = "https://{domain}/favicon.ico"
	}
	targetURL := strings.ReplaceAll(probeURL, "{domain}", domain)
	if _, err := netguard.ValidateOutboundURL(targetURL, true); err != nil {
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

	reqCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	pinnedAddr := net.JoinHostPort(ip, strconv.Itoa(port))
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", pinnedAddr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: domain,
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0
	}
	req.Host = domain
	req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)

	start := time.Now()
	client := &http.Client{
		Transport: tr,
		Timeout:   budget,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 || n <= 0 {
		return 0
	}
	return float64(n) / elapsed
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
			args = []string{"-c", "1", "-i", strconv.Itoa(sec), parsed.String()}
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
