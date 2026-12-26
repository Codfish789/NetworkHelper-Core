package netprobe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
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
				start := time.Now()
				conn, err := netguard.DialOutboundContext(ctx, "", timeout, "tcp", addr)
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
	TLSKindHTTP    TLSErrorKind = "http"
	TLSKindRefused TLSErrorKind = "refused"
	TLSKindOther   TLSErrorKind = "other"
)

// IsBrokenVhostHTTPStatus reports whether an upstream HTTPS edge returned a status code
// indicating a broken origin/edge vhost routing error that should disqualify the candidate IP.
// Normal application statuses (2xx, 3xx, 401, 403, 404, 405, etc.) return false.
func IsBrokenVhostHTTPStatus(code int) bool {
	switch code {
	case 421, 522, 523, 525, 526, 530:
		return true
	default:
		return false
	}
}

func isStrictSNIAlertMessage(errMsg string) bool {
	low := strings.ToLower(errMsg)
	return strings.Contains(low, "unrecognized name") ||
		strings.Contains(low, "internal error") ||
		strings.Contains(low, "handshake failure")
}

func isSNIRejectionError(res TLSResult) bool {
	return res.Kind == TLSKindCert || res.Kind == TLSKindAlert || res.HTTPStatus == http.StatusMisdirectedRequest || isStrictSNIAlertMessage(res.Error)
}

// TLSResult reports the outcome of a single TLS handshake (and optional lightweight HTTP vhost) verification.
type TLSResult struct {
	OK         bool
	Kind       TLSErrorKind
	LatencyMs  float64
	HTTPStatus int
	Error      string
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

// SplitTLSClientHelloAtSNI parses a single TLSPlaintext ClientHello record, locates the SNI
// hostname byte range, and splits it into 2-3 valid TLSPlaintext records cutting across the SNI.
func SplitTLSClientHelloAtSNI(hello []byte) [][]byte {
	return netguard.SplitTLSClientHelloAtSNI(hello)
}

// probeFragmentWrites counts fragmented ClientHello writes performed by probeFragmentingConn (observed in tests).
var probeFragmentWrites atomic.Int64

// probeFragmentingConn splits the very first outgoing Write (the TLS ClientHello record) using
// SNI-aware TLSPlaintext record + TCP segmentation matching proxy "fragment"/"passthrough" mode.
type probeFragmentingConn struct {
	net.Conn
	mu   sync.Mutex
	done bool
}

func (f *probeFragmentingConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	alreadyDone := f.done
	if !alreadyDone {
		f.done = true
	}
	f.mu.Unlock()
	if alreadyDone || len(p) <= 6 {
		return f.Conn.Write(p)
	}
	probeFragmentWrites.Add(1)
	return netguard.WriteFragmentedClientHello(f.Conn, p)
}

func randomProbeDecoySNI() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "edge-" + hex.EncodeToString(b[:]) + ".invalid"
}

// ECHOptions supplies optional DNS HTTPS(65) ECHConfigList lookup and retry-config cache
// update callbacks used during TLS 1.3 Encrypted ClientHello probing and throughput checks.
type ECHOptions struct {
	Lookup func(ctx context.Context, domain string) ([]byte, error)
	Update func(domain string, retryConfigList []byte, ttl time.Duration)
}

func dialTLSECHOnce(ctx context.Context, ip string, port int, domain string, echConfigList []byte, timeout time.Duration, rootCAs *x509.CertPool) (TLSResult, *tls.ECHRejectionError) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := netguard.DialOutboundContext(dCtx, "", timeout, "tcp", addr)
	if err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}, nil
	}
	defer rawConn.Close()
	if dl, ok := dCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsCfg := &tls.Config{
		ServerName:                     domain,
		RootCAs:                        rootCAs,
		NextProtos:                     []string{"http/1.1"},
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: append([]byte(nil), echConfigList...),
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		var echRej *tls.ECHRejectionError
		if errors.As(err, &echRej) {
			return TLSResult{OK: false, Kind: TLSKindAlert, Error: "ech_rejected: " + err.Error()}, echRej
		}
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}, nil
	}
	latencyMs := float64(time.Since(tlsStart).Microseconds()) / 1000.0
	dl, _ := dCtx.Deadline()
	if code, ok := probeHTTPVhostOnConn(tlsConn, domain, dl); !ok {
		return TLSResult{
			OK:         false,
			Kind:       TLSKindHTTP,
			LatencyMs:  latencyMs,
			HTTPStatus: code,
			Error:      fmt.Sprintf("upstream HTTP vhost error %d", code),
		}, nil
	} else {
		return TLSResult{
			OK:         true,
			LatencyMs:  latencyMs,
			HTTPStatus: code,
		}, nil
	}
}

// ProbeTLSWithECH performs a TLS 1.3 handshake with EncryptedClientHelloConfigList against ip:port.
// If the peer returns *tls.ECHRejectionError with a non-empty RetryConfigList, onRetry is invoked
// (e.g., to refresh the resolver ECH cache) and the handshake is retried ONCE immediately.
func ProbeTLSWithECH(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	domain string,
	echConfigList []byte,
	onRetry func(retryConfigList []byte),
	timeout time.Duration,
	rootCAs *x509.CertPool,
) TLSResult {
	if len(echConfigList) == 0 {
		return TLSResult{OK: false, Kind: TLSKindOther, Error: "ech_unavailable: missing ECHConfigList"}
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			return TLSResult{OK: false, Kind: TLSKindOther, Error: err.Error()}
		}
		defer lim.Release()
	}
	deadline := time.Now().Add(timeout)
	res, echRej := dialTLSECHOnce(ctx, ip, port, domain, echConfigList, timeout, rootCAs)
	if !res.OK && echRej != nil && len(echRej.RetryConfigList) > 0 && ctx.Err() == nil {
		retryCfg := append([]byte(nil), echRej.RetryConfigList...)
		if onRetry != nil {
			onRetry(retryCfg)
		}
		rem := time.Until(deadline)
		if rem < 400*time.Millisecond {
			rem = min(timeout, 1500*time.Millisecond)
		}
		res, _ = dialTLSECHOnce(ctx, ip, port, domain, retryCfg, rem, rootCAs)
	}
	return res
}

// ProbeSingleStrategy tests a single explicit SNI strategy ("real", "random", "empty",
// "fragment", "passthrough", or "ech") against ip:port while strictly validating the server
// certificate against realDomain and performing a lightweight graceful HTTP vhost sanity check.
func ProbeSingleStrategy(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	realDomain, strategy, customSNI string,
	timeout time.Duration,
	rootCAs *x509.CertPool,
) TLSResult {
	return ProbeSingleStrategyWithECH(ctx, lim, ip, port, realDomain, strategy, customSNI, nil, nil, timeout, rootCAs)
}

// ProbeSingleStrategyWithECH is like ProbeSingleStrategy with optional ECHConfigList bytes and
// retry-config callback for strategy == "ech".
func ProbeSingleStrategyWithECH(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	realDomain, strategy, customSNI string,
	echConfigList []byte,
	onECHRetry func(retryConfigList []byte),
	timeout time.Duration,
	rootCAs *x509.CertPool,
) TLSResult {
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "real":
		return VerifyTLS(ctx, lim, ip, port, realDomain, timeout, rootCAs)
	case "fragment", "passthrough":
		return dialTLSMode(ctx, lim, ip, port, realDomain, false, true, timeout, rootCAs)
	case "empty", "none":
		return dialTLSCustomVerify(ctx, lim, ip, port, "", realDomain, timeout, rootCAs)
	case "ech":
		return ProbeTLSWithECH(ctx, lim, ip, port, realDomain, echConfigList, onECHRetry, timeout, rootCAs)
	default: // "random" / "custom"
		wireSNI := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(customSNI)), ".")
		if wireSNI == "" {
			wireSNI = randomProbeDecoySNI()
		}
		return dialTLSCustomVerify(ctx, lim, ip, port, wireSNI, realDomain, timeout, rootCAs)
	}
}

// VerifyTLSWithSNIEvasion connects to ip:port using anti-SNI evasion (decoy or empty ServerName)
// while STILL strictly verifying the peer certificate chain and hostname against realDomain.
// The total wall-clock budget across fallback modes is partitioned within timeout, while
// ensuring SNI-based virtual hosts that answer decoy SNI with a default fallback cert
// (TLSKindCert) or HTTP 421 immediately try fragmented/real SNI with sufficient handshake budget.
func VerifyTLSWithSNIEvasion(ctx context.Context, lim *Limiter, ip string, port int, realDomain, sniMode string, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	return VerifyTLSWithSNIEvasionCustom(ctx, lim, ip, port, realDomain, sniMode, "", timeout, rootCAs)
}

// VerifyTLSWithSNIEvasionCustom is like VerifyTLSWithSNIEvasion with an optional custom decoy SNI.
func VerifyTLSWithSNIEvasionCustom(ctx context.Context, lim *Limiter, ip string, port int, realDomain, sniMode, customSNI string, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	return VerifyTLSWithSNIEvasionECH(ctx, lim, ip, port, realDomain, sniMode, customSNI, ECHOptions{}, timeout, rootCAs)
}

func lookupProbeECH(ctx context.Context, echOpts ECHOptions, domain string, budget time.Duration) []byte {
	if echOpts.Lookup == nil || strings.TrimSpace(domain) == "" {
		return nil
	}
	if budget <= 0 || budget > 1200*time.Millisecond {
		budget = 800 * time.Millisecond
	}
	lCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cfg, err := echOpts.Lookup(lCtx, domain)
	if err != nil || len(cfg) == 0 {
		return nil
	}
	return cfg
}

// VerifyTLSWithSNIEvasionECH is like VerifyTLSWithSNIEvasionCustom with native ECH support
// for sniMode == "ech" and opportunistic ECH with clean fallback under sniMode == "auto".
func VerifyTLSWithSNIEvasionECH(ctx context.Context, lim *Limiter, ip string, port int, realDomain, sniMode, customSNI string, echOpts ECHOptions, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	customSNI = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(customSNI)), ".")
	normMode := strings.ToLower(strings.TrimSpace(sniMode))
	if normMode == "ech" {
		echCfg := lookupProbeECH(ctx, echOpts, realDomain, min(timeout, 2*time.Second))
		onRetry := func(retry []byte) {
			if echOpts.Update != nil {
				echOpts.Update(realDomain, retry, 5*time.Minute)
			}
		}
		return ProbeTLSWithECH(ctx, lim, ip, port, realDomain, echCfg, onRetry, timeout, rootCAs)
	}
	autoMode := false
	order := []string{"random", "empty", "fragment", "real"}
	var echCfg []byte
	switch normMode {
	case "empty", "none":
		order = []string{"empty"}
	case "random", "fake":
		order = []string{"random"}
	case "fragment", "passthrough":
		order = []string{"fragment"}
	case "real":
		order = []string{"real"}
	default:
		autoMode = true
		if echOpts.Lookup != nil {
			if cfg := lookupProbeECH(ctx, echOpts, realDomain, min(timeout/3, 800*time.Millisecond)); len(cfg) > 0 {
				echCfg = cfg
				order = []string{"ech", "random", "empty", "fragment", "real"}
			}
		}
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			return TLSResult{OK: false, Kind: TLSKindOther, Error: err.Error()}
		}
		defer lim.Release()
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
			// fallback cert mismatch, HTTP 421, or a strict-SNI TLS alert (e.g., Akamai unrecognized_name /
			// internal_error), the edge is alive and requires real SNI; do not starve fragment/real.
			if (mode == "fragment" || mode == "real") && isSNIRejectionError(last) {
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
			if idx == 0 && len(order) >= 3 {
				// Give the primary anti-SNI attempt half the total timeout (e.g. 1000ms of 2000ms)
				// instead of 1/3 or 1/4, so 300-450ms RTT edges do not time out on every slice.
				modeTimeout = rem / 2
			} else {
				modeTimeout = rem / time.Duration(modesLeft)
			}
			if modeTimeout < 200*time.Millisecond && rem >= 200*time.Millisecond {
				modeTimeout = 200 * time.Millisecond
			}
		}
		if (mode == "fragment" || mode == "real") && isSNIRejectionError(last) {
			minReal := min(timeout, 1500*time.Millisecond)
			if modeTimeout < minReal {
				modeTimeout = minReal
			}
		}
		var res TLSResult
		if mode == "ech" {
			onRetry := func(retry []byte) {
				if echOpts.Update != nil {
					echOpts.Update(realDomain, retry, 5*time.Minute)
				}
			}
			res = ProbeTLSWithECH(ctx, nil, ip, port, realDomain, echCfg, onRetry, modeTimeout, rootCAs)
		} else if mode == "real" {
			res = VerifyTLS(ctx, nil, ip, port, realDomain, modeTimeout, rootCAs)
		} else if mode == "fragment" {
			res = dialTLSMode(ctx, nil, ip, port, realDomain, false, true, modeTimeout, rootCAs)
		} else {
			wireSNI := ""
			if mode == "random" {
				if customSNI != "" {
					wireSNI = customSNI
				} else {
					wireSNI = randomProbeDecoySNI()
				}
			}
			res = dialTLSCustomVerify(ctx, nil, ip, port, wireSNI, realDomain, modeTimeout, rootCAs)
		}
		if res.OK {
			return res
		}
		last = res
		// Broken origin/edge HTTP errors (522/523/525/526/530) apply to the IP itself; abort retries early.
		if res.Kind == TLSKindHTTP && res.HTTPStatus != http.StatusMisdirectedRequest {
			break
		}
		// If fragmented real-SNI already triggered a DPI TCP reset, abort unfragmented real-SNI.
		if autoMode && mode == "fragment" && res.Kind == TLSKindReset {
			break
		}
		// Under "auto", if decoy SNI ("random") completed TLS cleanly without DPI reset/timeout
		// and returned a default fallback cert, HTTP 421, or strict-SNI TLS alert, promote "fragment" (then
		// "real") ahead of "empty" so strict-SNI edges succeed while still resisting SNI DPI.
		if autoMode && mode == "random" && isSNIRejectionError(res) && idx+1 < len(order) {
			order = append(append([]string(nil), order[:idx+1]...), "fragment", "real", "empty")
		}
	}
	return last
}

// VerifyTLSBatchWithSNIEvasion verifies a batch of domains against the same ip:port using
// anti-SNI evasion, starting with a single shared TLS handshake and strictly validating the
// returned certificate chain (SANs, intermediates, expiry, EKU, and name constraints) against
// every domain. Any domain not covered by the shared certificate falls back to per-domain
// verification when SNI-specific certificate selection applies.
func VerifyTLSBatchWithSNIEvasion(ctx context.Context, lim *Limiter, ip string, port int, domains []string, sniMode string, timeout time.Duration, rootCAs *x509.CertPool) []TLSResult {
	return VerifyTLSBatchWithSNIEvasionCustom(ctx, lim, ip, port, domains, sniMode, "", timeout, rootCAs)
}

// VerifyTLSBatchWithSNIEvasionCustom is like VerifyTLSBatchWithSNIEvasion with an optional custom decoy SNI.
func VerifyTLSBatchWithSNIEvasionCustom(ctx context.Context, lim *Limiter, ip string, port int, domains []string, sniMode, customSNI string, timeout time.Duration, rootCAs *x509.CertPool) []TLSResult {
	return VerifyTLSBatchWithSNIEvasionECH(ctx, lim, ip, port, domains, sniMode, customSNI, ECHOptions{}, timeout, rootCAs)
}

// VerifyTLSBatchWithSNIEvasionECH is like VerifyTLSBatchWithSNIEvasionCustom with native ECH
// support for sniMode == "ech" and opportunistic ECH with clean fallback under sniMode == "auto".
func VerifyTLSBatchWithSNIEvasionECH(ctx context.Context, lim *Limiter, ip string, port int, domains []string, sniMode, customSNI string, echOpts ECHOptions, timeout time.Duration, rootCAs *x509.CertPool) []TLSResult {
	if len(domains) == 0 {
		return nil
	}
	if len(domains) == 1 {
		return []TLSResult{VerifyTLSWithSNIEvasionECH(ctx, lim, ip, port, domains[0], sniMode, customSNI, echOpts, timeout, rootCAs)}
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	normMode := strings.ToLower(strings.TrimSpace(sniMode))
	if normMode == "ech" {
		results := make([]TLSResult, len(domains))
		var wg sync.WaitGroup
		for i, dom := range domains {
			wg.Add(1)
			go func(idx int, d string) {
				defer wg.Done()
				if ctx.Err() != nil {
					results[idx] = TLSResult{Kind: TLSKindTimeout, Error: ctx.Err().Error()}
					return
				}
				echCfg := lookupProbeECH(ctx, echOpts, d, min(timeout, 2*time.Second))
				onRetry := func(retry []byte) {
					if echOpts.Update != nil {
						echOpts.Update(d, retry, 5*time.Minute)
					}
				}
				results[idx] = ProbeTLSWithECH(ctx, lim, ip, port, d, echCfg, onRetry, timeout, rootCAs)
			}(i, dom)
		}
		wg.Wait()
		return results
	}
	// Under "auto", opportunistically try ECH for domains that publish an ECHConfigList; any
	// domain whose ECH attempt fails or has no ECH config falls back cleanly to standard batch SNI.
	var preResults []TLSResult
	if (normMode == "" || normMode == "auto") && echOpts.Lookup != nil {
		preResults = make([]TLSResult, len(domains))
		var remIdxs []int
		var remDoms []string
		echBudget := min(timeout/2, 1200*time.Millisecond)
		for i, dom := range domains {
			if ctx.Err() != nil {
				remIdxs = append(remIdxs, i)
				remDoms = append(remDoms, dom)
				continue
			}
			if echCfg := lookupProbeECH(ctx, echOpts, dom, min(echBudget/2, 600*time.Millisecond)); len(echCfg) > 0 {
				d := dom
				onRetry := func(retry []byte) {
					if echOpts.Update != nil {
						echOpts.Update(d, retry, 5*time.Minute)
					}
				}
				if res := ProbeTLSWithECH(ctx, lim, ip, port, dom, echCfg, onRetry, echBudget, rootCAs); res.OK {
					preResults[i] = res
					continue
				}
			}
			remIdxs = append(remIdxs, i)
			remDoms = append(remDoms, dom)
		}
		if len(remDoms) == 0 {
			return preResults
		}
		if len(remDoms) < len(domains) {
			subRes := VerifyTLSBatchWithSNIEvasionECH(ctx, lim, ip, port, remDoms, sniMode, customSNI, ECHOptions{}, timeout, rootCAs)
			for k, origIdx := range remIdxs {
				if k < len(subRes) {
					preResults[origIdx] = subRes[k]
				}
			}
			return preResults
		}
	}
	customSNI = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(customSNI)), ".")
	autoMode := false
	order := []string{"random", "empty", "fragment", "real"}
	switch normMode {
	case "empty", "none":
		order = []string{"empty"}
	case "random", "fake":
		order = []string{"random"}
	case "fragment", "passthrough":
		order = []string{"fragment"}
	case "real":
		order = []string{"real"}
	default:
		autoMode = true
	}

	results := make([]TLSResult, len(domains))
	heldSlot := false
	releaseSlot := func() {
		if heldSlot && lim != nil {
			heldSlot = false
			lim.Release()
		}
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			res := TLSResult{OK: false, Kind: TLSKindOther, Error: err.Error()}
			for i := range results {
				results[i] = res
			}
			return results
		}
		heldSlot = true
		defer releaseSlot()
	}
	deadline := time.Now().Add(timeout)
	var last TLSResult
	anyOK := false
	probedRealIdx := -1
	sawServerResponse := false
	sawRealReset := false
	fragmentSucceeded := false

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
			if (mode == "fragment" || mode == "real") && isSNIRejectionError(last) {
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
			if idx == 0 && len(order) >= 3 {
				modeTimeout = rem / 2
			} else {
				modeTimeout = rem / time.Duration(modesLeft)
			}
			if modeTimeout < 200*time.Millisecond && rem >= 200*time.Millisecond {
				modeTimeout = 200 * time.Millisecond
			}
		}
		if (mode == "fragment" || mode == "real") && isSNIRejectionError(last) {
			minReal := min(timeout, 1500*time.Millisecond)
			if modeTimeout < minReal {
				modeTimeout = minReal
			}
		}

		wireSNI := ""
		fragmentHello := false
		switch mode {
		case "random":
			if customSNI != "" {
				wireSNI = customSNI
			} else {
				wireSNI = randomProbeDecoySNI()
			}
		case "real", "fragment":
			targetIdx := 0
			for i := range domains {
				if !results[i].OK {
					targetIdx = i
					break
				}
			}
			wireSNI = domains[targetIdx]
			probedRealIdx = targetIdx
			fragmentHello = mode == "fragment"
		}

		batchRes, ok, certPresented, firstErr := dialTLSMultiVerify(ctx, nil, ip, port, wireSNI, domains, fragmentHello, modeTimeout, rootCAs)
		if (mode == "real" || mode == "fragment") && !ok && firstErr.Kind == TLSKindReset {
			sawRealReset = true
		}
		if certPresented || firstErr.Kind == TLSKindCert || firstErr.Kind == TLSKindAlert || firstErr.Kind == TLSKindHTTP {
			sawServerResponse = true
		}
		if ok {
			if mode == "fragment" {
				fragmentSucceeded = true
			}
			anyOK = true
			allCovered := true
			for i := range domains {
				if batchRes[i].OK && !results[i].OK {
					results[i] = batchRes[i]
				} else if !results[i].OK && results[i].Error == "" {
					results[i] = batchRes[i]
				}
				if !results[i].OK {
					allCovered = false
				}
			}
			if allCovered {
				return results
			}
			if firstErr.Error != "" {
				last = firstErr
			}
			continue
		}
		last = firstErr
		for i := range domains {
			if !results[i].OK {
				results[i] = batchRes[i]
			}
		}
		if firstErr.Kind == TLSKindHTTP && firstErr.HTTPStatus != http.StatusMisdirectedRequest {
			break
		}
		if autoMode && sawRealReset {
			break
		}
		if autoMode && idx == 0 && mode == "random" && isSNIRejectionError(firstErr) && len(order) >= 3 {
			order = []string{"random", "fragment", "real", "empty"}
		}
	}

	canUseRealSNI := autoMode || normMode == "real" || normMode == "fragment" || normMode == "passthrough"
	// Release the outer sequential slot before fanning out parallel per-domain verification to avoid deadlock when cap(lim)==1.
	releaseSlot()
	// If probing with real/fragment SNI already triggered a TCP reset (SNI DPI), abort parallel
	// per-domain real-SNI fanout so we do not hammer the peer into a DPI RST penalty window.
	if canUseRealSNI && !sawRealReset && ctx.Err() == nil && (anyOK || (last.Kind != TLSKindRefused && sawServerResponse && !(last.Kind == TLSKindHTTP && last.HTTPStatus != http.StatusMisdirectedRequest))) {
		var missing []int
		for i := range domains {
			if results[i].OK || i == probedRealIdx {
				continue
			}
			missing = append(missing, i)
		}
		if len(missing) > 0 {
			rem := time.Until(deadline)
			if minReal := min(timeout, 1500*time.Millisecond); rem < minReal {
				rem = minReal
			}
			useFragment := normMode == "fragment" || normMode == "passthrough" || (autoMode && fragmentSucceeded)
			var wg sync.WaitGroup
			for _, idx := range missing {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					if ctx.Err() != nil {
						return
					}
					if useFragment {
						results[i] = dialTLSMode(ctx, lim, ip, port, domains[i], false, true, rem, rootCAs)
					} else {
						results[i] = VerifyTLS(ctx, lim, ip, port, domains[i], rem, rootCAs)
					}
				}(idx)
			}
			wg.Wait()
		}
	}
	for i := range domains {
		if !results[i].OK && results[i].Error == "" {
			results[i] = last
		}
	}
	return results
}

func dialTLSMultiVerify(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	wireSNI string,
	domains []string,
	fragmentHello bool,
	timeout time.Duration,
	rootCAs *x509.CertPool,
) (results []TLSResult, anyOK bool, certPresented bool, firstErr TLSResult) {
	results = make([]TLSResult, len(domains))
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if lim != nil {
		if err := lim.Acquire(ctx); err != nil {
			res := TLSResult{OK: false, Kind: TLSKindOther, Error: err.Error()}
			for i := range results {
				results[i] = res
			}
			return results, false, false, res
		}
		defer lim.Release()
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := netguard.DialOutboundContext(dCtx, "", timeout, "tcp", addr)
	if err != nil {
		res := TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
		for i := range results {
			results[i] = res
		}
		return results, false, false, res
	}
	defer rawConn.Close()
	if dl, ok := dCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	perDomErr := make([]error, len(domains))
	anyValid := false
	tlsCfg := &tls.Config{
		ServerName:         wireSNI,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("upstream presented no certificates")
			}
			certs := make([]*x509.Certificate, 0, len(rawCerts))
			for _, raw := range rawCerts {
				c, perr := x509.ParseCertificate(raw)
				if perr != nil {
					return fmt.Errorf("parse upstream cert: %w", perr)
				}
				certs = append(certs, c)
			}
			certPresented = true
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			var firstVerifyErr error
			for i, rawDom := range domains {
				dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawDom)), ".")
				if dom == "" {
					perDomErr[i] = fmt.Errorf("upstream certificate verification skipped for empty domain")
					if firstVerifyErr == nil {
						firstVerifyErr = perDomErr[i]
					}
					continue
				}
				opts := x509.VerifyOptions{
					DNSName:       dom,
					Roots:         rootCAs,
					Intermediates: inter,
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				if _, verr := certs[0].Verify(opts); verr != nil {
					perDomErr[i] = fmt.Errorf("upstream certificate verification for %s failed: %w", dom, verr)
					if firstVerifyErr == nil {
						firstVerifyErr = perDomErr[i]
					}
				} else {
					anyValid = true
				}
			}
			if !anyValid {
				if firstVerifyErr != nil {
					return firstVerifyErr
				}
				return fmt.Errorf("upstream certificate matched none of the requested domains")
			}
			return nil
		},
	}
	var wireConn net.Conn = rawConn
	if fragmentHello {
		wireConn = &probeFragmentingConn{Conn: rawConn}
	}
	tlsConn := tls.Client(wireConn, tlsCfg)
	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		if certPresented {
			for i, verr := range perDomErr {
				if verr != nil {
					results[i] = TLSResult{OK: false, Kind: ClassifyTLSError(verr), Error: verr.Error()}
				} else {
					results[i] = TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
				}
			}
			return results, false, true, results[0]
		}
		res := TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
		for i := range results {
			results[i] = res
		}
		return results, false, false, res
	}
	latencyMs := float64(time.Since(tlsStart).Microseconds()) / 1000.0
	dl, _ := dCtx.Deadline()
	validMask := make([]bool, len(domains))
	for i, verr := range perDomErr {
		validMask[i] = verr == nil
	}
	httpStatuses := probeHTTPVhostBatchOnConn(tlsConn, domains, validMask, dl)
	for i, verr := range perDomErr {
		if verr == nil {
			code := httpStatuses[i]
			if IsBrokenVhostHTTPStatus(code) {
				results[i] = TLSResult{
					OK:         false,
					Kind:       TLSKindHTTP,
					LatencyMs:  latencyMs,
					HTTPStatus: code,
					Error:      fmt.Sprintf("upstream HTTP vhost error %d", code),
				}
				if firstErr.Error == "" {
					firstErr = results[i]
				}
			} else {
				results[i] = TLSResult{OK: true, LatencyMs: latencyMs, HTTPStatus: code}
				anyOK = true
			}
		} else {
			results[i] = TLSResult{OK: false, Kind: ClassifyTLSError(verr), Error: verr.Error()}
			if firstErr.Error == "" {
				firstErr = results[i]
			}
		}
	}
	return results, anyOK, certPresented, firstErr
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

	rawConn, err := netguard.DialOutboundContext(dCtx, "", timeout, "tcp", addr)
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
		NextProtos:            []string{"http/1.1"},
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
	latencyMs := float64(time.Since(tlsStart).Microseconds()) / 1000.0
	dl, _ := dCtx.Deadline()
	if code, ok := probeHTTPVhostOnConn(tlsConn, realDomain, dl); !ok {
		return TLSResult{
			OK:         false,
			Kind:       TLSKindHTTP,
			LatencyMs:  latencyMs,
			HTTPStatus: code,
			Error:      fmt.Sprintf("upstream HTTP vhost error %d", code),
		}
	} else {
		return TLSResult{
			OK:         true,
			LatencyMs:  latencyMs,
			HTTPStatus: code,
		}
	}
}

func dialTLS(ctx context.Context, lim *Limiter, ip string, port int, sni string, skipVerify bool, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
	return dialTLSMode(ctx, lim, ip, port, sni, skipVerify, false, timeout, rootCAs)
}

func dialTLSMode(ctx context.Context, lim *Limiter, ip string, port int, sni string, skipVerify, fragmentHello bool, timeout time.Duration, rootCAs *x509.CertPool) TLSResult {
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

	rawConn, err := netguard.DialOutboundContext(dCtx, "", timeout, "tcp", addr)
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
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
	}
	var wireConn net.Conn = rawConn
	if fragmentHello {
		wireConn = &probeFragmentingConn{Conn: rawConn}
	}
	tlsConn := tls.Client(wireConn, tlsCfg)
	// Measure only the TLS handshake itself so synthetic local TCP SYN-ACKs from
	// local TUN / transparent proxy adapters do not distort remote latency.
	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(dCtx); err != nil {
		return TLSResult{OK: false, Kind: ClassifyTLSError(err), Error: err.Error()}
	}
	latencyMs := float64(time.Since(tlsStart).Microseconds()) / 1000.0
	if !skipVerify && sni != "" {
		dl, _ := dCtx.Deadline()
		if code, ok := probeHTTPVhostOnConn(tlsConn, sni, dl); !ok {
			return TLSResult{
				OK:         false,
				Kind:       TLSKindHTTP,
				LatencyMs:  latencyMs,
				HTTPStatus: code,
				Error:      fmt.Sprintf("upstream HTTP vhost error %d", code),
			}
		} else {
			return TLSResult{
				OK:         true,
				LatencyMs:  latencyMs,
				HTTPStatus: code,
			}
		}
	}
	return TLSResult{
		OK:        true,
		LatencyMs: latencyMs,
	}
}

const (
	httpVhostCheckTimeout = 600 * time.Millisecond
	httpVhostMinBudget    = 80 * time.Millisecond
	httpVhostMaxHeaderLen = 8192
)

// probeHTTPVhostOnConn sends a lightweight HEAD / check on an already-established TLS connection
// and rejects only direct HTTP responses with broken edge/vhost status codes (421/522/523/525/526/530).
// Non-HTTP TLS endpoints, immediate closes, timeouts, and normal 2xx/3xx/401/403/404/405 responses pass gracefully.
func probeHTTPVhostOnConn(tlsConn *tls.Conn, domain string, outerDeadline time.Time) (int, bool) {
	statuses := probeHTTPVhostBatchOnConn(tlsConn, []string{domain}, []bool{true}, outerDeadline)
	code := statuses[0]
	if IsBrokenVhostHTTPStatus(code) {
		return code, false
	}
	return code, true
}

func probeHTTPVhostBatchOnConn(tlsConn *tls.Conn, domains []string, valid []bool, outerDeadline time.Time) map[int]int {
	out := make(map[int]int)
	if tlsConn == nil || len(domains) == 0 {
		return out
	}
	proto := tlsConn.ConnectionState().NegotiatedProtocol
	if proto != "" && proto != "http/1.1" {
		return out
	}
	var targetIdxs []int
	for i, d := range domains {
		if i < len(valid) && valid[i] && strings.TrimSpace(d) != "" {
			targetIdxs = append(targetIdxs, i)
		}
	}
	if len(targetIdxs) == 0 {
		return out
	}

	br := bufio.NewReaderSize(tlsConn, 4096)
	for pos, domIdx := range targetIdxs {
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domains[domIdx])), ".")
		if dom == "" || strings.ContainsAny(dom, "\r\n \t") {
			continue
		}
		now := time.Now()
		dl := now.Add(httpVhostCheckTimeout)
		if !outerDeadline.IsZero() && outerDeadline.Before(dl) {
			dl = outerDeadline
		}
		if dl.Sub(now) < httpVhostMinBudget {
			break
		}
		_ = tlsConn.SetDeadline(dl)

		connHdr := "keep-alive"
		if pos == len(targetIdxs)-1 {
			connHdr = "close"
		}
		reqStr := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetworkHelper-Core/%s\r\nConnection: %s\r\n\r\n", dom, buildinfo.Version, connHdr)
		if _, err := io.WriteString(tlsConn, reqStr); err != nil {
			break
		}
		statusLine, err := readBoundedLine(br, 512)
		if err != nil {
			break
		}
		code, ok := parseHTTPStatusLine(statusLine)
		if !ok {
			break
		}
		out[domIdx] = code
		if pos == len(targetIdxs)-1 {
			break
		}
		// Drain remaining HEAD response headers (HEAD never has a body) to check keep-alive eligibility.
		serverClose := false
		totalRead := len(statusLine)
		lines := 0
		for {
			line, lerr := readBoundedLine(br, 1024)
			if lerr != nil {
				serverClose = true
				break
			}
			totalRead += len(line)
			lines++
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				break
			}
			if totalRead > httpVhostMaxHeaderLen || lines > 64 {
				serverClose = true
				break
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "connection:") &&
				strings.Contains(strings.ToLower(trimmed), "close") {
				serverClose = true
			}
		}
		if serverClose {
			break
		}
	}
	return out
}

func readBoundedLine(br *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			return "", errors.New("line exceeds limit")
		}
		buf = append(buf, frag...)
		if err == nil {
			return string(buf), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", err
	}
}

func parseHTTPStatusLine(line string) (int, bool) {
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "HTTP/1.") {
		return 0, false
	}
	sp := strings.IndexByte(line, ' ')
	if sp < 0 || sp+4 > len(line) {
		return 0, false
	}
	rest := strings.TrimLeft(line[sp+1:], " ")
	if len(rest) < 3 {
		return 0, false
	}
	code, err := strconv.Atoi(rest[:3])
	if err != nil || code < 100 || code > 599 {
		return 0, false
	}
	return code, true
}

// ClassifyTLSError categorizes handshake errors to separate SNI DPI resets/timeouts from cert errors.
func ClassifyTLSError(err error) TLSErrorKind {
	if err == nil {
		return TLSKindNone
	}
	var echRej *tls.ECHRejectionError
	if errors.As(err, &echRej) {
		return TLSKindAlert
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
	if errors.Is(err, syscall.ECONNREFUSED) {
		return TLSKindRefused
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) {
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
		strings.Contains(msg, "forcibly closed") ||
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
// applying anti-SNI evasion (decoy/empty/fragmented wire SNI with strict X.509 verification
// against domain) so throughput probing succeeds on SNI-blocked targets in combined mode.
// Allows up to 2 safe same-host HTTPS redirects (staying pinned to ip:port) and falls back
// once from default /favicon.ico to https://{domain}/ on 404 or tiny (<512B) bodies.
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
	return MeasureThroughputWithSNICustom(ctx, lim, ip, port, domain, probeURL, budget, maxBytes, useSNIEvasion, sniMode, "", rootCAs)
}

// MeasureThroughputWithSNICustom is like MeasureThroughputWithSNI with an optional custom decoy SNI.
func MeasureThroughputWithSNICustom(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	domain, probeURL string,
	budget time.Duration,
	maxBytes int64,
	useSNIEvasion bool,
	sniMode, customSNI string,
	rootCAs *x509.CertPool,
) float64 {
	return MeasureThroughputWithSNIECH(ctx, lim, ip, port, domain, probeURL, budget, maxBytes, useSNIEvasion, sniMode, customSNI, ECHOptions{}, rootCAs)
}

// MeasureThroughputWithSNIECH is like MeasureThroughputWithSNICustom with native ECH support
// for sniMode == "ech" and opportunistic ECH fallback under sniMode == "auto".
func MeasureThroughputWithSNIECH(
	ctx context.Context,
	lim *Limiter,
	ip string,
	port int,
	domain, probeURL string,
	budget time.Duration,
	maxBytes int64,
	useSNIEvasion bool,
	sniMode, customSNI string,
	echOpts ECHOptions,
	rootCAs *x509.CertPool,
) float64 {
	trimmedProbeURL := strings.TrimSpace(probeURL)
	isDefaultFavicon := trimmedProbeURL == "" || trimmedProbeURL == "https://{domain}/favicon.ico"
	if trimmedProbeURL == "" {
		probeURL = "https://{domain}/favicon.ico"
	} else {
		probeURL = trimmedProbeURL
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
	hasDomainPlaceholder := strings.Contains(probeURL, "{domain}")
	targetURL := strings.ReplaceAll(probeURL, "{domain}", domain)
	parsedInitial, uerr := url.Parse(targetURL)
	if uerr != nil {
		return 0
	}
	if _, err := netguard.ValidateOutboundURL(targetURL, false); err != nil {
		return 0
	}
	expectedHost := strings.ToLower(parsedInitial.Hostname())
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

	customSNI = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(customSNI)), ".")
	autoMode := false
	modes := []string{"real"}
	var echCfg []byte
	if useSNIEvasion {
		switch strings.ToLower(strings.TrimSpace(sniMode)) {
		case "empty", "none":
			modes = []string{"empty"}
		case "random", "fake":
			modes = []string{"random"}
		case "fragment", "passthrough":
			modes = []string{"fragment"}
		case "ech":
			echCfg = lookupProbeECH(ctx, echOpts, domain, min(budget, 2*time.Second))
			if len(echCfg) == 0 {
				return 0
			}
			modes = []string{"ech"}
		case "real":
			modes = []string{"real"}
		default:
			autoMode = true
			modes = []string{"random", "empty", "fragment", "real"}
			if echOpts.Lookup != nil {
				if cfg := lookupProbeECH(ctx, echOpts, domain, min(budget/3, 800*time.Millisecond)); len(cfg) > 0 {
					echCfg = cfg
					modes = []string{"ech", "random", "empty", "fragment", "real"}
				}
			}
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

		var tlsCfg *tls.Config
		if mode == "ech" {
			tlsCfg = &tls.Config{
				ServerName:                     domain,
				RootCAs:                        rootCAs,
				NextProtos:                     []string{"http/1.1"},
				MinVersion:                     tls.VersionTLS13,
				EncryptedClientHelloConfigList: append([]byte(nil), echCfg...),
			}
		} else if mode == "real" || mode == "fragment" {
			tlsCfg = &tls.Config{
				ServerName: domain,
				RootCAs:    rootCAs,
				NextProtos: []string{"http/1.1"},
				MinVersion: tls.VersionTLS12,
			}
		} else {
			wireSNI := ""
			if mode == "random" {
				if customSNI != "" {
					wireSNI = customSNI
				} else {
					wireSNI = randomProbeDecoySNI()
				}
			}
			tlsCfg = &tls.Config{
				ServerName:            wireSNI,
				InsecureSkipVerify:    true,
				NextProtos:            []string{"http/1.1"},
				MinVersion:            tls.VersionTLS12,
				VerifyPeerCertificate: netguard.VerifyPeerCertificateForHost(domain, rootCAs),
			}
		}

		fragmentHello := mode == "fragment"
		isECHMode := mode == "ech"
		measureURL := func(rawURL string, perReqBudget time.Duration) (bytesRead int64, elapsed float64, statusCode int, err error) {
			reqCtx, cancel := context.WithTimeout(ctx, perReqBudget)
			defer cancel()
			safeDial := netguard.Policy{OutboundInterface: netguard.OutboundInterfaceFromContext(ctx)}.SafeDialContext(perReqBudget)
			// Use DialTLSContext so net/http.Transport does not overwrite an intentionally empty
			// TLS ServerName with the URL host in "empty" SNI evasion mode.
			tr := &http.Transport{
				Proxy:                 nil,
				DisableKeepAlives:     true,
				DisableCompression:    true,
				TLSHandshakeTimeout:   perReqBudget,
				ResponseHeaderTimeout: perReqBudget,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return safeDial(ctx, "tcp", pinnedAddr)
				},
				DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					conn, err := safeDial(ctx, "tcp", pinnedAddr)
					if err != nil {
						return nil, err
					}
					var wireConn net.Conn = conn
					if fragmentHello {
						wireConn = &probeFragmentingConn{Conn: conn}
					}
					cfgClone := tlsCfg.Clone()
					tlsConn := tls.Client(wireConn, cfgClone)
					if err := tlsConn.HandshakeContext(ctx); err != nil {
						_ = conn.Close()
						var echRej *tls.ECHRejectionError
						if isECHMode && errors.As(err, &echRej) && len(echRej.RetryConfigList) > 0 && ctx.Err() == nil {
							retryCfg := append([]byte(nil), echRej.RetryConfigList...)
							if echOpts.Update != nil {
								echOpts.Update(domain, retryCfg, 5*time.Minute)
							}
							retryRaw, rerr := safeDial(ctx, "tcp", pinnedAddr)
							if rerr != nil {
								return nil, err
							}
							retryTLSCfg := tlsCfg.Clone()
							retryTLSCfg.EncryptedClientHelloConfigList = retryCfg
							retryConn := tls.Client(retryRaw, retryTLSCfg)
							if herr := retryConn.HandshakeContext(ctx); herr != nil {
								_ = retryRaw.Close()
								return nil, herr
							}
							return retryConn, nil
						}
						return nil, err
					}
					return tlsConn, nil
				},
			}
			defer tr.CloseIdleConnections()

			req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
			if rerr != nil {
				return 0, 0, 0, rerr
			}
			if hasDomainPlaceholder {
				req.Host = domain
			}
			req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)

			client := &http.Client{
				Transport: tr,
				Timeout:   perReqBudget,
				CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
					if len(via) > 2 {
						return errors.New("stopped after 2 redirects")
					}
					if nextReq.URL == nil || !strings.EqualFold(nextReq.URL.Scheme, "https") {
						return errors.New("non-https redirect blocked")
					}
					if !strings.EqualFold(nextReq.URL.Hostname(), expectedHost) {
						return errors.New("cross-host redirect blocked")
					}
					if hasDomainPlaceholder {
						nextReq.Host = domain
					}
					nextReq.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)
					return nil
				},
			}
			resp, derr := client.Do(req)
			if derr != nil {
				return 0, 0, 0, derr
			}
			defer resp.Body.Close()

			statusCode = resp.StatusCode
			if statusCode < 200 || statusCode >= 300 {
				return 0, 0, statusCode, nil
			}
			bodyStart := time.Now()
			n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
			elapsed = time.Since(bodyStart).Seconds()
			if elapsed < 1e-4 {
				// Guard against coarse OS monotonic timer granularity on fast local/cached replies.
				elapsed = 1e-4
			}
			return n, elapsed, statusCode, nil
		}

		modeDeadline := time.Now().Add(modeBudget)
		n, elapsed, statusCode, err := measureURL(targetURL, modeBudget)
		if err != nil {
			kind := ClassifyTLSError(err)
			if autoMode && mode == "fragment" && kind == TLSKindReset {
				break
			}
			if autoMode && idx == 0 && mode == "random" && len(modes) >= 3 {
				if kind == TLSKindCert || kind == TLSKindAlert || isStrictSNIAlertMessage(err.Error()) {
					modes = []string{"random", "fragment", "real", "empty"}
				}
			}
			continue
		}

		if isDefaultFavicon && (statusCode == http.StatusNotFound || (statusCode >= 200 && statusCode < 300 && n < 512)) {
			if fbRem := time.Until(modeDeadline); fbRem >= 100*time.Millisecond && ctx.Err() == nil {
				fallbackURL := "https://" + domain + "/"
				if _, verr := netguard.ValidateOutboundURL(fallbackURL, false); verr == nil {
					fbN, fbElapsed, fbStatus, fbErr := measureURL(fallbackURL, fbRem)
					if fbErr == nil && fbStatus >= 200 && fbStatus < 300 && fbN > n {
						n = fbN
						elapsed = fbElapsed
						statusCode = fbStatus
					}
				}
			}
		}

		if statusCode >= 200 && statusCode < 300 && n > 0 {
			return float64(n) / elapsed
		}
	}
	return 0
}

var icmpRTTRegex = regexp.MustCompile(`(?i)(?:time|时间|時間|zeit|temps)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms`)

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
