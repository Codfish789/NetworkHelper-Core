package netprobe

import (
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

// probeFragmentWrites counts fragmented ClientHello writes performed by probeFragmentingConn (observed in tests).
var probeFragmentWrites atomic.Int64

// probeFragmentingConn splits the very first outgoing Write (the TLS ClientHello record) into
// two TCP segments at a randomized offset inside [5, 20] bytes to match proxy "fragment" mode.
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
	if tc, ok := f.Conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(true)
	}
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	split := 5 + int(rb[0])%16 // [5, 20]
	if split >= len(p) {
		split = len(p) / 2
	}
	if split < 1 {
		split = 1
	}
	probeFragmentWrites.Add(1)
	n1, err := f.Conn.Write(p[:split])
	if err != nil || n1 < split {
		return n1, err
	}
	n2, err := f.Conn.Write(p[split:])
	return n1 + n2, err
}

func randomProbeDecoySNI() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "edge-" + hex.EncodeToString(b[:]) + ".invalid"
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
	order := []string{"random", "empty", "fragment", "real"}
	switch strings.ToLower(strings.TrimSpace(sniMode)) {
	case "empty", "none":
		order = []string{"empty"}
	case "random", "fake":
		order = []string{"random"}
	case "fragment":
		order = []string{"fragment"}
	case "real":
		order = []string{"real"}
	default:
		autoMode = true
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
			// fallback cert mismatch or a strict-SNI TLS alert (e.g., Akamai unrecognized_name /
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
		if mode == "real" {
			res = VerifyTLS(ctx, nil, ip, port, realDomain, modeTimeout, rootCAs)
		} else if mode == "fragment" {
			res = dialTLSMode(ctx, nil, ip, port, realDomain, false, true, modeTimeout, rootCAs)
		} else {
			wireSNI := ""
			if mode == "random" {
				wireSNI = randomProbeDecoySNI()
			}
			res = dialTLSCustomVerify(ctx, nil, ip, port, wireSNI, realDomain, modeTimeout, rootCAs)
		}
		if res.OK {
			return res
		}
		last = res
		// If fragmented real-SNI already triggered a DPI TCP reset, abort unfragmented real-SNI.
		if autoMode && mode == "fragment" && res.Kind == TLSKindReset {
			break
		}
		// Under "auto", if decoy SNI ("random") completed TLS cleanly without DPI reset/timeout
		// and returned a default fallback cert or strict-SNI TLS alert, promote "fragment" (then
		// "real") ahead of "empty" so strict-SNI edges succeed while still resisting SNI DPI.
		if autoMode && idx == 0 && mode == "random" && isSNIRejectionError(res) && len(order) >= 3 {
			order = []string{"random", "fragment", "real", "empty"}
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
	if len(domains) == 0 {
		return nil
	}
	if len(domains) == 1 {
		return []TLSResult{VerifyTLSWithSNIEvasion(ctx, lim, ip, port, domains[0], sniMode, timeout, rootCAs)}
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	autoMode := false
	order := []string{"random", "empty", "fragment", "real"}
	normMode := strings.ToLower(strings.TrimSpace(sniMode))
	switch normMode {
	case "empty", "none":
		order = []string{"empty"}
	case "random", "fake":
		order = []string{"random"}
	case "fragment":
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
			wireSNI = randomProbeDecoySNI()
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
		if certPresented || firstErr.Kind == TLSKindCert || firstErr.Kind == TLSKindAlert {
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
		if autoMode && sawRealReset {
			break
		}
		if autoMode && idx == 0 && mode == "random" && isSNIRejectionError(firstErr) && len(order) >= 3 {
			order = []string{"random", "fragment", "real", "empty"}
		}
	}

	canUseRealSNI := autoMode || normMode == "real" || normMode == "fragment"
	// Release the outer sequential slot before fanning out parallel per-domain verification to avoid deadlock when cap(lim)==1.
	releaseSlot()
	// If probing with real/fragment SNI already triggered a TCP reset (SNI DPI), abort parallel
	// per-domain real-SNI fanout so we do not hammer the peer into a DPI RST penalty window.
	if canUseRealSNI && !sawRealReset && ctx.Err() == nil && (anyOK || (last.Kind != TLSKindRefused && sawServerResponse)) {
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
			useFragment := normMode == "fragment" || (autoMode && fragmentSucceeded)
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

	var netDialer net.Dialer
	rawConn, err := netDialer.DialContext(dCtx, "tcp", addr)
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
	for i, verr := range perDomErr {
		if verr == nil {
			results[i] = TLSResult{OK: true, LatencyMs: latencyMs}
			anyOK = true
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
	hasDomainPlaceholder := strings.Contains(probeURL, "{domain}")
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
		case "empty", "none":
			modes = []string{"empty"}
		case "random", "fake":
			modes = []string{"random"}
		case "fragment":
			modes = []string{"fragment"}
		case "real":
			modes = []string{"real"}
		default:
			autoMode = true
			modes = []string{"random", "empty", "fragment", "real"}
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
		if mode == "real" || mode == "fragment" {
			tlsCfg = &tls.Config{
				ServerName: domain,
				RootCAs:    rootCAs,
				NextProtos: []string{"http/1.1"},
				MinVersion: tls.VersionTLS12,
			}
		} else {
			wireSNI := ""
			if mode == "random" {
				wireSNI = randomProbeDecoySNI()
			}
			tlsCfg = &tls.Config{
				ServerName:            wireSNI,
				InsecureSkipVerify:    true,
				NextProtos:            []string{"http/1.1"},
				MinVersion:            tls.VersionTLS12,
				VerifyPeerCertificate: netguard.VerifyPeerCertificateForHost(domain, rootCAs),
			}
		}

		safeDial := netguard.SafeDialContext(modeBudget)
		fragmentHello := mode == "fragment"
		// Use DialTLSContext so net/http.Transport does not overwrite an intentionally empty
		// TLS ServerName with the URL host in "empty" SNI evasion mode.
		tr := &http.Transport{
			Proxy:                 nil,
			DisableKeepAlives:     true,
			DisableCompression:    true,
			TLSHandshakeTimeout:   modeBudget,
			ResponseHeaderTimeout: modeBudget,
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
				tlsConn := tls.Client(wireConn, tlsCfg.Clone())
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					_ = conn.Close()
					return nil, err
				}
				return tlsConn, nil
			},
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			tr.CloseIdleConnections()
			cancel()
			return 0
		}
		if hasDomainPlaceholder {
			req.Host = domain
		}
		req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)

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
		isRedirect := resp.StatusCode == http.StatusMovedPermanently ||
			resp.StatusCode == http.StatusFound ||
			resp.StatusCode == http.StatusSeeOther ||
			resp.StatusCode == http.StatusTemporaryRedirect ||
			resp.StatusCode == http.StatusPermanentRedirect
		if resp.StatusCode < 200 || resp.StatusCode >= 400 || isRedirect {
			_ = resp.Body.Close()
			tr.CloseIdleConnections()
			cancel()
			continue
		}
		bodyStart := time.Now()
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
		cancel()
		elapsed := time.Since(bodyStart).Seconds()
		if n > 0 {
			// Guard against coarse OS monotonic timer granularity on fast local/cached replies.
			if elapsed < 1e-4 {
				elapsed = 1e-4
			}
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
