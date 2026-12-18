package runtime

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func startMockTLSUpstream(t *testing.T, dnsNames []string, rejectRealSNI bool) (port int, rootCAs *x509.CertPool, closeFn func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	rejectSet := make(map[string]bool, len(dnsNames))
	for _, n := range dnsNames {
		rejectSet[strings.ToLower(n)] = true
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if rejectRealSNI && rejectSet[strings.ToLower(hello.ServerName)] {
				return nil, errors.New("simulated DPI reset for real SNI")
			}
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{tlsCert},
			}, nil
		},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(portStr)
	return p, pool, func() { _ = ln.Close() }
}

func TestResolveProxyListenInfo(t *testing.T) {
	cases := []struct {
		running  string
		cfg      string
		wantDial string
		wantHost string
		wantPort int
	}{
		{"localhost:8443", "", "127.0.0.1:8443", "localhost", 8443},
		{"[::]:8443", "", "[::1]:8443", "::", 8443},
		{"0.0.0.0:443", "", "127.0.0.1:443", "0.0.0.0", 443},
		{":8443", "", "127.0.0.1:8443", "", 8443},
		{"", "127.0.0.7:443", "127.0.0.7:443", "127.0.0.7", 443},
		{"127.0.0.1:0", "localhost:9443", "127.0.0.1:9443", "localhost", 9443},
		{"", "", "127.0.0.1:443", "127.0.0.1", 443},
	}
	for _, tc := range cases {
		dial, host, port := resolveProxyListenInfo(tc.running, tc.cfg)
		if dial != tc.wantDial || host != tc.wantHost || port != tc.wantPort {
			t.Errorf("resolveProxyListenInfo(%q, %q) = (%q, %q, %d), want (%q, %q, %d)",
				tc.running, tc.cfg, dial, host, port, tc.wantDial, tc.wantHost, tc.wantPort)
		}
	}
}

func TestCheckLoopbackDataPath(t *testing.T) {
	v4 := net.ParseIP("127.0.0.7")
	v4Primary := net.ParseIP("127.0.0.1")
	v6 := net.ParseIP("::1")

	cases := []struct {
		name    string
		entIP   net.IP
		host    string
		port    int
		red     v1.RedirectStatus
		wantOK  bool
		wantSub string
	}{
		{"direct 443 exact IP", v4, "127.0.0.7", 443, v1.RedirectStatus{}, true, ""},
		{"direct 443 IPv4 wildcard", v4, "0.0.0.0", 443, v1.RedirectStatus{}, true, ""},
		{"direct 443 IPv6 wildcard", v6, "::", 443, v1.RedirectStatus{}, true, ""},
		{"direct 443 localhost primary", v4Primary, "localhost", 443, v1.RedirectStatus{}, true, ""},
		{"direct 443 localhost non-primary without redirect", v4, "localhost", 443, v1.RedirectStatus{}, false, "does not match proxy listener"},
		{"non-443 without redirect", v4, "127.0.0.1", 8443, v1.RedirectStatus{Installed: false}, false, "OS port-443 redirect is not active"},
		{"non-443 with matching redirect", v4, "127.0.0.1", 8443, v1.RedirectStatus{Installed: true, LoopbackIP: "127.0.0.7", TargetPort: 8443}, true, ""},
		{"non-443 with mismatched redirect port", v4, "127.0.0.1", 8443, v1.RedirectStatus{Installed: true, LoopbackIP: "127.0.0.7", TargetPort: 9443}, false, "does not match loopback entry"},
		{"IPv4 entry vs IPv6 proxy", v4, "::", 443, v1.RedirectStatus{}, false, "IP family mismatch"},
		{"IPv6 entry vs IPv4 proxy", v6, "0.0.0.0", 443, v1.RedirectStatus{}, false, "IP family mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, errMsg := checkLoopbackDataPath(tc.entIP, tc.host, tc.port, tc.red)
			if ok != tc.wantOK {
				t.Fatalf("checkLoopbackDataPath = (%v, %q), want ok=%v", ok, errMsg, tc.wantOK)
			}
			if tc.wantSub != "" && !strings.Contains(errMsg, tc.wantSub) {
				t.Fatalf("expected error containing %q, got %q", tc.wantSub, errMsg)
			}
		})
	}
}

func newHealthTestDaemon(t *testing.T) (*Daemon, string) {
	t.Helper()
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	d.IPUpdater().Stop()
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(closeCtx)
	})
	return d, hostsFile
}

func TestRunHealthCheckLoopbackVerificationAndRecovery(t *testing.T) {
	d, _ := newHealthTestDaemon(t)
	ctx := context.Background()

	httpOff := "off"
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(false),
		SNIGuard:        boolPtr(true),
		LoopbackIP:      strPtr("127.0.0.7"),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
		ProxySNIMode:    strPtr("real"),
	}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		c.Probe.TLSCheck = true
		c.Probe.TimeoutMs = 1500
		return nil
	}); err != nil {
		t.Fatalf("configure test flags: %v", err)
	}

	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	proxyPort := resolveProxyListenPort(d.proxySrv.Status().Listen, "")

	upstreamPort, rootCAs, closeUpstream := startMockTLSUpstream(t, []string{"steamcommunity.com", "store.steampowered.com"}, false)
	defer closeUpstream()

	var proxyProbes atomic.Int32
	d.healthProxyProbeFn = func(ctx context.Context, addr string, timeout time.Duration) (bool, float64) {
		proxyProbes.Add(1)
		return probeLoopbackProxyTCP(ctx, addr, timeout)
	}
	d.redirectStatusFn = func(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
		return v1.RedirectStatus{
			Supported:  true,
			Needed:     true,
			Installed:  true,
			LoopbackIP: "127.0.0.7",
			TargetPort: proxyPort,
		}
	}
	d.healthUpstreamPort = upstreamPort
	d.healthTLSRootCAs = rootCAs
	d.healthAllowLoopbackUpstreams = true
	d.healthCandidatesFn = func(ctx context.Context, domain string) ([]string, error) {
		if domain == "steamcommunity.com" || domain == "store.steampowered.com" {
			return []string{"127.0.0.1"}, nil
		}
		return nil, nil
	}

	cfg, _ := d.cfgStore.Snapshot()
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "steamcommunity.com", RuleID: "steam-community"},
		{IP: "127.0.0.7", Domain: "store.steampowered.com", RuleID: "steam-store"},
	}, "", false); err != nil {
		t.Fatalf("hosts Apply: %v", err)
	}

	// 1. Healthy end-to-end loopback check: proxy probed ONCE even for 2 entries!
	rep, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck: %v", err)
	}
	if got := proxyProbes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 local proxy probe per RunHealthCheck, got %d", got)
	}
	if rep.Total != 2 || rep.Healthy != 2 || rep.Unhealthy != 0 {
		t.Fatalf("expected 2/2 healthy loopback entries, got healthy=%d unhealthy=%d items=%+v", rep.Healthy, rep.Unhealthy, rep.Items)
	}
	for _, it := range rep.Items {
		if !it.LoopbackOnly || !it.TCPReachable || !it.TLSValid || !it.Healthy {
			t.Fatalf("unexpected loopback health item: %+v", it)
		}
	}

	// 2. Missing OS redirect on non-443 proxy port must fail health check with actionable error.
	d.redirectStatusFn = func(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
		return v1.RedirectStatus{Supported: true, Needed: true, Installed: false, LoopbackIP: "127.0.0.7", TargetPort: proxyPort}
	}
	repNoRedir, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (no redirect): %v", err)
	}
	if repNoRedir.Healthy != 0 || repNoRedir.Unhealthy != 2 {
		t.Fatalf("expected 0/2 healthy without active redirect, got %+v", repNoRedir)
	}
	if !strings.Contains(repNoRedir.Items[0].Error, "redirect is not active") {
		t.Fatalf("expected actionable redirect error, got %q", repNoRedir.Items[0].Error)
	}

	// Restore active redirect for remaining checks.
	d.redirectStatusFn = func(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
		return v1.RedirectStatus{Supported: true, Needed: true, Installed: true, LoopbackIP: "127.0.0.7", TargetPort: proxyPort}
	}

	// 3. Domain missing from active proxy allowlist must be marked unhealthy.
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "unlisted-domain.invalid", RuleID: "unknown"},
	}, "", false); err != nil {
		t.Fatalf("hosts Apply unlisted: %v", err)
	}
	repUnlisted, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (unlisted): %v", err)
	}
	if repUnlisted.Unhealthy != 1 || repUnlisted.Items[0].Error != "domain not in active proxy allowlist" {
		t.Fatalf("expected allowlist rejection, got %+v", repUnlisted.Items)
	}

	// 4. Empty / unroutable upstream candidates must be marked unhealthy.
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "steamcommunity.com", RuleID: "steam-community"},
	}, "", false); err != nil {
		t.Fatalf("hosts Apply steam: %v", err)
	}
	d.healthAllowLoopbackUpstreams = false
	d.healthCandidatesFn = func(ctx context.Context, domain string) ([]string, error) {
		return []string{"127.0.0.1", "10.0.0.1"}, nil
	}
	repNoCands, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (no routable cands): %v", err)
	}
	if repNoCands.Unhealthy != 1 || repNoCands.Items[0].Error != "no routable upstream IP candidates" {
		t.Fatalf("expected no routable candidates error, got %+v", repNoCands.Items)
	}

	// 5. Dead upstream edge IP must fail health check AND trigger Scheduler.executeHealth recovery!
	d.healthAllowLoopbackUpstreams = true
	d.healthCandidatesFn = func(ctx context.Context, domain string) ([]string, error) {
		return []string{"127.0.0.1"}, nil
	}
	closeUpstream() // kill upstream listener

	repDead, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (dead upstream): %v", err)
	}
	if repDead.Unhealthy != 1 || repDead.Items[0].Healthy || repDead.Items[0].TCPReachable {
		t.Fatalf("expected dead upstream to be unhealthy, got %+v", repDead.Items)
	}

	// Verify Scheduler.executeHealth detects the dead loopback upstream and invokes executeRefresh recovery.
	beforeRuns := d.Scheduler().Status().RunCount
	// Disable all rules so recovery refresh doesn't do real internet probes and finishes immediately.
	rules, _, _ := d.RuleStore().Snapshot()
	for _, r := range rules {
		if r.Enabled {
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: boolPtr(false)})
		}
	}

	d.Scheduler().healthFailureThreshold = 1
	d.Scheduler().executeHealth(ctx, time.Hour, time.NewTicker(time.Hour))
	st := d.Scheduler().Status()
	if st.RunCount <= beforeRuns {
		t.Fatalf("expected Scheduler.executeHealth to trigger recovery refresh (runCount %d -> %d)", beforeRuns, st.RunCount)
	}
	if !st.NextRefreshAt.IsZero() {
		t.Fatalf("CORE-L2: expected NextRefreshAt to remain zero when scheduler is stopped, got %v", st.NextRefreshAt)
	}
	foundUnhealthy := false
	for _, ev := range st.RecentEvents {
		if ev.Kind == "unhealthy" {
			foundUnhealthy = true
			break
		}
	}
	if !foundUnhealthy {
		t.Fatalf("expected scheduler to record 'unhealthy' event, got %+v", st.RecentEvents)
	}
	warnLogs := d.Logs().Query("warn", 20, 0)
	foundWarn := false
	for _, le := range warnLogs {
		if le.Component == "scheduler" && strings.Contains(le.Message, "unhealthy") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected scheduler warn log detailing unhealthy entries, got %+v", warnLogs)
	}

	// 6. Stopped proxy must report loopback entry unhealthy immediately.
	if err := d.proxySrv.Stop(); err != nil {
		t.Fatalf("proxySrv.Stop: %v", err)
	}
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "steamcommunity.com", RuleID: "steam-community"},
	}, "", false); err != nil {
		t.Fatalf("re-apply hosts for stopped-proxy test: %v", err)
	}
	repStopped, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (proxy stopped): %v", err)
	}
	if repStopped.Total != 1 || repStopped.Healthy != 0 || repStopped.Unhealthy != 1 {
		t.Fatalf("expected 0/1 healthy when proxy stopped, got %+v", repStopped)
	}
}

func TestRunHealthCheckLoopbackSNIEvasionCompatibility(t *testing.T) {
	d, _ := newHealthTestDaemon(t)
	ctx := context.Background()

	// Upstream rejects handshakes containing real SNI ("steamcommunity.com") to simulate DPI reset,
	// while accepting empty/decoy SNI and presenting a valid cert for steamcommunity.com.
	upstreamPort, rootCAs, closeUpstream := startMockTLSUpstream(t, []string{"steamcommunity.com"}, true)
	defer closeUpstream()

	httpOff := "off"
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   boolPtr(false),
		SNIGuard:        boolPtr(true),
		LoopbackIP:      strPtr("127.0.0.7"),
		ProxyListen:     strPtr("127.0.0.1:0"),
		ProxyHTTPListen: &httpOff,
		ProxySNIMode:    strPtr("auto"),
	}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Hosts.FlushDNS = false
		c.Probe.TLSCheck = true
		c.Probe.TimeoutMs = 1500
		return nil
	}); err != nil {
		t.Fatalf("configure TLS check: %v", err)
	}

	if err := d.StartProxy(); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	proxyPort := resolveProxyListenPort(d.proxySrv.Status().Listen, "")

	d.redirectStatusFn = func(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
		return v1.RedirectStatus{Supported: true, Needed: true, Installed: true, LoopbackIP: "127.0.0.7", TargetPort: proxyPort}
	}
	d.healthUpstreamPort = upstreamPort
	d.healthTLSRootCAs = rootCAs
	d.healthAllowLoopbackUpstreams = true
	d.healthCandidatesFn = func(ctx context.Context, domain string) ([]string, error) {
		return []string{"127.0.0.1"}, nil
	}

	cfg, _ := d.cfgStore.Snapshot()
	if err := d.hostsMgr.Apply(ctx, cfg.Hosts.Tag, []v1.HostsEntry{
		{IP: "127.0.0.7", Domain: "steamcommunity.com", RuleID: "steam-community"},
	}, "", false); err != nil {
		t.Fatalf("hosts Apply: %v", err)
	}

	// SNI evasion modes ("auto", "empty", "random") must pass even when real SNI is reset by DPI.
	for _, mode := range []string{"auto", "empty", "random"} {
		if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{ProxySNIMode: strPtr(mode)}); err != nil {
			t.Fatalf("UpdateConfig sniMode=%s: %v", mode, err)
		}
		// RestartProxy changes ephemeral port; update mocked redirect target port.
		proxyPort = resolveProxyListenPort(d.proxySrv.Status().Listen, "")
		d.redirectStatusFn = func(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
			return v1.RedirectStatus{Supported: true, Needed: true, Installed: true, LoopbackIP: "127.0.0.7", TargetPort: proxyPort}
		}
		rep, err := d.RunHealthCheck(ctx, nil)
		if err != nil {
			t.Fatalf("RunHealthCheck (sniMode=%s): %v", mode, err)
		}
		if rep.Healthy != 1 || !rep.Items[0].TLSValid {
			t.Fatalf("sniMode=%s: expected healthy with TLSValid=true, got %+v", mode, rep.Items)
		}
	}

	// Real SNI mode (e.g. manual proxy mode without SNIGuard auto-coercion) must fail when real SNI is rejected by DPI.
	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.SNIGuard = false
		c.Proxy.Enabled = true
		c.Proxy.SNIMode = "real"
		return nil
	}); err != nil {
		t.Fatalf("set sniMode=real: %v", err)
	}
	if err := d.RestartProxy(); err != nil {
		t.Fatalf("RestartProxy (sniMode=real): %v", err)
	}
	proxyPort = resolveProxyListenPort(d.proxySrv.Status().Listen, "")
	d.redirectStatusFn = func(ctx context.Context, cfg v1.Config) v1.RedirectStatus {
		return v1.RedirectStatus{Supported: true, Needed: true, Installed: true, LoopbackIP: "127.0.0.7", TargetPort: proxyPort}
	}
	repReal, err := d.RunHealthCheck(ctx, nil)
	if err != nil {
		t.Fatalf("RunHealthCheck (sniMode=real): %v", err)
	}
	if repReal.Unhealthy != 1 || repReal.Items[0].Healthy || repReal.Items[0].TLSValid {
		t.Fatalf("sniMode=real: expected unhealthy on DPI-blocked real SNI, got %+v", repReal.Items)
	}
}

func TestLooksLikeSyntheticLocalTCPBatchDetectsTCPICMPRatio(t *testing.T) {
	// Simulates a local TUN proxy (e.g. 198.18.0.1) returning 11-14ms TCP SYN-ACKs
	// against remote edges whose real ICMP RTT is ~300ms.
	tunBatch := []v1.CandidateMetric{
		{IP: "23.35.102.114", TCPReachable: true, TCPLatencyMs: 11.4, ICMPLatencyMs: 320},
		{IP: "184.26.172.21", TCPReachable: true, TCPLatencyMs: 11.8, ICMPLatencyMs: 310},
		{IP: "104.86.110.1", TCPReachable: true, TCPLatencyMs: 12.1, ICMPLatencyMs: 295},
		{IP: "23.32.240.1", TCPReachable: true, TCPLatencyMs: 12.5, ICMPLatencyMs: 340},
	}
	if !looksLikeSyntheticLocalTCPBatch(tunBatch) {
		t.Fatalf("expected 12ms TCP vs 315ms ICMP batch to be classified as synthetic local TUN")
	}

	// Normal direct internet connection where TCP RTT roughly tracks ICMP RTT must not trigger.
	normalBatch := []v1.CandidateMetric{
		{IP: "23.35.102.114", TCPReachable: true, TCPLatencyMs: 32.0, ICMPLatencyMs: 31.0},
		{IP: "184.26.172.21", TCPReachable: true, TCPLatencyMs: 34.0, ICMPLatencyMs: 33.0},
		{IP: "23.33.37.237", TCPReachable: true, TCPLatencyMs: 35.0, ICMPLatencyMs: 34.0},
		{IP: "23.35.100.199", TCPReachable: true, TCPLatencyMs: 33.0, ICMPLatencyMs: 32.0},
	}
	if looksLikeSyntheticLocalTCPBatch(normalBatch) {
		t.Fatalf("did not expect normal direct batch (TCP ~ ICMP) to be classified as synthetic local TUN")
	}
}

func TestVerifyTLSBatchDoesNotStarveDirectDNSBehindCDNSeeds(t *testing.T) {
	d, _ := newHealthTestDaemon(t)
	ctx := context.Background()
	lim := d.currentLimiter()

	// 4 synthetic CDN seeds ranked ahead of 2 real DNS candidates, with maxProbes=3.
	metrics := []v1.CandidateMetric{
		{IP: "198.51.100.1", Source: "akamai", TCPReachable: true, TCPLatencyMs: 10.0},
		{IP: "198.51.100.2", Source: "akamai", TCPReachable: true, TCPLatencyMs: 11.0},
		{IP: "198.51.100.3", Source: "akamai", TCPReachable: true, TCPLatencyMs: 12.0},
		{IP: "198.51.100.4", Source: "akamai", TCPReachable: true, TCPLatencyMs: 13.0},
		{IP: "198.51.100.10", Source: "dns", TCPReachable: true, TCPLatencyMs: 25.0},
		{IP: "198.51.100.11", Source: "static", TCPReachable: true, TCPLatencyMs: 26.0},
	}
	// Cancel context before dialing so verifyTLSBatch marks selected entries TLSChecked=true instantly without network I/O.
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	d.verifyTLSBatch(cCtx, lim, metrics, []string{"example.test"}, 443, 3, 50*time.Millisecond, true, "auto")
	if !metrics[4].TLSChecked || !metrics[5].TLSChecked {
		t.Fatalf("expected dns/static candidates past maxProbes to still be TLS-checked; got dns=%v static=%v", metrics[4].TLSChecked, metrics[5].TLSChecked)
	}
}

func TestBuiltinSteamCommunityResolveDomains(t *testing.T) {
	d, _ := newHealthTestDaemon(t)
	rules, _, _ := d.RuleStore().Snapshot()
	var sc *v1.Rule
	for i := range rules {
		if rules[i].ID == "steam-community" {
			sc = &rules[i]
			break
		}
	}
	if sc == nil {
		t.Fatal("builtin steam-community rule not found")
	}
	if len(sc.ResolveDomains) < 3 || sc.ResolveDomains[0] != "counter-strike.net" || sc.ResolveDomains[1] != "teamfortress.com" {
		t.Fatalf("expected steam-community resolveDomains to prioritize unpoisoned Valve Akamai hostnames, got %v", sc.ResolveDomains)
	}
}
