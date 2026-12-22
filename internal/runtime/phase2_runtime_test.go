package runtime

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func newPhase2TestDaemon(t *testing.T) (*Daemon, string) {
	t.Helper()
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	})
	return d, hostsFile
}

func TestPerRuleOverridesWildcardsAndPassthroughApply(t *testing.T) {
	d, hostsFile := newPhase2TestDaemon(t)
	ctx := context.Background()

	// Disable all builtin rules to isolate our test rules cleanly.
	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("ToggleGroup disable: %v", err)
	}

	tlsFalse := false
	wildRule := v1.Rule{
		ID:             "phase2-wild",
		Name:           "Wildcard Passthrough Rule",
		Group:          "Test",
		Enabled:        true,
		Domains:        []string{"*.wild.example.test", "exact.wild.example.test"},
		ExcludeDomains: []string{"excluded.wild.example.test"},
		StaticIPs:      []string{"93.184.216.34"},
		Port:           8443,
		SNIMode:        "passthrough",
		Mode:           "combined",
		PreferFamily:   "ipv4",
		TLSCheck:       &tlsFalse,
		CDNProvider:    "fastly",
		CustomSNI:      "decoy.example.net",
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, wildRule); err != nil {
		t.Fatalf("Upsert wildRule: %v", err)
	}

	// Verify DomainPolicyForDomain & UpstreamPortForDomain honor wildcards and ExcludeDomains.
	pol := d.DomainPolicyForDomain("cdn.wild.example.test")
	if pol.SNIMode != "passthrough" || pol.CustomSNI != "decoy.example.net" {
		t.Fatalf("unexpected DomainPolicyForDomain for wildcard match: %+v", pol)
	}
	if p := d.UpstreamPortForDomain("cdn.wild.example.test"); p != 8443 {
		t.Fatalf("expected port 8443 for wildcard match, got %d", p)
	}
	// Excluded subdomain must NOT match the rule.
	if exPol := d.DomainPolicyForDomain("excluded.wild.example.test"); exPol.SNIMode != "" || exPol.CustomSNI != "" {
		t.Fatalf("excluded domain should not receive rule policy, got %+v", exPol)
	}
	if p := d.UpstreamPortForDomain("excluded.wild.example.test"); p != 443 {
		t.Fatalf("excluded domain should fall back to port 443, got %d", p)
	}

	// Switch daemon into global SNI Guard + Hosts Optimize (combined) with passthrough mode (no CA needed!).
	sniModePass := "passthrough"
	sniGuardOn := true
	hostsOptOn := true
	listen := "127.0.0.1:0"
	httpOff := config.ProxyHTTPOff
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		HostsOptimize:   &hostsOptOn,
		SNIGuard:        &sniGuardOn,
		ProxySNIMode:    &sniModePass,
		ProxyListen:     &listen,
		ProxyHTTPListen: &httpOff,
	}); err != nil {
		t.Fatalf("UpdateConfig passthrough: %v", err)
	}

	// Stub TCP measurement so DirectApply completes deterministically offline,
	// while also asserting that per-rule CDNProvider:"fastly" injected Fastly pool seeds.
	var sawFastlySeed atomic.Bool
	d.measureSeedBatchFn = func(_ context.Context, seeds []candSeed, _ int) []v1.CandidateMetric {
		out := make([]v1.CandidateMetric, len(seeds))
		for i, s := range seeds {
			lat := 25.0
			if s.source == netprobe.CDNProviderFastly {
				sawFastlySeed.Store(true)
			}
			if s.ip == "93.184.216.34" {
				lat = 10.0
			}
			out[i] = v1.CandidateMetric{
				IP:           s.ip,
				Family:       netprobe.IPFamily(s.ip),
				Source:       s.source,
				TCPReachable: true,
				TCPLatencyMs: lat,
				TCPSuccesses: 4,
				TCPAttempts:  4,
				PacketLoss:   0,
			}
		}
		return out
	}

	out, err := d.DirectApply(ctx, v1.ProbeJobRequest{RuleIDs: []string{wildRule.ID}, Fresh: true}, nil)
	if err != nil {
		t.Fatalf("DirectApply failed: %v", err)
	}
	if !sawFastlySeed.Load() {
		t.Fatal("expected per-rule CDNProvider:\"fastly\" to inject Fastly pool candidates")
	}
	// Passthrough mode should emit NO "Local Root CA is not installed" warning!
	for _, w := range out.Warnings {
		if strings.Contains(w, "Root CA") {
			t.Fatalf("unexpected CA warning in zero-MITM passthrough mode: %q", w)
		}
	}

	// Hosts file must contain exact.wild.example.test and MUST NOT contain *.wild.example.test.
	cfgSnap, _ := d.ConfigStore().Snapshot()
	hSt := d.hostsMgr.Inspect(cfgSnap.Hosts)
	foundExact := false
	for _, e := range hSt.Entries {
		if e.Domain == "exact.wild.example.test" && e.IP == "127.0.0.1" {
			foundExact = true
		}
		if strings.HasPrefix(e.Domain, "*.") {
			t.Fatalf("wildcard entry %q must never be written to hosts", e.Domain)
		}
	}
	if !foundExact {
		rawHosts, _ := os.ReadFile(hostsFile)
		t.Fatalf("expected exact.wild.example.test in hosts:\n%s", string(rawHosts))
	}
	rawHosts, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	if strings.Contains(string(rawHosts), "*.wild.example.test") {
		t.Fatalf("wildcard pattern must never appear in hosts:\n%s", string(rawHosts))
	}

	// OptimizedUpstreams should preserve wildcard key so proxy & localdns resolve wildcard subdomains.
	up := d.OptimizedUpstreams()
	if len(up["*.wild.example.test"]) == 0 || up["*.wild.example.test"][0] != "93.184.216.34" {
		t.Fatalf("expected optimizedUpstreams wildcard key populated, got %+v", up)
	}

	// LookupLocalDNS returns 127.0.0.1 for matched wildcard subdomain and misses excluded subdomain.
	addrs, matched := d.LookupLocalDNS("sub.wild.example.test")
	if !matched || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected LookupLocalDNS wildcard hit -> 127.0.0.1, got addrs=%v matched=%v", addrs, matched)
	}
	if _, exMatched := d.LookupLocalDNS("excluded.wild.example.test"); exMatched {
		t.Fatal("expected LookupLocalDNS to exclude excluded.wild.example.test")
	}

	// Doctor report should skip CA warnings when running passthrough-only.
	doc := d.RunDoctor(ctx)
	for _, it := range doc.Items {
		if (it.ID == "ca-files" || it.ID == "ca-trust") && (it.Status == "warn" || it.Status == "fail") {
			t.Fatalf("doctor should not warn/fail on %s in passthrough-only mode: %+v", it.ID, it)
		}
	}
}

func TestNetWatchDebouncedAutoReprobe(t *testing.T) {
	origDebounce := netWatchReprobeDebounce
	origCooldown := netWatchReprobeCooldown
	netWatchReprobeDebounce = 40 * time.Millisecond
	netWatchReprobeCooldown = 250 * time.Millisecond
	defer func() {
		netWatchReprobeDebounce = origDebounce
		netWatchReprobeCooldown = origCooldown
	}()

	d, hostsFile := newPhase2TestDaemon(t)
	var reprobeCount atomic.Int32
	reprobeCh := make(chan string, 8)
	d.netWatch.mu.Lock()
	d.netWatch.reprobeFn = func(_ context.Context, reason string) {
		reprobeCount.Add(1)
		reprobeCh <- reason
	}
	d.netWatch.mu.Unlock()

	// 1. With hosts.entryCount == 0, interface change MUST NOT trigger re-probe.
	d.onNetworkChanged("interface_change")
	select {
	case r := <-reprobeCh:
		t.Fatalf("expected no re-probe when hosts.entryCount == 0, got %q", r)
	case <-time.After(100 * time.Millisecond):
	}

	// 2. Seed managed hosts entries using the daemon's configured hosts tag so hosts.entryCount > 0.
	cfgSnap, _ := d.ConfigStore().Snapshot()
	managed := "127.0.0.1 localhost\n#" + cfgSnap.Hosts.Tag + "-start\n93.184.216.34 example.test\n#" + cfgSnap.Hosts.Tag + "-end\n"
	if err := os.WriteFile(hostsFile, []byte(managed), 0o644); err != nil {
		t.Fatalf("write managed hosts: %v", err)
	}

	// Burst of 4 rapid interface_change events must debounce into exactly 1 re-probe.
	for i := 0; i < 4; i++ {
		d.onNetworkChanged("interface_change")
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case reason := <-reprobeCh:
		if reason != "interface_change" {
			t.Fatalf("unexpected reason %q", reason)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected debounced re-probe to fire after interface_change burst")
	}
	time.Sleep(80 * time.Millisecond)
	if got := reprobeCount.Load(); got != 1 {
		t.Fatalf("expected burst debounced to exactly 1 re-probe, got %d", got)
	}

	// 3. Another change immediately within cooldown (250ms) must be suppressed.
	d.onNetworkChanged("interface_change")
	select {
	case r := <-reprobeCh:
		t.Fatalf("expected cooldown to suppress re-probe, got %q", r)
	case <-time.After(100 * time.Millisecond):
	}

	// 4. Wait out cooldown, start an active job, trigger interface change -> must NOT overlap active job.
	time.Sleep(220 * time.Millisecond)
	jobGate := make(chan struct{})
	if _, err := d.Jobs().Start("probe", "test", "", "block", func(ctx context.Context, _ JobReporter) (any, error) {
		select {
		case <-jobGate:
		case <-ctx.Done():
		}
		return nil, nil
	}); err != nil {
		t.Fatalf("start blocking job: %v", err)
	}
	d.onNetworkChanged("wake_and_interface_change")
	select {
	case r := <-reprobeCh:
		close(jobGate)
		t.Fatalf("expected re-probe skipped while active job running, got %q", r)
	case <-time.After(100 * time.Millisecond):
	}
	close(jobGate)
	d.Jobs().WaitAll(2 * time.Second)

	// 5. Now with no active job and cooldown elapsed, trigger succeeds cleanly.
	d.onNetworkChanged("wake_and_interface_change")
	select {
	case reason := <-reprobeCh:
		if reason != "wake_and_interface_change" {
			t.Fatalf("unexpected reason %q", reason)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected re-probe to fire after job finished")
	}
}

func TestDiagnoseDomainValidationAndVerdicts(t *testing.T) {
	d, _ := newPhase2TestDaemon(t)
	ctx := context.Background()

	// 1. Validation: reject private IPs, wildcards, localhost, reserved TLDs, empty.
	badDomains := []string{
		"",
		"127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"::1",
		"localhost",
		"*.github.com",
		"printer.local",
		"http://github.com",
	}
	for _, dom := range badDomains {
		if _, err := d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: dom}); err == nil {
			t.Errorf("DiagnoseDomain(%q) expected validation error, got nil", dom)
		}
	}

	// 2. dns_failed verdict
	d.diagnoseResolveFn = func(_ context.Context, _ string, _ bool) ([]string, error) {
		return nil, errors.New("upstream NXDOMAIN")
	}
	rep, err := d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "missing.example.com"})
	if err != nil {
		t.Fatalf("DiagnoseDomain dns_failed err: %v", err)
	}
	if rep.Verdict != "dns_failed" || rep.RecommendedAction != "check_network" {
		t.Fatalf("unexpected dns_failed report: %+v", rep)
	}

	// 3. tcp_unreachable verdict
	d.diagnoseResolveFn = func(_ context.Context, _ string, _ bool) ([]string, error) {
		return []string{"93.184.216.34"}, nil
	}
	d.diagnoseTCPFn = func(_ context.Context, _ string, _ int, _ time.Duration) netprobe.TCPMeasurement {
		return netprobe.TCPMeasurement{Reachable: false, Attempts: 2}
	}
	rep, err = d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "dead.example.com"})
	if err != nil {
		t.Fatalf("DiagnoseDomain tcp_unreachable err: %v", err)
	}
	if rep.Verdict != "tcp_unreachable" {
		t.Fatalf("unexpected tcp_unreachable report: %+v", rep)
	}

	// 4. healthy verdict
	d.diagnoseTCPFn = func(_ context.Context, _ string, _ int, _ time.Duration) netprobe.TCPMeasurement {
		return netprobe.TCPMeasurement{Reachable: true, MedianMs: 18.5, Successes: 2, Attempts: 2}
	}
	d.diagnoseStrategyFn = func(_ context.Context, _ string, _ int, _ string, strat, _ string, _ time.Duration) netprobe.TLSResult {
		return netprobe.TLSResult{OK: true, LatencyMs: 42.0, HTTPStatus: 200}
	}
	rep, err = d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "ok.example.com"})
	if err != nil {
		t.Fatalf("DiagnoseDomain healthy err: %v", err)
	}
	if rep.Verdict != "healthy" || rep.RecommendedAction != "none" || rep.SelectedIP != "93.184.216.34" ||
		rep.HTTPStatus != 200 || len(rep.Strategies) != 5 {
		t.Fatalf("unexpected healthy report: %+v", rep)
	}

	// 5. sni_blocked verdict (real fails, passthrough & fragment succeed)
	d.diagnoseStrategyFn = func(_ context.Context, _ string, _ int, _ string, strat, _ string, _ time.Duration) netprobe.TLSResult {
		if strat == "real" {
			return netprobe.TLSResult{OK: false, Kind: netprobe.TLSKindReset, Error: "connection reset by peer"}
		}
		if strat == "passthrough" || strat == "fragment" {
			return netprobe.TLSResult{OK: true, LatencyMs: 55.0, HTTPStatus: 200}
		}
		return netprobe.TLSResult{OK: false, Kind: netprobe.TLSKindCert, Error: "cert mismatch"}
	}
	// Default daemon config has SNIGuard=false -> recommendedAction should be "enable_sni_guard".
	rep, err = d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "blocked.example.com"})
	if err != nil {
		t.Fatalf("DiagnoseDomain sni_blocked err: %v", err)
	}
	if rep.Verdict != "sni_blocked" || rep.RecommendedAction != "enable_sni_guard" {
		t.Fatalf("unexpected sni_blocked report (SNI Guard off): %+v", rep)
	}

	// 6. http_error verdict (HTTP 522 from Cloudflare edge)
	d.diagnoseResolveFn = func(_ context.Context, _ string, _ bool) ([]string, error) {
		return []string{"104.18.20.11"}, nil
	}
	d.diagnoseStrategyFn = func(_ context.Context, _ string, _ int, _ string, _ string, _ string, _ time.Duration) netprobe.TLSResult {
		return netprobe.TLSResult{OK: false, Kind: netprobe.TLSKindHTTP, HTTPStatus: 522, Error: "broken edge HTTP 522"}
	}
	rep, err = d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "cf-bad.example.com"})
	if err != nil {
		t.Fatalf("DiagnoseDomain http_error err: %v", err)
	}
	if rep.Verdict != "http_error" || rep.HTTPStatus != 522 || rep.RecommendedAction != "refresh_cdn_pool" {
		t.Fatalf("unexpected http_error report: %+v", rep)
	}
}
