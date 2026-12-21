package runtime

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestMergeRecoverySubsetEntriesPreventsMultiDomainErosion(t *testing.T) {
	// Simulate docker-hub (7 domains): 6 transiently unhealthy during a dip, only 1 recovers.
	// Pruning 6/7 (>50% drop on a >=4 domain rule) must be suppressed so the rule is not gutted to 1/7.
	dockerDoms := []string{
		"registry-1.docker.io",
		"index.docker.io",
		"auth.docker.io",
		"hub.docker.com",
		"login.docker.com",
		"desktop.docker.com",
		"production.cloudflare.docker.com",
	}
	var existing []v1.HostsEntry
	unhealthy := map[string]bool{}
	for _, dom := range dockerDoms {
		existing = append(existing, v1.HostsEntry{Domain: dom, IP: "127.0.0.1", RuleID: "docker-hub"})
		unhealthy[dom] = true
	}
	selected := []v1.Rule{{ID: "docker-hub", Domains: dockerDoms}}
	fresh := []v1.HostsEntry{{Domain: "hub.docker.com", IP: "127.0.0.1", RuleID: "docker-hub"}}

	got := mergeRecoverySubsetEntries(existing, selected, fresh, unhealthy)
	if len(got) != len(dockerDoms) {
		t.Fatalf("expected all %d docker-hub entries preserved during >50%% partial recovery dip, got %d: %+v", len(dockerDoms), len(got), got)
	}
}

func TestSchedulerStickyRecoveryBackoffAndSingleStaticIPCooldown(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	// Disable built-in rules and add a single-static-IP rule (like bangumi on Armbian) + multi-IP rule.
	allRules, _, _ := d.RuleStore().Snapshot()
	for _, r := range allRules {
		if r.Enabled {
			_, _, _, _ = d.RuleStore().Patch(ctx, r.ID, v1.RulePatch{Enabled: boolPtr(false)})
		}
	}
	for _, r := range []v1.Rule{
		{ID: "single-static", Name: "Single Static", Group: "Test", Enabled: true, Domains: []string{"static.example.test"}, StaticIPs: []string{"178.79.181.137"}},
		{ID: "flaky-cdn", Name: "Flaky CDN", Group: "Test", Enabled: true, Domains: []string{"cdn.example.test"}},
	} {
		if _, _, _, err := d.RuleStore().Upsert(ctx, r); err != nil {
			t.Fatalf("upsert %s: %v", r.ID, err)
		}
	}

	s := d.Scheduler()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	s.nowFn = func() time.Time { return now }
	s.healthFailureThreshold = 1
	s.recoveryHealthyReset = 3

	var mu sync.Mutex
	var recovered [][]string
	s.refreshRulesFn = func(_ context.Context, _ string, ruleIDs []string) (v1.ApplyOutcome, error) {
		mu.Lock()
		recovered = append(recovered, append([]string(nil), ruleIDs...))
		mu.Unlock()
		return v1.ApplyOutcome{Action: "apply", Success: true, EntryCount: len(ruleIDs)}, nil
	}

	unhealthyBoth := v1.HealthReport{
		Total: 2, Healthy: 0, Unhealthy: 2,
		Items: []v1.HealthCheckItem{
			{Domain: "static.example.test", RuleID: "single-static", IP: "127.0.0.1", Healthy: false, Error: "timeout"},
			{Domain: "cdn.example.test", RuleID: "flaky-cdn", IP: "127.0.0.1", Healthy: false, Error: "timeout"},
		},
	}
	healthyBoth := v1.HealthReport{
		Total: 2, Healthy: 2, Unhealthy: 0,
		Items: []v1.HealthCheckItem{
			{Domain: "static.example.test", RuleID: "single-static", IP: "127.0.0.1", Healthy: true},
			{Domain: "cdn.example.test", RuleID: "flaky-cdn", IP: "127.0.0.1", Healthy: true},
		},
	}

	// 1. First failure triggers recovery for both rules.
	s.healthFn = func(context.Context) (v1.HealthReport, error) { return unhealthyBoth, nil }
	s.executeHealth(ctx, 0, nil)
	if len(recovered) != 1 {
		t.Fatalf("expected 1 recovery call, got %d", len(recovered))
	}

	// Single-static-IP rule must receive at least singleStaticIPRecoveryMinCooldown (1h),
	// whereas normal rule gets initialRecoveryCooldown (5m).
	s.mu.Lock()
	staticWait := s.recoveryBackoff["single-static"].nextAfter.Sub(now)
	cdnWait := s.recoveryBackoff["flaky-cdn"].nextAfter.Sub(now)
	s.mu.Unlock()
	if staticWait < singleStaticIPRecoveryMinCooldown {
		t.Fatalf("expected single-static cooldown >= %v, got %v", singleStaticIPRecoveryMinCooldown, staticWait)
	}
	if cdnWait != initialRecoveryCooldown {
		t.Fatalf("expected flaky-cdn initial cooldown %v, got %v", initialRecoveryCooldown, cdnWait)
	}

	// 2. A single passing health check MUST NOT clear recoveryBackoff (sticky reset requires 3 healthy checks).
	now = now.Add(2 * time.Minute)
	s.healthFn = func(context.Context) (v1.HealthReport, error) { return healthyBoth, nil }
	s.executeHealth(ctx, 0, nil)

	s.mu.Lock()
	_, stillBackedOff := s.recoveryBackoff["flaky-cdn"]
	s.mu.Unlock()
	if !stillBackedOff {
		t.Fatal("expected single healthy check NOT to reset recoveryBackoff")
	}

	// Failing again immediately after 1 lucky check stays cooled down (no recovery churn!).
	now = now.Add(1 * time.Minute)
	s.healthFn = func(context.Context) (v1.HealthReport, error) { return unhealthyBoth, nil }
	s.executeHealth(ctx, 0, nil)
	if len(recovered) != 1 {
		t.Fatalf("expected flapping rule to remain in cooldown, got %d recoveries", len(recovered))
	}

	// 3. Three consecutive healthy checks clear recoveryBackoff.
	s.healthFn = func(context.Context) (v1.HealthReport, error) { return healthyBoth, nil }
	for i := 0; i < 3; i++ {
		now = now.Add(1 * time.Minute)
		s.executeHealth(ctx, 0, nil)
	}
	s.mu.Lock()
	remBackoff := len(s.recoveryBackoff)
	s.mu.Unlock()
	if remBackoff != 0 {
		t.Fatalf("expected recoveryBackoff cleared after 3 consecutive healthy checks, got %+v", s.recoveryBackoff)
	}
}

func TestExpectedStartupRestoreCountAndPartialError(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	var selected []v1.Rule
	upstreams := make(map[string][]string)
	for i := 0; i < 12; i++ {
		dom := fmt.Sprintf("svc-%02d.example.test", i)
		selected = append(selected, v1.Rule{
			ID:      fmt.Sprintf("rule-%02d", i),
			Enabled: true,
			Domains: []string{dom},
		})
		upstreams[dom] = []string{"104.16.10.10"}
	}
	d.setOptimizedUpstreams(upstreams)

	if got := d.expectedStartupRestoreCount(selected); got != 12 {
		t.Fatalf("expectedStartupRestoreCount = %d, want 12", got)
	}
	// If user disabled half the rules, expected count shrinks to enabled rules only.
	if got := d.expectedStartupRestoreCount(selected[:4]); got != 4 {
		t.Fatalf("expectedStartupRestoreCount(subset) = %d, want 4", got)
	}
}

func TestNormalizeFingerprintAddrCollapsesIPv6PrivacyRotation(t *testing.T) {
	ifaceAddr := func(cidr string) *net.IPNet {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", cidr, err)
		}
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}
	temp1 := ifaceAddr("2001:db8:abcd:1234:1111:2222:3333:4444/128")
	temp2 := ifaceAddr("2001:db8:abcd:1234:aaaa:bbbb:cccc:dddd/128")
	slaac := ifaceAddr("2001:db8:abcd:1234::1/64")
	otherISP := ifaceAddr("2001:db8:abcd:9999::1/64")
	linkLocal := ifaceAddr("fe80::1/64")
	ipv4A := ifaceAddr("192.168.1.10/24")
	ipv4B := ifaceAddr("192.168.1.20/24")

	n1 := normalizeFingerprintAddr(temp1)
	n2 := normalizeFingerprintAddr(temp2)
	n3 := normalizeFingerprintAddr(slaac)
	if n1 == "" || n1 != n2 || n2 != n3 {
		t.Fatalf("expected IPv6 addresses in same /64 to normalize identically, got %q, %q, %q", n1, n2, n3)
	}
	if nOther := normalizeFingerprintAddr(otherISP); nOther == n1 {
		t.Fatalf("expected different ISP /64 prefix to produce distinct fingerprint, both %q", n1)
	}
	if got := normalizeFingerprintAddr(linkLocal); got != "" {
		t.Fatalf("expected link-local address ignored, got %q", got)
	}
	if normalizeFingerprintAddr(ipv4A) == normalizeFingerprintAddr(ipv4B) {
		t.Fatal("expected distinct IPv4 addresses to produce distinct fingerprints")
	}
	if !isIgnoredVirtualInterface("veth1234abcd") || !isIgnoredVirtualInterface("docker0") || !isIgnoredVirtualInterface("br-99a01") {
		t.Fatal("expected container virtual interfaces to be ignored")
	}
	if isIgnoredVirtualInterface("Ethernet") || isIgnoredVirtualInterface("eth0") {
		t.Fatal("expected physical interfaces not to be ignored")
	}
}
