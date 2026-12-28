package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/resolver"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func routingRule(id string, names ...string) v1.Rule {
	return v1.Rule{ID: id, Name: id, Group: "Test", Enabled: true, Domains: names, StaticIPs: []string{"93.184.216.34"}, TLSCheck: boolPtr(false)}
}

func routingDaemon(t *testing.T, guard bool, rules ...v1.Rule) *Daemon {
	t.Helper()
	d, _ := newPhase2TestDaemon(t)
	configureRoutingTest(t, d, guard, guard, rules...)
	return d
}

func configureRoutingTest(t *testing.T, d *Daemon, guard, proxy bool, rules ...v1.Rule) {
	t.Helper()
	ctx := context.Background()
	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if _, _, _, err := d.RuleStore().Upsert(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	off := false
	_, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		Probe:        &v1.ProbePatch{CloudflareOptimize: &off},
		Hosts:        &v1.HostsPatch{FlushDNS: &off, Backup: &off},
		IPAutoUpdate: &v1.IPAutoUpdatePatch{Enabled: &off},
		SNIGuard:     &guard, ProxyEnabled: &proxy, ProxySNIMode: strPtr("passthrough"),
		ProxyListen: strPtr("127.0.0.1:0"), ProxyHTTPListen: strPtr("off"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if proxy && !d.proxySrv.Status().Running {
		if err := d.StartProxy(); err != nil {
			t.Fatal(err)
		}
	}
	d.measureSeedBatchFn = routingMetrics
	d.measureThroughputFn = func(context.Context, string, int, string, string, time.Duration) float64 { return 256 * 1024 }
	routingTestDNS(t, d, nil)
}

func routingMetrics(_ context.Context, seeds []candSeed, _ int) []v1.CandidateMetric {
	out := make([]v1.CandidateMetric, len(seeds))
	for i, s := range seeds {
		out[i] = v1.CandidateMetric{IP: s.ip, Family: netprobe.IPFamily(s.ip), Source: s.source, ResolvedDomains: s.domains,
			TCPReachable: true, TCPLatencyMs: 12, TCPAttempts: 3, TCPSuccesses: 3}
	}
	return out
}

func applyTestRoutes(t *testing.T, d *Daemon) v1.ApplyOutcome {
	t.Helper()
	o, err := d.DirectApply(context.Background(), v1.ProbeJobRequest{Source: "test", Fresh: true}, nil)
	if err != nil || !o.HostsCommitted {
		t.Fatalf("apply returned %+v, %v", o, err)
	}
	return o
}

func routingEntries(d *Daemon) []v1.HostsEntry {
	cfg, _ := d.cfgStore.Snapshot()
	return d.hostsMgr.Inspect(cfg.Hosts).Entries
}

// Mock the DNS transport directly with net.Pipe. No socket or system DNS lookup.
func routingTestDNS(t *testing.T, d *Daemon, answers []netip.Addr) *atomic.Int32 {
	t.Helper()
	var v6queries atomic.Int32
	cfg, _ := d.cfgStore.Snapshot()
	cas := resolver.NewCascade(resolver.Options{
		PreferFamily: cfg.Probe.PreferFamily,
		Resolvers:    []v1.ResolverConfig{{Type: "udp", Address: "93.184.216.1:53", Name: "fake"}},
		NodeTimeout:  time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				buf := make([]byte, 4096)
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				q, err := wire.ParseQuery(buf[:n])
				if err != nil {
					return
				}
				if q.QuestionType == wire.TypeAAAA {
					v6queries.Add(1)
				}
				_, _ = b.Write(wire.BuildResponse(buf[:n], q, wire.RCodeNoError, answers, 60))
			}()
			return a, nil
		},
	})
	d.snapMu.Lock()
	old := d.dnsCascade
	d.dnsCascade = cas
	d.snapMu.Unlock()
	if old != nil {
		old.Close()
	}
	return &v6queries
}

func TestPhase5SpeedScopeAndSNI(t *testing.T) {
	ctx := context.Background()
	a, b, c := routingRule("rule-a", "a.audit.test"), routingRule("rule-b", "b.audit.test"), routingRule("rule-c", "c.audit.test")
	a.Mode, b.Mode, c.Mode = "hosts_optimize", "sni_guard", "combined"
	d := routingDaemon(t, true, a, b, c)
	applyTestRoutes(t, d)
	before := routingEntries(d)
	if len(before) != 3 {
		t.Fatal(before)
	}
	for _, ids := range [][]string{{a.ID}, {b.ID}, nil} {
		if _, err := d.speedSched.runCycle(ctx, "manual", ids, true, nil); err != nil {
			t.Fatal(err)
		}
		got := routingEntries(d)
		if len(got) != len(before) {
			t.Fatalf("speed subset %v lost entries %+v", ids, got)
		}
		for _, e := range before {
			if !slices.Contains(got, e) {
				t.Fatalf("speed subset %v changed %+v to %+v", ids, e, got)
			}
		}
	}
}

func TestPhase5DynamicOnlySuccessProtectsExact(t *testing.T) {
	ctx := context.Background()
	a, b := routingRule("rule-a", "a.audit.test"), routingRule("rule-b", "cdn-*.audit.test")
	b.StaticIPs = []string{"93.184.216.35"}
	d := routingDaemon(t, false, a, b)
	applyTestRoutes(t, d)
	before := routingEntries(d)
	if len(before) != 1 {
		t.Fatal(before)
	}
	b.StaticIPs = []string{"93.184.216.36"}
	if _, _, _, err := d.ruleStore.Upsert(ctx, b); err != nil {
		t.Fatal(err)
	}
	d.measureSeedBatchFn = func(ctx context.Context, seeds []candSeed, port int) []v1.CandidateMetric {
		out := routingMetrics(ctx, seeds, port)
		for i := range out {
			if out[i].IP == a.StaticIPs[0] {
				out[i].TCPReachable = false
				out[i].TCPSuccesses = 0
			}
		}
		return out
	}
	req := v1.ProbeJobRequest{Fresh: true}
	plan, err := d.BuildApplyPreview(ctx, req, nil)
	if err != nil || !slices.Equal(plan.Entries, before) {
		t.Fatalf("preview: %+v, %v", plan, err)
	}
	if _, err = d.CommitPreviewPlan(ctx, plan.PlanID); err != nil {
		t.Fatal(err)
	}
	if ips, ok := d.LookupLocalDNS("cdn-1.audit.test"); !ok || len(ips) != 1 || ips[0].String() != b.StaticIPs[0] {
		t.Fatalf("dynamic result not updated: %v", ips)
	}
	if _, err := d.speedSched.runCycle(ctx, "scheduled", nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if got := routingEntries(d); !slices.Equal(got, before) {
		t.Fatalf("speed removed concrete mapping: %v", got)
	}
	out, err := d.DirectApply(ctx, req, nil)
	if err != nil || len(out.Warnings) == 0 || !slices.Equal(routingEntries(d), before) {
		t.Fatalf("direct apply: %+v, %v", out, err)
	}
	req.Force = true
	plan, err = d.BuildApplyPreview(ctx, req, nil)
	if err != nil || len(plan.Entries) != 0 {
		t.Fatalf("forced preview: %+v, %v", plan, err)
	}
	if _, err = d.CommitPreviewPlan(ctx, plan.PlanID); err != nil || len(routingEntries(d)) != 0 {
		t.Fatalf("forced commit: %v", err)
	}
}

func TestPhase5ScheduledSpeedDrasticDrop(t *testing.T) {
	var rules []v1.Rule
	for i := 0; i < 10; i++ {
		r := routingRule(fmt.Sprintf("rule-%d", i), fmt.Sprintf("a%d.audit.test", i))
		r.StaticIPs = []string{fmt.Sprintf("93.184.216.%d", i+1)}
		rules = append(rules, r)
	}
	d := routingDaemon(t, false, rules...)
	applyTestRoutes(t, d)
	d.measureSeedBatchFn = func(ctx context.Context, seeds []candSeed, port int) []v1.CandidateMetric {
		out := routingMetrics(ctx, seeds, port)
		for i := range out {
			out[i].TCPReachable = out[i].IP == rules[0].StaticIPs[0]
		}
		return out
	}
	if _, err := d.speedSched.runCycle(context.Background(), "scheduled", nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if got := routingEntries(d); len(got) != len(rules) {
		t.Fatalf("drastic shrink to %v", got)
	}
}

func TestPhase5RestartMixedModes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := DaemonOptions{DataDir: dir, HostsPath: filepath.Join(dir, "hosts")}
	if err := os.WriteFile(opts.HostsPath, []byte("127.0.0.1 localhost\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a, b := routingRule("rule-a", "a.audit.test"), routingRule("rule-b", "b.audit.test")
	a.Mode, b.Mode = "hosts_optimize", "combined"
	var before []v1.HostsEntry
	t.Run("shutdown", func(t *testing.T) {
		d, err := NewDaemon(opts)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := d.Close(ctx); err != nil {
				t.Error(err)
			}
			got := routingEntries(d)
			if len(got) != 1 || got[0].RuleID != a.ID || !d.isRestoreOnStartup() {
				t.Errorf("unexpected shutdown state: %+v restore=%v", got, d.isRestoreOnStartup())
			}
		}()
		configureRoutingTest(t, d, false, true, a, b)
		applyTestRoutes(t, d)
		before = routingEntries(d)
		if len(before) != 2 {
			t.Fatal(before)
		}
	})
	d, err := NewDaemon(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(ctx)
	d.startupMu.Lock()
	done := d.startupDone
	d.startupMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("startup restoration did not finish")
	}
	if got := routingEntries(d); !slices.Equal(got, before) || d.isRestoreOnStartup() {
		t.Fatalf("after restart: %v, expected %v", got, before)
	}
}

func TestPhase5StartupProxyAndScheduler(t *testing.T) {
	ctx := context.Background()
	for _, scheduler := range []bool{false, true} {
		t.Run(fmt.Sprintf("scheduler=%v", scheduler), func(t *testing.T) {
			dir := t.TempDir()
			opts := DaemonOptions{DataDir: dir, HostsPath: filepath.Join(dir, "hosts")}
			if err := os.WriteFile(opts.HostsPath, []byte("127.0.0.1 localhost\n"), 0600); err != nil {
				t.Fatal(err)
			}
			listen := "127.0.0.1:0"
			var blocker net.Listener
			if !scheduler {
				var err error
				blocker, err = net.Listen("tcp", listen)
				if err != nil {
					t.Fatal(err)
				}
				defer blocker.Close()
				listen = blocker.Addr().String()
			}
			t.Run("prepare", func(t *testing.T) {
				d, err := NewDaemon(opts)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close(ctx)
				r := routingRule("guard", "proxy.audit.test")
				r.Mode = "sni_guard"
				configureRoutingTest(t, d, false, true, r)
				applyTestRoutes(t, d)
				if _, _, err := d.cfgStore.Update(ctx, nil, func(c *v1.Config) error {
					c.Proxy.Listen = listen
					c.Scheduler.AutoStart = scheduler
					c.Scheduler.RefreshOnStartup = scheduler
					c.Scheduler.RefreshIntervalSec = 3600
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			})
			d, err := NewDaemon(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close(ctx)
			if blocker != nil {
				if d.proxySrv.Status().Running || !d.isRestoreOnStartup() || len(routingEntries(d)) != 0 {
					t.Fatal("startup binding failure dropped pending restore")
				}
				if err := blocker.Close(); err != nil {
					t.Fatal(err)
				}
				if err := d.StartProxy(); err != nil {
					t.Fatal(err)
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for (d.isRestoreOnStartup() || (scheduler && d.scheduler.Status().RunCount == 0)) && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if d.isRestoreOnStartup() || len(routingEntries(d)) != 1 {
				t.Fatalf("restart did not restore after proxy recovery: %+v", d.scheduler.Status())
			}
			if scheduler {
				d.startupMu.Lock()
				duplicate := d.startupDone != nil
				d.startupMu.Unlock()
				if duplicate || d.scheduler.Status().RunCount != 1 {
					t.Fatal("expected a single scheduler-owned startup refresh")
				}
			}
		})
	}
}

func TestPhase5DynamicStateAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := DaemonOptions{DataDir: dir, HostsPath: filepath.Join(dir, "hosts")}
	if err := os.WriteFile(opts.HostsPath, []byte("127.0.0.1 localhost\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 3; pass++ {
		t.Run(fmt.Sprintf("pass-%d", pass), func(t *testing.T) {
			d, err := NewDaemon(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close(ctx)
			if pass == 0 {
				r := routingRule("guard", "cdn-*.audit.test")
				r.Mode = "sni_guard"
				configureRoutingTest(t, d, false, true, r)
				applyTestRoutes(t, d)
			}
			want := 1
			if pass == 2 {
				want = 0
			}
			if _, ok := d.LookupLocalDNS("cdn-1.audit.test"); ok != (want == 1) || d.Snapshot(ctx).Hosts.DynamicEntryCount != want {
				t.Fatalf("dynamic activation did not survive restart on pass %d", pass)
			}
			if pass == 1 {
				if _, err := d.RestoreHosts(ctx, false); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestPhase5ExcludeAndRestore(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"hosts_optimize", "sni_guard", "combined"} {
		t.Run(mode, func(t *testing.T) {
			a := routingRule("rule-a", "kept.audit.test", "skip.audit.test", "cdn-*.audit.test")
			a.Mode = mode
			a.ExcludeDomains = []string{"re:^skip\\.audit\\.test$"}
			d := routingDaemon(t, true, a)
			if _, ok := d.LookupLocalDNS("kept.audit.test"); ok {
				t.Fatal("unapplied rule is active")
			}
			plan, err := d.BuildApplyPreview(ctx, v1.ProbeJobRequest{Fresh: true}, nil)
			if err != nil || len(plan.Entries) != 1 || plan.Entries[0].Domain != "kept.audit.test" {
				t.Fatalf("preview: %+v %v", plan, err)
			}
			out, err := d.CommitPreviewPlan(ctx, plan.PlanID)
			if err != nil || out.DynamicEntryCount != 1 || len(routingEntries(d)) != 1 {
				t.Fatalf("commit: %+v %v", out, err)
			}
			if _, ok := d.LookupLocalDNS("skip.audit.test"); ok {
				t.Fatal("excluded domain is active")
			}
			for _, name := range []string{"kept.audit.test", "cdn-2.audit.test"} {
				if _, ok := d.LookupLocalDNS(name); !ok {
					t.Fatalf("%s not active", name)
				}
			}
			out, err = d.RestoreHosts(ctx, false)
			if err != nil || out.DynamicEntryCount != 0 {
				t.Fatalf("restore: %+v %v", out, err)
			}
			for _, name := range []string{"kept.audit.test", "cdn-2.audit.test"} {
				if ips, ok := d.LookupLocalDNS(name); ok {
					t.Fatalf("restored %s still resolves to %v", name, ips)
				}
			}
		})
	}
}

func TestPhase5MixedStartupRetriesLoopback(t *testing.T) {
	ctx := context.Background()
	a, b := routingRule("direct", "direct.audit.test"), routingRule("combined", "proxy.audit.test")
	a.Mode, b.Mode = "hosts_optimize", "combined"
	b.StaticIPs = []string{"93.184.216.35"}
	d := routingDaemon(t, true, a, b)
	applyTestRoutes(t, d)
	if _, err := d.restoreHostsLocked(ctx, false, "", "shutdown", true); err != nil {
		t.Fatal(err)
	}
	d.measureSeedBatchFn = func(c context.Context, seeds []candSeed, port int) []v1.CandidateMetric {
		out := routingMetrics(c, seeds, port)
		for i := range out {
			out[i].TCPReachable = out[i].IP != b.StaticIPs[0]
		}
		return out
	}
	for _, force := range []bool{false, true} {
		_, err := d.DirectApply(ctx, v1.ProbeJobRequest{Source: "startup-restore", Fresh: true, Force: force}, nil)
		if got := routingEntries(d); err == nil || !d.isRestoreOnStartup() || len(got) != 1 || got[0].RuleID != a.ID {
			t.Fatalf("direct success masked failed loopback restore: entries=%v, err=%v", got, err)
		}
	}
	d.measureSeedBatchFn = routingMetrics
	o, err := d.DirectApply(ctx, v1.ProbeJobRequest{Source: "startup-restore", Fresh: true}, nil)
	if err != nil || d.isRestoreOnStartup() || o.EntryCount != 2 {
		t.Fatalf("restore did not recover: %+v %v", o, err)
	}
}

func TestPhase5MixedProxyStop(t *testing.T) {
	direct := routingRule("direct", "direct.audit.test", "img-*.audit.test")
	proxy := routingRule("guard", "proxy.audit.test", "cdn-*.audit.test")
	direct.Mode, proxy.Mode = "hosts_optimize", "sni_guard"
	d, _ := newPhase2TestDaemon(t)
	configureRoutingTest(t, d, false, true, direct, proxy)
	applyTestRoutes(t, d)
	if err := d.StopProxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := routingEntries(d); len(got) != 1 || got[0].RuleID != direct.ID || d.isRestoreOnStartup() {
		t.Fatalf("stopping proxy removed direct entry or marked auto-restore: %v", got)
	}
	if err := d.StartProxy(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"direct.audit.test", "img-1.audit.test"} {
		if _, ok := d.LookupLocalDNS(name); !ok {
			t.Errorf("lost %s", name)
		}
	}
	for _, name := range []string{"proxy.audit.test", "cdn-1.audit.test"} {
		if _, ok := d.LookupLocalDNS(name); ok {
			t.Errorf("unexpectedly reactivated %s", name)
		}
	}
}

func TestPhase5RestoreWinsInFlightApply(t *testing.T) {
	d := routingDaemon(t, false, routingRule("dynamic", "cdn-*.audit.test"))
	ctx := context.Background()
	applyTestRoutes(t, d)
	started, release := make(chan struct{}), make(chan struct{})
	d.measureSeedBatchFn = func(c context.Context, seeds []candSeed, port int) []v1.CandidateMetric {
		close(started)
		<-release
		return routingMetrics(c, seeds, port)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "netwatch"}, nil)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("background probe did not start")
	}
	_, err := d.RestoreHosts(ctx, false)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	var apiErr *v1.APIError
	if err := <-done; !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict {
		t.Fatalf("stale re-probe committed: %v", err)
	}
	if _, ok := d.LookupLocalDNS("cdn-1.audit.test"); ok {
		t.Fatal("background job reactivated dynamic DNS")
	}
}

func TestPhase5DynamicPatternsSkipHostsBackfill(t *testing.T) {
	r := routingRule("rule-a", "valid.audit.test", "skip.audit.test")
	r.ExcludeDomains = []string{"skip.audit.test"}
	for i := 0; i < 9; i++ {
		r.Domains = append(r.Domains, fmt.Sprintf("cdn%d-*.audit.test", i))
	}
	d := routingDaemon(t, true, r)
	if out := applyTestRoutes(t, d); out.EntryCount != 1 || out.DynamicEntryCount != 9 {
		t.Fatalf("wrong counts: %+v", out)
	}
	if n := d.expectedStartupRestoreCount([]v1.Rule{r}); n != 1 {
		t.Fatalf("expected startup count=%d", n)
	}
	ctx := context.Background()
	if _, err := d.restoreHostsLocked(ctx, false, "", "shutdown", true); err != nil {
		t.Fatal(err)
	}
	out, err := d.DirectApply(ctx, v1.ProbeJobRequest{Source: "startup-restore"}, nil)
	if err != nil || out.EntryCount != 1 || out.DynamicEntryCount != 9 {
		t.Fatalf("restore: %+v %v", out, err)
	}
	before := d.scheduler.runCount
	d.scheduler.maybeBackfillMissingRules(ctx, backfillEveryHealthChecks)
	if d.scheduler.runCount != before {
		t.Error("spurious hosts backfill")
	}
}

func TestPhase5InterfaceChangeRejectsInFlightCommit(t *testing.T) {
	for _, speed := range []bool{false, true} {
		t.Run(fmt.Sprintf("speed=%v", speed), func(t *testing.T) {
			d := routingDaemon(t, false, routingRule("rule-a", "a.audit.test"))
			ctx := context.Background()
			if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{OutboundInterface: strPtr("Test NIC A")}); err != nil {
				t.Fatal(err)
			}
			routingTestDNS(t, d, nil)
			started := make(chan string, 1)
			release := make(chan struct{})
			d.measureSeedBatchFn = func(c context.Context, seeds []candSeed, port int) []v1.CandidateMetric {
				started <- netguard.OutboundInterfaceFromContext(c)
				<-release
				return routingMetrics(c, seeds, port)
			}
			done := make(chan error, 1)
			go func() {
				if speed {
					_, err := d.speedSched.runCycle(ctx, "manual", nil, true, nil)
					done <- err
				} else {
					_, err := d.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true}, nil)
					done <- err
				}
			}()
			select {
			case got := <-started:
				if got != "Test NIC A" {
					close(release)
					t.Fatal(got)
				}
			case <-time.After(5 * time.Second):
				close(release)
				t.Fatal("probe did not start")
			}
			_, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{OutboundInterface: strPtr("Test NIC B")})
			close(release)
			if err != nil {
				t.Fatal(err)
			}
			var apiErr *v1.APIError
			if err = <-done; !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict || len(routingEntries(d)) != 0 {
				t.Fatalf("expected conflict without commit, got %v", err)
			}
		})
	}
}

func TestPhase5DynamicInterfaceChange(t *testing.T) {
	ctx := context.Background()
	a, b := routingRule("rule-a", "img-*.audit.test"), routingRule("rule-b", "cdn-*.audit.test")
	a.Mode, b.Mode = "hosts_optimize", "combined"
	a.StaticIPs, b.StaticIPs = nil, nil
	d := routingDaemon(t, true, a, b)
	beforeIP, newIP := "93.184.216.34", "93.184.216.35"
	routingTestDNS(t, d, []netip.Addr{netip.MustParseAddr(beforeIP)})
	o := applyTestRoutes(t, d)
	if o.EntryCount != 0 || o.DynamicEntryCount != 2 || d.Snapshot(ctx).Hosts.DynamicEntryCount != 2 {
		t.Fatalf("initial counts: %+v", o)
	}
	if _, _, _, err := d.ruleStore.Upsert(ctx, routingRule("not-applied", "not-applied.audit.test")); err != nil {
		t.Fatal(err)
	}
	oldCas, oldDirect := d.currentResolver(), d.currentDirectIPResolver()
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{OutboundInterface: strPtr("Test NIC B")}); err != nil {
		t.Fatal(err)
	}
	if oldCas == d.currentResolver() || oldDirect == d.currentDirectIPResolver() || d.proxySrv.OutboundInterface() != "Test NIC B" {
		t.Fatal("interface change did not propagate")
	}
	if len(d.cachedResultsByRuleID()) != 0 || len(d.OptimizedUpstreams()) != 0 {
		t.Fatal("old adapter results still visible after switch")
	}
	routingTestDNS(t, d, []netip.Addr{netip.MustParseAddr(newIP)})
	if ips, ok := d.LookupLocalDNS("img-1.audit.test"); ok {
		t.Fatalf("old DNS response survived switch: %v", ips)
	}
	ips, err := d.CandidatesForDomain(ctx, "cdn-1.audit.test")
	if err != nil || !slices.Equal(ips, []string{newIP}) {
		t.Fatalf("proxy candidates: %v, %v", ips, err)
	}
	if _, err := d.jobs.Start("probe", "manual", "", "", func(ctx context.Context, rep JobReporter) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	d.netWatch.fireReprobe(ctx, "interface_change")
	d.netWatch.mu.Lock()
	pending := d.netWatch.interfacePending && d.netWatch.debounceTimer != nil
	d.netWatch.mu.Unlock()
	if !pending {
		t.Fatal("adapter re-probe dropped while user job was active")
	}
	d.jobs.WaitAll(5 * time.Second)
	d.netWatch.fireReprobe(ctx, "interface_change")
	if got := routingEntries(d); len(got) > 0 {
		t.Fatalf("adapter change activated unselected rule: %v", got)
	}
	if got, ok := d.LookupLocalDNS("img-1.audit.test"); !ok || len(got) != 1 || got[0].String() != newIP {
		t.Fatalf("dynamic-only re-probe missing: %v", got)
	}
	d.diagnoseECHFn = func(context.Context, string) bool { return false }
	d.diagnoseTCPFn = func(c context.Context, ip string, port int, dur time.Duration) netprobe.TCPMeasurement {
		if netguard.OutboundInterfaceFromContext(c) != "Test NIC B" {
			t.Errorf("wrong diagnostic interface")
		}
		return netprobe.TCPMeasurement{Reachable: true, MedianMs: 8, Attempts: 1, Successes: 1}
	}
	d.diagnoseStrategyFn = func(context.Context, string, int, string, string, string, time.Duration) netprobe.TLSResult {
		return netprobe.TLSResult{OK: true, LatencyMs: 12, HTTPStatus: 200}
	}
	routingTestDNS(t, d, []netip.Addr{netip.MustParseAddr("93.184.216.36")})
	rep, err := d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "cdn-1.audit.test", Fresh: true})
	if err != nil || !slices.Equal(rep.AppliedIPs, []string{newIP}) || rep.SelectedIP != "93.184.216.36" {
		t.Fatalf("applied vs live: %+v %v", rep, err)
	}
}

func TestPhase5RulePrecedenceAndFamily(t *testing.T) {
	ctx := context.Background()
	a, b := routingRule("rule-a", "cdn-*.audit.test"), routingRule("rule-b", "cdn-1.audit.test")
	a.Port, b.Port = 443, 8443
	b.PreferFamily = "ipv4_only"
	b.StaticIPs = []string{"93.184.216.35", "2606:4700:4700::1111"}
	for _, rules := range [][]v1.Rule{{a, b}, {b, a}} {
		d := routingDaemon(t, false, rules...)
		applyTestRoutes(t, d)
		dom := b.Domains[0]
		ips, err := d.CandidatesForDomain(ctx, dom)
		if err != nil || d.UpstreamPortForDomain(dom) != 8443 || !slices.Equal(ips, b.StaticIPs[:1]) {
			t.Fatalf("wrong candidates: %v %v", ips, err)
		}
		if got, ok := d.LookupLocalDNS(dom); !ok || len(got) != 1 || !got[0].Is4() {
			t.Fatalf("family mismatch: %v", got)
		}
		changed := b
		changed.ExcludeDomains = []string{dom}
		if _, _, _, err := d.ruleStore.Upsert(ctx, changed); err != nil {
			t.Fatal(err)
		}
		if port := d.UpstreamPortForDomain(dom); port != 443 {
			t.Fatalf("stale exact index, port=%d", port)
		}
		if got, ok := d.LookupLocalDNS(dom); !ok || len(got) != 1 || got[0].String() != a.StaticIPs[0] {
			t.Fatalf("expected wildcard owner after exclusion, got %v", got)
		}
	}
}

func TestPhase5SameExactOwnerAcrossModes(t *testing.T) {
	ctx := context.Background()
	const domain = "shared.audit.test"
	guard, direct := routingRule("a-guard", domain), routingRule("b-direct", domain)
	guard.Mode, direct.Mode = "sni_guard", "hosts_optimize"
	d := routingDaemon(t, true, guard, direct)
	if winner, _, _ := d.currentRuleIndex().match(domain); winner.ID != guard.ID {
		t.Fatalf("unexpected catalog priority: %s", winner.ID)
	}
	applyTestRoutes(t, d)
	for _, ids := range [][]string{{direct.ID}, {direct.ID, guard.ID}} {
		if _, err := d.speedSched.runCycle(ctx, "manual", ids, true, nil); err != nil {
			t.Fatal(err)
		}
		got := routingEntries(d)
		if len(got) != 1 || got[0].RuleID != guard.ID || got[0].IP != "127.0.0.1" {
			t.Fatalf("wrong winner for %v: %v", ids, got)
		}
	}
	guard.ExcludeDomains = []string{domain}
	if _, _, _, err := d.ruleStore.Upsert(ctx, guard); err != nil {
		t.Fatal(err)
	}
	applyTestRoutes(t, d)
	if got := routingEntries(d); len(got) != 1 || got[0].RuleID != direct.ID || got[0].IP != direct.StaticIPs[0] {
		t.Fatalf("excluded rule masked independent exact owner: %v", got)
	}
}

func TestPhase5DNSFamilyOverrideAndBackupAffinity(t *testing.T) {
	ctx := context.Background()
	r := routingRule("rule-a", "cdn-*.audit.test", "img-*.audit.test")
	r.StaticIPs = nil
	r.PreferFamily = "ipv6_only"
	d := routingDaemon(t, false, r)
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{PreferFamily: strPtr("ipv4_only")}); err != nil {
		t.Fatal(err)
	}
	calls := routingTestDNS(t, d, []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("2606:4700:4700::1001"),
	})
	if _, err := d.currentResolver().Resolve(ctx, "audit.test"); err != nil {
		t.Fatal(err)
	}
	out, err := d.DirectApply(ctx, v1.ProbeJobRequest{}, nil)
	if err != nil || calls.Load() != 1 || len(out.Results) != 1 || out.Results[0].SelectedIPv6 == "" {
		t.Fatalf("override lost: AAAA=%d %+v %v", calls.Load(), out, err)
	}
	ips, ok := d.LookupLocalDNS("img-1.audit.test")
	if !ok || len(ips) != 2 || !ips[0].Is6() || !ips[1].Is6() {
		t.Fatalf("expected two eligible v6 backups, got %v", ips)
	}
	res, err := d.currentResolver().Resolve(ctx, "audit.test")
	if err != nil || !res.FromCache || !slices.Equal(res.IPs, []string{"93.184.216.34"}) {
		t.Fatalf("global family cache overwritten: %+v, %v", res, err)
	}
}

func TestPhase5SpeedRetries(t *testing.T) {
	ctx := context.Background()
	d := routingDaemon(t, false, routingRule("rule-a", "a.audit.test"))
	started, release := make(chan struct{}), make(chan struct{})
	var runs atomic.Int32
	d.measureSeedBatchFn = func(c context.Context, seeds []candSeed, port int) []v1.CandidateMetric {
		if runs.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-c.Done():
			}
		}
		return routingMetrics(c, seeds, port)
	}
	req := v1.SpeedTestRunRequest{RequestID: "speed-one", RuleIDs: []string{"rule-a"}, ApplyOnSuccess: boolPtr(false)}
	first, err := d.speedSched.RunNowWithRequest(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("speed test not started")
	}
	again, err := d.speedSched.RunNowWithRequest(ctx, req)
	close(release)
	if err != nil || again.JobID != first.JobID {
		t.Fatalf("running replay: %+v, %v", again, err)
	}
	d.jobs.mu.Lock()
	done := d.jobs.byID[first.JobID].doneCh
	d.jobs.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("speed test still active")
	}
	again, err = d.speedSched.RunNowWithRequest(ctx, req)
	if err != nil || again.JobID != first.JobID || runs.Load() != 1 || d.speedSched.runActive.Load() {
		t.Fatalf("completed replay: %+v, %v", again, err)
	}
	req.ApplyOnSuccess = boolPtr(true)
	var apiErr *v1.APIError
	if _, err = d.speedSched.RunNowWithRequest(ctx, req); !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict {
		t.Fatalf("conflicting parameters: %v", err)
	}
	req.RequestID = "speed-two"
	req.ApplyOnSuccess = boolPtr(false)
	if next, err := d.speedSched.RunNowWithRequest(ctx, req); err != nil || next.JobID == first.JobID || next.JobID == "" {
		t.Fatalf("new job: %+v %v", next, err)
	}
}

func TestSharedDynamicPatternKeepsEachRulesAddress(t *testing.T) {
	const pat = "cdn-*.audit.test"
	first, fallback := routingRule("a-primary", pat), routingRule("b-fallback", pat)
	first.ExcludeDomains = []string{"cdn-backup.audit.test"}
	fallback.StaticIPs = []string{"93.184.216.35"}
	fallback.Port = 8443
	d := routingDaemon(t, false, first, fallback)
	for _, ids := range [][]string{{fallback.ID, first.ID}, {first.ID}, {fallback.ID}} {
		if _, err := d.DirectApply(context.Background(), v1.ProbeJobRequest{RuleIDs: ids, Fresh: true}, nil); err != nil {
			t.Fatal(err)
		}
		for dom, want := range map[string]string{"cdn-main.audit.test": first.StaticIPs[0], "cdn-backup.audit.test": fallback.StaticIPs[0]} {
			got, ok := d.LookupLocalDNS(dom)
			if !ok || len(got) == 0 || got[0].String() != want {
				t.Errorf("ids %v: %s = %v; want %s", ids, dom, got, want)
			}
		}
	}
	for k := range d.OptimizedUpstreams() {
		if k != pat {
			t.Fatalf("non-domain exposed in public upstreams: %q", k)
		}
	}
}
