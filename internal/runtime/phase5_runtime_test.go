package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestPhase5DynamicOnlyRuleProbingApplyLocalDNSAndProxyUpstreams(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	ctx := context.Background()
	// Disable all built-ins so only our dynamic-only rule runs.
	if _, _, _, err := d.RuleStore().ToggleGroup(ctx, "*", false); err != nil {
		t.Fatalf("ToggleGroup disable all: %v", err)
	}

	// Deterministic offline TCP measurement returning healthy latency for our static public IP.
	d.measureSeedBatchFn = func(_ context.Context, seeds []candSeed, _ int) []v1.CandidateMetric {
		out := make([]v1.CandidateMetric, len(seeds))
		for i, s := range seeds {
			out[i] = v1.CandidateMetric{
				IP:              s.ip,
				Family:          "ipv4",
				Source:          s.source,
				TCPReachable:    true,
				TCPLatencyMs:    18.5,
				TCPSuccesses:    3,
				TCPAttempts:     3,
				ResolvedDomains: s.domains,
			}
		}
		return out
	}

	// Create a rule with ONLY mid-wildcard glob + RE2 regex domains (zero exact domains),
	// backed by ResolveDomains + StaticIPs and tlsCheck=false (offline deterministic test).
	tlsOff := false
	dynRule := v1.Rule{
		ID:      "phase5-dynamic-only",
		Name:    "Dynamic Patterns Only",
		Group:   "Custom",
		Enabled: true,
		Domains: []string{
			"cdn-*.dyn.example.test",
			`re:^img-[0-9]+\.dyn\.example\.test$`,
		},
		ResolveDomains: []string{"cdn-1.dyn.example.test"},
		ExcludeDomains: []string{"cdn-blocked.dyn.example.test", `re:^img-99\.dyn\.example\.test$`},
		StaticIPs:      []string{"93.184.216.34"},
		TLSCheck:       &tlsOff,
	}
	if _, _, _, err := d.RuleStore().Upsert(ctx, dynRule); err != nil {
		t.Fatalf("Upsert dynamic-only rule: %v", err)
	}

	// EffectiveResolveDomains must use ResolveDomains when set, and skip regexes safely when unset.
	if got := catalog.EffectiveResolveDomains(dynRule); len(got) != 1 || got[0] != "cdn-1.dyn.example.test" {
		t.Fatalf("EffectiveResolveDomains with ResolveDomains = %v, want [cdn-1.dyn.example.test]", got)
	}
	noResRule := dynRule
	noResRule.ResolveDomains = nil
	if got := catalog.EffectiveResolveDomains(noResRule); len(got) != 1 || got[0] != "dyn.example.test" {
		t.Fatalf("EffectiveResolveDomains without ResolveDomains = %v, want [dyn.example.test]", got)
	}
	regexOnlyNoRes := v1.Rule{
		ID:      "regex-only",
		Domains: []string{`re:^edge-[0-9]+\.example\.test$`},
	}
	if got := catalog.EffectiveResolveDomains(regexOnlyNoRes); len(got) != 0 {
		t.Fatalf("EffectiveResolveDomains(regex-only without ResolveDomains) = %v, want empty", got)
	}
	if ph := probeHostnameForPattern(`re:^edge-[0-9]+\.example\.test$`, nil); ph != "" {
		t.Fatalf("probeHostnameForPattern(regex without resolveDomains) = %q, want empty", ph)
	}
	if ph := probeHostnameForPattern(`re:^edge-[0-9]+\.example\.test$`, []string{"edge-7.example.test"}); ph != "edge-7.example.test" {
		t.Fatalf("probeHostnameForPattern(regex with resolveDomains) = %q, want edge-7.example.test", ph)
	}

	// Disable DNS flush in test and apply Hosts Optimize mode.
	flushOff := false
	backupOff := false
	if _, err := d.UpdateConfig(ctx, v1.ConfigPatchRequest{
		Hosts:        &v1.HostsPatch{FlushDNS: &flushOff, Backup: &backupOff},
		Probe:        &v1.ProbePatch{CloudflareOptimize: &flushOff},
		IPAutoUpdate: &v1.IPAutoUpdatePatch{Enabled: &flushOff},
	}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	routingTestDNS(t, d, nil)

	out, err := d.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "phase5-test"}, nil)
	if err != nil {
		t.Fatalf("DirectApply for dynamic-only rule failed: %v", err)
	}
	if !out.HostsCommitted {
		t.Fatalf("expected HostsCommitted=true, got %+v", out)
	}
	if out.EntryCount != 0 {
		t.Fatalf("expected 0 /etc/hosts entries for dynamic-only rule, got %d", out.EntryCount)
	}

	// Verify /etc/hosts contains zero glob/regex patterns.
	rawHosts, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	if strings.Contains(string(rawHosts), "cdn-*") || strings.Contains(string(rawHosts), "re:^img-") {
		t.Fatalf("dynamic patterns leaked into hosts file:\n%s", string(rawHosts))
	}

	// Verify optimizedUpstreams stored both dynamic pattern keys.
	up := d.OptimizedUpstreams()
	if len(up["cdn-*.dyn.example.test"]) == 0 || up["cdn-*.dyn.example.test"][0] != "93.184.216.34" {
		t.Fatalf("expected glob upstream stored, got %+v", up)
	}
	if len(up[`re:^img-[0-9]+\.dyn\.example\.test$`]) == 0 || up[`re:^img-[0-9]+\.dyn\.example\.test$`][0] != "93.184.216.34" {
		t.Fatalf("expected regex upstream stored, got %+v", up)
	}

	// Verify LookupLocalDNS resolves matched glob & regex hosts to probed IP and respects ExcludeDomains.
	for _, yes := range []string{"cdn-42.dyn.example.test", "img-7.dyn.example.test"} {
		addrs, matched := d.LookupLocalDNS(yes)
		if !matched || len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
			t.Fatalf("LookupLocalDNS(%q) = (%v, %v), want [93.184.216.34]", yes, addrs, matched)
		}
	}
	for _, no := range []string{"cdn-blocked.dyn.example.test", "img-99.dyn.example.test", "other.dyn.example.test"} {
		if addrs, matched := d.LookupLocalDNS(no); matched {
			t.Fatalf("LookupLocalDNS(%q) unexpectedly matched: %v", no, addrs)
		}
	}
}
