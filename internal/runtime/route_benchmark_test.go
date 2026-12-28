package runtime

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func benchmarkGlobRules(n int) []v1.Rule {
	var rules []v1.Rule
	for i := 0; i < n; i++ {
		if i%catalog.MaxDomainsPerRule == 0 {
			rules = append(rules, routingRule(fmt.Sprintf("bench-%d", i)))
		}
		r := &rules[len(rules)-1]
		r.Domains = append(r.Domains, fmt.Sprintf("cdn%05d-*.audit.test", i))
	}
	return rules
}

// Measure rebuild cost separately from steady-state DNS lookup.
func BenchmarkPhase5IndexUpdates(b *testing.B) {
	rules := benchmarkGlobRules(4097)
	var version int64
	b.ReportAllocs()
	for b.Loop() {
		version++
		rules[0].Domains[0] = fmt.Sprintf("changed%d-*.audit.test", version)
		idx := buildRuleIndex(rules, version)
		if _, _, ok := idx.match(fmt.Sprintf("changed%d-1.audit.test", version)); !ok {
			b.Fatal("stale rule")
		}
	}
}

// Include the version check and DNS front end, not just a precompiled regexp scan.
func BenchmarkPhase5LookupLocalDNS(b *testing.B) {
	for _, n := range []int{1000, 4095, 4096, 4097, 8192} {
		b.Run(fmt.Sprintf("globs-%d", n), func(b *testing.B) {
			dir := b.TempDir()
			store, err := catalog.OpenStore(filepath.Join(dir, "rules.yaml"))
			if err != nil {
				b.Fatal(err)
			}
			cfg, err := config.OpenStore(filepath.Join(dir, "config.yaml"))
			if err != nil {
				b.Fatal(err)
			}
			ctx := context.Background()
			if _, _, _, err := store.ToggleGroup(ctx, "*", false); err != nil {
				b.Fatal(err)
			}
			rules := benchmarkGlobRules(n)
			if _, _, _, err := store.ImportRules(ctx, rules); err != nil {
				b.Fatal(err)
			}
			d := &Daemon{ruleStore: store, cfgStore: cfg}
			if got := len(d.currentRuleIndex().dynamic); got != n {
				b.Fatalf("index has %d targets", got)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := d.LookupLocalDNS("outside.audit.test"); ok {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}

func BenchmarkPhase5PlanMappings(b *testing.B) {
	for _, n := range []int{100, 500, 1000} {
		b.Run(fmt.Sprintf("exact-%d", n), func(b *testing.B) {
			cfg := v1.Config{}
			cfg.Modes.HostsOptimize = true
			rules := make(map[string]v1.Rule, n)
			results := make([]v1.RuleProbeResult, n)
			for i := 0; i < n; i++ {
				name := fmt.Sprintf("cdn%d.audit.test", i)
				r := routingRule(fmt.Sprintf("rule-%d", i), name)
				rules[r.ID] = r
				results[i] = v1.RuleProbeResult{RuleID: r.ID, Status: "ok", Selections: []v1.DomainSelection{{Domain: name, IPv4: r.StaticIPs[0]}}}
			}
			b.ReportAllocs()
			for b.Loop() {
				if got := len(entriesForResultsByRuleMode(results, rules, cfg)); got != n {
					b.Fatalf("got %d mappings", got)
				}
			}
		})
	}
}
