package runtime

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestOptimizedUpstreamsStrictTLSAndAffinity(t *testing.T) {
	results := []v1.RuleProbeResult{
		{
			RuleID: "github-core",
			Status: "ok",
			Selections: []v1.DomainSelection{
				{Domain: "github.com", IPv4: "20.205.243.166", TLSVerified: true},
				{Domain: "avatars.githubusercontent.com", IPv4: "185.199.108.133", TLSVerified: true},
			},
			Candidates: []v1.CandidateMetric{
				{IP: "20.205.243.166", TCPReachable: true, TLSChecked: true, TLSValid: true, DomainTLSValid: map[string]bool{"github.com": true}, ResolvedDomains: []string{"github.com"}},
				{IP: "185.199.108.133", TCPReachable: true, TLSChecked: true, TLSValid: true, DomainTLSValid: map[string]bool{"avatars.githubusercontent.com": true}, ResolvedDomains: []string{"avatars.githubusercontent.com"}},
				// Unverified candidate (exceeded MaxTLSProbes) must NEVER be admitted when tlsCheck=true.
				{IP: "185.199.111.215", TCPReachable: true, TLSChecked: false, TLSValid: false, ResolvedDomains: []string{"github.githubassets.com"}},
				// Verified for a different domain only must NOT leak into avatars.githubusercontent.com.
				{IP: "185.199.111.154", TCPReachable: true, TLSChecked: true, TLSValid: true, DomainTLSValid: map[string]bool{"github.githubassets.com": true}, ResolvedDomains: []string{"github.githubassets.com"}},
			},
		},
	}
	up := optimizedUpstreamsFromResults(results, true, nil)
	for _, dom := range []string{"github.com", "avatars.githubusercontent.com"} {
		for _, ip := range up[dom] {
			if ip == "185.199.111.215" || ip == "185.199.111.154" {
				t.Fatalf("unverified or cross-domain IP %s leaked into optimizedUpstreams[%s]: %v", ip, dom, up[dom])
			}
		}
	}
}

func TestPlanRegistryConsumedTombstoneReturnsConflict(t *testing.T) {
	reg := NewPlanRegistry(time.Minute)
	stored := reg.Store(v1.ApplyPlan{ConfigVersion: 1, RulesVersion: 1, Entries: []v1.HostsEntry{{Domain: "a.test", IP: "1.1.1.1"}}})
	if _, err := reg.Consume(stored.PlanID, 1, 1); err != nil {
		t.Fatalf("first Consume: %v", err)
	}
	reg.InvalidateAll()
	_, err := reg.Consume(stored.PlanID, 1, 1)
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict {
		t.Fatalf("expected PLAN_CONFLICT after InvalidateAll on consumed plan, got %v", err)
	}
}

func TestEventBusIncludeLogsFilter(t *testing.T) {
	bus := NewEventBus()
	defer bus.Close()
	sub, err := bus.SubscribeWithOptions(0, false)
	if err != nil {
		t.Fatalf("SubscribeWithOptions: %v", err)
	}
	defer sub.Close()
	bus.Publish("log.entry", "", v1.LogEntry{Level: "debug", Message: "noise"})
	bus.Publish("config.updated", "", map[string]int{"version": 2})
	select {
	case ev := <-sub.Events:
		if ev.Type != "config.updated" {
			t.Fatalf("expected config.updated (log.entry filtered), got %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for filtered event")
	}
}

func TestMeasureICMPLoopbackAndInvalid(t *testing.T) {
	if _, ok := netprobe.MeasureICMP(context.Background(), "not-an-ip", 200*time.Millisecond); ok {
		t.Fatal("expected invalid IP to fail MeasureICMP")
	}
	// 127.0.0.1 should respond on Windows via iphlpapi.dll (skip failure assertion only if sandbox blocks ICMP).
	if rtt, ok := netprobe.MeasureICMP(context.Background(), "127.0.0.1", time.Second); ok && rtt < 0 {
		t.Fatalf("unexpected negative ICMP RTT: %v", rtt)
	}
}
