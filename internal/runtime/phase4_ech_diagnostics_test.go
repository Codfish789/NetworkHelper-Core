package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/sysdns"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestPhase4DiagnoseDomainECHStrategyAndRecommendedAction(t *testing.T) {
	d, _ := newPhase2TestDaemon(t)
	ctx := context.Background()

	d.diagnoseResolveFn = func(_ context.Context, _ string, _ bool) ([]string, error) {
		return []string{"104.16.132.229"}, nil
	}
	d.diagnoseTCPFn = func(_ context.Context, _ string, _ int, _ time.Duration) netprobe.TCPMeasurement {
		return netprobe.TCPMeasurement{Reachable: true, MedianMs: 14.2, Successes: 2, Attempts: 2}
	}
	d.diagnoseECHConfigFn = func(_ context.Context, _ string) ([]byte, error) {
		return []byte{0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}, nil
	}
	d.diagnoseStrategyFn = func(_ context.Context, _ string, _ int, _ string, strat, _ string, _ time.Duration) netprobe.TLSResult {
		if strat == "ech" {
			return netprobe.TLSResult{OK: true, LatencyMs: 28.5, HTTPStatus: 200}
		}
		return netprobe.TLSResult{OK: false, Kind: netprobe.TLSKindReset, Error: "connection reset by peer"}
	}

	rep, err := d.DiagnoseDomain(ctx, v1.DomainDiagnoseRequest{Domain: "ech.cloudflare.com"})
	if err != nil {
		t.Fatalf("DiagnoseDomain: %v", err)
	}
	if !rep.ECHSupported {
		t.Fatalf("expected ECHSupported=true, got %+v", rep)
	}
	if rep.Verdict != "sni_blocked" || rep.RecommendedAction != "use_ech" {
		t.Fatalf("expected verdict=sni_blocked recommendedAction=use_ech, got verdict=%q action=%q", rep.Verdict, rep.RecommendedAction)
	}
	foundECH := false
	for _, s := range rep.Strategies {
		if s.Strategy == "ech" && s.OK {
			foundECH = true
		}
	}
	if !foundECH {
		t.Fatalf("expected successful Strategy=\"ech\" in report.Strategies, got %+v", rep.Strategies)
	}
	if len(rep.Strategies) != 6 {
		t.Fatalf("expected 6 strategies (5 standard + ech), got %d", len(rep.Strategies))
	}

	// Verify /api/v1/metrics exports networkhelper_proxy_sni_hits_total{strategy="ech"} when recorded.
	d.proxySrv.ResetTrafficStats()
	d.proxySrv.RecordSNIHit("ech")
	metrics := d.RenderMetrics(ctx)
	if !strings.Contains(metrics, `networkhelper_proxy_sni_hits_total{strategy="ech"} 1`) {
		t.Fatalf("expected networkhelper_proxy_sni_hits_total{strategy=\"ech\"} 1 in metrics:\n%s", metrics)
	}
	if !strings.Contains(metrics, `networkhelper_proxy_sni_strategy_hits_total{strategy="ech"} 1`) {
		t.Fatalf("expected backward-compatible networkhelper_proxy_sni_strategy_hits_total{strategy=\"ech\"} 1 in metrics")
	}
}

type shutdownSysDNSBackend struct {
	restoreCalls atomic.Int32
}

func (b *shutdownSysDNSBackend) PlatformName() string { return "test" }
func (b *shutdownSysDNSBackend) Capture(_ context.Context, _ string) (sysdns.BackupState, error) {
	return sysdns.BackupState{
		Platform:        "test",
		Backend:         "mock",
		Interfaces:      []sysdns.InterfaceBackup{{Name: "Ethernet", DHCP: true, Servers: []string{"192.168.1.1"}}},
		OriginalServers: []string{"192.168.1.1"},
	}, nil
}
func (b *shutdownSysDNSBackend) Apply(_ context.Context, _ string, _ sysdns.BackupState) error {
	return nil
}
func (b *shutdownSysDNSBackend) Restore(_ context.Context, _ sysdns.BackupState) error {
	b.restoreCalls.Add(1)
	return nil
}
func (b *shutdownSysDNSBackend) DiscoverSystemDNS(_ context.Context) []string {
	return []string{"192.168.1.1"}
}

func TestPhase4DaemonShutdownRestoresActiveSystemDNS(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	bk := &shutdownSysDNSBackend{}
	d, err := NewDaemon(DaemonOptions{
		DataDir:       dir,
		HostsPath:     hostsFile,
		SysDNSBackend: bk,
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	if _, err := d.sysdnsMgr.Apply(context.Background(), "127.0.0.1:53"); err != nil {
		t.Fatalf("seed active sysdns: %v", err)
	}
	if !d.DNSServerStatus().SystemDNSActive {
		t.Fatal("expected DNSServerStatus.SystemDNSActive=true before Close")
	}
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Daemon.Close: %v", err)
	}
	if got := bk.restoreCalls.Load(); got != 1 {
		t.Fatalf("expected Daemon.Close to call sysdns Restore once, got %d", got)
	}
	if d.sysdnsMgr.HasBackup() {
		t.Fatal("expected sysdns_backup.json cleaned up during Daemon.Close")
	}
}
