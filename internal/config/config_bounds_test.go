package config

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestIntervalAndProbeBounds(t *testing.T) {
	const overflowSec = 1 << 40 // overflows time.Duration(sec) * time.Second on 64-bit systems

	// Scheduler.RefreshIntervalSec: 0 or [10, 604800].
	for _, valid := range []int{0, 10, 1800, 604800} {
		cfg := Default()
		cfg.Scheduler.RefreshIntervalSec = valid
		if _, err := Prepare(cfg); err != nil {
			t.Fatalf("expected refreshIntervalSec=%d to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []int{-1, 1, 9, 604801, overflowSec} {
		cfg := Default()
		cfg.Scheduler.RefreshIntervalSec = invalid
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected refreshIntervalSec=%d to be rejected", invalid)
		}
	}

	// Scheduler.HealthCheckSec: 0 or [10, 604800].
	for _, valid := range []int{0, 10, 120, 604800} {
		cfg := Default()
		cfg.Scheduler.HealthCheckSec = valid
		if _, err := Prepare(cfg); err != nil {
			t.Fatalf("expected healthCheckSec=%d to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []int{-5, 1, 9, 604801, overflowSec} {
		cfg := Default()
		cfg.Scheduler.HealthCheckSec = invalid
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected healthCheckSec=%d to be rejected", invalid)
		}
	}

	// Shared scheduler validation: autoStart=true or requireActive=true rejects 0/0, while autoStart=false allows 0/0.
	cfgZeroDisabled := Default()
	cfgZeroDisabled.Scheduler.AutoStart = false
	cfgZeroDisabled.Scheduler.RefreshIntervalSec = 0
	cfgZeroDisabled.Scheduler.HealthCheckSec = 0
	if _, err := Prepare(cfgZeroDisabled); err != nil {
		t.Fatalf("expected 0/0 with autoStart=false to be allowed, got %v", err)
	}
	if err := ValidateSchedulerConfig(cfgZeroDisabled.Scheduler, true); err == nil {
		t.Fatal("expected ValidateSchedulerConfig(0/0, requireActive=true) to reject")
	}

	cfgZeroAuto := Default()
	cfgZeroAuto.Scheduler.AutoStart = true
	cfgZeroAuto.Scheduler.RefreshIntervalSec = 0
	cfgZeroAuto.Scheduler.HealthCheckSec = 0
	if _, err := Prepare(cfgZeroAuto); err == nil {
		t.Fatal("expected autoStart=true with 0/0 intervals to be rejected by Prepare")
	}

	for _, pair := range [][2]int{{0, 600}, {600, 0}, {10, 10}, {604800, 604800}} {
		cfg := Default()
		cfg.Scheduler.AutoStart = true
		cfg.Scheduler.RefreshIntervalSec = pair[0]
		cfg.Scheduler.HealthCheckSec = pair[1]
		if _, err := Prepare(cfg); err != nil {
			t.Fatalf("expected autoStart=true with %d/%d to be valid, got %v", pair[0], pair[1], err)
		}
	}

	// IPAutoUpdate.IntervalSec: 0 (defaults to 21600) or [60, 604800].
	for _, valid := range []int{0, 60, 3600, 21600, 604800} {
		cfg := Default()
		cfg.IPAutoUpdate.IntervalSec = valid
		p, err := Prepare(cfg)
		if err != nil {
			t.Fatalf("expected ipAutoUpdate.intervalSec=%d to be valid, got %v", valid, err)
		}
		if valid == 0 && p.IPAutoUpdate.IntervalSec != 21600 {
			t.Fatalf("expected intervalSec=0 to normalize to 21600, got %d", p.IPAutoUpdate.IntervalSec)
		}
	}
	for _, invalid := range []int{-1, 1, 59, 604801, overflowSec} {
		cfg := Default()
		cfg.IPAutoUpdate.IntervalSec = invalid
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected ipAutoUpdate.intervalSec=%d to be rejected", invalid)
		}
	}

	// IPAutoUpdate.RetryBackoffSec: [0, 3600].
	for _, valid := range []int{0, 30, 3600} {
		cfg := Default()
		cfg.IPAutoUpdate.RetryBackoffSec = valid
		p, err := Prepare(cfg)
		if err != nil {
			t.Fatalf("expected ipAutoUpdate.retryBackoffSec=%d to be valid, got %v", valid, err)
		}
		if p.IPAutoUpdate.RetryBackoffSec != valid {
			t.Fatalf("expected retryBackoffSec=%d preserved, got %d", valid, p.IPAutoUpdate.RetryBackoffSec)
		}
	}
	for _, invalid := range []int{-1, 3601, overflowSec} {
		cfg := Default()
		cfg.IPAutoUpdate.RetryBackoffSec = invalid
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected ipAutoUpdate.retryBackoffSec=%d to be rejected", invalid)
		}
	}

	// Probe.ReuseWithinMinutes: [0, 10080].
	for _, valid := range []int{0, 30, 10080} {
		cfg := Default()
		cfg.Probe.ReuseWithinMinutes = valid
		if _, err := Prepare(cfg); err != nil {
			t.Fatalf("expected probe.reuseWithinMinutes=%d to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []int{-1, 10081, overflowSec} {
		cfg := Default()
		cfg.Probe.ReuseWithinMinutes = invalid
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected probe.reuseWithinMinutes=%d to be rejected", invalid)
		}
	}

	// Probe.CloudflareCacheDays: 0 (defaults to 7) or [1, 365].
	for _, valid := range []int{0, 1, 7, 365} {
		cfg := Default()
		cfg.Probe.CloudflareCacheDays = valid
		p, err := Prepare(cfg)
		if err != nil {
			t.Fatalf("expected probe.cloudflareCacheDays=%d to be valid, got %v", valid, err)
		}
		if valid == 0 && p.Probe.CloudflareCacheDays != 7 {
			t.Fatalf("expected cloudflareCacheDays=0 normalized to 7, got %d", p.Probe.CloudflareCacheDays)
		}
	}
	for _, invalid := range []int{-1, 366, overflowSec} {
		cfg := Default()
		cfg.Probe.CloudflareCacheDays = invalid
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected probe.cloudflareCacheDays=%d to be rejected", invalid)
		}
	}
}

func TestScoreWeightsRejectNaNInfAndExcessive(t *testing.T) {
	// Direct struct validation via Prepare.
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.1, 1000.1} {
		cfg := Default()
		cfg.Score.LatencyWeight = bad
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("CORE-M1: expected latencyWeight=%v to be rejected", bad)
		}
		cfg2 := Default()
		cfg2.Score.SpeedWeight = bad
		if _, err := Prepare(cfg2); err == nil {
			t.Fatalf("CORE-M1: expected speedWeight=%v to be rejected", bad)
		}
	}

	// YAML decoding regression for .nan / .inf / -.inf / > 1000.
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"latency nan", "score:\n  latencyWeight: .nan\n  speedWeight: 0.3\n"},
		{"latency inf", "score:\n  latencyWeight: .inf\n  speedWeight: 0.3\n"},
		{"speed -inf", "score:\n  latencyWeight: 0.7\n  speedWeight: -.inf\n"},
		{"speed over 1000", "score:\n  latencyWeight: 0.7\n  speedWeight: 1001\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".yaml")
			if err := atomic.WritePrivateFile(p, []byte(tc.yaml)); err != nil {
				t.Fatalf("write yaml: %v", err)
			}
			if _, err := LoadFile(p); err == nil {
				t.Fatalf("CORE-M1: expected LoadFile(%s) to reject invalid YAML float", tc.name)
			}
		})
	}
}

func TestSecretStrengthValidation(t *testing.T) {
	// Empty secret allowed in local-only mode.
	cfg := Default()
	cfg.Control.Secret = ""
	if _, err := Prepare(cfg); err != nil {
		t.Fatalf("expected empty local secret to be valid, got %v", err)
	}
	// Short (<16) local secret rejected.
	cfgShort := Default()
	cfgShort.Control.Secret = "short-15-bytes!"
	if _, err := Prepare(cfgShort); err == nil {
		t.Fatal("CORE-M2: expected <16 byte local secret to be rejected")
	}
	// Exact 16-byte local secret accepted.
	cfgLocal16 := Default()
	cfgLocal16.Control.Secret = strings.Repeat("a", MinLocalSecretLen)
	if _, err := Prepare(cfgLocal16); err != nil {
		t.Fatalf("expected 16-byte local secret to be valid, got %v", err)
	}
	// External mode with <32 byte secret rejected.
	cfgExtShort := Default()
	cfgExtShort.Control.AllowExternal = true
	cfgExtShort.Control.Listen = "0.0.0.0:35566"
	cfgExtShort.Control.Secret = strings.Repeat("b", MinExternalSecretLen-1)
	if _, err := Prepare(cfgExtShort); err == nil {
		t.Fatal("CORE-M2: expected <32 byte external secret to be rejected")
	}
	// External mode with 32-byte secret accepted.
	cfgExt32 := Default()
	cfgExt32.Control.AllowExternal = true
	cfgExt32.Control.Listen = "0.0.0.0:35566"
	cfgExt32.Control.Secret = strings.Repeat("b", MinExternalSecretLen)
	if _, err := Prepare(cfgExt32); err != nil {
		t.Fatalf("expected 32-byte external secret to be valid, got %v", err)
	}
}

func TestPortValidationAndProxyListenCollision(t *testing.T) {
	for _, bad := range []string{"127.0.0.1:https", "127.0.0.1:70000", "127.0.0.1:-1", "127.0.0.1:080", "127.0.0.1:"} {
		if err := ValidateControlListen(bad, false, "", ""); err == nil {
			t.Fatalf("CORE-M6: expected ValidateControlListen(%q) to fail", bad)
		}
		cfg := Default()
		cfg.Proxy.Listen = bad
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("CORE-M6: expected Prepare with proxy.listen=%q to fail", bad)
		}
	}

	// Colliding proxy.listen and proxy.httpListen must be rejected.
	for _, pair := range [][2]string{
		{"127.0.0.1:8443", "127.0.0.1:8443"},
		{"localhost:8443", "127.0.0.1:8443"},
		{"127.0.0.7:8443", "127.0.0.7:8443"},
	} {
		cfg := Default()
		cfg.Proxy.Listen = pair[0]
		cfg.Proxy.HTTPListen = pair[1]
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("CORE-M6: expected collision between proxy.listen=%q and proxy.httpListen=%q to be rejected", pair[0], pair[1])
		}
	}

	// Distinct ports, httpListen="off", and ephemeral :0 must be accepted.
	for _, pair := range [][2]string{
		{"127.0.0.1:443", "127.0.0.1:80"},
		{"127.0.0.1:8443", "off"},
		{"127.0.0.1:0", "127.0.0.1:0"},
	} {
		cfg := Default()
		cfg.Proxy.Listen = pair[0]
		cfg.Proxy.HTTPListen = pair[1]
		if _, err := Prepare(cfg); err != nil {
			t.Fatalf("expected proxy.listen=%q httpListen=%q to be valid, got %v", pair[0], pair[1], err)
		}
	}
}

func TestConfigWriteSizeCapPreservesExistingFile(t *testing.T) {
	ctx := context.Background()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	store, err := OpenStore(cfgPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if err := store.SaveInitial(ctx); err != nil {
		t.Fatalf("SaveInitial: %v", err)
	}
	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}

	if _, _, err := store.Update(ctx, nil, func(c *v1.Config) error {
		c.Resolvers = []v1.ResolverConfig{{
			Type:    "system",
			Address: "system",
			Name:    strings.Repeat("r", int(maxConfigFileBytes)+1024),
		}}
		return nil
	}); !errors.Is(err, atomic.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge on oversized config write, got %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.yaml after failed write: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("oversized config Update modified existing config.yaml")
	}
	if _, err := LoadFile(cfgPath); err != nil {
		t.Fatalf("reload config.yaml failed: %v", err)
	}
}
