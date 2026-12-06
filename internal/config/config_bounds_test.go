package config

import (
	"testing"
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

	// IPAutoUpdate.IntervalSec: 0 (defaults to 3600) or [60, 604800].
	for _, valid := range []int{0, 60, 3600, 604800} {
		cfg := Default()
		cfg.IPAutoUpdate.IntervalSec = valid
		p, err := Prepare(cfg)
		if err != nil {
			t.Fatalf("expected ipAutoUpdate.intervalSec=%d to be valid, got %v", valid, err)
		}
		if valid == 0 && p.IPAutoUpdate.IntervalSec != 3600 {
			t.Fatalf("expected intervalSec=0 to normalize to 3600, got %d", p.IPAutoUpdate.IntervalSec)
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
