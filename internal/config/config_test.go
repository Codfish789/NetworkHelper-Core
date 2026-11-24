package config

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestPrepareValidation(t *testing.T) {
	cfg := Default()
	if _, err := Prepare(cfg); err != nil {
		t.Fatalf("default config failed validation: %v", err)
	}

	// Non-loopback proxy listen must be rejected.
	badProxy := Clone(cfg)
	badProxy.Proxy.Listen = "0.0.0.0:443"
	if _, err := Prepare(badProxy); err == nil {
		t.Fatalf("expected non-loopback proxy.listen to be rejected")
	}

	// Control port 443 must be rejected.
	badCtrl := Clone(cfg)
	badCtrl.Control.Listen = "127.0.0.1:443"
	if _, err := Prepare(badCtrl); err == nil {
		t.Fatalf("expected control port 443 to be rejected")
	}

	// Non-loopback control without allowExternal must be rejected.
	badExt := Clone(cfg)
	badExt.Control.Listen = "0.0.0.0:35566"
	if _, err := Prepare(badExt); err == nil {
		t.Fatalf("expected non-loopback control.listen to be rejected")
	}

	// Wildcard "*" in allowedDomains must be rejected.
	badAllow := Clone(cfg)
	badAllow.Proxy.AllowedDomains = []string{"*"}
	if _, err := Prepare(badAllow); err == nil {
		t.Fatalf("expected '*' allowedDomain to be rejected")
	}
}

func TestStoreOptimisticLocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	store, err := OpenStore(p)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	_, ver1 := store.Snapshot()
	if ver1 != 1 {
		t.Fatalf("expected initial version 1, got %d", ver1)
	}

	updated, ver2, err := store.Update(context.Background(), &ver1, func(c *v1.Config) error {
		c.Scheduler.HealthCheckSec = 0
		c.Language = "en-US"
		return nil
	})
	if err != nil || ver2 != 2 || updated.Scheduler.HealthCheckSec != 0 || updated.Language != "en-US" {
		t.Fatalf("update failed: cfg=%+v ver=%d err=%v", updated, ver2, err)
	}

	// Stale expectedVersion must fail with ErrVersionConflict.
	_, _, err = store.Update(context.Background(), &ver1, func(c *v1.Config) error {
		c.Language = "zh-CN"
		return nil
	})
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Reload from disk preserves healthCheckSec=0.
	reloaded, err := LoadFile(p)
	if err != nil || reloaded.Scheduler.HealthCheckSec != 0 || reloaded.Language != "en-US" {
		t.Fatalf("reloaded mismatch: %+v err=%v", reloaded, err)
	}
}
