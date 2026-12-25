package config

import (
	"errors"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestMigrateConfigAndPhase3LoopbackValidation(t *testing.T) {
	// 1. Migrate legacy v0 config with cloudflareCustomIPs -> v2
	legacy := Default()
	legacy.SchemaVersion = 0
	legacy.Probe.CloudflareCustomIPs = []string{"104.16.0.1"}
	legacy.Probe.CDNCustomIPs = nil
	legacy.Alerts = v1.AlertsConfig{}
	migrated, fromVer, err := MigrateConfig([]byte("language: zh-CN\n"), &legacy)
	if err != nil {
		t.Fatalf("MigrateConfig failed: %v", err)
	}
	if !migrated || fromVer != 0 || legacy.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("unexpected migration result: migrated=%v fromVer=%d schemaVersion=%d", migrated, fromVer, legacy.SchemaVersion)
	}
	if len(legacy.Probe.CDNCustomIPs["cloudflare"]) != 1 || legacy.Probe.CDNCustomIPs["cloudflare"][0] != "104.16.0.1" {
		t.Fatalf("expected legacy cloudflareCustomIPs synced into cdnCustomIPs, got %+v", legacy.Probe.CDNCustomIPs)
	}
	if legacy.Alerts.Provider != "webhook" || legacy.Alerts.CooldownSec != 1800 {
		t.Fatalf("expected default alert provider/cooldown after migration, got %+v", legacy.Alerts)
	}

	// 2. Reject newer unsupported schemaVersion
	future := Default()
	if _, _, err := MigrateConfig([]byte("schemaVersion: 999\n"), &future); !errors.Is(err, ErrNewerSchemaVersion) {
		t.Fatalf("expected ErrNewerSchemaVersion, got %v", err)
	}

	// 3. Enforce strict loopback on forwardListen, extraPorts bounds, and alerts URL validation
	badFwd := Default()
	badFwd.Proxy.ForwardListen = "0.0.0.0:10808"
	if _, err := Prepare(badFwd); err == nil {
		t.Fatal("expected non-loopback forwardListen to be rejected")
	}

	goodFwd := Default()
	goodFwd.Proxy.ForwardListen = "127.0.0.1:10808"
	goodFwd.Proxy.ExtraPorts = []int{8443, 2053}
	goodFwd.Proxy.BlockQUIC = true
	goodFwd.Hosts.DualStackLoopback = true
	if prep, err := Prepare(goodFwd); err != nil {
		t.Fatalf("expected valid Phase-3 loopback proxy/hosts config to pass, got %v", err)
	} else if prep.Proxy.ForwardListen != "127.0.0.1:10808" || len(prep.Proxy.ExtraPorts) != 2 || !prep.Proxy.BlockQUIC || !prep.Hosts.DualStackLoopback {
		t.Fatalf("unexpected prepared config: %+v", prep.Proxy)
	}

	// Too many extraPorts (>8) must be rejected
	tooManyPorts := Default()
	tooManyPorts.Proxy.ExtraPorts = []int{8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009}
	if _, err := Prepare(tooManyPorts); err == nil {
		t.Fatal("expected >8 extraPorts to be rejected")
	}

	// Non-HTTPS external alert webhook URL must be rejected
	badAlert := Default()
	badAlert.Alerts.Enabled = true
	badAlert.Alerts.Provider = "webhook"
	badAlert.Alerts.URL = "http://alerts.example.com/hook"
	if _, err := Prepare(badAlert); err == nil {
		t.Fatal("expected non-HTTPS external alert URL to be rejected")
	}

	// Loopback HTTP alert URL (e.g. local Gotify) is permitted
	okLocalAlert := Default()
	okLocalAlert.Alerts.Enabled = true
	okLocalAlert.Alerts.Provider = "gotify"
	okLocalAlert.Alerts.URL = "http://127.0.0.1:8080/message"
	okLocalAlert.Alerts.Token = "secret-token-123"
	if _, err := Prepare(okLocalAlert); err != nil {
		t.Fatalf("expected loopback gotify alert URL to pass, got %v", err)
	}
}
