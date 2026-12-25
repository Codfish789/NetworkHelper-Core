package config

import (
	"context"
	"errors"
	"fmt"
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

func TestCDNCustomIPsSyncAndValidation(t *testing.T) {
	cfg := Default()
	cfg.Probe.CloudflareCustomIPs = []string{"104.16.0.1", "2606:4700::1111"}
	prepared, err := Prepare(cfg)
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	if len(prepared.Probe.CloudflareCustomIPs) != 2 || prepared.Probe.CloudflareCustomIPs[0] != "104.16.0.1" {
		t.Fatalf("unexpected sanitized cloudflareCustomIPs: %v", prepared.Probe.CloudflareCustomIPs)
	}
	if got := prepared.Probe.CDNCustomIPs["cloudflare"]; len(got) != 2 || got[0] != "104.16.0.1" {
		t.Fatalf("expected cloudflareCustomIPs synced to cdnCustomIPs, got %v", prepared.Probe.CDNCustomIPs)
	}

	multi := Default()
	multi.Probe.CDNCustomIPs = map[string][]string{
		"Cloudflare": {"104.16.0.2"},
		"fastly":     {"151.101.1.69"},
	}
	preparedMulti, err := Prepare(multi)
	if err != nil {
		t.Fatalf("Prepare multi-provider failed: %v", err)
	}
	if len(preparedMulti.Probe.CloudflareCustomIPs) != 1 || preparedMulti.Probe.CloudflareCustomIPs[0] != "104.16.0.2" {
		t.Fatalf("expected cdnCustomIPs[cloudflare] synced back, got %v", preparedMulti.Probe.CloudflareCustomIPs)
	}
	if got := preparedMulti.Probe.CDNCustomIPs["fastly"]; len(got) != 1 || got[0] != "151.101.1.69" {
		t.Fatalf("expected sanitized fastly custom IPs, got %v", got)
	}

	// Private, loopback, CIDR, and malformed IPs must be rejected (not silently dropped).
	for _, badIP := range []string{"127.0.0.1", "192.168.1.1", "10.0.0.1", "104.16.0.0/24", "not-an-ip", ""} {
		badCF := Default()
		badCF.Probe.CloudflareCustomIPs = []string{"104.16.0.1", badIP}
		if _, err := Prepare(badCF); err == nil {
			t.Fatalf("expected Prepare to reject invalid cloudflareCustomIPs entry %q", badIP)
		}
		badCDN := Default()
		badCDN.Probe.CDNCustomIPs = map[string][]string{
			"fastly": {"151.101.1.69", badIP},
		}
		if _, err := Prepare(badCDN); err == nil {
			t.Fatalf("expected Prepare to reject invalid cdnCustomIPs entry %q", badIP)
		}
	}

	// Invalid CDN provider slug must be rejected, while valid custom slug is accepted.
	bad := Default()
	bad.Probe.CDNCustomIPs = map[string][]string{
		"bad_cdn!": {"1.1.1.1"},
	}
	if _, err := Prepare(bad); err == nil {
		t.Fatalf("expected invalid CDN provider slug to be rejected")
	}
	customOK := Default()
	customOK.Probe.CDNCustomIPs = map[string][]string{
		"my-custom-cdn": {"1.1.1.1"},
	}
	if _, err := Prepare(customOK); err != nil {
		t.Fatalf("expected valid custom CDN provider slug to be accepted, got %v", err)
	}

	// Colliding case/whitespace provider keys must be rejected.
	colliding := Default()
	colliding.Probe.CDNCustomIPs = map[string][]string{
		"fastly":   {"151.101.1.69"},
		"Fastly":   {"151.101.65.69"},
		" fastly ": {"151.101.129.69"},
	}
	if _, err := Prepare(colliding); err == nil {
		t.Fatalf("expected colliding case/whitespace CDN provider keys to be rejected")
	}

	// >512 cap must be enforced on both fields.
	overCap := make([]string, 513)
	for i := range overCap {
		overCap[i] = fmt.Sprintf("104.16.%d.%d", (i/250)+1, (i%250)+1)
	}
	badCapCF := Default()
	badCapCF.Probe.CloudflareCustomIPs = overCap
	if _, err := Prepare(badCapCF); err == nil {
		t.Fatalf("expected >512 cloudflareCustomIPs to be rejected")
	}
	badCapCDN := Default()
	badCapCDN.Probe.CDNCustomIPs = map[string][]string{"fastly": overCap}
	if _, err := Prepare(badCapCDN); err == nil {
		t.Fatalf("expected >512 cdnCustomIPs[fastly] to be rejected")
	}

	// Conflicting simultaneous cloudflareCustomIPs and cdnCustomIPs["cloudflare"] must be rejected.
	conflict := Default()
	conflict.Probe.CloudflareCustomIPs = []string{"104.16.0.1"}
	conflict.Probe.CDNCustomIPs = map[string][]string{"cloudflare": {"104.16.0.2"}}
	if _, err := Prepare(conflict); err == nil {
		t.Fatalf("expected conflicting cloudflareCustomIPs and cdnCustomIPs[cloudflare] to be rejected")
	}

	// SNIGuard aligns Proxy.Enabled=true and normalizes Proxy.SNIMode=="real" -> "auto".
	sgCfg := Default()
	sgCfg.Modes.SNIGuard = true
	sgCfg.Proxy.Enabled = false
	sgCfg.Proxy.SNIMode = "real"
	preparedSG, err := Prepare(sgCfg)
	if err != nil {
		t.Fatalf("Prepare SNIGuard failed: %v", err)
	}
	if !preparedSG.Proxy.Enabled || preparedSG.Proxy.SNIMode != "auto" || preparedSG.Hosts.Mode != "loopback" {
		t.Fatalf("expected SNIGuard normalization (enabled=true, sni=auto, hosts=loopback), got enabled=%v sni=%q hosts=%q",
			preparedSG.Proxy.Enabled, preparedSG.Proxy.SNIMode, preparedSG.Hosts.Mode)
	}
}

func TestCDNSourcesAndSpeedTestScheduleValidation(t *testing.T) {
	cfg := Default()
	cfg.Probe.CDNSources = map[string]string{
		"Fastly": " https://api.fastly.com/public-ip-list ",
		"akamai": "https://cdn.example.com/akamai.txt",
		"bunny":  "",
	}
	prepared, err := Prepare(cfg)
	if err != nil {
		t.Fatalf("Prepare valid CDNSources failed: %v", err)
	}
	if prepared.Probe.CDNSources["fastly"] != "https://api.fastly.com/public-ip-list" {
		t.Fatalf("expected normalized lowercase fastly key, got %+v", prepared.Probe.CDNSources)
	}
	if prepared.Probe.CDNSources["akamai"] != "https://cdn.example.com/akamai.txt" {
		t.Fatalf("expected normalized akamai source, got %+v", prepared.Probe.CDNSources)
	}
	if _, exists := prepared.Probe.CDNSources["bunny"]; exists {
		t.Fatalf("expected empty cdnSources value to be stripped on normalize, got %+v", prepared.Probe.CDNSources)
	}

	// Invalid provider slug must be rejected.
	badProv := Default()
	badProv.Probe.CDNSources = map[string]string{"bad_cdn!": "https://example.com/ips.txt"}
	if _, err := Prepare(badProv); err == nil {
		t.Fatal("expected invalid provider slug in cdnSources to be rejected")
	}

	// Colliding case/whitespace provider keys must be rejected.
	colliding := Default()
	colliding.Probe.CDNSources = map[string]string{
		"fastly": "https://example.com/a.json",
		"Fastly": "https://example.com/b.json",
	}
	if _, err := Prepare(colliding); err == nil {
		t.Fatal("expected colliding keys in cdnSources to be rejected")
	}

	// SSRF / non-HTTPS / local / private URLs in cdnSources must be rejected.
	for _, badURL := range []string{
		"http://api.fastly.com/public-ip-list",
		"https://127.0.0.1/ips",
		"https://169.254.169.254/latest/meta-data",
		"https://localhost/ips",
		"file:///etc/hosts",
	} {
		badSSRF := Default()
		badSSRF.Probe.CDNSources = map[string]string{"fastly": badURL}
		if _, err := Prepare(badSSRF); err == nil {
			t.Fatalf("expected SSRF/invalid cdnSources URL %q to be rejected", badURL)
		}
	}

	// SpeedTestSchedule validation & normalization.
	negSched := Default()
	negSched.SpeedTestSchedule.IntervalSec = -5
	if _, err := Prepare(negSched); err == nil {
		t.Fatal("expected negative speedTestSchedule.intervalSec to be rejected")
	}

	lowSched := Default()
	lowSched.SpeedTestSchedule.IntervalSec = 10
	pLow, err := Prepare(lowSched)
	if err != nil || pLow.SpeedTestSchedule.IntervalSec != 60 {
		t.Fatalf("expected intervalSec=10 clamped to 60, got %d err=%v", pLow.SpeedTestSchedule.IntervalSec, err)
	}

	highSched := Default()
	highSched.SpeedTestSchedule.IntervalSec = 200000
	pHigh, err := Prepare(highSched)
	if err != nil || pHigh.SpeedTestSchedule.IntervalSec != 86400 {
		t.Fatalf("expected intervalSec=200000 clamped to 86400, got %d err=%v", pHigh.SpeedTestSchedule.IntervalSec, err)
	}

	zeroSched := Default()
	zeroSched.SpeedTestSchedule.IntervalSec = 0
	pZero, err := Prepare(zeroSched)
	if err != nil || pZero.SpeedTestSchedule.IntervalSec != 3600 {
		t.Fatalf("expected intervalSec=0 defaulted to 3600, got %d err=%v", pZero.SpeedTestSchedule.IntervalSec, err)
	}

	// Clone must deep-copy CDNSources.
	orig := Default()
	orig.Probe.CDNSources = map[string]string{"fastly": "https://api.fastly.com/public-ip-list"}
	cloned := Clone(orig)
	cloned.Probe.CDNSources["fastly"] = "https://other.example.com/ips"
	if orig.Probe.CDNSources["fastly"] != "https://api.fastly.com/public-ip-list" {
		t.Fatal("Clone mutated original Probe.CDNSources map")
	}
}
