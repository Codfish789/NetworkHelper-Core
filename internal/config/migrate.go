package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

// CurrentSchemaVersion is the current config.yaml schema version.
const CurrentSchemaVersion = 2

// ErrNewerSchemaVersion is returned when config.yaml specifies a newer unsupported schemaVersion.
var ErrNewerSchemaVersion = errors.New("config file uses a newer unsupported schemaVersion")

// MigrateConfig inspects raw YAML bytes and upgrades v0/v1 configurations cleanly to
// CurrentSchemaVersion without losing any existing user-configured fields.
// Returns (migrated, originalVersion, error).
func MigrateConfig(raw []byte, cfg *v1.Config) (bool, int, error) {
	if cfg == nil {
		return false, 0, fmt.Errorf("nil config")
	}
	fromVer := cfg.SchemaVersion
	if len(raw) > 0 {
		var probe struct {
			SchemaVersion int `yaml:"schemaVersion"`
		}
		if err := yaml.Unmarshal(raw, &probe); err == nil {
			fromVer = probe.SchemaVersion
		}
	}
	if fromVer < 0 {
		return false, fromVer, fmt.Errorf("invalid negative schemaVersion %d", fromVer)
	}
	if fromVer > CurrentSchemaVersion {
		return false, fromVer, fmt.Errorf("%w: file=%d supported=%d", ErrNewerSchemaVersion, fromVer, CurrentSchemaVersion)
	}
	var dnsProbe struct {
		DNSServer struct {
			AllowPrivateForward *bool `yaml:"allowPrivateForward"`
		} `yaml:"dnsServer"`
	}
	if len(raw) > 0 {
		_ = yaml.Unmarshal(raw, &dnsProbe)
	}
	if dnsProbe.DNSServer.AllowPrivateForward == nil {
		cfg.DNSServer.AllowPrivateForward = true
	}
	if cfg.DNSServer.PrivateDomains == nil {
		cfg.DNSServer.PrivateDomains = DefaultPrivateDomains()
	}

	if fromVer == CurrentSchemaVersion {
		cfg.SchemaVersion = CurrentSchemaVersion
		return false, fromVer, nil
	}

	// v0 / v1 -> v2 non-destructive migration:
	// 1. Sync legacy probe.cloudflareCustomIPs into probe.cdnCustomIPs["cloudflare"] when absent.
	if len(cfg.Probe.CloudflareCustomIPs) > 0 {
		hasCF := false
		for k := range cfg.Probe.CDNCustomIPs {
			if strings.EqualFold(strings.TrimSpace(k), netprobe.CDNProviderCloudflare) {
				hasCF = true
				break
			}
		}
		if !hasCF {
			if cfg.Probe.CDNCustomIPs == nil {
				cfg.Probe.CDNCustomIPs = make(map[string][]string, 1)
			}
			cfg.Probe.CDNCustomIPs[netprobe.CDNProviderCloudflare] = append([]string(nil), cfg.Probe.CloudflareCustomIPs...)
		}
	}

	// 2. Ensure newly introduced alerts defaults are populated safely when omitted in v0/v1 configs.
	if strings.TrimSpace(cfg.Alerts.Provider) == "" {
		cfg.Alerts.Provider = "webhook"
	}
	if cfg.Alerts.CooldownSec == 0 {
		cfg.Alerts.CooldownSec = 1800
	}

	cfg.SchemaVersion = CurrentSchemaVersion
	return true, fromVer, nil
}
