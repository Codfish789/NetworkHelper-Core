package runtime

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/proxy"
	"github.com/Codfish789/NetworkHelper-Core/internal/redirect"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// RunDoctor executes a strictly read-only multi-subsystem health diagnostic report.
func (d *Daemon) RunDoctor(ctx context.Context) v1.DoctorReport {
	cfg, _ := d.cfgStore.Snapshot()
	rep := v1.DoctorReport{CheckedAt: time.Now().UTC()}
	add := func(id, name, status, detail, hint string) {
		rep.Items = append(rep.Items, v1.DoctorItem{
			ID:     id,
			Name:   name,
			Status: status,
			Detail: detail,
			Hint:   hint,
		})
		switch status {
		case "fail":
			rep.Problems++
		case "warn":
			rep.Warnings++
		}
	}

	// 1. Runtime Environment & Active Operating Modes
	modes := config.ModeStatus(cfg.Modes)
	add("runtime", "Core Runtime", "ok",
		fmt.Sprintf("NetworkHelper-Core %s (%s/%s, protocol v%s, mode=%s)", buildinfo.Version, runtime.GOOS, runtime.GOARCH, buildinfo.ProtocolVersion, d.mode),
		"")
	if modes.EffectiveMode == "disabled" {
		add("modes", "Operating Modes", "warn",
			"Both Hosts Optimize and SNI Guard are disabled",
			"Enable Hosts Optimize, SNI Guard, or both in configuration.")
	} else {
		add("modes", "Operating Modes", "ok",
			fmt.Sprintf("effective=%s (hostsOptimize=%v, sniGuard=%v)", modes.EffectiveMode, modes.HostsOptimize, modes.SNIGuard),
			"")
	}

	// 2. Hosts Writability & Marker Integrity
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)
	if hStatus.Writable {
		add("hosts-write", "Hosts Permissions", "ok", fmt.Sprintf("Writable (%s)", hStatus.Path), "")
	} else {
		add("hosts-write", "Hosts Permissions", "warn",
			fmt.Sprintf("Not writable (%s): %s", hStatus.Path, hStatus.WriteError),
			"Run NetworkHelper-Core via the privileged system service (Desktop) or with Administrator/sudo privileges.")
	}
	if raw, err := d.hostsMgr.Read(); err == nil {
		if _, perr := hosts.ParseManaged(raw, cfg.Hosts.Tag); perr != nil {
			add("hosts-markers", "Hosts Marker Block", "fail", perr.Error(),
				"Repair or remove broken #<tag>-start / #<tag>-end markers in hosts before applying.")
		} else {
			add("hosts-markers", "Hosts Marker Block", "ok",
				fmt.Sprintf("%d managed entries (tag=%s, mode=%s)", hStatus.EntryCount, cfg.Hosts.Tag, cfg.Hosts.Mode), "")
		}
	} else {
		add("hosts-markers", "Hosts Marker Block", "fail", fmt.Sprintf("Cannot read hosts: %v", err), "")
	}

	// 3. Proxy & MITM Allowlist
	pStatus := d.proxySrv.Status()
	if cfg.Hosts.Mode == "loopback" && !pStatus.Running {
		add("proxy-state", "Local Reverse Proxy", "fail",
			"hosts.mode=loopback but local proxy is not running",
			"Start the local reverse proxy via /api/v1/proxy/start before applying loopback hosts.")
	} else if pStatus.Running {
		detail := fmt.Sprintf("Listening on %s (SNI=%s, active=%d)", pStatus.Listen, pStatus.SNIMode, pStatus.ActiveConns)
		if pStatus.RestartRequired {
			add("proxy-state", "Local Reverse Proxy", "warn", detail+" — restart required", "Restart proxy to apply updated configuration.")
		} else {
			add("proxy-state", "Local Reverse Proxy", "ok", detail, "")
		}
	} else {
		// Probe whether proxy.listen port is free when stopped
		if ln, err := net.Listen("tcp", cfg.Proxy.Listen); err == nil {
			_ = ln.Close()
			add("proxy-state", "Local Reverse Proxy", "ok", fmt.Sprintf("Stopped (%s available)", cfg.Proxy.Listen), "")
		} else {
			add("proxy-state", "Local Reverse Proxy", "warn",
				fmt.Sprintf("Stopped; %s currently unavailable: %v", cfg.Proxy.Listen, err),
				"If another service occupies 443, configure proxy.listen=127.0.0.1:8443 and hosts.loopbackIP=127.0.0.7.")
		}
	}

	if cfg.Proxy.AllowAll {
		add("proxy-allowlist", "MITM Domain Allowlist", "warn",
			"proxy.allowAll=true (decrypting ALL SNI traffic hitting local proxy)",
			"Disable proxy.allowAll in normal operation so only enabled rules are decrypted.")
	} else if len(cfg.Proxy.AllowedDomains) > 0 {
		add("proxy-allowlist", "MITM Domain Allowlist", "ok",
			fmt.Sprintf("Explicit fail-closed allowlist (%d patterns)", len(cfg.Proxy.AllowedDomains)), "")
	} else {
		add("proxy-allowlist", "MITM Domain Allowlist", "ok",
			"Default fail-closed allowlist (enabled rule domains only)", "")
	}

	// 4. Loopback Redirect
	rStatus := redirect.Status(ctx, cfg)
	if rStatus.Needed {
		if rStatus.Installed {
			add("redirect", "Loopback 443 Redirect", "ok", rStatus.Detail, "")
		} else if rStatus.Supported {
			add("redirect", "Loopback 443 Redirect", "warn", rStatus.Detail, "Run redirect install or: "+rStatus.Command)
		} else {
			add("redirect", "Loopback 443 Redirect", "warn", rStatus.Detail, "")
		}
	} else {
		add("redirect", "Loopback 443 Redirect", "skip", "Not required for current mode/port", "")
	}

	// 5. Local Root CA (Strictly read-only!)
	caDir := config.ResolveCADir(d.dataDir, cfg)
	caSt := proxy.InspectCA(ctx, caDir, cfg.Proxy)
	if !caSt.Exists {
		st := "skip"
		if cfg.Hosts.Mode == "loopback" || cfg.Proxy.Enabled {
			st = "warn"
		}
		add("ca-files", "Local Root CA", st, "Not initialized (read-only check)", "Run ca init or ca install when using local proxy mode.")
	} else if !caSt.Valid {
		add("ca-files", "Local Root CA", "fail", caSt.Error, "Inspect CA directory permissions and file integrity.")
	} else {
		add("ca-files", "Local Root CA", "ok", fmt.Sprintf("Valid (SHA256=%s…)", caSt.FingerprintSHA256[:16]), "")
		if caSt.SystemUntrusted {
			add("ca-trust", "OS CA Trust", "fail", caSt.SystemTrustDetail, "Remove certificate from Untrusted/Disallowed store and reinstall.")
		} else if caSt.SystemTrusted {
			add("ca-trust", "OS CA Trust", "ok", caSt.SystemTrustDetail, "")
		} else {
			st := "skip"
			if cfg.Hosts.Mode == "loopback" || cfg.Proxy.Enabled {
				st = "warn"
			}
			add("ca-trust", "OS CA Trust", st, caSt.SystemTrustDetail, "Run ca install with elevated privileges.")
		}
	}

	// 6. DNS Resolvers
	enabledResolvers := 0
	for _, r := range cfg.Resolvers {
		if r.Enabled == nil || *r.Enabled {
			enabledResolvers++
		}
	}
	if enabledResolvers == 0 {
		add("dns-config", "DNS Resolvers", "fail", "Zero enabled resolvers configured", "Enable at least one DoH/DoT/UDP resolver.")
	} else {
		add("dns-config", "DNS Resolvers", "ok", fmt.Sprintf("%d enabled upstream resolvers (fallbackToSystem=%v)", enabledResolvers, cfg.FallbackToSystem), "")
	}

	// 7. Cloud Subscriptions
	subs, _ := d.subStore.Snapshot()
	enabledSubs := 0
	subErrors := 0
	for _, s := range subs {
		if s.Enabled {
			enabledSubs++
		}
		if s.LastError != "" {
			subErrors++
		}
	}
	if len(subs) == 0 {
		add("subscriptions", "Cloud Subscriptions", "ok", "No remote subscriptions configured", "")
	} else if subErrors > 0 {
		add("subscriptions", "Cloud Subscriptions", "warn",
			fmt.Sprintf("%d/%d enabled (%d with last sync error)", enabledSubs, len(subs), subErrors),
			"Inspect subscription URLs or trigger a manual sync.")
	} else {
		add("subscriptions", "Cloud Subscriptions", "ok",
			fmt.Sprintf("%d/%d enabled subscriptions healthy", enabledSubs, len(subs)), "")
	}

	// 8. IP-List Auto-Update
	ipSt := d.ipUpdater.Status()
	if !ipSt.Enabled {
		add("ip-auto-update", "IP-List Auto-Update", "ok", "Disabled by configuration", "")
	} else if ipSt.LastError != "" {
		add("ip-auto-update", "IP-List Auto-Update", "warn",
			fmt.Sprintf("running=%v (%d attempts/%ds, spacing=%ds, lastError=%s)", ipSt.Running, ipSt.AttemptsPerInterval, ipSt.IntervalSec, ipSt.AttemptSpacingSec, ipSt.LastError),
			"Check network reachability to Cloudflare pool source and custom IP feed URLs.")
	} else {
		add("ip-auto-update", "IP-List Auto-Update", "ok",
			fmt.Sprintf("running=%v (%d attempts/%ds, spacing=%ds, total=%d)", ipSt.Running, ipSt.AttemptsPerInterval, ipSt.IntervalSec, ipSt.AttemptSpacingSec, ipSt.TotalAttempts), "")
	}

	return rep
}
