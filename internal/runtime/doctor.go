package runtime

import (
	"context"
	"net"
	"runtime"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/i18n"
	"github.com/Codfish789/NetworkHelper-Core/internal/proxy"
	"github.com/Codfish789/NetworkHelper-Core/internal/redirect"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// RunDoctor executes a strictly read-only multi-subsystem health diagnostic report
// using Core's configured language.
func (d *Daemon) RunDoctor(ctx context.Context) v1.DoctorReport {
	return d.RunDoctorLocalized(ctx, "", "")
}

// RunDoctorLocalized executes a strictly read-only multi-subsystem health diagnostic report
// localized according to explicitLang / acceptLang / config.language.
func (d *Daemon) RunDoctorLocalized(ctx context.Context, explicitLang, acceptLang string) v1.DoctorReport {
	cfg, _ := d.cfgStore.Snapshot()
	loc := i18n.Resolve(cfg.Language, explicitLang, acceptLang)
	tr := func(key string, args ...any) string {
		return i18n.T(loc, key, args...)
	}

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
	add("runtime", tr("doctor.runtime.name"), "ok",
		tr("doctor.runtime.detail", buildinfo.Version, runtime.GOOS, runtime.GOARCH, buildinfo.ProtocolVersion, d.mode),
		"")
	if modes.EffectiveMode == "disabled" {
		add("modes", tr("doctor.modes.name"), "warn",
			tr("doctor.modes.disabled_detail"),
			tr("doctor.modes.disabled_hint"))
	} else {
		add("modes", tr("doctor.modes.name"), "ok",
			tr("doctor.modes.ok_detail", modes.EffectiveMode, modes.HostsOptimize, modes.SNIGuard),
			"")
	}

	// 2. Hosts Writability & Marker Integrity
	hStatus := d.hostsMgr.Inspect(cfg.Hosts)
	if hStatus.Writable {
		add("hosts-write", tr("doctor.hosts_write.name"), "ok", tr("doctor.hosts_write.ok_detail", hStatus.Path), "")
	} else {
		add("hosts-write", tr("doctor.hosts_write.name"), "warn",
			tr("doctor.hosts_write.warn_detail", hStatus.Path, hStatus.WriteError),
			tr("doctor.hosts_write.warn_hint"))
	}
	if raw, err := d.hostsMgr.Read(); err == nil {
		if _, perr := hosts.ParseManaged(raw, cfg.Hosts.Tag); perr != nil {
			add("hosts-markers", tr("doctor.hosts_markers.name"), "fail", perr.Error(),
				tr("doctor.hosts_markers.fail_hint"))
		} else {
			add("hosts-markers", tr("doctor.hosts_markers.name"), "ok",
				tr("doctor.hosts_markers.ok_detail", hStatus.EntryCount, cfg.Hosts.Tag, cfg.Hosts.Mode), "")
		}
	} else {
		add("hosts-markers", tr("doctor.hosts_markers.name"), "fail", tr("doctor.hosts_markers.read_fail", err), "")
	}

	// 3. Proxy & MITM Allowlist
	pStatus := d.proxySrv.Status()
	if cfg.Hosts.Mode == "loopback" && !pStatus.Running {
		add("proxy-state", tr("doctor.proxy.name"), "fail",
			tr("doctor.proxy.loopback_stopped"),
			tr("doctor.proxy.loopback_hint"))
	} else if pStatus.Running {
		detail := tr("doctor.proxy.running_detail", pStatus.Listen, pStatus.SNIMode, pStatus.ActiveConns)
		if pStatus.RestartRequired {
			add("proxy-state", tr("doctor.proxy.name"), "warn", detail+tr("doctor.proxy.restart_suffix"), tr("doctor.proxy.restart_hint"))
		} else {
			add("proxy-state", tr("doctor.proxy.name"), "ok", detail, "")
		}
	} else {
		if ln, err := net.Listen("tcp", cfg.Proxy.Listen); err == nil {
			_ = ln.Close()
			add("proxy-state", tr("doctor.proxy.name"), "ok", tr("doctor.proxy.stopped_free", cfg.Proxy.Listen), "")
		} else {
			add("proxy-state", tr("doctor.proxy.name"), "warn",
				tr("doctor.proxy.stopped_busy", cfg.Proxy.Listen, err),
				tr("doctor.proxy.stopped_busy_hint"))
		}
	}

	if cfg.Proxy.AllowAll {
		add("proxy-allowlist", tr("doctor.allowlist.name"), "warn",
			tr("doctor.allowlist.allow_all"),
			tr("doctor.allowlist.allow_all_hint"))
	} else if len(cfg.Proxy.AllowedDomains) > 0 {
		add("proxy-allowlist", tr("doctor.allowlist.name"), "ok",
			tr("doctor.allowlist.explicit", len(cfg.Proxy.AllowedDomains)), "")
	} else {
		add("proxy-allowlist", tr("doctor.allowlist.name"), "ok",
			tr("doctor.allowlist.default"), "")
	}

	// 4. Loopback Redirect
	rStatus := redirect.Status(ctx, cfg)
	if rStatus.Needed {
		if rStatus.Installed {
			add("redirect", tr("doctor.redirect.name"), "ok", rStatus.Detail, "")
		} else if rStatus.Supported {
			add("redirect", tr("doctor.redirect.name"), "warn", rStatus.Detail, tr("doctor.redirect.hint", rStatus.Command))
		} else {
			add("redirect", tr("doctor.redirect.name"), "warn", rStatus.Detail, "")
		}
	} else {
		add("redirect", tr("doctor.redirect.name"), "skip", tr("doctor.redirect.skip"), "")
	}

	// 5. Local Root CA (Strictly read-only!)
	caDir := config.ResolveCADir(d.dataDir, cfg)
	caSt := proxy.InspectCA(ctx, caDir, cfg.Proxy)
	if !caSt.Exists {
		st := "skip"
		if cfg.Hosts.Mode == "loopback" || cfg.Proxy.Enabled {
			st = "warn"
		}
		add("ca-files", tr("doctor.ca_files.name"), st, tr("doctor.ca_files.not_init"), tr("doctor.ca_files.not_init_hint"))
	} else if !caSt.Valid {
		add("ca-files", tr("doctor.ca_files.name"), "fail", caSt.Error, tr("doctor.ca_files.invalid_hint"))
	} else {
		add("ca-files", tr("doctor.ca_files.name"), "ok", tr("doctor.ca_files.valid", caSt.FingerprintSHA256[:16]), "")
		if caSt.SystemUntrusted {
			add("ca-trust", tr("doctor.ca_trust.name"), "fail", caSt.SystemTrustDetail, tr("doctor.ca_trust.untrusted_hint"))
		} else if caSt.SystemTrusted {
			add("ca-trust", tr("doctor.ca_trust.name"), "ok", caSt.SystemTrustDetail, "")
		} else {
			st := "skip"
			if cfg.Hosts.Mode == "loopback" || cfg.Proxy.Enabled {
				st = "warn"
			}
			add("ca-trust", tr("doctor.ca_trust.name"), st, caSt.SystemTrustDetail, tr("doctor.ca_trust.install_hint"))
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
		add("dns-config", tr("doctor.dns.name"), "fail", tr("doctor.dns.none"), tr("doctor.dns.none_hint"))
	} else {
		add("dns-config", tr("doctor.dns.name"), "ok", tr("doctor.dns.ok", enabledResolvers, cfg.FallbackToSystem), "")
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
		add("subscriptions", tr("doctor.subs.name"), "ok", tr("doctor.subs.none"), "")
	} else if subErrors > 0 {
		add("subscriptions", tr("doctor.subs.name"), "warn",
			tr("doctor.subs.warn", enabledSubs, len(subs), subErrors),
			tr("doctor.subs.warn_hint"))
	} else {
		add("subscriptions", tr("doctor.subs.name"), "ok",
			tr("doctor.subs.ok", enabledSubs, len(subs)), "")
	}

	// 8. IP-List Auto-Update
	ipSt := d.ipUpdater.Status()
	if !ipSt.Enabled {
		add("ip-auto-update", tr("doctor.ipupdate.name"), "ok", tr("doctor.ipupdate.disabled"), "")
	} else if ipSt.LastError != "" {
		add("ip-auto-update", tr("doctor.ipupdate.name"), "warn",
			tr("doctor.ipupdate.warn", ipSt.Running, ipSt.AttemptsPerInterval, ipSt.IntervalSec, ipSt.AttemptSpacingSec, ipSt.LastError),
			tr("doctor.ipupdate.warn_hint"))
	} else {
		add("ip-auto-update", tr("doctor.ipupdate.name"), "ok",
			tr("doctor.ipupdate.ok", ipSt.Running, ipSt.AttemptsPerInterval, ipSt.IntervalSec, ipSt.AttemptSpacingSec, ipSt.TotalAttempts), "")
	}

	return rep
}
