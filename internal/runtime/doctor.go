package runtime

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/i18n"
	"github.com/Codfish789/NetworkHelper-Core/internal/proxy"
	"github.com/Codfish789/NetworkHelper-Core/internal/redact"
	"github.com/Codfish789/NetworkHelper-Core/internal/redirect"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// Injectable hooks for deterministic VPN/TUN/proxy conflict doctor tests.
var (
	doctorInterfacesFn = net.Interfaces
	doctorGetenvFn     = os.Getenv
)

var (
	vpnIfaceSubstrings = []string{
		"utun",
		"clash",
		"mihomo",
		"singbox",
		"sing-box",
		"wintun",
		"tailscale",
		"wireguard",
		"tap-windows",
	}
	vpnIfacePrefixTokens = []string{"tun", "wg"}
	proxyEnvKeys         = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
)

func isVPNOrProxyInterface(iface net.Interface) bool {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(iface.Name))
	if low == "" {
		return false
	}
	for _, sub := range vpnIfaceSubstrings {
		if strings.Contains(low, sub) {
			return true
		}
	}
	tokens := strings.FieldsFunc(low, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		if tok == "meta" {
			return true
		}
		for _, pref := range vpnIfacePrefixTokens {
			if tok == pref {
				return true
			}
			if strings.HasPrefix(tok, pref) && len(tok) > len(pref) {
				rest := tok[len(pref):]
				allDigits := true
				for i := 0; i < len(rest); i++ {
					if rest[i] < '0' || rest[i] > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					return true
				}
			}
		}
	}
	return false
}

func detectVPNAndProxyConflicts() (ifaces []string, envVars []string) {
	if list, err := doctorInterfacesFn(); err == nil {
		for _, iface := range list {
			if isVPNOrProxyInterface(iface) {
				ifaces = append(ifaces, iface.Name)
			}
		}
	}
	seenEnv := make(map[string]bool)
	for _, key := range proxyEnvKeys {
		val := strings.TrimSpace(doctorGetenvFn(key))
		if val == "" {
			continue
		}
		upper := strings.ToUpper(key)
		if seenEnv[upper] {
			continue
		}
		seenEnv[upper] = true
		envVars = append(envVars, fmt.Sprintf("%s=%s", key, redact.URL(val)))
	}
	return ifaces, envVars
}

// ReadOnlyDoctorOptions configures standalone passive diagnostics without mutating disk or starting services.
type ReadOnlyDoctorOptions struct {
	DataDir      string
	HostsPath    string
	ExplicitLang string
	AcceptLang   string
	Mode         string
}

// RunReadOnlyDoctor performs purely passive diagnostics without creating directories,
// writing config/CA/lock files, binding ports, starting background loops, or touching /etc/hosts.
func RunReadOnlyDoctor(ctx context.Context, opts ReadOnlyDoctorOptions) (v1.DoctorReport, error) {
	absDir := strings.TrimSpace(opts.DataDir)
	if absDir != "" {
		if a, err := filepath.Abs(absDir); err == nil {
			absDir = a
		}
	}
	cfgPath := filepath.Join(absDir, "config.yaml")
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return v1.DoctorReport{}, err
	}
	hostsPath := strings.TrimSpace(opts.HostsPath)
	if hostsPath == "" {
		hostsPath = hosts.DefaultSystemPath()
	}
	mode := strings.TrimSpace(opts.Mode)
	if mode == "" {
		mode = "doctor"
	}

	var subs []v1.Subscription
	var subsErr error
	subsPath := filepath.Join(absDir, "subscriptions.yaml")
	if _, serr := os.Stat(subsPath); serr == nil {
		if ss, err := catalog.OpenSubscriptionStore(subsPath); err == nil {
			subs, _ = ss.Snapshot()
		} else {
			subsErr = err
		}
	}
	var rules []v1.Rule
	var rulesErr error
	rulesPath := filepath.Join(absDir, "rules.yaml")
	if _, serr := os.Stat(rulesPath); serr == nil {
		if rs, err := catalog.OpenStore(rulesPath); err != nil {
			rulesErr = err
		} else {
			rules, _, _ = rs.Snapshot()
		}
	}

	hostsMgr := hosts.NewManager(hostsPath, absDir)
	_, attemptSpacingSec := computeAttemptSpacing(cfg.IPAutoUpdate)
	ipSt := v1.IPAutoUpdateStatus{
		Running:               false,
		Enabled:               cfg.IPAutoUpdate.Enabled,
		IntervalSec:           cfg.IPAutoUpdate.IntervalSec,
		AttemptsPerInterval:   cfg.IPAutoUpdate.AttemptsPerInterval,
		AttemptSpacingSec:     attemptSpacingSec,
		RetryBackoffSec:       cfg.IPAutoUpdate.RetryBackoffSec,
		RefreshCloudflarePool: cfg.IPAutoUpdate.RefreshCloudflarePool,
		ProbeOnUpdate:         cfg.IPAutoUpdate.ProbeOnUpdate,
		ApplyOnUpdate:         cfg.IPAutoUpdate.ApplyOnUpdate,
		CustomFeedURLs:        append([]string(nil), cfg.IPAutoUpdate.CustomFeedURLs...),
	}
	return buildDoctorReport(ctx, doctorInput{
		cfg:          cfg,
		dataDir:      absDir,
		mode:         mode,
		hostsMgr:     hostsMgr,
		proxyStatus:  v1.ProxyStatus{Running: false, Listen: cfg.Proxy.Listen, SNIMode: cfg.Proxy.SNIMode},
		rules:        rules,
		subs:         subs,
		rulesErr:     rulesErr,
		subsErr:      subsErr,
		ipStatus:     ipSt,
		explicitLang: opts.ExplicitLang,
		acceptLang:   opts.AcceptLang,
		passive:      true,
	}), nil
}

// RunDoctor executes a strictly read-only multi-subsystem health diagnostic report
// using Core's configured language.
func (d *Daemon) RunDoctor(ctx context.Context) v1.DoctorReport {
	return d.RunDoctorLocalized(ctx, "", "")
}

// RunDoctorLocalized executes a strictly read-only multi-subsystem health diagnostic report
// localized according to explicitLang / acceptLang / config.language.
func (d *Daemon) RunDoctorLocalized(ctx context.Context, explicitLang, acceptLang string) v1.DoctorReport {
	return d.runDoctorInternal(ctx, explicitLang, acceptLang, nil)
}

func (d *Daemon) runDoctorWithHostsStatus(ctx context.Context, hostsStatus *v1.HostsStatus) v1.DoctorReport {
	return d.runDoctorInternal(ctx, "", "", hostsStatus)
}

func (d *Daemon) runDoctorInternal(ctx context.Context, explicitLang, acceptLang string, hostsStatus *v1.HostsStatus) v1.DoctorReport {
	cfg, _ := d.cfgStore.Snapshot()
	rules, _, _ := d.ruleStore.Snapshot()
	subs, _ := d.subStore.Snapshot()
	return buildDoctorReport(ctx, doctorInput{
		cfg:              cfg,
		dataDir:          d.dataDir,
		mode:             d.mode,
		hostsMgr:         d.hostsMgr,
		hostsStatus:      hostsStatus,
		proxyStatus:      d.proxySrv.Status(),
		redirectStatusFn: d.checkRedirectStatus,
		rules:            rules,
		subs:             subs,
		ipStatus:         d.ipUpdater.Status(),
		auditWriteErrs:   d.auditLog.WriteErrors(),
		auditLastErr:     d.auditLog.LastWriteError(),
		explicitLang:     explicitLang,
		acceptLang:       acceptLang,
		passive:          false,
	})
}

type doctorInput struct {
	cfg              v1.Config
	dataDir          string
	mode             string
	hostsMgr         *hosts.Manager
	hostsStatus      *v1.HostsStatus
	proxyStatus      v1.ProxyStatus
	redirectStatusFn func(context.Context, v1.Config) v1.RedirectStatus
	rules            []v1.Rule
	subs             []v1.Subscription
	rulesErr         error
	subsErr          error
	ipStatus         v1.IPAutoUpdateStatus
	auditWriteErrs   int64
	auditLastErr     string
	explicitLang     string
	acceptLang       string
	passive          bool
}

func shortFingerprint(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

func buildDoctorReport(ctx context.Context, in doctorInput) v1.DoctorReport {
	cfg := in.cfg
	loc := i18n.Resolve(cfg.Language, in.explicitLang, in.acceptLang)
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
		tr("doctor.runtime.detail", buildinfo.Version, runtime.GOOS, runtime.GOARCH, buildinfo.ProtocolVersion, in.mode),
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
	if cfg.Proxy.InsecureUpstream {
		add("proxy-tls", tr("doctor.proxy_tls.name"), "warn",
			tr("doctor.proxy_tls.detail"),
			tr("doctor.proxy_tls.hint"))
	}
	if cfg.Control.AllowExternal {
		add("control-bind", tr("doctor.control_bind.name"), "warn",
			tr("doctor.control_bind.detail", cfg.Control.Listen),
			tr("doctor.control_bind.hint"))
	}
	if in.rulesErr != nil {
		add("rules-file", "Rules Catalog", "fail", in.rulesErr.Error(), "Fix or remove invalid entries in rules.yaml.")
	}
	if in.subsErr != nil {
		add("subscriptions-file", "Subscriptions Catalog", "fail", in.subsErr.Error(), "Fix or remove invalid entries in subscriptions.yaml.")
	}

	// 2. Hosts Writability & Marker Integrity
	var hStatus v1.HostsStatus
	if in.hostsStatus != nil {
		hStatus = *in.hostsStatus
	} else {
		hStatus = in.hostsMgr.Inspect(cfg.Hosts)
	}
	if hStatus.Writable {
		add("hosts-write", tr("doctor.hosts_write.name"), "ok", tr("doctor.hosts_write.ok_detail", hStatus.Path), "")
	} else {
		add("hosts-write", tr("doctor.hosts_write.name"), "warn",
			tr("doctor.hosts_write.warn_detail", hStatus.Path, hStatus.WriteError),
			tr("doctor.hosts_write.warn_hint"))
	}
	if raw, err := in.hostsMgr.Read(); err == nil {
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
	pStatus := in.proxyStatus
	if cfg.Hosts.Mode == "loopback" && !pStatus.Running && !in.passive {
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
	} else if in.passive {
		// Strictly passive check: never bind sockets during read-only CLI doctor.
		add("proxy-state", tr("doctor.proxy.name"), "ok", tr("doctor.proxy.stopped_passive", cfg.Proxy.Listen), "")
	} else {
		// Non-destructive loopback dial probe (avoids binding sockets or triggering EACCES on privileged ports).
		conn, derr := net.DialTimeout("tcp", cfg.Proxy.Listen, 150*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			add("proxy-state", tr("doctor.proxy.name"), "warn",
				tr("doctor.proxy.stopped_busy", cfg.Proxy.Listen, "port already accepting TCP connections"),
				tr("doctor.proxy.stopped_busy_hint"))
		} else {
			add("proxy-state", tr("doctor.proxy.name"), "ok", tr("doctor.proxy.stopped_free", cfg.Proxy.Listen), "")
		}
		if cfg.Proxy.HTTPListen != "" && cfg.Proxy.HTTPListen != config.ProxyHTTPOff {
			if hconn, herr := net.DialTimeout("tcp", cfg.Proxy.HTTPListen, 150*time.Millisecond); herr == nil {
				_ = hconn.Close()
				add("proxy-http-port", "Proxy HTTP Listener", "warn",
					fmt.Sprintf("HTTP listener %s is already accepting TCP connections", cfg.Proxy.HTTPListen),
					"Set proxy.httpListen to \"off\" or stop the conflicting service; HTTPS listener still runs independently.")
			}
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
	var rStatus v1.RedirectStatus
	if in.redirectStatusFn != nil {
		rStatus = in.redirectStatusFn(ctx, cfg)
	} else {
		rStatus = redirect.Status(ctx, cfg)
	}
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

	// 5. Local Root CA (Strictly read-only, respecting service-mode confinement)
	caDir, effProxy := resolveEffectiveCA(in.mode, in.dataDir, cfg)
	caSt := proxy.InspectCA(ctx, caDir, effProxy)
	passthroughOnly := strings.EqualFold(strings.TrimSpace(cfg.Proxy.SNIMode), "passthrough") && !anyRuleRequiresMITM(in.rules, cfg)
	if !caSt.Exists {
		st := "skip"
		detail := tr("doctor.ca_files.not_init")
		hint := tr("doctor.ca_files.not_init_hint")
		if passthroughOnly {
			detail = "Local Root CA not initialized (not required in zero-MITM passthrough mode)"
			hint = ""
		} else if cfg.Hosts.Mode == "loopback" || cfg.Proxy.Enabled {
			st = "warn"
		}
		add("ca-files", tr("doctor.ca_files.name"), st, detail, hint)
	} else if !caSt.Valid {
		st := "fail"
		if passthroughOnly {
			st = "skip"
		}
		add("ca-files", tr("doctor.ca_files.name"), st, caSt.Error, tr("doctor.ca_files.invalid_hint"))
	} else {
		add("ca-files", tr("doctor.ca_files.name"), "ok", tr("doctor.ca_files.valid", shortFingerprint(caSt.FingerprintSHA256)), "")
		if !caSt.NotAfter.IsZero() && time.Until(caSt.NotAfter) < 30*24*time.Hour {
			add("ca-expiry", tr("doctor.ca_expiry.name"), "warn",
				tr("doctor.ca_expiry.detail", caSt.NotAfter.Format(time.RFC3339)),
				tr("doctor.ca_expiry.hint"))
		}
		if passthroughOnly {
			add("ca-trust", tr("doctor.ca_trust.name"), "skip", "Zero-MITM passthrough mode active; OS Root CA trust is not required", "")
		} else if caSt.SystemUntrusted {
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
		if !passthroughOnly && caSt.CertPath != "" && (cfg.Modes.SNIGuard || cfg.Proxy.Enabled) {
			add("ca-runtimes", "Non-System CA Runtimes", "ok",
				fmt.Sprintf("Root CA PEM: %s", caSt.CertPath),
				fmt.Sprintf("Clients ignoring the OS trust store need explicit CA configuration: Python (REQUESTS_CA_BUNDLE=%s / SSL_CERT_FILE=%s), Node.js (NODE_EXTRA_CA_CERTS=%s), Git (git config --global http.sslCAInfo %s), Firefox (policies.json ImportEnterpriseRoots=true).",
					caSt.CertPath, caSt.CertPath, caSt.CertPath, caSt.CertPath))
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
	enabledSubs := 0
	subErrors := 0
	for _, s := range in.subs {
		if s.Enabled {
			enabledSubs++
		}
		if s.LastError != "" {
			subErrors++
		}
	}
	if len(in.subs) == 0 {
		add("subscriptions", tr("doctor.subs.name"), "ok", tr("doctor.subs.none"), "")
	} else if subErrors > 0 {
		add("subscriptions", tr("doctor.subs.name"), "warn",
			tr("doctor.subs.warn", enabledSubs, len(in.subs), subErrors),
			tr("doctor.subs.warn_hint"))
	} else {
		add("subscriptions", tr("doctor.subs.name"), "ok",
			tr("doctor.subs.ok", enabledSubs, len(in.subs)), "")
	}

	// 8. IP-List Auto-Update
	ipSt := in.ipStatus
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

	// 9. VPN / TUN / Clash / Proxy Environment Conflict Detection (read-only)
	vpnIfaces, proxyEnvs := detectVPNAndProxyConflicts()
	if len(vpnIfaces) > 0 || len(proxyEnvs) > 0 {
		var parts []string
		if len(vpnIfaces) > 0 {
			parts = append(parts, "active virtual adapters: "+strings.Join(vpnIfaces, ", "))
		}
		if len(proxyEnvs) > 0 {
			parts = append(parts, "proxy env: "+strings.Join(proxyEnvs, ", "))
		}
		add("vpn-conflict", "VPN / Proxy Conflict", "warn",
			"Detected potential routing conflict ("+strings.Join(parts, "; ")+")",
			"Disable VPN/TUN Fake-IP mode or add accelerated domains to your VPN/Clash/Mihomo bypass list to avoid hosts and SNI Guard routing conflicts.")
	} else {
		add("vpn-conflict", "VPN / Proxy Conflict", "ok",
			"No active VPN/TUN virtual adapters or proxy environment variables detected", "")
	}

	// 10. Audit Log Persistence
	if in.auditWriteErrs > 0 {
		add("audit-log", tr("doctor.audit_log.name"), "warn",
			tr("doctor.audit_log.warn", in.auditWriteErrs, in.auditLastErr),
			tr("doctor.audit_log.warn_hint"))
	}

	return rep
}
