package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/control"
	"github.com/Codfish789/NetworkHelper-Core/internal/i18n"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	coreruntime "github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(runServe(nil))
	}
	cmd := strings.ToLower(strings.TrimSpace(os.Args[1]))
	switch cmd {
	case "serve", "run", "daemon":
		os.Exit(runServe(os.Args[2:]))
	case "doctor":
		os.Exit(runDoctor(os.Args[2:]))
	case "config-check", "check":
		os.Exit(runConfigCheck(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("networkhelper-core %s (protocol v%s, commit %s, built %s, %s/%s)\n",
			buildinfo.Version, buildinfo.ProtocolVersion, buildinfo.Commit, buildinfo.BuildDate, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	case "help", "-h", "--help":
		printUsage()
		os.Exit(0)
	default:
		if strings.HasPrefix(cmd, "-") {
			os.Exit(runServe(os.Args[1:]))
		}
		loc := i18n.DetectSystem()
		fmt.Fprintln(os.Stderr, i18n.T(loc, "cli.unknown_cmd", cmd))
		printUsage(loc)
		os.Exit(2)
	}
}

func printUsage(loc ...i18n.Locale) {
	l := i18n.DetectSystem()
	if len(loc) > 0 && loc[0] != "" {
		l = loc[0]
	}
	fmt.Println(i18n.T(l, "cli.usage"))
}

func defaultDataDir() string {
	if env := strings.TrimSpace(os.Getenv("NETWORKHELPER_DATA_DIR")); env != "" {
		return env
	}
	if base, err := os.UserConfigDir(); err == nil {
		return filepath.Join(base, "networkhelper-core")
	}
	return filepath.Join(".", "data")
}

func closeDaemonBounded(d *coreruntime.Daemon) {
	if d == nil {
		return
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = d.Close(shutCtx)
}

func runServe(args []string) int {
	if handled, code := maybeRunWindowsService(args); handled {
		return code
	}
	return runServeWithContext(context.Background(), args)
}

func runServeWithContext(parentCtx context.Context, args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "runtime data directory")
	ctrlListen := fs.String("control-listen", "", "control HTTP listen address")
	ctrlIPC := fs.String("control-ipc", "", "control IPC socket or named pipe path")
	secretFile := fs.String("secret-file", "", "path to private file containing control bearer secret")
	hostsPath := fs.String("hosts-file", "", "override system hosts file path")
	mode := fs.String("mode", "user", "runtime mode: user or service")
	noSecret := fs.Bool("no-secret", false, "disable bearer token requirement on loopback/IPC")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	modeVal := strings.ToLower(strings.TrimSpace(*mode))
	if modeVal != "user" && modeVal != "service" {
		fmt.Fprintf(os.Stderr, "invalid --mode %q (expected user or service)\n", *mode)
		return 2
	}

	var fileSecret string
	var absSecretFile string
	if sf := strings.TrimSpace(*secretFile); sf != "" {
		const maxSecretFileBytes = 16 << 10
		rawSec, rerr := atomic.ReadBoundedPrivateFile(sf, maxSecretFileBytes)
		if rerr != nil {
			if errors.Is(rerr, atomic.ErrFileTooLarge) {
				fmt.Fprintf(os.Stderr, "--secret-file %s exceeds maximum size of %d bytes\n", sf, maxSecretFileBytes)
				return 2
			}
			fmt.Fprintf(os.Stderr, "unsafe or unreadable --secret-file %s: %v\n", sf, rerr)
			return 1
		}
		fileSecret = strings.TrimSpace(string(rawSec))
		if fileSecret == "" {
			fmt.Fprintf(os.Stderr, "--secret-file %s is empty\n", sf)
			return 2
		}
		if ap, aerr := filepath.Abs(sf); aerr == nil {
			absSecretFile = ap
		} else {
			absSecretFile = sf
		}
	}

	absDir, err := filepath.Abs(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve data-dir: %v\n", err)
		return 1
	}

	// Verify/secure dataDir ownership and ACLs BEFORE parsing config.yaml so a squatted
	// directory is rejected fail-closed before reading any configuration or secrets.
	if err := atomic.EnsurePrivateDir(absDir); err != nil {
		fmt.Fprintf(os.Stderr, "unsafe data-dir %s: %v\n", absDir, err)
		return 1
	}

	cfgPath := filepath.Join(absDir, "config.yaml")
	if modeVal == "service" {
		if cerr := atomic.CheckPrivateFile(cfgPath); cerr != nil && !os.IsNotExist(cerr) {
			fmt.Fprintf(os.Stderr, "unsafe config.yaml in service mode: %v\n", cerr)
			return 1
		}
	}

	// Pre-validate config and control listen settings before acquiring locks or starting background subsystems.
	preCfg, preErr := config.LoadFile(cfgPath)
	if preErr != nil {
		fmt.Fprintf(os.Stderr, "invalid config.yaml: %v\n", preErr)
		return 1
	}
	preListen := strings.TrimSpace(*ctrlListen)
	if preListen == "" {
		preListen = preCfg.Control.Listen
	}
	preIPC := strings.TrimSpace(*ctrlIPC)
	if preIPC == "" {
		preIPC = strings.TrimSpace(preCfg.Control.IPCPath)
	}
	if (preListen == "" || preListen == "off") && preIPC == "" {
		fmt.Fprintln(os.Stderr, "at least one control listener (--control-listen or --control-ipc) must be enabled")
		return 2
	}
	if err := config.ValidateControlListen(preListen, preCfg.Control.AllowExternal, preCfg.Proxy.Listen, preCfg.Proxy.HTTPListen); err != nil {
		fmt.Fprintf(os.Stderr, "invalid control listener configuration: %v\n", err)
		return 2
	}
	preExternal := isExternalControlBind(preListen, preCfg.Control.AllowExternal)
	if _, _, serr := resolveSecret(fileSecret, os.Getenv("NETWORKHELPER_SECRET"), preCfg.Control.Secret, *noSecret, preExternal); serr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", serr)
		return 2
	}

	guard, err := platform.AcquireInstanceLock(absDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "instance lock error: %v\n", err)
		return 1
	}
	defer guard.Release()

	ctx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	ipcAddr := strings.TrimSpace(*ctrlIPC)
	d, err := coreruntime.NewDaemon(coreruntime.DaemonOptions{
		DataDir:    absDir,
		HostsPath:  *hostsPath,
		IPCAddress: ipcAddr,
		Mode:       modeVal,
		LogMirror:  os.Stderr,
		OnShutdown: stop,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "initialize core daemon: %v\n", err)
		return 1
	}

	cfg, _ := d.ConfigStore().Snapshot()
	listenAddr := strings.TrimSpace(*ctrlListen)
	if listenAddr == "" {
		listenAddr = cfg.Control.Listen
	}
	if ipcAddr == "" {
		ipcAddr = strings.TrimSpace(cfg.Control.IPCPath)
	}
	if ipcAddr != "" {
		d.SetIPCAddress(ipcAddr)
	}

	// Validate final effective control listen address (including --control-listen overrides).
	if err := config.ValidateControlListen(listenAddr, cfg.Control.AllowExternal, cfg.Proxy.Listen, cfg.Proxy.HTTPListen); err != nil {
		fmt.Fprintf(os.Stderr, "invalid control listener configuration: %v\n", err)
		closeDaemonBounded(d)
		return 2
	}

	isExternalBind := isExternalControlBind(listenAddr, cfg.Control.AllowExternal)
	secret, secretSource, serr := resolveSecret(fileSecret, os.Getenv("NETWORKHELPER_SECRET"), cfg.Control.Secret, *noSecret, isExternalBind)
	if serr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", serr)
		closeDaemonBounded(d)
		return 2
	}
	var ephemeralSecretPath string
	if secret == "" && !*noSecret {
		secret = config.GenerateSecret()
		secretSource = "ephemeral"
		ephemeralSecretPath = filepath.Join(absDir, "control.secret")
		if werr := atomic.WritePrivateFile(ephemeralSecretPath, []byte(secret+"\n")); werr != nil {
			fmt.Fprintf(os.Stderr, "write control.secret: %v\n", werr)
			closeDaemonBounded(d)
			return 1
		}
		defer os.Remove(ephemeralSecretPath)
	}
	d.SetSecretConfigured(secret != "")

	var tcpLn net.Listener
	if listenAddr != "" && listenAddr != "off" {
		tcpLn, err = net.Listen("tcp", listenAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen control HTTP %s: %v\n", listenAddr, err)
			closeDaemonBounded(d)
			return 1
		}
		defer tcpLn.Close()
	}

	var ipcLn net.Listener
	if ipcAddr != "" {
		ipcLn, err = platform.ListenIPC(ipcAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen control IPC %s: %v\n", ipcAddr, err)
			closeDaemonBounded(d)
			return 1
		}
		defer ipcLn.Close()
	}

	if tcpLn == nil && ipcLn == nil {
		fmt.Fprintln(os.Stderr, "at least one control listener (--control-listen or --control-ipc) must be enabled")
		closeDaemonBounded(d)
		return 2
	}

	// Write runtime connection discovery descriptor (0600 / protected ACL) for Desktop & TUI clients.
	// Avoid duplicating externally supplied --secret-file or NETWORKHELPER_SECRET plaintext into
	// core-endpoint.json so operator static secrets do not linger on disk after SIGKILL.
	endpointInfo := buildEndpointDescriptor(
		d.Bus().InstanceID(),
		modeVal,
		tcpLn,
		ipcLn,
		ipcAddr,
		secret,
		secretSource,
		absSecretFile,
	)
	if rawEP, merr := json.MarshalIndent(endpointInfo, "", "  "); merr == nil {
		if werr := atomic.WritePrivateFile(filepath.Join(absDir, "core-endpoint.json"), rawEP); werr != nil {
			fmt.Fprintf(os.Stderr, "warning: write core-endpoint.json: %v\n", werr)
		}
	}
	defer os.Remove(filepath.Join(absDir, "core-endpoint.json"))

	if tcpLn != nil {
		fmt.Fprintf(os.Stderr, "NetworkHelper-Core listening on http://%s (protocol v%s)\n", tcpLn.Addr().String(), buildinfo.ProtocolVersion)
	}
	if ipcLn != nil {
		fmt.Fprintf(os.Stderr, "NetworkHelper-Core IPC listening on %s\n", ipcAddr)
	}

	ctrlSrv := control.NewServer(control.Options{
		Daemon:         d,
		Secret:         secret,
		AllowExternal:  cfg.Control.AllowExternal,
		AllowedOrigins: cfg.Control.AllowedOrigins,
	})

	serveErr := control.ServeListeners(ctx, tcpLn, ipcLn, ctrlSrv)
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = d.Close(shutCtx)

	if serveErr != nil {
		fmt.Fprintf(os.Stderr, "control server error: %v\n", serveErr)
		return 1
	}
	return 0
}

func isExternalControlBind(listenAddr string, allowExternal bool) bool {
	if allowExternal {
		return true
	}
	if listenAddr != "" && listenAddr != "off" {
		if host, _, herr := net.SplitHostPort(listenAddr); herr == nil && !netguard.IsLoopbackHost(host) {
			return true
		}
	}
	return false
}

// resolveSecret selects the active control secret from file > env > config, refusing
// unauthenticated external bindings and enforcing minimum secret entropy length.
func resolveSecret(fileSecret, envSecret, cfgSecret string, noSecret, isExternalBind bool) (secret, source string, err error) {
	if s := strings.TrimSpace(fileSecret); s != "" {
		secret = s
		source = "file"
	} else if s := strings.TrimSpace(envSecret); s != "" {
		secret = s
		source = "env"
	} else if s := strings.TrimSpace(cfgSecret); s != "" {
		secret = s
		source = "config"
	}
	if isExternalBind && (noSecret || secret == "") {
		return "", "", fmt.Errorf("refusing external/non-loopback control listener without a configured Bearer secret")
	}
	if secret != "" {
		if verr := config.ValidateSecretStrength(secret, isExternalBind); verr != nil {
			return "", "", verr
		}
	}
	return secret, source, nil
}

func buildEndpointDescriptor(
	instanceID, modeVal string,
	tcpLn, ipcLn net.Listener,
	ipcAddr, secret, secretSource, secretFile string,
) map[string]any {
	endpointInfo := map[string]any{
		"instanceId":       instanceID,
		"protocolVersion":  buildinfo.ProtocolVersion,
		"pid":              os.Getpid(),
		"mode":             modeVal,
		"startedAt":        time.Now().UTC(),
		"secretConfigured": secret != "",
	}
	if tcpLn != nil {
		addr := tcpLn.Addr().String()
		if host, port, err := net.SplitHostPort(addr); err == nil {
			switch host {
			case "0.0.0.0", "":
				addr = net.JoinHostPort("127.0.0.1", port)
			case "::":
				addr = net.JoinHostPort("::1", port)
			}
		}
		endpointInfo["httpUrl"] = "http://" + addr
	}
	if ipcLn != nil {
		endpointInfo["ipcPath"] = ipcAddr
	}
	switch secretSource {
	case "ephemeral":
		// Ephemeral per-run secrets are auto-generated for local Desktop/TUI auto-discovery.
		if secret != "" {
			endpointInfo["secret"] = secret
		}
	case "file":
		// Never copy operator --secret-file plaintext into a second lingering discovery file.
		endpointInfo["secretSource"] = "file"
		if secretFile != "" {
			endpointInfo["secretFile"] = secretFile
		}
	case "env":
		endpointInfo["secretSource"] = "env"
	case "config":
		endpointInfo["secretSource"] = "config"
	}
	return endpointInfo
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "runtime data directory")
	hostsPath := fs.String("hosts-file", "", "override system hosts file path")
	langFlag := fs.String("lang", "", "diagnostic language: auto | en-US | zh-CN | zh-TW | ja-JP")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep, err := coreruntime.RunReadOnlyDoctor(context.Background(), coreruntime.ReadOnlyDoctorOptions{
		DataDir:      *dataDir,
		HostsPath:    *hostsPath,
		ExplicitLang: *langFlag,
		Mode:         "doctor",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init doctor: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, item := range rep.Items {
			fmt.Printf("[%s] %-22s %s\n", strings.ToUpper(item.Status), item.Name, item.Detail)
			if item.Hint != "" {
				fmt.Printf("       -> %s\n", item.Hint)
			}
		}
	}
	if rep.Problems > 0 {
		return 1
	}
	return 0
}

func runConfigCheck(args []string) int {
	fs := flag.NewFlagSet("config-check", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "runtime data directory")
	langFlag := fs.String("lang", "", "CLI output language: auto | en-US | zh-CN | zh-TW | ja-JP")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	loc := i18n.Resolve("", *langFlag, "")
	cfgPath := filepath.Join(*dataDir, "config.yaml")
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T(loc, "cli.config_invalid", cfgPath, err))
		return 1
	}
	if isExternalControlBind(cfg.Control.Listen, cfg.Control.AllowExternal) {
		if _, _, serr := resolveSecret("", os.Getenv("NETWORKHELPER_SECRET"), cfg.Control.Secret, false, true); serr != nil {
			fmt.Fprintln(os.Stderr, i18n.T(loc, "cli.config_invalid", cfgPath, serr))
			return 1
		}
	}
	fmt.Println(i18n.T(loc, "cli.config_ok", cfgPath))
	return 0
}
