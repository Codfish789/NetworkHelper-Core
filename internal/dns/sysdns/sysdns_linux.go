//go:build linux

package sysdns

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

type cmdRunnerFunc func(ctx context.Context, name string, args ...string) (string, error)

type linuxBackend struct {
	stubResolvPath     string
	upstreamResolvPath string
	etcResolvPath      string
	dropInDir          string
	dropInPath         string
	runCmd             cmdRunnerFunc
	resolveBin         func(string) (string, error)
}

func newPlatformBackend() Backend {
	return &linuxBackend{
		stubResolvPath:     "/run/systemd/resolve/stub-resolv.conf",
		upstreamResolvPath: "/run/systemd/resolve/resolv.conf",
		etcResolvPath:      "/etc/resolv.conf",
		dropInDir:          systemdDropInDir,
		dropInPath:         systemdDropIn,
		runCmd:             platform.RunCommand,
		resolveBin:         platform.ResolveSystemBinary,
	}
}

func (b *linuxBackend) PlatformName() string { return "linux" }

func (b *linuxBackend) usesSystemdResolved() bool {
	if b.stubResolvPath != "" {
		if _, err := os.Stat(b.stubResolvPath); err == nil {
			return true
		}
	}
	if b.resolveBin != nil {
		if _, err := b.resolveBin("resolvectl"); err == nil {
			return true
		}
	}
	return false
}

func (b *linuxBackend) extractOriginalNameservers() []string {
	var all []string
	for _, p := range []string{b.upstreamResolvPath, b.etcResolvPath} {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		all = append(all, ParseResolvConfNameservers(string(raw))...)
	}
	return FilterNonLoopbackServers(all)
}

func checkNoSymlinkPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing symlink %s", atomicfs.ErrUnsafeTarget, path)
	}
	return nil
}

func (b *linuxBackend) Capture(_ context.Context, _ string) (BackupState, error) {
	origServers := b.extractOriginalNameservers()
	if b.usesSystemdResolved() {
		return BackupState{
			Platform:        "linux",
			Backend:         "systemd-resolved",
			Interfaces:      []InterfaceBackup{{Name: "systemd-resolved", DHCP: true, Servers: origServers}},
			OriginalServers: origServers,
			DropInPath:      b.dropInPath,
		}, nil
	}
	if err := checkNoSymlinkPath(b.etcResolvPath); err != nil {
		return BackupState{}, err
	}
	raw, err := atomicfs.ReadBoundedRegularFile(b.etcResolvPath, maxBackupBytes)
	if err != nil && !os.IsNotExist(err) {
		return BackupState{}, fmt.Errorf("read %s: %w", b.etcResolvPath, err)
	}
	return BackupState{
		Platform:        "linux",
		Backend:         "resolv-conf",
		Interfaces:      []InterfaceBackup{{Name: b.etcResolvPath, DHCP: false, Servers: origServers}},
		OriginalServers: origServers,
		OrigResolvConf:  string(raw),
	}, nil
}

func (b *linuxBackend) reloadSystemdResolved(ctx context.Context) error {
	if b.resolveBin == nil || b.runCmd == nil {
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	if systemctlBin, err := b.resolveBin("systemctl"); err == nil {
		out, rerr := b.runCmd(runCtx, systemctlBin, "reload-or-restart", "systemd-resolved")
		if rerr == nil {
			return nil
		}
		if resolvectlBin, rberr := b.resolveBin("resolvectl"); rberr == nil {
			_, _ = b.runCmd(runCtx, resolvectlBin, "flush-caches")
		}
		return fmt.Errorf("systemctl reload-or-restart systemd-resolved failed: %w (%s)", rerr, strings.TrimSpace(out))
	}
	if resolvectlBin, err := b.resolveBin("resolvectl"); err == nil {
		out, rerr := b.runCmd(runCtx, resolvectlBin, "flush-caches")
		if rerr != nil {
			return fmt.Errorf("resolvectl flush-caches failed: %w (%s)", rerr, strings.TrimSpace(out))
		}
	}
	return nil
}

func (b *linuxBackend) Apply(ctx context.Context, targetIP string, backup BackupState) error {
	if backup.Backend == "systemd-resolved" {
		dropIn := backup.DropInPath
		if dropIn == "" {
			dropIn = b.dropInPath
		}
		dropDir := filepath.Dir(dropIn)
		if err := checkNoSymlinkPath(filepath.Dir(dropDir)); err != nil {
			return err
		}
		if err := checkNoSymlinkPath(dropDir); err != nil {
			return err
		}
		if err := checkNoSymlinkPath(dropIn); err != nil {
			return err
		}
		if err := atomicfs.WriteFile(dropIn, []byte(RenderSystemdDropIn(targetIP)), 0o644); err != nil {
			if os.IsPermission(err) {
				return fmt.Errorf("%w: write %s: %v", ErrPermissionDenied, dropIn, err)
			}
			return fmt.Errorf("write systemd-resolved drop-in %s: %w", dropIn, err)
		}
		return b.reloadSystemdResolved(ctx)
	}

	if err := checkNoSymlinkPath(filepath.Dir(b.etcResolvPath)); err != nil {
		return err
	}
	if err := checkNoSymlinkPath(b.etcResolvPath); err != nil {
		return err
	}
	content := RenderManagedResolvConf(backup.OrigResolvConf, targetIP)
	if err := atomicfs.WriteFile(b.etcResolvPath, []byte(content), 0o644); err != nil {
		if os.IsPermission(err) {
			return fmt.Errorf("%w: write %s: %v", ErrPermissionDenied, b.etcResolvPath, err)
		}
		return fmt.Errorf("write %s: %w", b.etcResolvPath, err)
	}
	return nil
}

func (b *linuxBackend) Restore(ctx context.Context, backup BackupState) error {
	if backup.Backend == "systemd-resolved" {
		dropIn := backup.DropInPath
		if dropIn == "" {
			dropIn = b.dropInPath
		}
		if err := checkNoSymlinkPath(dropIn); err != nil {
			return err
		}
		if err := os.Remove(dropIn); err != nil && !os.IsNotExist(err) {
			if os.IsPermission(err) {
				return fmt.Errorf("%w: remove %s: %v", ErrPermissionDenied, dropIn, err)
			}
			return fmt.Errorf("remove systemd-resolved drop-in %s: %w", dropIn, err)
		}
		return b.reloadSystemdResolved(ctx)
	}

	if err := checkNoSymlinkPath(filepath.Dir(b.etcResolvPath)); err != nil {
		return err
	}
	if err := checkNoSymlinkPath(b.etcResolvPath); err != nil {
		return err
	}
	if err := atomicfs.WriteFile(b.etcResolvPath, []byte(backup.OrigResolvConf), 0o644); err != nil {
		if os.IsPermission(err) {
			return fmt.Errorf("%w: restore %s: %v", ErrPermissionDenied, b.etcResolvPath, err)
		}
		return fmt.Errorf("restore %s: %w", b.etcResolvPath, err)
	}
	return nil
}

func (b *linuxBackend) DiscoverSystemDNS(_ context.Context) []string {
	return b.extractOriginalNameservers()
}
