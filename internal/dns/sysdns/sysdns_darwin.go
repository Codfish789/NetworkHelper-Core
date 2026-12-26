//go:build darwin

package sysdns

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
)

const macNetworkSetupBin = "/usr/sbin/networksetup"

type cmdRunnerFunc func(ctx context.Context, name string, args ...string) (string, error)

type darwinBackend struct {
	networkSetupBin string
	resolvConfPath  string
	runCmd          cmdRunnerFunc
}

func newPlatformBackend() Backend {
	return &darwinBackend{
		networkSetupBin: macNetworkSetupBin,
		resolvConfPath:  "/etc/resolv.conf",
		runCmd:          platform.RunCommand,
	}
}

func (b *darwinBackend) PlatformName() string { return "darwin" }

func (b *darwinBackend) resolveBin() (string, error) {
	if b.networkSetupBin != "" {
		if _, err := os.Stat(b.networkSetupBin); err == nil {
			return b.networkSetupBin, nil
		}
	}
	return platform.ResolveSystemBinary("networksetup")
}

func (b *darwinBackend) Capture(ctx context.Context, _ string) (BackupState, error) {
	bin, err := b.resolveBin()
	if err != nil {
		return BackupState{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	out, err := b.runCmd(runCtx, bin, "-listallnetworkservices")
	if err != nil {
		return BackupState{}, fmt.Errorf("networksetup -listallnetworkservices failed: %w (%s)", err, strings.TrimSpace(out))
	}
	services := ParseDarwinNetworkServices(out)
	if len(services) == 0 {
		return BackupState{}, fmt.Errorf("no active macOS network services found")
	}

	var (
		backups     []InterfaceBackup
		origServers []string
	)
	for _, svc := range services {
		dOut, derr := b.runCmd(runCtx, bin, "-getdnsservers", svc)
		if derr != nil {
			continue
		}
		isDHCP, servers := ParseDarwinDNSServers(dOut)
		backups = append(backups, InterfaceBackup{
			Name:    svc,
			DHCP:    isDHCP,
			Servers: servers,
		})
		origServers = append(origServers, servers...)
	}
	if len(backups) == 0 {
		return BackupState{}, fmt.Errorf("failed to inspect DNS settings on macOS network services")
	}
	// Supplement original servers from /etc/resolv.conf so DHCP services still yield non-loopback LAN resolvers.
	if b.resolvConfPath != "" {
		if raw, rerr := os.ReadFile(b.resolvConfPath); rerr == nil {
			origServers = append(origServers, ParseResolvConfNameservers(string(raw))...)
		}
	}
	return BackupState{
		Platform:        "darwin",
		Backend:         "networksetup",
		Interfaces:      backups,
		OriginalServers: FilterNonLoopbackServers(origServers),
	}, nil
}

func (b *darwinBackend) Apply(ctx context.Context, targetIP string, backup BackupState) error {
	bin, err := b.resolveBin()
	if err != nil {
		return err
	}
	if len(backup.Interfaces) == 0 {
		return fmt.Errorf("no target macOS network services in backup")
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	for _, ib := range backup.Interfaces {
		if !isSafeInterfaceArg(ib.Name) {
			return fmt.Errorf("unsafe network service name %q", ib.Name)
		}
		out, rerr := b.runCmd(runCtx, bin, "-setdnsservers", ib.Name, targetIP)
		if rerr != nil {
			low := strings.ToLower(out + " " + rerr.Error())
			if strings.Contains(low, "permission") || strings.Contains(low, "not authorized") || strings.Contains(low, "root") {
				return fmt.Errorf("%w: networksetup -setdnsservers %q: %s", ErrPermissionDenied, ib.Name, strings.TrimSpace(out))
			}
			return fmt.Errorf("networksetup -setdnsservers %q failed: %w (%s)", ib.Name, rerr, strings.TrimSpace(out))
		}
	}
	return nil
}

func (b *darwinBackend) Restore(ctx context.Context, backup BackupState) error {
	bin, err := b.resolveBin()
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	var errs []string
	for _, ib := range backup.Interfaces {
		if !isSafeInterfaceArg(ib.Name) {
			continue
		}
		var args []string
		if ib.DHCP || len(ib.Servers) == 0 {
			args = []string{"-setdnsservers", ib.Name, "Empty"}
		} else {
			args = append([]string{"-setdnsservers", ib.Name}, ib.Servers...)
		}
		out, rerr := b.runCmd(runCtx, bin, args...)
		if rerr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v (%s)", ib.Name, rerr, strings.TrimSpace(out)))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("restore macOS system DNS failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (b *darwinBackend) DiscoverSystemDNS(_ context.Context) []string {
	if b.resolvConfPath == "" {
		return nil
	}
	raw, err := os.ReadFile(b.resolvConfPath)
	if err != nil {
		return nil
	}
	return FilterNonLoopbackServers(ParseResolvConfNameservers(string(raw)))
}
