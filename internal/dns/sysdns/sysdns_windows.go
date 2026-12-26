//go:build windows

package sysdns

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
)

type cmdRunnerFunc func(ctx context.Context, name string, args ...string) (string, error)

type windowsBackend struct {
	netshBin string
	runCmd   cmdRunnerFunc
}

func newPlatformBackend() Backend {
	return &windowsBackend{
		runCmd: platform.RunCommand,
	}
}

func (b *windowsBackend) PlatformName() string { return "windows" }

func (b *windowsBackend) resolveNetsh() (string, error) {
	if b.netshBin != "" {
		return b.netshBin, nil
	}
	return platform.ResolveSystemBinary("netsh.exe")
}

func netshFamilyForIP(targetIP string) string {
	if addr, err := netip.ParseAddr(strings.Trim(targetIP, "[]")); err == nil && addr.Unmap().Is6() {
		return "ipv6"
	}
	return "ipv4"
}

func isWindowsNetshPermError(out string, err error) bool {
	low := strings.ToLower(out + " " + fmt.Sprint(err))
	return strings.Contains(low, "elevation") ||
		strings.Contains(low, "access is denied") ||
		strings.Contains(low, "requires elevation") ||
		strings.Contains(low, "管理员") ||
		strings.Contains(low, "拒绝访问")
}

func (b *windowsBackend) Capture(ctx context.Context, targetIP string) (BackupState, error) {
	netshBin, err := b.resolveNetsh()
	if err != nil {
		return BackupState{}, err
	}
	family := netshFamilyForIP(targetIP)
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	out, err := b.runCmd(runCtx, netshBin, "interface", family, "show", "interfaces")
	if err != nil {
		return BackupState{}, fmt.Errorf("netsh show interfaces failed: %w (%s)", err, strings.TrimSpace(out))
	}
	ifaces := ParseNetshInterfaces(out)
	if len(ifaces) == 0 {
		return BackupState{}, fmt.Errorf("no active non-virtual network interfaces found for system DNS configuration")
	}

	var (
		backups     []InterfaceBackup
		origServers []string
	)
	for _, iface := range ifaces {
		dOut, derr := b.runCmd(runCtx, netshBin, "interface", family, "show", "dnsservers", "name="+iface)
		if derr != nil {
			continue
		}
		isDHCP, servers := ParseNetshDNSServers(dOut)
		backups = append(backups, InterfaceBackup{
			Name:    iface,
			DHCP:    isDHCP,
			Servers: servers,
		})
		origServers = append(origServers, servers...)
	}
	if len(backups) == 0 {
		return BackupState{}, fmt.Errorf("failed to inspect DNS settings on active Windows interfaces")
	}
	return BackupState{
		Platform:        "windows",
		Backend:         "netsh-" + family,
		Interfaces:      backups,
		OriginalServers: FilterNonLoopbackServers(origServers),
	}, nil
}

func (b *windowsBackend) Apply(ctx context.Context, targetIP string, backup BackupState) error {
	netshBin, err := b.resolveNetsh()
	if err != nil {
		return err
	}
	family := netshFamilyForIP(targetIP)
	if len(backup.Interfaces) == 0 {
		return fmt.Errorf("no target interfaces in system DNS backup")
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	for _, ib := range backup.Interfaces {
		if !isSafeInterfaceArg(ib.Name) {
			return fmt.Errorf("unsafe interface name %q", ib.Name)
		}
		out, rerr := b.runCmd(
			runCtx,
			netshBin,
			"interface", family, "set", "dnsservers",
			"name="+ib.Name,
			"source=static",
			"address="+targetIP,
			"register=none",
			"validate=no",
		)
		if rerr != nil {
			if isWindowsNetshPermError(out, rerr) {
				return fmt.Errorf("%w: netsh set dnsservers on %q: %s", ErrPermissionDenied, ib.Name, strings.TrimSpace(out))
			}
			return fmt.Errorf("netsh set dnsservers on %q failed: %w (%s)", ib.Name, rerr, strings.TrimSpace(out))
		}
	}
	return nil
}

func (b *windowsBackend) Restore(ctx context.Context, backup BackupState) error {
	netshBin, err := b.resolveNetsh()
	if err != nil {
		return err
	}
	family := netshFamilyForIP(backup.TargetDNS)
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	var errs []string
	for _, ib := range backup.Interfaces {
		if !isSafeInterfaceArg(ib.Name) {
			continue
		}
		if ib.DHCP {
			out, rerr := b.runCmd(runCtx, netshBin, "interface", family, "set", "dnsservers", "name="+ib.Name, "source=dhcp")
			if rerr != nil {
				if isWindowsNetshPermError(out, rerr) {
					return fmt.Errorf("%w: netsh restore DHCP on %q: %s", ErrPermissionDenied, ib.Name, strings.TrimSpace(out))
				}
				errs = append(errs, fmt.Sprintf("%s: %v (%s)", ib.Name, rerr, strings.TrimSpace(out)))
			}
			continue
		}
		if len(ib.Servers) == 0 {
			out, rerr := b.runCmd(runCtx, netshBin, "interface", family, "set", "dnsservers", "name="+ib.Name, "source=static", "address=none")
			if rerr != nil {
				errs = append(errs, fmt.Sprintf("%s: %v (%s)", ib.Name, rerr, strings.TrimSpace(out)))
			}
			continue
		}
		out, rerr := b.runCmd(
			runCtx,
			netshBin,
			"interface", family, "set", "dnsservers",
			"name="+ib.Name,
			"source=static",
			"address="+ib.Servers[0],
			"register=none",
			"validate=no",
		)
		if rerr != nil {
			if isWindowsNetshPermError(out, rerr) {
				return fmt.Errorf("%w: netsh restore static DNS on %q: %s", ErrPermissionDenied, ib.Name, strings.TrimSpace(out))
			}
			errs = append(errs, fmt.Sprintf("%s: %v (%s)", ib.Name, rerr, strings.TrimSpace(out)))
			continue
		}
		for i := 1; i < len(ib.Servers); i++ {
			aOut, aErr := b.runCmd(
				runCtx,
				netshBin,
				"interface", family, "add", "dnsservers",
				"name="+ib.Name,
				"address="+ib.Servers[i],
				fmt.Sprintf("index=%d", i+1),
				"validate=no",
			)
			if aErr != nil {
				errs = append(errs, fmt.Sprintf("%s[%d]: %v (%s)", ib.Name, i+1, aErr, strings.TrimSpace(aOut)))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("restore Windows system DNS failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (b *windowsBackend) DiscoverSystemDNS(ctx context.Context) []string {
	netshBin, err := b.resolveNetsh()
	if err != nil {
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := b.runCmd(runCtx, netshBin, "interface", "ipv4", "show", "interfaces")
	if err != nil {
		return nil
	}
	ifaces := ParseNetshInterfaces(out)
	var servers []string
	for _, iface := range ifaces {
		dOut, derr := b.runCmd(runCtx, netshBin, "interface", "ipv4", "show", "dnsservers", "name="+iface)
		if derr != nil {
			continue
		}
		_, srvs := ParseNetshDNSServers(dOut)
		servers = append(servers, srvs...)
	}
	return FilterNonLoopbackServers(servers)
}
