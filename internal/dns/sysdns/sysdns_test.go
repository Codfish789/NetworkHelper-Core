package sysdns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

type mockBackend struct {
	platform      string
	captureState  BackupState
	captureErr    error
	applyErr      error
	restoreErr    error
	captureCalls  int
	applyCalls    int
	restoreCalls  int
	lastAppliedIP string
	restoredState BackupState
}

func (m *mockBackend) PlatformName() string {
	if m.platform == "" {
		return "mock"
	}
	return m.platform
}

func (m *mockBackend) Capture(_ context.Context, _ string) (BackupState, error) {
	m.captureCalls++
	if m.captureErr != nil {
		return BackupState{}, m.captureErr
	}
	return m.captureState, nil
}

func (m *mockBackend) Apply(_ context.Context, targetIP string, _ BackupState) error {
	m.applyCalls++
	m.lastAppliedIP = targetIP
	return m.applyErr
}

func (m *mockBackend) Restore(_ context.Context, backup BackupState) error {
	m.restoreCalls++
	m.restoredState = backup
	return m.restoreErr
}

func (m *mockBackend) DiscoverSystemDNS(_ context.Context) []string {
	return m.captureState.OriginalServers
}

func TestValidateTargetListenEnforcesLoopbackPort53(t *testing.T) {
	for _, good := range []struct {
		in   string
		want string
	}{
		{"127.0.0.1:53", "127.0.0.1"},
		{"[::1]:53", "::1"},
		{"localhost:53", "127.0.0.1"},
	} {
		got, err := ValidateTargetListen(good.in)
		if err != nil || got != good.want {
			t.Fatalf("ValidateTargetListen(%q) = (%q, %v), want (%q, nil)", good.in, got, err, good.want)
		}
	}
	for _, bad := range []string{
		"",
		"127.0.0.1:5353",
		"127.0.0.1:0",
		"127.0.0.2:53",
		"0.0.0.0:53",
		"192.168.1.1:53",
		"[::]:53",
		"example.com:53",
	} {
		if got, err := ValidateTargetListen(bad); err == nil {
			t.Fatalf("expected ValidateTargetListen(%q) rejected, got %q", bad, got)
		}
	}
}

func TestManagerApplyIdempotencyCrashRecoveryRollbackAndSymlinkSafety(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	bk := &mockBackend{
		platform: "windows",
		captureState: BackupState{
			Backend: "netsh-ipv4",
			Interfaces: []InterfaceBackup{
				{Name: "Ethernet", DHCP: true, Servers: []string{"192.168.1.1"}},
				{Name: "Wi-Fi", DHCP: false, Servers: []string{"223.5.5.5", "119.29.29.29"}},
			},
			OriginalServers: []string{"127.0.0.1", "192.168.1.1", "223.5.5.5", "::1"},
		},
	}

	mgr := NewManagerWithBackend(dir, bk)

	// 1. Non-port-53 apply rejected before capturing or writing backup.
	if _, err := mgr.Apply(ctx, "127.0.0.1:5353"); err == nil {
		t.Fatal("expected Apply with port 5353 to fail")
	}
	if mgr.HasBackup() || bk.captureCalls != 0 {
		t.Fatal("expected no backup written on invalid target listen")
	}

	// 2. First Apply captures, writes atomic private backup, filters loopback from OriginalServers.
	res1, err := mgr.Apply(ctx, "127.0.0.1:53")
	if err != nil || !res1.Applied || !res1.Active {
		t.Fatalf("first Apply failed: %+v err=%v", res1, err)
	}
	if !mgr.HasBackup() || bk.captureCalls != 1 || bk.applyCalls != 1 {
		t.Fatalf("unexpected call counts after first apply: capture=%d apply=%d", bk.captureCalls, bk.applyCalls)
	}
	wantOrig := []string{"192.168.1.1", "223.5.5.5"}
	if !reflect.DeepEqual(res1.OriginalServers, wantOrig) {
		t.Fatalf("expected loopback filtered from OriginalServers, got %v want %v", res1.OriginalServers, wantOrig)
	}
	rawBackup1, err := os.ReadFile(mgr.BackupPath())
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}

	// 3. Second Apply is idempotent: MUST NOT overwrite original sysdns_backup.json or recapture!
	bk.captureState.Interfaces = []InterfaceBackup{{Name: "Corrupted", DHCP: false, Servers: []string{"127.0.0.1"}}}
	res2, err := mgr.Apply(ctx, "127.0.0.1:53")
	if err != nil || !res2.Applied || !res2.Active {
		t.Fatalf("second Apply failed: %+v err=%v", res2, err)
	}
	if bk.captureCalls != 1 {
		t.Fatalf("idempotent Apply must NOT call Capture a second time (got %d)", bk.captureCalls)
	}
	rawBackup2, _ := os.ReadFile(mgr.BackupPath())
	if string(rawBackup1) != string(rawBackup2) {
		t.Fatal("second Apply mutated original sysdns_backup.json!")
	}

	// 4. Simulated crash recovery: new Manager reading existing backup hydrates active state & restores cleanly.
	recoveredMgr := NewManagerWithBackend(dir, bk)
	if !recoveredMgr.Active() || !recoveredMgr.HasBackup() {
		t.Fatal("expected recovered Manager to detect active backup on disk")
	}
	if !reflect.DeepEqual(recoveredMgr.OriginalServers(), wantOrig) {
		t.Fatalf("recovered OriginalServers mismatch: got %v want %v", recoveredMgr.OriginalServers(), wantOrig)
	}
	restRes, err := recoveredMgr.Restore(ctx)
	if err != nil || !restRes.Restored || restRes.Active {
		t.Fatalf("Restore failed: %+v err=%v", restRes, err)
	}
	if recoveredMgr.HasBackup() {
		t.Fatal("expected sysdns_backup.json deleted after successful Restore")
	}
	if len(bk.restoredState.Interfaces) != 2 || bk.restoredState.Interfaces[0].Name != "Ethernet" || !bk.restoredState.Interfaces[0].DHCP {
		t.Fatalf("unexpected restored backup state: %+v", bk.restoredState)
	}

	// 5. Rollback on Apply failure removes freshly created backup.
	failDir := t.TempDir()
	failBK := &mockBackend{
		captureState: bk.captureState,
		applyErr:     errors.New("simulated netsh failure"),
	}
	failMgr := NewManagerWithBackend(failDir, failBK)
	if _, err := failMgr.Apply(ctx, "127.0.0.1:53"); err == nil {
		t.Fatal("expected Apply failure to propagate")
	}
	if failBK.restoreCalls != 1 || failMgr.HasBackup() {
		t.Fatalf("expected rollback on failed fresh Apply: restoreCalls=%d hasBackup=%v", failBK.restoreCalls, failMgr.HasBackup())
	}

	// 6. Symlink rejection on sysdns_backup.json.
	symDir := t.TempDir()
	realFile := filepath.Join(symDir, "target.json")
	_ = os.WriteFile(realFile, []byte(`{"version":1}`), 0o600)
	symBackup := filepath.Join(symDir, backupFileName)
	if err := os.Symlink(realFile, symBackup); err == nil {
		symMgr := NewManagerWithBackend(symDir, bk)
		if _, err := symMgr.Apply(ctx, "127.0.0.1:53"); !errors.Is(err, atomicfs.ErrUnsafeTarget) {
			t.Fatalf("expected ErrUnsafeTarget for symlinked sysdns_backup.json, got %v", err)
		}
		if _, err := symMgr.Restore(ctx); !errors.Is(err, atomicfs.ErrUnsafeTarget) {
			t.Fatalf("expected ErrUnsafeTarget on Restore for symlinked sysdns_backup.json, got %v", err)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("symlink setup failed: %v", err)
	}
}

func TestWindowsNetshParsersEnglishAndLocalized(t *testing.T) {
	enIfaces := `
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
 12          25        1500  connected     Ethernet
 15          35        1500  connected     Wi-Fi 2
 18          35        1500  disconnected  Ethernet 2
 22          50        1500  connected     vEthernet (Default Switch)
 29          10        1500  connected     Tailscale
 33          10        1500  connected     Clash Meta Tunnel
`
	gotEN := ParseNetshInterfaces(enIfaces)
	wantEN := []string{"Ethernet", "Wi-Fi 2"}
	if !reflect.DeepEqual(gotEN, wantEN) {
		t.Fatalf("ParseNetshInterfaces EN got %v, want %v", gotEN, wantEN)
	}

	zhIfaces := `
Idx     Met         MTU          状态                名称
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
  8          25        1500  已连接         以太网
 14          35        1500  已断开         WLAN
 19          35        1500  connected     WLAN 2
 25          50        1500  已连接         VMware Network Adapter VMnet8
`
	gotZH := ParseNetshInterfaces(zhIfaces)
	wantZH := []string{"以太网", "WLAN 2"}
	if !reflect.DeepEqual(gotZH, wantZH) {
		t.Fatalf("ParseNetshInterfaces ZH got %v, want %v", gotZH, wantZH)
	}

	dhcpEN := `
Configuration for interface "Ethernet"
    DNS servers configured through DHCP:  192.168.1.1
                                          192.168.1.2
    Register with which suffix:           Primary only
`
	isDHCP, srvs := ParseNetshDNSServers(dhcpEN)
	if !isDHCP || !reflect.DeepEqual(srvs, []string{"192.168.1.1", "192.168.1.2"}) {
		t.Fatalf("ParseNetshDNSServers DHCP EN got (%v, %v)", isDHCP, srvs)
	}

	staticZH := `
接口 "以太网" 的配置
    静态配置的 DNS 服务器:                223.5.5.5
                                          119.29.29.29
    用哪个后缀注册:                       只是主要
`
	isDHCP, srvs = ParseNetshDNSServers(staticZH)
	if isDHCP || !reflect.DeepEqual(srvs, []string{"223.5.5.5", "119.29.29.29"}) {
		t.Fatalf("ParseNetshDNSServers static ZH got (%v, %v)", isDHCP, srvs)
	}

	dhcpZH := `
接口 "WLAN" 的配置
    通过 DHCP 配置的 DNS 服务器:          10.0.0.1
    用哪个后缀注册:                       只是主要
`
	isDHCP, srvs = ParseNetshDNSServers(dhcpZH)
	if !isDHCP || !reflect.DeepEqual(srvs, []string{"10.0.0.1"}) {
		t.Fatalf("ParseNetshDNSServers DHCP ZH got (%v, %v)", isDHCP, srvs)
	}
}

func TestDarwinAndLinuxParsersAndRenderers(t *testing.T) {
	macSvcs := `An asterisk (*) denotes that a network service is disabled.
Wi-Fi
USB 10/100/1000 LAN
*Thunderbolt Bridge
Bluetooth PAN
WireGuard VPN
`
	gotSvcs := ParseDarwinNetworkServices(macSvcs)
	wantSvcs := []string{"Wi-Fi", "USB 10/100/1000 LAN"}
	if !reflect.DeepEqual(gotSvcs, wantSvcs) {
		t.Fatalf("ParseDarwinNetworkServices got %v, want %v", gotSvcs, wantSvcs)
	}

	if isDHCP, srvs := ParseDarwinDNSServers("There aren't any DNS Servers set on Wi-Fi.\n"); !isDHCP || len(srvs) != 0 {
		t.Fatalf("expected DHCP/empty for macOS default, got (%v, %v)", isDHCP, srvs)
	}
	if isDHCP, srvs := ParseDarwinDNSServers("1.1.1.1\n8.8.8.8\n"); isDHCP || !reflect.DeepEqual(srvs, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatalf("expected static macOS servers, got (%v, %v)", isDHCP, srvs)
	}

	resolv := `# Generated by NetworkManager
search corp.lan home.arpa
options edns0 trust-ad
nameserver 127.0.0.53
nameserver 192.168.50.1
nameserver 10.0.0.2
`
	parsedNS := ParseResolvConfNameservers(resolv)
	if !reflect.DeepEqual(parsedNS, []string{"127.0.0.53", "192.168.50.1", "10.0.0.2"}) {
		t.Fatalf("ParseResolvConfNameservers got %v", parsedNS)
	}
	if nonLB := FilterNonLoopbackServers(parsedNS); !reflect.DeepEqual(nonLB, []string{"192.168.50.1", "10.0.0.2"}) {
		t.Fatalf("FilterNonLoopbackServers got %v", nonLB)
	}

	dropIn := RenderSystemdDropIn("127.0.0.1")
	if !strings.Contains(dropIn, "[Resolve]") || !strings.Contains(dropIn, "DNS=127.0.0.1") || !strings.Contains(dropIn, "Domains=~.") {
		t.Fatalf("unexpected systemd drop-in:\n%s", dropIn)
	}

	managed := RenderManagedResolvConf(resolv, "127.0.0.1")
	if !strings.Contains(managed, resolvBeginMark) || !strings.Contains(managed, "nameserver 127.0.0.1") ||
		!strings.Contains(managed, "search corp.lan home.arpa") || strings.Contains(managed, "192.168.50.1") {
		t.Fatalf("unexpected managed resolv.conf:\n%s", managed)
	}
}
