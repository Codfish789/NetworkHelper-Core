//go:build darwin

package sysdns

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDarwinBackendDryRunCaptureApplyRestore(t *testing.T) {
	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	_ = os.WriteFile(resolv, []byte("nameserver 192.168.1.1\n"), 0o644)

	var calls [][]string
	bk := &darwinBackend{
		networkSetupBin: "/usr/sbin/networksetup",
		resolvConfPath:  resolv,
		runCmd: func(_ context.Context, name string, args ...string) (string, error) {
			calls = append(calls, append([]string{name}, args...))
			joined := strings.Join(args, " ")
			switch joined {
			case "-listallnetworkservices":
				return "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nEthernet\n*Disabled\n", nil
			case "-getdnsservers Wi-Fi":
				return "There aren't any DNS Servers set on Wi-Fi.\n", nil
			case "-getdnsservers Ethernet":
				return "1.1.1.1\n8.8.8.8\n", nil
			default:
				return "", nil
			}
		},
	}

	mgr := NewManagerWithBackend(t.TempDir(), bk)
	res, err := mgr.Apply(context.Background(), "127.0.0.1:53")
	if err != nil || !res.Applied || !res.Active {
		t.Fatalf("Apply failed: %+v err=%v", res, err)
	}
	if !reflect.DeepEqual(res.Interfaces, []string{"Wi-Fi", "Ethernet"}) {
		t.Fatalf("unexpected interfaces: %v", res.Interfaces)
	}
	if _, err := mgr.Restore(context.Background()); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	var got []string
	for _, c := range calls {
		got = append(got, strings.Join(c[1:], " "))
	}
	for _, want := range []string{
		"-setdnsservers Wi-Fi 127.0.0.1",
		"-setdnsservers Ethernet 127.0.0.1",
		"-setdnsservers Wi-Fi Empty",
		"-setdnsservers Ethernet 1.1.1.1 8.8.8.8",
	} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected networksetup call %q not found in %v", want, got)
		}
	}
}
