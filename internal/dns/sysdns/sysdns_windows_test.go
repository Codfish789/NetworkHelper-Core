//go:build windows

package sysdns

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestWindowsBackendDryRunCaptureApplyRestore(t *testing.T) {
	var calls [][]string
	bk := &windowsBackend{
		netshBin: `C:\Windows\System32\netsh.exe`,
		runCmd: func(_ context.Context, name string, args ...string) (string, error) {
			calls = append(calls, append([]string{name}, args...))
			joined := strings.Join(args, " ")
			switch {
			case joined == "interface ipv4 show interfaces":
				return "Idx Met MTU State Name\n--- --- --- ----- ----\n 1 75 4294967295 connected Loopback Pseudo-Interface 1\n 12 25 1500 connected Ethernet\n 15 35 1500 connected Wi-Fi\n", nil
			case joined == "interface ipv4 show dnsservers name=Ethernet":
				return "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP:  192.168.1.1\n    Register with which suffix: Primary only\n", nil
			case joined == "interface ipv4 show dnsservers name=Wi-Fi":
				return "Configuration for interface \"Wi-Fi\"\n    Statically Configured DNS Servers:    223.5.5.5\n                                          119.29.29.29\n    Register with which suffix: Primary only\n", nil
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
	if !reflect.DeepEqual(res.Interfaces, []string{"Ethernet", "Wi-Fi"}) {
		t.Fatalf("unexpected interfaces: %v", res.Interfaces)
	}
	if !reflect.DeepEqual(res.OriginalServers, []string{"192.168.1.1", "223.5.5.5", "119.29.29.29"}) {
		t.Fatalf("unexpected originalServers: %v", res.OriginalServers)
	}

	rest, err := mgr.Restore(context.Background())
	if err != nil || !rest.Restored || rest.Active {
		t.Fatalf("Restore failed: %+v err=%v", rest, err)
	}

	// Verify exact argv invocations (no cmd.exe / shell).
	wantSubsets := []string{
		"interface ipv4 set dnsservers name=Ethernet source=static address=127.0.0.1 register=none validate=no",
		"interface ipv4 set dnsservers name=Wi-Fi source=static address=127.0.0.1 register=none validate=no",
		"interface ipv4 set dnsservers name=Ethernet source=dhcp",
		"interface ipv4 set dnsservers name=Wi-Fi source=static address=223.5.5.5 register=none validate=no",
		"interface ipv4 add dnsservers name=Wi-Fi address=119.29.29.29 index=2 validate=no",
	}
	var gotJoined []string
	for _, c := range calls {
		if c[0] != `C:\Windows\System32\netsh.exe` {
			t.Fatalf("unexpected binary invoked: %q", c[0])
		}
		gotJoined = append(gotJoined, strings.Join(c[1:], " "))
	}
	for _, want := range wantSubsets {
		found := false
		for _, g := range gotJoined {
			if g == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected netsh command %q not found in calls:\n%s", want, strings.Join(gotJoined, "\n"))
		}
	}
}
