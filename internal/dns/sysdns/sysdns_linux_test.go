//go:build linux

package sysdns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

func TestLinuxBackendDryRunSystemdResolvedAndResolvConf(t *testing.T) {
	ctx := context.Background()

	// 1. systemd-resolved drop-in mode
	root := t.TempDir()
	stub := filepath.Join(root, "stub-resolv.conf")
	upstream := filepath.Join(root, "upstream-resolv.conf")
	dropDir := filepath.Join(root, "resolved.conf.d")
	dropIn := filepath.Join(dropDir, "99-networkhelper-dns.conf")
	_ = os.WriteFile(stub, []byte("nameserver 127.0.0.53\n"), 0o644)
	_ = os.WriteFile(upstream, []byte("nameserver 192.168.10.1\n"), 0o644)

	var reloads int
	sdBK := &linuxBackend{
		stubResolvPath:     stub,
		upstreamResolvPath: upstream,
		etcResolvPath:      filepath.Join(root, "resolv.conf"),
		dropInDir:          dropDir,
		dropInPath:         dropIn,
		resolveBin: func(name string) (string, error) {
			if name == "systemctl" {
				return "/usr/bin/systemctl", nil
			}
			return "", errors.New("not found")
		},
		runCmd: func(_ context.Context, _ string, _ ...string) (string, error) {
			reloads++
			return "", nil
		},
	}

	sdMgr := NewManagerWithBackend(t.TempDir(), sdBK)
	res, err := sdMgr.Apply(ctx, "127.0.0.1:53")
	if err != nil || !res.Applied || len(res.OriginalServers) != 1 || res.OriginalServers[0] != "192.168.10.1" {
		t.Fatalf("systemd-resolved Apply failed: %+v err=%v", res, err)
	}
	dropBytes, err := os.ReadFile(dropIn)
	if err != nil || !strings.Contains(string(dropBytes), "DNS=127.0.0.1") {
		t.Fatalf("unexpected drop-in content: %q err=%v", string(dropBytes), err)
	}
	if _, err := sdMgr.Restore(ctx); err != nil {
		t.Fatalf("systemd-resolved Restore failed: %v", err)
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Fatalf("expected drop-in deleted on Restore, stat err=%v", err)
	}
	if reloads != 2 {
		t.Fatalf("expected 2 systemd-resolved reloads (apply+restore), got %d", reloads)
	}

	// 2. Fallback /etc/resolv.conf mode + symlink refusal
	rcRoot := t.TempDir()
	rcFile := filepath.Join(rcRoot, "resolv.conf")
	origRC := "search corp.lan\nnameserver 10.0.0.1\n"
	_ = os.WriteFile(rcFile, []byte(origRC), 0o644)

	rcBK := &linuxBackend{
		etcResolvPath: rcFile,
		resolveBin:    func(string) (string, error) { return "", errors.New("not found") },
	}
	rcMgr := NewManagerWithBackend(t.TempDir(), rcBK)
	if _, err := rcMgr.Apply(ctx, "127.0.0.1:53"); err != nil {
		t.Fatalf("resolv.conf Apply failed: %v", err)
	}
	afterApply, _ := os.ReadFile(rcFile)
	if !strings.Contains(string(afterApply), "nameserver 127.0.0.1") || !strings.Contains(string(afterApply), "search corp.lan") {
		t.Fatalf("unexpected managed resolv.conf: %q", string(afterApply))
	}
	if _, err := rcMgr.Restore(ctx); err != nil {
		t.Fatalf("resolv.conf Restore failed: %v", err)
	}
	afterRestore, _ := os.ReadFile(rcFile)
	if string(afterRestore) != origRC {
		t.Fatalf("expected exact original resolv.conf restored, got %q", string(afterRestore))
	}

	// Symlink /etc/resolv.conf must be refused.
	symTarget := filepath.Join(rcRoot, "real.conf")
	_ = os.WriteFile(symTarget, []byte("nameserver 8.8.8.8\n"), 0o644)
	symRC := filepath.Join(rcRoot, "sym-resolv.conf")
	if err := os.Symlink(symTarget, symRC); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	symBK := &linuxBackend{
		etcResolvPath: symRC,
		resolveBin:    func(string) (string, error) { return "", errors.New("not found") },
	}
	symMgr := NewManagerWithBackend(t.TempDir(), symBK)
	if _, err := symMgr.Apply(ctx, "127.0.0.1:53"); !errors.Is(err, atomicfs.ErrUnsafeTarget) {
		t.Fatalf("expected ErrUnsafeTarget for symlinked resolv.conf, got %v", err)
	}
}
