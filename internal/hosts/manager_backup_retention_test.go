package hosts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestImmutableInitialBackupPreservedAcrossRollingRotation(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	original := "127.0.0.1 localhost\n# original clean baseline\n"
	if err := os.WriteFile(hostsPath, []byte(original), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	mgr := NewManager(hostsPath, dir)
	ctx := context.Background()

	// Run 13 consecutive applies (> maxRollingBackups = 10)
	for i := 0; i < 13; i++ {
		if err := mgr.Apply(ctx, "networkhelper", []v1.HostsEntry{{Domain: "example.com", IP: "104.16.132.229", RuleID: "test"}}, "", true); err != nil {
			t.Fatalf("Apply #%d: %v", i, err)
		}
	}

	backups := mgr.ListBackups("networkhelper")
	foundInitial := false
	for _, b := range backups {
		if b.ID == InitialBackupID {
			foundInitial = true
			break
		}
	}
	if !foundInitial {
		t.Fatalf("expected immutable %s to survive rolling backup rotation; got %+v", InitialBackupID, backups)
	}

	if err := mgr.RestoreBackupByID(ctx, InitialBackupID); err != nil {
		t.Fatalf("RestoreBackupByID(%s): %v", InitialBackupID, err)
	}
	got, err := os.ReadFile(hostsPath)
	if err != nil {
		t.Fatalf("read restored hosts: %v", err)
	}
	if string(got) != original {
		t.Fatalf("restored hosts mismatch:\ngot:  %q\nwant: %q", string(got), original)
	}
}

func TestRestoreBackupRejectsOversizedBackupFile(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	mgr := NewManager(hostsPath, dir)
	bdir := mgr.backupDirectory()
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatalf("mkdir backups: %v", err)
	}
	huge := strings.Repeat("A", maxBackupFileBytes+1024)
	if err := os.WriteFile(filepath.Join(bdir, InitialBackupID), []byte(huge), 0o600); err != nil {
		t.Fatalf("write huge backup: %v", err)
	}
	if err := mgr.RestoreBackupByID(context.Background(), InitialBackupID); err == nil {
		t.Fatalf("expected oversized backup file to be rejected")
	}
}
