package hosts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestReplaceManagedBlockBOMAndCRLF(t *testing.T) {
	orig := "\xef\xbb\xbf127.0.0.1 localhost\r\n::1 localhost\r\n"
	entries := []v1.HostsEntry{
		{Domain: "store.steampowered.com", IP: "23.45.67.89", RuleID: "steam-store"},
		{Domain: "github.com", IP: "20.205.243.166", RuleID: "github-core"},
	}

	updated, err := ReplaceManagedBlock([]byte(orig), "networkhelper", entries)
	if err != nil {
		t.Fatalf("ReplaceManagedBlock failed: %v", err)
	}
	s := string(updated)
	if !strings.HasPrefix(s, "\xef\xbb\xbf") {
		t.Fatalf("UTF-8 BOM was not preserved")
	}
	if !strings.Contains(s, "\r\n") {
		t.Fatalf("CRLF line endings were not preserved")
	}

	parsed, err := ParseManaged(updated, "networkhelper")
	if err != nil || len(parsed) != 2 || parsed[0].IP != "23.45.67.89" || parsed[0].RuleID != "steam-store" {
		t.Fatalf("ParseManaged mismatch: parsed=%+v err=%v", parsed, err)
	}

	// Removing block restores original unmanaged lines cleanly.
	cleared, err := ReplaceManagedBlock(updated, "networkhelper", nil)
	if err != nil {
		t.Fatalf("clear block failed: %v", err)
	}
	if strings.Contains(string(cleared), "steam-store") || !strings.Contains(string(cleared), "127.0.0.1 localhost") {
		t.Fatalf("unexpected cleared hosts: %q", string(cleared))
	}

	// Malformed unclosed marker must fail safely.
	broken := "127.0.0.1 localhost\n#networkhelper-start\n1.2.3.4 example.com\n"
	if _, err := ReplaceManagedBlock([]byte(broken), "networkhelper", entries); !errors.Is(err, ErrMalformedMarkers) {
		t.Fatalf("expected ErrMalformedMarkers, got %v", err)
	}
}

func TestManagerDigestAndBackupRestore(t *testing.T) {
	dir := t.TempDir()
	hp := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hp, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	mgr := NewManager(hp, dir)
	ctx := context.Background()
	st := mgr.Inspect(v1.HostsConfig{Tag: "networkhelper", Mode: "ip", LoopbackIP: "127.0.0.1"})
	if !st.Writable || st.EntryCount != 0 {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// Stale digest must be rejected.
	entries := []v1.HostsEntry{{Domain: "example.com", IP: "93.184.216.34", RuleID: "r1"}}
	if err := mgr.Apply(ctx, "networkhelper", entries, "wrong-digest", true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}

	// Matching digest succeeds and creates backup.
	if err := mgr.Apply(ctx, "networkhelper", entries, st.Digest, true); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	st2 := mgr.Inspect(v1.HostsConfig{Tag: "networkhelper", Mode: "ip", LoopbackIP: "127.0.0.1"})
	if st2.EntryCount != 1 || !st2.HasBackup {
		t.Fatalf("unexpected post-apply status: %+v", st2)
	}

	// Restore backup reverts to original content.
	if err := mgr.RestoreLatestBackup(ctx); err != nil {
		t.Fatalf("restore backup failed: %v", err)
	}
	st3 := mgr.Inspect(v1.HostsConfig{Tag: "networkhelper", Mode: "ip", LoopbackIP: "127.0.0.1"})
	if st3.EntryCount != 0 {
		t.Fatalf("expected 0 managed entries after restore, got %d", st3.EntryCount)
	}
}

func TestHostsInjectionGuardsAndNonNilDiff(t *testing.T) {
	if _, err := ReplaceManagedBlock([]byte("127.0.0.1 localhost\n"), "bad\ntag", nil); err == nil {
		t.Fatal("expected invalid tag with newline to fail")
	}
	badEntry := []v1.HostsEntry{{Domain: "example.com", IP: "1.1.1.1", RuleID: "r1\n127.0.0.1 evil.com"}}
	if _, err := ReplaceManagedBlock([]byte("127.0.0.1 localhost\n"), "networkhelper", badEntry); err == nil {
		t.Fatal("expected invalid RuleID with newline to fail")
	}
	diff, _ := ComputeDiff(nil, nil)
	if diff == nil {
		t.Fatal("expected ComputeDiff to return non-nil slice")
	}
}

func TestCanWriteChecksParentDirAndCleansProbeFile(t *testing.T) {
	dir := t.TempDir()
	hp := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hp, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	mgr := NewManager(hp, dir)
	if err := mgr.CanWrite(); err != nil {
		t.Fatalf("expected CanWrite() == nil on writable hosts file and dir, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".nh-write-probe-") {
			t.Fatalf("CanWrite left temp probe file behind: %s", e.Name())
		}
	}
	if len(entries) != 1 || entries[0].Name() != "hosts" {
		t.Fatalf("expected non-mutating CanWrite to leave directory untouched with only hosts, got %d entries", len(entries))
	}
	// Missing hosts file must fail closed.
	if err := NewManager(filepath.Join(dir, "missing-hosts"), dir).CanWrite(); err == nil {
		t.Fatal("expected CanWrite to fail on missing hosts file")
	}
	// Directory path must fail closed.
	if err := NewManager(dir, dir).CanWrite(); err == nil {
		t.Fatal("expected CanWrite to reject directory target")
	}
}
