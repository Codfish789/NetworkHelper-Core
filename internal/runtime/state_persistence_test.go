package runtime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/state"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestDaemonPreservesCorruptStateFileOnStartupAndSave(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	statePath := filepath.Join(dir, "state.json")
	corruptRaw := []byte(`{"schemaVersion": 1, "activeEntries": [broken`)
	if err := os.WriteFile(statePath, corruptRaw, 0o600); err != nil {
		t.Fatalf("seed corrupt state: %v", err)
	}

	d, err := NewDaemon(DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
		Mode:      "user",
	})
	if err != nil {
		t.Fatalf("NewDaemon should start even with corrupt state.json: %v", err)
	}
	d.IPUpdater().Stop()
	defer d.Close(context.Background())

	// Startup logs must report preserving the unreadable/corrupt file.
	foundWarn := false
	for _, entry := range d.Logs().QueryFilter(LogFilter{Level: "warn", Component: "state", Limit: 50}) {
		if strings.Contains(entry.Message, "Corrupt state.json") && strings.Contains(entry.Message, "preserving") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatal("expected state warning log noting corrupt state.json was preserved")
	}

	// persistState must refuse to silently clobber the corrupt file on disk.
	err = d.persistState(context.Background(), true, true, []v1.HostsEntry{
		{Domain: "example.com", IP: "104.16.1.1", RuleID: "r1"},
	})
	if !errors.Is(err, state.ErrCorruptState) {
		t.Fatalf("expected ErrCorruptState from persistState, got %v", err)
	}
	got, rerr := os.ReadFile(statePath)
	if rerr != nil {
		t.Fatalf("read state.json: %v", rerr)
	}
	if !bytes.Equal(corruptRaw, got) {
		t.Fatalf("corrupt state.json was overwritten: got %q", string(got))
	}
}

func TestDaemonPersistStatePrunesDeletedRules(t *testing.T) {
	d, _ := newRuntimeTestDaemon(t)
	ctx := context.Background()

	rules, _, _ := d.RuleStore().Snapshot()
	if len(rules) == 0 {
		t.Fatal("expected built-in rules")
	}
	activeID := rules[0].ID

	d.snapMu.Lock()
	d.lastResults = []v1.RuleProbeResult{
		{RuleID: activeID, Status: "ok", SelectedIP: "104.16.1.1"},
		{RuleID: "deleted-rule-id", Status: "ok", SelectedIP: "104.16.1.2"},
	}
	d.snapMu.Unlock()

	if err := d.persistState(ctx, false, false, nil); err != nil {
		t.Fatalf("persistState: %v", err)
	}

	doc, corrupt, err := d.stateStore.Load()
	if err != nil || corrupt {
		t.Fatalf("stateStore.Load: corrupt=%v err=%v", corrupt, err)
	}
	if len(doc.LastResults) != 1 || doc.LastResults[0].RuleID != activeID {
		t.Fatalf("expected only active rule %q persisted after pruning deleted rule, got %+v", activeID, doc.LastResults)
	}
}
