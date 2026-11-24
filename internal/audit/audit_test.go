package audit

import (
	"path/filepath"
	"testing"
)

func TestAuditLoggerPersistAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	l := NewLogger(path)
	l.Record("hosts.apply", "api", "ok", "entries=5", map[string]any{"entries": 5})
	l.Record("ca.init", "api", "ok", "fp=abc", nil)

	got := l.Recent(10)
	if len(got) != 2 || got[0].Action != "hosts.apply" || got[1].Action != "ca.init" {
		t.Fatalf("unexpected recent audit entries: %+v", got)
	}

	reloaded := NewLogger(path)
	got2 := reloaded.Recent(10)
	if len(got2) != 2 || got2[0].Detail != "entries=5" {
		t.Fatalf("expected persisted audit entries on reload, got %+v", got2)
	}
}
