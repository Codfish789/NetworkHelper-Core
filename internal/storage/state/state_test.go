package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestStateStoreVersioning(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	s := NewStore(p)

	doc, corrupt, err := s.Load()
	if err != nil || corrupt || doc.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("unexpected empty load: doc=%+v corrupt=%v err=%v", doc, corrupt, err)
	}

	doc.ActiveEntries = []v1.HostsEntry{{Domain: "example.com", IP: "1.2.3.4", RuleID: "r1"}}
	if err := s.Save(context.Background(), doc); err != nil {
		t.Fatalf("save failed: %v", err)
	}

	loaded, corrupt, err := s.Load()
	if err != nil || corrupt || len(loaded.ActiveEntries) != 1 || loaded.ActiveEntries[0].IP != "1.2.3.4" {
		t.Fatalf("unexpected loaded doc: %+v corrupt=%v err=%v", loaded, corrupt, err)
	}

	// Simulate newer Core schemaVersion -> must refuse load & overwrite.
	if err := os.WriteFile(p, []byte(`{"schemaVersion": 99}`), 0o600); err != nil {
		t.Fatalf("seed future state: %v", err)
	}
	if _, _, err := s.Load(); !errors.Is(err, ErrNewerSchemaVersion) {
		t.Fatalf("expected ErrNewerSchemaVersion on load, got %v", err)
	}
	if err := s.Save(context.Background(), doc); !errors.Is(err, ErrNewerSchemaVersion) {
		t.Fatalf("expected ErrNewerSchemaVersion on save, got %v", err)
	}
}
