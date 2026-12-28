package catalog

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestRestoreRulesRollbackAndVersion(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	local := v1.Rule{ID: "restore-local", Domains: []string{"old.audit.test"}}
	sub := v1.Rule{ID: "restore-sub", Domains: []string{"feed.audit.test"}}
	if _, _, _, err = s.Upsert(ctx, local); err != nil {
		t.Fatal(err)
	}
	before, _, version, err := s.ReplaceSubscriptionRules(ctx, "source", []v1.Rule{sub})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	local.Domains = []string{"new.audit.test"}
	add := v1.Rule{ID: "restore-extra", Domains: []string{"new.audit.test"}}
	checkUnchanged := func(t *testing.T) {
		t.Helper()
		cur, _, v := s.Snapshot()
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(raw, data) || v != version || !reflect.DeepEqual(cur, before) {
			t.Fatalf("failed restore changed memory or disk, version=%d error=%v", v, err)
		}
	}
	for name, bad := range map[string]v1.Rule{
		"builtin ID":          {ID: Builtins()[0].ID, Domains: add.Domains},
		"subscription ID":     sub,
		"forged builtin":      {ID: "fake", Builtin: true, Domains: add.Domains},
		"forged subscription": {ID: "fake", SubscriptionID: "source", Domains: add.Domains},
		"duplicate":           add,
		"ambiguous ID":        {ID: " restore-local ", Domains: add.Domains},
		"missing domains":     {ID: "empty"},
		"invalid domain":      {ID: "bad", Domains: []string{"bad domain"}},
		"reserved marker":     {ID: "deleted", Domains: add.Domains, Note: " " + TombstoneMarker + " "},
		"list limits":         {ID: "too-many", Domains: add.Domains, ResolveDomains: make([]string, MaxResolveDomainsPerRule+1)},
	} {
		t.Run(name, func(t *testing.T) {
			req := v1.RuleRestoreRequest{ExpectedVersion: version, Rules: []v1.Rule{local, add, bad}}
			if _, _, _, err := s.RestoreRules(ctx, req); err == nil {
				t.Fatal("invalid batch accepted")
			}
			checkUnchanged(t)
		})
	}
	req := v1.RuleRestoreRequest{ExpectedVersion: version, Rules: []v1.Rule{local, add}}
	t.Run("overlay write limit", func(t *testing.T) {
		prev := maxOverlayFileBytes
		defer func() { maxOverlayFileBytes = prev }()
		maxOverlayFileBytes = int64(len(raw)) + 1
		if _, _, _, err := s.RestoreRules(ctx, req); !errors.Is(err, atomic.ErrFileTooLarge) {
			t.Fatalf("expected overlay write failure: %v", err)
		}
		checkUnchanged(t)
	})
	other, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	name := "written by another client"
	if _, _, _, err = other.Patch(ctx, local.ID, v1.RulePatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	otherData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, v, err := s.RestoreRules(ctx, req); !errors.Is(err, ErrRulesVersionConflict) || v != version+1 {
		t.Fatalf("external update should conflict: v=%d err=%v", v, err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, otherData) {
		t.Fatalf("restore modified the other client's update: %v", err)
	}
}
