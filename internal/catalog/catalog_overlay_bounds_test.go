package catalog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestToggleGroupSparseOverlayAndNoOpShortCircuit(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.yaml")
	store, err := OpenStore(rulesPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	ctx := context.Background()

	// Add one custom rule to verify custom rules retain all fields across group-toggle.
	if _, _, _, err := store.Upsert(ctx, v1.Rule{
		ID:      "my-custom-rule",
		Name:    "My Custom Rule",
		Group:   "Custom",
		Enabled: false,
		Domains: []string{"custom.example.test"},
	}); err != nil {
		t.Fatalf("Upsert custom rule: %v", err)
	}

	changed1, total1, ver1, err := store.ToggleGroup(ctx, "*", true)
	if err != nil {
		t.Fatalf("ToggleGroup(*, true): %v", err)
	}
	if changed1 == 0 || total1 == 0 {
		t.Fatalf("expected non-zero changed/total, got changed=%d total=%d", changed1, total1)
	}

	// Verify rules.yaml only stored sparse {id, enabled} records for unmodified built-ins
	// (NOT materializing built-in domains/staticIPs).
	ov, err := loadOverlay(rulesPath)
	if err != nil {
		t.Fatalf("loadOverlay: %v", err)
	}
	builtinIDs := builtinIDMap()
	foundBuiltinSparse := false
	foundCustomFull := false
	for _, rec := range ov {
		if builtinIDs[rec.ID] {
			foundBuiltinSparse = true
			if rec.Enabled == nil || !*rec.Enabled {
				t.Fatalf("expected built-in %s overlay Enabled=true", rec.ID)
			}
			if rec.Domains != nil || rec.StaticIPs != nil || rec.Name != nil || rec.Group != nil {
				t.Fatalf("built-in %s materialized full fields into rules.yaml instead of sparse {id, enabled}: %+v", rec.ID, rec)
			}
		}
		if rec.ID == "my-custom-rule" {
			foundCustomFull = true
			if rec.Domains == nil || len(*rec.Domains) != 1 || (*rec.Domains)[0] != "custom.example.test" {
				t.Fatalf("custom rule domains were lost during ToggleGroup: %+v", rec)
			}
			if rec.Enabled == nil || !*rec.Enabled {
				t.Fatalf("custom rule was not enabled during ToggleGroup: %+v", rec)
			}
		}
	}
	if !foundBuiltinSparse || !foundCustomFull {
		t.Fatalf("expected both sparse built-ins (%v) and full custom rule (%v) in overlay", foundBuiltinSparse, foundCustomFull)
	}

	// Capture file modtime before no-op second call.
	infoBefore, err := os.Stat(rulesPath)
	if err != nil {
		t.Fatalf("stat rules.yaml: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	changed2, total2, ver2, err := store.ToggleGroup(ctx, "*", true)
	if err != nil {
		t.Fatalf("second ToggleGroup(*, true): %v", err)
	}
	if changed2 != 0 || total2 != total1 {
		t.Fatalf("expected no-op second ToggleGroup (changed=0, total=%d), got changed=%d total=%d", total1, changed2, total2)
	}
	if ver2 != ver1 {
		t.Fatalf("expected no-op ToggleGroup not to bump version (%d -> %d)", ver1, ver2)
	}
	infoAfter, err := os.Stat(rulesPath)
	if err != nil {
		t.Fatalf("stat rules.yaml after no-op: %v", err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatalf("expected no-op ToggleGroup not to rewrite rules.yaml (mtime changed %v -> %v)", infoBefore.ModTime(), infoAfter.ModTime())
	}
}

func TestBoundedRegularFileRejectsNonRegularAndOversized(t *testing.T) {
	dir := t.TempDir()
	// Directory (non-regular) must be rejected by OpenStore and OpenSubscriptionStore.
	subDir := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := OpenStore(subDir); err == nil {
		t.Fatal("expected OpenStore to reject directory path")
	}
	if _, err := OpenSubscriptionStore(subDir); err == nil {
		t.Fatal("expected OpenSubscriptionStore to reject directory path")
	}

	// Direct ReadBoundedRegularFile cap enforcement.
	bigFile := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(bigFile, []byte(strings.Repeat("x", 1024)), 0o600); err != nil {
		t.Fatalf("write bigFile: %v", err)
	}
	if _, err := atomic.ReadBoundedRegularFile(bigFile, 512); err == nil {
		t.Fatal("expected ReadBoundedRegularFile to reject oversized file")
	}
	if got, err := atomic.ReadBoundedRegularFile(bigFile, 1024); err != nil || len(got) != 1024 {
		t.Fatalf("expected exact-cap ReadBoundedRegularFile to succeed, got len=%d err=%v", len(got), err)
	}
}

func TestOverlayWriteSizeAndRuleCountCapsPreserveExistingFile(t *testing.T) {
	ctx := context.Background()

	// 1. Oversized YAML write (> maxOverlayFileBytes) fails before touching disk.
	t.Run("byte size cap", func(t *testing.T) {
		rulesPath := filepath.Join(t.TempDir(), "rules.yaml")
		store, err := OpenStore(rulesPath)
		if err != nil {
			t.Fatalf("OpenStore: %v", err)
		}
		if _, _, _, err := store.Upsert(ctx, v1.Rule{
			ID:      "keep-rule",
			Domains: []string{"keep.example.test"},
		}); err != nil {
			t.Fatalf("seed Upsert: %v", err)
		}
		before, err := os.ReadFile(rulesPath)
		if err != nil {
			t.Fatalf("read rules.yaml: %v", err)
		}

		origCap := maxOverlayFileBytes
		maxOverlayFileBytes = int64(len(before)) + 128
		defer func() { maxOverlayFileBytes = origCap }()

		hugeRule := v1.Rule{
			ID:      "huge-rule",
			Domains: []string{"huge.example.test"},
			Note:    strings.Repeat("n", MaxRuleNoteLen),
		}
		if _, _, _, err := store.Upsert(ctx, hugeRule); !errors.Is(err, atomic.ErrFileTooLarge) {
			t.Fatalf("expected ErrFileTooLarge on oversized Upsert, got %v", err)
		}
		after, err := os.ReadFile(rulesPath)
		if err != nil {
			t.Fatalf("read rules.yaml after failed write: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("oversized Upsert modified existing rules.yaml")
		}
		if _, err := OpenStore(rulesPath); err != nil {
			t.Fatalf("reopen rules.yaml failed: %v", err)
		}
	})

	// 2. MaxTotalOverlayRules cap enforced across Upsert, ImportRulesWithOptions, and ReplaceSubscriptionRules.
	t.Run("rule count cap", func(t *testing.T) {
		rulesPath := filepath.Join(t.TempDir(), "rules.yaml")
		var sb strings.Builder
		for i := 0; i < MaxTotalOverlayRules; i++ {
			fmt.Fprintf(&sb, "- id: r-%d\n  domains:\n    - d%d.example.test\n", i, i)
		}
		if err := atomic.WritePrivateFile(rulesPath, []byte(sb.String())); err != nil {
			t.Fatalf("seed rules.yaml: %v", err)
		}
		before, err := os.ReadFile(rulesPath)
		if err != nil {
			t.Fatalf("read seeded rules.yaml: %v", err)
		}
		store, err := OpenStore(rulesPath)
		if err != nil {
			t.Fatalf("OpenStore at cap: %v", err)
		}

		extra := v1.Rule{ID: "r-overflow", Domains: []string{"overflow.example.test"}}
		if _, _, _, err := store.Upsert(ctx, extra); err == nil {
			t.Fatal("expected Upsert past MaxTotalOverlayRules to fail")
		}
		if _, _, _, err := store.ImportRulesWithOptions(ctx, []v1.Rule{extra}, ImportOptions{}); err == nil {
			t.Fatal("expected ImportRulesWithOptions past MaxTotalOverlayRules to fail")
		}
		if _, _, _, err := store.ReplaceSubscriptionRules(ctx, "sub-1", []v1.Rule{extra}); err == nil {
			t.Fatal("expected ReplaceSubscriptionRules past MaxTotalOverlayRules to fail")
		}

		after, err := os.ReadFile(rulesPath)
		if err != nil {
			t.Fatalf("read rules.yaml after rejected mutations: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("rejected cap-exceeding mutations modified existing rules.yaml")
		}

		// Updating an existing rule ID at exact cap must still succeed.
		if _, _, _, err := store.Upsert(ctx, v1.Rule{
			ID:      "r-0",
			Name:    "Updated",
			Domains: []string{"d0.example.test"},
		}); err != nil {
			t.Fatalf("expected updating existing rule at exact cap to succeed, got %v", err)
		}
	})
}
