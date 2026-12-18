package state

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

func TestStateStoreSizeBoundaryBelowAtAndAboveLimit(t *testing.T) {
	ctx := context.Background()

	// 1. Just below MaxStateFileBytes: saves cleanly and reloads intact.
	t.Run("just below 16 MiB", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		s := NewStore(p)

		base := Document{
			SchemaVersion:      CurrentSchemaVersion,
			UpdatedAt:          time.Date(2026, 12, 12, 12, 0, 0, 123456789, time.UTC),
			LastAppliedAt:      time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC),
			ActiveEntries:      []v1.HostsEntry{{Domain: "below.example.com", IP: "104.16.1.1", RuleID: "r1"}},
			OptimizedUpstreams: map[string][]string{"below.example.com": {"104.16.1.1"}},
			LastResults:        []v1.RuleProbeResult{{RuleID: "r1", Status: "ok", Reason: ""}},
		}
		probeRaw, err := marshalDocument(base, true)
		if err != nil {
			t.Fatalf("marshal base: %v", err)
		}
		// Leave headroom below 16 MiB so indented JSON stays strictly under MaxStateFileBytes.
		padLen := int(MaxStateFileBytes) - len(probeRaw) - 256
		base.LastResults[0].Reason = strings.Repeat("a", padLen)

		if err := s.Save(ctx, base); err != nil {
			t.Fatalf("Save just below limit failed: %v", err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if fi.Size() >= MaxStateFileBytes || fi.Size() < MaxStateFileBytes-1024 {
			t.Fatalf("expected size just below %d, got %d", MaxStateFileBytes, fi.Size())
		}
		loaded, corrupt, err := s.Load()
		if err != nil || corrupt {
			t.Fatalf("Load just below limit failed: corrupt=%v err=%v", corrupt, err)
		}
		if len(loaded.ActiveEntries) != 1 || loaded.ActiveEntries[0].Domain != "below.example.com" || len(loaded.LastResults) != 1 {
			t.Fatalf("unexpected loaded doc: active=%d results=%d", len(loaded.ActiveEntries), len(loaded.LastResults))
		}
	})

	// 2. Exact MaxStateFileBytes (16,777,216 bytes): both encodeBounded and Load accept exact boundary.
	t.Run("exact 16 MiB", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		s := NewStore(p)

		doc := Document{
			SchemaVersion:      CurrentSchemaVersion,
			UpdatedAt:          time.Date(2026, 12, 12, 12, 0, 0, 123456789, time.UTC),
			LastAppliedAt:      time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC),
			ActiveEntries:      []v1.HostsEntry{{Domain: "exact.example.com", IP: "104.16.2.2", RuleID: "r1"}},
			OptimizedUpstreams: map[string][]string{"exact.example.com": {"104.16.2.2"}},
			LastResults:        []v1.RuleProbeResult{{RuleID: "r1", Status: "ok", Reason: "b"}},
		}
		probeRaw, err := marshalDocument(doc, true)
		if err != nil {
			t.Fatalf("marshal base: %v", err)
		}
		doc.LastResults[0].Reason = strings.Repeat("b", 1+int(MaxStateFileBytes)-len(probeRaw))

		exactRaw, err := encodeBounded(doc)
		if err != nil {
			t.Fatalf("encodeBounded exact limit failed: %v", err)
		}
		if int64(len(exactRaw)) != MaxStateFileBytes {
			t.Fatalf("expected exact size %d, got %d", MaxStateFileBytes, len(exactRaw))
		}
		if err := os.WriteFile(p, exactRaw, 0o600); err != nil {
			t.Fatalf("write exact boundary file: %v", err)
		}
		loaded, corrupt, err := s.Load()
		if err != nil || corrupt {
			t.Fatalf("Load at exact 16 MiB failed: corrupt=%v err=%v", corrupt, err)
		}
		if len(loaded.ActiveEntries) != 1 || loaded.ActiveEntries[0].Domain != "exact.example.com" {
			t.Fatalf("unexpected loaded doc at exact 16 MiB: %+v", loaded.ActiveEntries)
		}

		// Re-saving at exact boundary succeeds and stays within MaxStateFileBytes regardless of UpdatedAt precision.
		if err := s.Save(ctx, loaded); err != nil {
			t.Fatalf("Save at exact 16 MiB boundary failed: %v", err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat after Save: %v", err)
		}
		if fi.Size() > MaxStateFileBytes {
			t.Fatalf("expected saved size <= %d, got %d", MaxStateFileBytes, fi.Size())
		}
		reloaded, corrupt, err := s.Load()
		if err != nil || corrupt || len(reloaded.ActiveEntries) != 1 {
			t.Fatalf("Load after boundary Save failed: corrupt=%v err=%v active=%d", corrupt, err, len(reloaded.ActiveEntries))
		}
	})

	// 3. Above MaxStateFileBytes (prunable LastResults): pruned cleanly and reloads with essential state intact.
	t.Run("above 16 MiB prunable lastResults", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		s := NewStore(p)

		appliedAt := time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC)
		doc := Document{
			LastAppliedAt: appliedAt,
			ActiveEntries: []v1.HostsEntry{
				{Domain: "keep.example.com", IP: "104.16.10.10", RuleID: "rule-0"},
			},
			OptimizedUpstreams: map[string][]string{
				"keep.example.com": {"104.16.10.10", "104.16.10.11"},
			},
			LastResults: make([]v1.RuleProbeResult, 0, 64),
		}

		// Build synthetic probe results totaling > 18 MiB raw JSON.
		bigErr := strings.Repeat("x", 1500)
		for i := 0; i < 64; i++ {
			cands := make([]v1.CandidateMetric, 0, 120)
			for j := 0; j < 120; j++ {
				ip := fmt.Sprintf("104.16.%d.%d", i+1, j+1)
				cands = append(cands, v1.CandidateMetric{
					IP:           ip,
					Family:       "ipv4",
					Source:       "cloudflare",
					TCPReachable: true,
					TCPLatencyMs: float64(10 + j),
					TLSChecked:   true,
					TLSValid:     j < 10,
					TLSError:     bigErr,
					Score:        float64(10 + j),
				})
			}
			stats := make([]v1.ResolverNodeResult, 0, 40)
			for k := 0; k < 40; k++ {
				stats = append(stats, v1.ResolverNodeResult{
					Name:    fmt.Sprintf("resolver-%d", k),
					Type:    "doh",
					Address: "https://cloudflare-dns.com/dns-query",
					Success: true,
					Error:   bigErr,
				})
			}
			selIP := fmt.Sprintf("104.16.%d.1", i+1)
			doc.LastResults = append(doc.LastResults, v1.RuleProbeResult{
				RuleID:        fmt.Sprintf("rule-%d", i),
				RuleName:      fmt.Sprintf("Rule %d", i),
				Group:         "Synthetic",
				Status:        "ok",
				SelectedIP:    selIP,
				Selections:    []v1.DomainSelection{{Domain: fmt.Sprintf("r%d.example.com", i), IPv4: selIP, TLSVerified: true}},
				Candidates:    cands,
				ResolverStats: stats,
				MeasuredAt:    appliedAt,
			})
		}

		rawUnpruned, err := marshalDocument(doc, false)
		if err != nil {
			t.Fatalf("marshal unpruned: %v", err)
		}
		if int64(len(rawUnpruned)) <= MaxStateFileBytes {
			t.Fatalf("test fixture must exceed %d bytes unpruned, got %d", MaxStateFileBytes, len(rawUnpruned))
		}

		origCandLen := len(doc.LastResults[0].Candidates)
		origStatsLen := len(doc.LastResults[0].ResolverStats)

		if err := s.Save(ctx, doc); err != nil {
			t.Fatalf("Save oversized prunable document failed: %v", err)
		}
		// Ensure Save did not mutate caller's in-memory slices.
		if len(doc.LastResults[0].Candidates) != origCandLen || len(doc.LastResults[0].ResolverStats) != origStatsLen {
			t.Fatal("Save mutated caller-owned LastResults slices during pruning")
		}

		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat saved state: %v", err)
		}
		if fi.Size() > MaxStateFileBytes {
			t.Fatalf("saved state size %d exceeds MaxStateFileBytes %d", fi.Size(), MaxStateFileBytes)
		}

		loaded, corrupt, err := s.Load()
		if err != nil || corrupt {
			t.Fatalf("Load after pruned Save failed: corrupt=%v err=%v", corrupt, err)
		}
		if len(loaded.ActiveEntries) != 1 || loaded.ActiveEntries[0].IP != "104.16.10.10" {
			t.Fatalf("ActiveEntries lost after pruning: %+v", loaded.ActiveEntries)
		}
		if got := loaded.OptimizedUpstreams["keep.example.com"]; len(got) != 2 || got[0] != "104.16.10.10" {
			t.Fatalf("OptimizedUpstreams lost after pruning: %+v", loaded.OptimizedUpstreams)
		}
		if !loaded.LastAppliedAt.Equal(appliedAt) {
			t.Fatalf("LastAppliedAt changed after pruning: got %v want %v", loaded.LastAppliedAt, appliedAt)
		}
	})
}

func TestStateStoreRejectsUnprunableOversizedAndPreservesPreviousFile(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "state.json")
	s := NewStore(p)

	// Seed a valid previous state file.
	prevDoc := Document{
		ActiveEntries:      []v1.HostsEntry{{Domain: "previous.example.com", IP: "104.16.5.5", RuleID: "prev"}},
		OptimizedUpstreams: map[string][]string{"previous.example.com": {"104.16.5.5"}},
	}
	if err := s.Save(ctx, prevDoc); err != nil {
		t.Fatalf("seed previous state: %v", err)
	}
	prevBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read seeded state: %v", err)
	}

	// Build a document whose essential ActiveEntries alone exceed 16 MiB.
	hugeEntryDomain := strings.Repeat("d", 1024) + ".example.com"
	hugeEntries := make([]v1.HostsEntry, 0, 18000)
	for i := 0; i < 18000; i++ {
		hugeEntries = append(hugeEntries, v1.HostsEntry{
			Domain: fmt.Sprintf("%d-%s", i, hugeEntryDomain),
			IP:     "104.16.9.9",
			RuleID: "huge",
		})
	}
	err = s.Save(ctx, Document{ActiveEntries: hugeEntries})
	if !errors.Is(err, ErrStateTooLarge) {
		t.Fatalf("expected ErrStateTooLarge for unprunable oversized state, got %v", err)
	}

	afterBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read state after rejected Save: %v", err)
	}
	if !bytes.Equal(prevBytes, afterBytes) {
		t.Fatal("rejected oversized Save modified previous readable state.json")
	}
	loaded, corrupt, err := s.Load()
	if err != nil || corrupt || len(loaded.ActiveEntries) != 1 || loaded.ActiveEntries[0].Domain != "previous.example.com" {
		t.Fatalf("previous state.json could not be reloaded cleanly: doc=%+v corrupt=%v err=%v", loaded, corrupt, err)
	}
}

func TestStateStoreRefusesOverwriteOfOversizedOrCorruptExistingFile(t *testing.T) {
	ctx := context.Background()
	validDoc := Document{
		ActiveEntries: []v1.HostsEntry{{Domain: "fresh.example.com", IP: "104.16.8.8", RuleID: "r1"}},
	}

	t.Run("oversized existing file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		s := NewStore(p)

		oversized := bytes.Repeat([]byte("a"), int(MaxStateFileBytes)+128)
		if err := os.WriteFile(p, oversized, 0o600); err != nil {
			t.Fatalf("seed oversized state: %v", err)
		}

		if _, _, err := s.Load(); !errors.Is(err, ErrStateTooLarge) || !errors.Is(err, atomic.ErrFileTooLarge) {
			t.Fatalf("expected ErrStateTooLarge/ErrFileTooLarge on Load, got %v", err)
		}
		err := s.Save(ctx, validDoc)
		if !errors.Is(err, ErrUnreadableState) || !errors.Is(err, atomic.ErrFileTooLarge) {
			t.Fatalf("expected ErrUnreadableState/ErrFileTooLarge on Save over oversized file, got %v", err)
		}
		fi, statErr := os.Stat(p)
		if statErr != nil || fi.Size() != int64(len(oversized)) {
			t.Fatalf("oversized existing state.json was overwritten or altered: size=%v err=%v", fi.Size(), statErr)
		}
	})

	t.Run("oversized existing compatible JSON recovers cleanly", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		s := NewStore(p)

		var buf bytes.Buffer
		buf.WriteString(`{"schemaVersion": 1, "updatedAt": "2026-01-01T00:00:00Z", "lastResults": [{"ruleId": "r", "reason": "`)
		buf.Write(bytes.Repeat([]byte("x"), int(MaxStateFileBytes)+256))
		buf.WriteString(`"}]}`)
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("seed oversized compatible state: %v", err)
		}

		if err := s.Save(ctx, validDoc); err != nil {
			t.Fatalf("expected Save to recover oversized compatible state.json, got %v", err)
		}
		loaded, corrupt, err := s.Load()
		if err != nil || corrupt || len(loaded.ActiveEntries) != 1 || loaded.ActiveEntries[0].Domain != "fresh.example.com" {
			t.Fatalf("unexpected reloaded doc after recovery: doc=%+v corrupt=%v err=%v", loaded, corrupt, err)
		}
	})

	t.Run("oversized existing future schemaVersion rejected without overwrite", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			prefix string
		}{
			{"first field", `{"schemaVersion": 99, "pad": "`},
			{"after scalar field", `{"updatedAt": "2026-01-01T00:00:00Z", "schemaVersion": 2, "pad": "`},
			{"after nested object", `{"meta": {"schemaVersion": 1}, "schemaVersion": 42, "pad": "`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := filepath.Join(t.TempDir(), "state.json")
				s := NewStore(p)

				var buf bytes.Buffer
				buf.WriteString(tc.prefix)
				buf.Write(bytes.Repeat([]byte("z"), int(MaxStateFileBytes)+128))
				buf.WriteString(`"}`)
				if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
					t.Fatalf("seed oversized future state: %v", err)
				}
				origSize := int64(buf.Len())

				if err := s.Save(ctx, validDoc); !errors.Is(err, ErrNewerSchemaVersion) {
					t.Fatalf("expected ErrNewerSchemaVersion, got %v", err)
				}
				fi, statErr := os.Stat(p)
				if statErr != nil || fi.Size() != origSize {
					t.Fatalf("oversized future state.json was altered: size=%v err=%v", fi, statErr)
				}
			})
		}
	})

	t.Run("oversized non-object or malformed prefix rejected without overwrite", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			prefix string
		}{
			{"json array", `[{"schemaVersion": 1}, "`},
			{"malformed after brace", `{not-valid-json`},
			{"non-integer schemaVersion", `{"schemaVersion": "1", "pad": "`},
			{"unterminated giant key", `{"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := filepath.Join(t.TempDir(), "state.json")
				s := NewStore(p)

				var buf bytes.Buffer
				buf.WriteString(tc.prefix)
				buf.Write(bytes.Repeat([]byte("b"), int(MaxStateFileBytes)+128))
				if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
					t.Fatalf("seed oversized invalid state: %v", err)
				}
				origSize := int64(buf.Len())

				err := s.Save(ctx, validDoc)
				if !errors.Is(err, ErrUnreadableState) || !errors.Is(err, atomic.ErrFileTooLarge) {
					t.Fatalf("expected ErrUnreadableState/ErrFileTooLarge, got %v", err)
				}
				fi, statErr := os.Stat(p)
				if statErr != nil || fi.Size() != origSize {
					t.Fatalf("oversized invalid state.json was altered: size=%v err=%v", fi, statErr)
				}
			})
		}
	})

	t.Run("corrupt existing JSON file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		s := NewStore(p)

		corruptContent := []byte(`{"schemaVersion": 1, "activeEntries": [broken-json`)
		if err := os.WriteFile(p, corruptContent, 0o600); err != nil {
			t.Fatalf("seed corrupt state: %v", err)
		}

		_, corrupt, err := s.Load()
		if err != nil || !corrupt {
			t.Fatalf("expected Load to report corrupt=true, err=nil; got corrupt=%v err=%v", corrupt, err)
		}
		if err := s.Save(ctx, validDoc); !errors.Is(err, ErrCorruptState) {
			t.Fatalf("expected ErrCorruptState refusing overwrite of corrupt state.json, got %v", err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read corrupt state after Save: %v", err)
		}
		if !bytes.Equal(corruptContent, got) {
			t.Fatalf("corrupt state.json was modified by Save: got %q", string(got))
		}
	})
}

func TestTrimTopCandidatesPreservesSelectedIPsAndRanksBest(t *testing.T) {
	res := v1.RuleProbeResult{
		RuleID:     "rank-test",
		SelectedIP: "104.16.1.99",
		Selections: []v1.DomainSelection{{Domain: "a.example.com", IPv4: "104.16.1.99", IPv6: "2606:4700::1"}},
		Candidates: []v1.CandidateMetric{
			{IP: "104.16.1.50", TCPReachable: true, TLSValid: true, Score: 50, TCPLatencyMs: 50},
			{IP: "104.16.1.10", TCPReachable: true, TLSValid: true, Score: 10, TCPLatencyMs: 10},
			{IP: "104.16.1.20", TCPReachable: true, TLSValid: true, Score: 20, TCPLatencyMs: 20},
			{IP: "104.16.1.99", TCPReachable: true, TLSValid: true, Score: 99, TCPLatencyMs: 99},
			{IP: "2606:4700::1", TCPReachable: true, TLSValid: true, Score: 88, TCPLatencyMs: 88},
			{IP: "104.16.1.5", TCPReachable: false, TLSValid: false, Score: 5, TCPLatencyMs: 5},
		},
	}

	got := trimTopCandidates(res, 4)
	if len(got) != 4 {
		t.Fatalf("expected 4 trimmed candidates, got %d", len(got))
	}
	ips := map[string]bool{}
	for _, c := range got {
		ips[c.IP] = true
	}
	for _, want := range []string{"104.16.1.99", "2606:4700::1", "104.16.1.10", "104.16.1.20"} {
		if !ips[want] {
			t.Fatalf("expected candidate %s preserved in top 4, got %+v", want, got)
		}
	}
}
