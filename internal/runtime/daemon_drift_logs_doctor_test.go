package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// Tests supplying synthetic, pre-evaluated results use the same commit path as
// real speed tests, without building a second probe fixture.
func (d *Daemon) commitEvaluatedResults(ctx context.Context, results []v1.RuleProbeResult, actor, mode string, rulesVer int64, loopback string) (v1.ApplyOutcome, error) {
	_, cfgVer := d.cfgStore.Snapshot()
	return d.commitSelection(ctx, v1.ProbeJobRequest{Source: actor}, applyOptions{}, results, mode, rulesVer, loopback, cfgVer)
}

func TestCommitEvaluatedResultsDriftValidation(t *testing.T) {
	d, hostsFile := newRuntimeTestDaemon(t)
	ctx := context.Background()

	if _, _, err := d.ConfigStore().Update(ctx, nil, func(c *v1.Config) error {
		c.Modes.HostsOptimize = true
		c.Modes.SNIGuard = false
		c.Hosts.FlushDNS = false
		c.Hosts.LoopbackIP = "127.0.0.1"
		return nil
	}); err != nil {
		t.Fatalf("update config: %v", err)
	}

	cfg, _ := d.ConfigStore().Snapshot()
	_, _, rulesVer := d.RuleStore().Snapshot()
	mode := config.EffectiveMode(cfg.Modes)
	loopback := cfg.Hosts.LoopbackIP

	results := []v1.RuleProbeResult{
		{
			RuleID: "drift-test",
			Status: "ok",
			Selections: []v1.DomainSelection{
				{Domain: "drift.example.com", IPv4: "104.16.132.229", SpeedKBps: 500},
			},
		},
	}

	// 1. Mode drift -> 409 PLAN_CONFLICT.
	_, err := d.commitEvaluatedResults(ctx, results, "speed-scheduler", "combined", rulesVer, loopback)
	var apiErr *v1.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict || !strings.Contains(apiErr.Message, "operating mode") {
		t.Fatalf("expected PLAN_CONFLICT on mode drift, got %v", err)
	}

	// 2. Rules version drift -> 409 PLAN_CONFLICT.
	_, err = d.commitEvaluatedResults(ctx, results, "speed-scheduler", mode, rulesVer-1, loopback)
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict || !strings.Contains(apiErr.Message, "rules changed") {
		t.Fatalf("expected PLAN_CONFLICT on rules version drift, got %v", err)
	}

	// 3. Loopback IP drift -> 409 PLAN_CONFLICT.
	_, err = d.commitEvaluatedResults(ctx, results, "speed-scheduler", mode, rulesVer, "127.0.0.2")
	if !errors.As(err, &apiErr) || apiErr.Code != v1.ErrCodePlanConflict || !strings.Contains(apiErr.Message, "loopbackIP") {
		t.Fatalf("expected PLAN_CONFLICT on loopbackIP drift, got %v", err)
	}

	// Verify hosts file remained untouched across all three drift rejections.
	rawBefore, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	if strings.Contains(string(rawBefore), "drift.example.com") {
		t.Fatalf("hosts file should not have been modified on drift conflict:\n%s", string(rawBefore))
	}

	// 4. Matching pre-probe snapshot commits cleanly.
	out, err := d.commitEvaluatedResults(ctx, results, "speed-scheduler", mode, rulesVer, loopback)
	if err != nil {
		t.Fatalf("expected clean commit when snapshot matches, got %v", err)
	}
	if !out.HostsCommitted || out.EntryCount != 1 {
		t.Fatalf("unexpected apply outcome: %+v", out)
	}
	rawAfter, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatalf("read hosts after commit: %v", err)
	}
	if !strings.Contains(string(rawAfter), "104.16.132.229") || !strings.Contains(string(rawAfter), "drift.example.com") {
		t.Fatalf("expected committed hosts entry, got:\n%s", string(rawAfter))
	}
}

func TestLogRingSanitizesStoredAndPublishedEntries(t *testing.T) {
	bus := NewEventBus()
	defer bus.Close()
	sub, err := bus.Subscribe(0)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	ring := NewLogRing(bus, nil)
	ring.Warn("ctrl\x1b[31m\ncomp", "msg \x1b]0;pwn\x07\x1b[2Jline\r\n\x07\u0085\u2028\u2029", map[string]any{
		"bad\x1b[32mkey": "val\x1b[31m\x00\u2028ok",
		"nested": map[string]any{
			"k\x1b[33m": "\x1b[34mnestedVal\n",
		},
		"sliceStr": []string{"a\x1b[31mb", "c\rd"},
		"sliceAny": []any{"x\x1b[35my", map[string]string{"mk\x07": "mv\x1b[36m"}},
		"multi":    map[string][]string{"hdr\x1b[1m": {"v1\x1b[2m"}},
	})

	entries := ring.Query("", 10, 0)
	if len(entries) != 1 {
		t.Fatalf("expected 1 stored log entry, got %d", len(entries))
	}

	var evEntry v1.LogEntry
	select {
	case ev := <-ch:
		evEntry, _ = ev.Payload.(v1.LogEntry)
	default:
		t.Fatal("expected published log.entry event")
	}

	checkClean := func(label string, e v1.LogEntry) {
		t.Helper()
		for _, s := range []string{e.Component, e.Message} {
			if strings.ContainsAny(s, "\x1b\x00\x07\r\n\x7f") || strings.ContainsRune(s, '\u0085') || strings.ContainsRune(s, '\u2028') || strings.ContainsRune(s, '\u2029') {
				t.Fatalf("%s retained raw control/ANSI bytes: %q", label, s)
			}
		}
		if strings.Contains(e.Message, "[2J") || strings.Contains(e.Message, "]0;pwn") {
			t.Fatalf("%s retained ANSI sequence payload: %q", label, e.Message)
		}
		for k, v := range e.Fields {
			if strings.ContainsAny(k, "\x1b\x00\x07\r\n") {
				t.Fatalf("%s field key retained raw ANSI/control: %q", label, k)
			}
			if str, ok := v.(string); ok && (strings.ContainsAny(str, "\x1b\x00\x07\r\n") || strings.ContainsRune(str, '\u2028')) {
				t.Fatalf("%s field value retained raw ANSI/control: %q", label, str)
			}
		}
		nested := e.Fields["nested"].(map[string]any)
		for k, v := range nested {
			if strings.Contains(k, "\x1b") || strings.ContainsAny(v.(string), "\x1b\n") {
				t.Fatalf("%s nested field retained raw ANSI/control: %q=%q", label, k, v)
			}
		}
		ss := e.Fields["sliceStr"].([]string)
		if ss[0] != "ab" || ss[1] != `c\rd` {
			t.Fatalf("%s sliceStr not sanitized cleanly: %+v", label, ss)
		}
		sa := e.Fields["sliceAny"].([]any)
		if sa[0].(string) != "xy" {
			t.Fatalf("%s sliceAny[0] not sanitized cleanly: %q", label, sa[0])
		}
		multi := e.Fields["multi"].(map[string][]string)
		if vals, ok := multi["hdr"]; !ok || len(vals) != 1 || vals[0] != "v1" {
			t.Fatalf("%s multi map not sanitized cleanly: %+v", label, multi)
		}
	}

	checkClean("stored ring entry", entries[0])
	checkClean("published SSE entry", evEntry)
}

func TestReadOnlyDoctorUsesComputeAttemptSpacing(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
	cfgYAML := `ipAutoUpdate:
  enabled: true
  intervalSec: 60
  attemptsPerInterval: 120
`
	if err := atomic.WritePrivateFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML)); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	rep, err := RunReadOnlyDoctor(context.Background(), ReadOnlyDoctorOptions{
		DataDir:      dir,
		HostsPath:    hostsFile,
		ExplicitLang: "en-US",
	})
	if err != nil {
		t.Fatalf("RunReadOnlyDoctor: %v", err)
	}
	found := false
	for _, item := range rep.Items {
		if item.ID == "ip-auto-update" {
			found = true
			if strings.Contains(item.Detail, "spacing 0s") || !strings.Contains(item.Detail, "30s") {
				t.Fatalf("expected ip-auto-update spacing clamped to 30s via computeAttemptSpacing, got detail: %q", item.Detail)
			}
		}
	}
	if !found {
		t.Fatal("missing ip-auto-update doctor item")
	}
}
