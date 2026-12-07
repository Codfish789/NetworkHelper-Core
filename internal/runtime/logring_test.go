package runtime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestLogRingLevelFilteringAndLiveConfigure(t *testing.T) {
	var mirror bytes.Buffer
	ring := NewLogRing(nil, &mirror)

	// Default level is "info": debug is filtered out, info/warn/error are recorded.
	ring.Debug("probe", "debug hidden", map[string]any{"step": 1})
	ring.Info("probe", "info visible", map[string]any{"b": 2, "a": "hello world"})
	ring.Warn("proxy", "warn visible", nil)
	ring.Error("daemon", "error visible", nil)

	got := ring.Query("", 100, 0)
	if len(got) != 3 {
		t.Fatalf("expected 3 entries at info level, got %d: %+v", len(got), got)
	}
	if got[0].Level != "info" || got[1].Level != "warn" || got[2].Level != "error" {
		t.Fatalf("unexpected levels: %+v", got)
	}

	// Deterministic sorted key=value formatting with quoted spaces in mirror output.
	mirrorText := mirror.String()
	if strings.Contains(mirrorText, "debug hidden") {
		t.Fatalf("filtered debug entry leaked into mirror: %s", mirrorText)
	}
	if !strings.Contains(mirrorText, `a="hello world" b=2`) {
		t.Fatalf("expected deterministic sorted quoted fields in mirror, got:\n%s", mirrorText)
	}

	// Live reconfigure to debug enables Debug entries immediately without restart.
	ring.Configure(v1.LoggingConfig{Level: "debug", FileEnabled: false, MaxFileMB: 10, MaxBackups: 5})
	ring.Debug("probe", "debug now visible", map[string]any{"ruleId": "github"})

	got = ring.Query("", 100, 0)
	if len(got) != 4 || got[3].Level != "debug" || got[3].Message != "debug now visible" {
		t.Fatalf("expected debug entry after live reconfigure, got %+v", got)
	}

	// Reconfigure to error filters out info and warn.
	ring.Configure(v1.LoggingConfig{Level: "error"})
	ring.Warn("proxy", "warn suppressed", nil)
	ring.Error("proxy", "error kept", nil)
	got = ring.Query("", 100, 0)
	if len(got) != 5 || got[4].Message != "error kept" {
		t.Fatalf("expected only error kept at error level, got %+v", got)
	}

	st := ring.Status()
	if st.Level != "error" || st.RingCount != 5 || st.RingCap != 4000 || st.TotalLogged != 5 {
		t.Fatalf("unexpected logging status: %+v", st)
	}
	if len(st.Components) != 3 || st.Components[0] != "daemon" || st.Components[1] != "probe" || st.Components[2] != "proxy" {
		t.Fatalf("expected sorted components [daemon probe proxy], got %v", st.Components)
	}
}

func TestLogRingSecretScrubbingAndFieldCloning(t *testing.T) {
	var mirror bytes.Buffer
	bus := NewEventBus()
	defer bus.Close()
	sub, err := bus.Subscribe(0)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()
	ch := sub.Events

	logDir := filepath.Join(t.TempDir(), "logs")
	ring := NewLogRingWithFile(bus, &mirror, logDir, v1.LoggingConfig{
		Level:       "debug",
		FileEnabled: true,
		MaxFileMB:   10,
		MaxBackups:  3,
	})
	defer ring.Close()

	callerFields := map[string]any{
		"url":           "https://alice:topsecret@example.com/feed?token=secret123#frag",
		"authorization": "Bearer super-secret-bearer-token",
		"secret":        "raw-secret-value",
		"err":           errors.New("failed GET https://example.com/x?api_key=abc999 Authorization: Bearer leakedtok12345"),
		"safe":          "original",
	}
	ring.Warn("control", "request failed with Bearer inlineSecretToken99 and ?ticket=myTicket42", callerFields)

	// Mutate caller map after logging to prove stored entry is isolated.
	callerFields["safe"] = "mutated-by-caller"

	entries := ring.Query("", 10, 0)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	e := entries[0]
	if e.Fields["safe"] != "original" {
		t.Fatalf("caller mutation leaked into stored log fields: %+v", e.Fields)
	}

	fileRaw, err := os.ReadFile(filepath.Join(logDir, "core.log"))
	if err != nil {
		t.Fatalf("read core.log: %v", err)
	}

	var evEntry v1.LogEntry
	select {
	case ev := <-ch:
		evEntry, _ = ev.Payload.(v1.LogEntry)
	default:
		t.Fatalf("expected log.entry event on EventBus")
	}

	sensitiveValues := []string{
		"topsecret",
		"secret123",
		"super-secret-bearer-token",
		"raw-secret-value",
		"abc999",
		"leakedtok12345",
		"inlineSecretToken99",
		"myTicket42",
	}
	checkNoLeaks := func(label, text string) {
		t.Helper()
		for _, s := range sensitiveValues {
			if strings.Contains(text, s) {
				t.Fatalf("%s leaked sensitive token %q:\n%s", label, s, text)
			}
		}
	}

	checkNoLeaks("ring message", e.Message)
	checkNoLeaks("ring fields", formatLogFields(e.Fields))
	checkNoLeaks("mirror", mirror.String())
	checkNoLeaks("core.log", string(fileRaw))
	checkNoLeaks("eventbus message", evEntry.Message)
	checkNoLeaks("eventbus fields", formatLogFields(evEntry.Fields))

	// Verify private file permissions on core.log.
	if err := atomicfs.CheckPrivateFile(filepath.Join(logDir, "core.log")); err != nil {
		t.Fatalf("core.log failed private file permission check: %v", err)
	}
}

func TestLogRingQueryFilterAndClear(t *testing.T) {
	ring := NewLogRing(nil, nil)
	ring.Configure(v1.LoggingConfig{Level: "debug"})

	ring.Debug("probe", "Probed rule github", map[string]any{"ruleId": "github", "selectedIp": "140.82.121.4"})
	ring.Info("pipeline", "Applied hosts entries", map[string]any{"entries": 12, "flushSuccess": true})
	ring.Warn("proxy", "Upstream dial failed", map[string]any{"host": "api.example.com", "outcome": "tcp_dial_failed"})
	ring.Error("daemon", "Critical disk error", map[string]any{"path": "/var/log/test"})

	// MinLevel filter: warn includes warn + error only.
	minWarn := ring.QueryFilter(LogFilter{MinLevel: "warn"})
	if len(minWarn) != 2 || minWarn[0].Level != "warn" || minWarn[1].Level != "error" {
		t.Fatalf("unexpected MinLevel=warn result: %+v", minWarn)
	}

	// Exact Level filter.
	onlyInfo := ring.QueryFilter(LogFilter{Level: "info"})
	if len(onlyInfo) != 1 || onlyInfo[0].Component != "pipeline" {
		t.Fatalf("unexpected Level=info result: %+v", onlyInfo)
	}

	// Case-insensitive Component filter.
	proxyLogs := ring.QueryFilter(LogFilter{Component: "PROXY"})
	if len(proxyLogs) != 1 || proxyLogs[0].Message != "Upstream dial failed" {
		t.Fatalf("unexpected Component=PROXY result: %+v", proxyLogs)
	}

	// Search matching formatted Fields (case-insensitive).
	fieldMatch := ring.QueryFilter(LogFilter{Search: "140.82.121.4"})
	if len(fieldMatch) != 1 || fieldMatch[0].Component != "probe" {
		t.Fatalf("expected search to match formatted fields, got %+v", fieldMatch)
	}

	// Search matching component name.
	compMatch := ring.QueryFilter(LogFilter{Search: "PIPELINE"})
	if len(compMatch) != 1 || compMatch[0].Component != "pipeline" {
		t.Fatalf("expected search to match component, got %+v", compMatch)
	}

	// SinceSeq filter.
	after2 := ring.QueryFilter(LogFilter{SinceSeq: 2})
	if len(after2) != 2 || after2[0].Seq != 3 || after2[1].Seq != 4 {
		t.Fatalf("unexpected SinceSeq=2 result: %+v", after2)
	}

	// Clear empties ring and components, but preserves monotonic Seq and TotalLogged.
	ring.Clear()
	if got := ring.Query("", 100, 0); len(got) != 0 {
		t.Fatalf("expected empty ring after Clear, got %d entries", len(got))
	}
	stAfterClear := ring.Status()
	if stAfterClear.RingCount != 0 || stAfterClear.TotalLogged != 4 || len(stAfterClear.Components) != 0 {
		t.Fatalf("unexpected status after Clear: %+v", stAfterClear)
	}

	ring.Info("daemon", "After clear", nil)
	afterClear := ring.Query("", 10, 0)
	if len(afterClear) != 1 || afterClear[0].Seq != 5 {
		t.Fatalf("expected monotonic seq 5 after Clear, got %+v", afterClear)
	}
}

func TestRotatingLogFileRotationAndUnsafeTargetRejection(t *testing.T) {
	logDir := filepath.Join(t.TempDir(), "logs")
	ring := NewLogRingWithFile(nil, nil, logDir, v1.LoggingConfig{
		Level:       "debug",
		FileEnabled: true,
		MaxFileMB:   1,
		MaxBackups:  2,
	})
	defer ring.Close()

	// Shrink threshold to 180 bytes so multiple rotations trigger rapidly in the test.
	ring.fileSink.setMaxBytes(180)

	for i := 0; i < 12; i++ {
		ring.Info("probe", "rotation test entry with structured fields", map[string]any{
			"idx":    i,
			"ruleId": "rule-rotation-check",
		})
	}

	st := ring.Status()
	if st.LastError != "" {
		t.Fatalf("unexpected file sink error during rotation: %s", st.LastError)
	}
	if st.FilePath != filepath.Join(logDir, "core.log") || st.FileSize <= 0 {
		t.Fatalf("unexpected rotating file status: %+v", st)
	}

	// core.log, core.log.1, core.log.2 must exist; core.log.3 must NOT exist (MaxBackups=2).
	for _, name := range []string{"core.log", "core.log.1", "core.log.2"} {
		p := filepath.Join(logDir, name)
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected rotated file %s to exist: %v", name, err)
		}
		if err := atomicfs.CheckPrivateFile(p); err != nil {
			t.Fatalf("rotated file %s failed private permission check: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(logDir, "core.log.3")); !os.IsNotExist(err) {
		t.Fatalf("expected core.log.3 to be pruned for maxBackups=2, err=%v", err)
	}

	// Disabling file logging closes handle and stops disk writes.
	ring.Configure(v1.LoggingConfig{Level: "info", FileEnabled: false, MaxFileMB: 1, MaxBackups: 2})
	sizeBefore := ring.Status().FileSize
	ring.Info("daemon", "not written to disk", nil)
	if gotSize := ring.Status().FileSize; gotSize != sizeBefore {
		t.Fatalf("expected no disk writes when fileEnabled=false (before=%d after=%d)", sizeBefore, gotSize)
	}

	// Unsafe target rejection: directory standing where core.log should be must fail closed into LastError.
	badDir := filepath.Join(t.TempDir(), "badlogs")
	if err := os.MkdirAll(filepath.Join(badDir, "core.log"), 0o700); err != nil {
		t.Fatalf("mkdir trap: %v", err)
	}
	badRing := NewLogRingWithFile(nil, nil, badDir, v1.LoggingConfig{Level: "info", FileEnabled: true})
	defer badRing.Close()
	badRing.Info("daemon", "should record error without crashing", nil)
	if badSt := badRing.Status(); badSt.LastError == "" {
		t.Fatalf("expected LastError when core.log target is a directory")
	}
}
