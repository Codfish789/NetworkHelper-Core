package config

import (
	"path/filepath"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

func TestLoggingConfigLegacyDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()

	// 1. Legacy config.yaml completely omitting the logging block MUST preserve FileEnabled=true defaults.
	legacyPath := filepath.Join(dir, "legacy.yaml")
	if err := atomic.WritePrivateFile(legacyPath, []byte("language: en-US\nmodes:\n  hostsOptimize: true\n  sniGuard: false\n")); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	legacyCfg, err := LoadFile(legacyPath)
	if err != nil {
		t.Fatalf("LoadFile legacy: %v", err)
	}
	if legacyCfg.Logging.Level != "info" || !legacyCfg.Logging.FileEnabled || legacyCfg.Logging.MaxFileMB != 10 || legacyCfg.Logging.MaxBackups != 5 {
		t.Fatalf("unexpected legacy logging defaults: %+v", legacyCfg.Logging)
	}

	// 2. Partial logging block (setting only level) MUST preserve FileEnabled=true and normalize case.
	partialPath := filepath.Join(dir, "partial.yaml")
	if err := atomic.WritePrivateFile(partialPath, []byte("logging:\n  level: DEBUG\n")); err != nil {
		t.Fatalf("write partial config: %v", err)
	}
	partialCfg, err := LoadFile(partialPath)
	if err != nil {
		t.Fatalf("LoadFile partial: %v", err)
	}
	if partialCfg.Logging.Level != "debug" || !partialCfg.Logging.FileEnabled || partialCfg.Logging.MaxFileMB != 10 || partialCfg.Logging.MaxBackups != 5 {
		t.Fatalf("unexpected partial logging config: %+v", partialCfg.Logging)
	}

	// 3. Explicit fileEnabled=false and out-of-range clamping.
	clampedPath := filepath.Join(dir, "clamped.yaml")
	if err := atomic.WritePrivateFile(clampedPath, []byte("logging:\n  level: WARN\n  fileEnabled: false\n  maxFileMB: 500\n  maxBackups: 99\n")); err != nil {
		t.Fatalf("write clamped config: %v", err)
	}
	clampedCfg, err := LoadFile(clampedPath)
	if err != nil {
		t.Fatalf("LoadFile clamped: %v", err)
	}
	if clampedCfg.Logging.Level != "warn" || clampedCfg.Logging.FileEnabled || clampedCfg.Logging.MaxFileMB != 100 || clampedCfg.Logging.MaxBackups != 20 {
		t.Fatalf("unexpected clamped logging config: %+v", clampedCfg.Logging)
	}

	// 4. Lower-bound clamping for negative numbers.
	low := Default()
	low.Logging.MaxFileMB = -5
	low.Logging.MaxBackups = -2
	prepLow, err := Prepare(low)
	if err != nil {
		t.Fatalf("Prepare negative clamp: %v", err)
	}
	if prepLow.Logging.MaxFileMB != 1 || prepLow.Logging.MaxBackups != 1 {
		t.Fatalf("expected lower bounds clamped to 1, got %+v", prepLow.Logging)
	}

	// 5. Invalid log level strings MUST be rejected.
	for _, bad := range []string{"trace", "verbose", "fatal", "all"} {
		cfg := Default()
		cfg.Logging.Level = bad
		if _, err := Prepare(cfg); err == nil {
			t.Fatalf("expected Prepare to reject invalid logging.level %q", bad)
		}
	}
}
