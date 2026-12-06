package audit

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	atomicfs "github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
)

func TestAuditScrubsSecretsAndUsesAtomicPrivateIO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	l := NewLogger(path)
	l.Record(
		"subscription.sync",
		"api",
		"error",
		"GET HTTPS://alice:auditSecret123@example.com/pack?access_token=auditTok456 failed with Bearer auditBearer789012",
		map[string]any{
			"api_key": "auditKey999",
			"headers": http.Header{"Authorization": []string{"Bearer headerSecret000"}},
			"safe":    "kept",
		},
	)

	entries := l.Recent(5)
	if len(entries) != 1 {
		t.Fatalf("expected 1 audit entry, got %d", len(entries))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	for _, secret := range []string{"auditSecret123", "auditTok456", "auditBearer789012", "auditKey999", "headerSecret000"} {
		if strings.Contains(entries[0].Detail, secret) || strings.Contains(string(raw), secret) {
			t.Fatalf("audit leaked secret %q\nring=%+v\ndisk=%s", secret, entries[0], string(raw))
		}
	}
	if entries[0].Meta["safe"] != "kept" {
		t.Fatalf("expected safe meta field preserved, got %+v", entries[0].Meta)
	}
	if err := atomicfs.CheckPrivateFile(path); err != nil {
		t.Fatalf("audit.jsonl failed private permission check: %v", err)
	}

	// Unsafe target (directory where audit.jsonl should be) must fail closed and increment WriteErrors.
	badPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatalf("mkdir trap: %v", err)
	}
	badLogger := NewLogger(badPath)
	badLogger.Record("config.patch", "api", "ok", "test", nil)
	if badLogger.WriteErrors() == 0 {
		t.Fatalf("expected WriteErrors > 0 when audit target is a directory")
	}
}
