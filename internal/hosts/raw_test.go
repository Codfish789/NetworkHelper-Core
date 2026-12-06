package hosts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateRawHostsValidAndInvalidCases(t *testing.T) {
	validSamples := []struct {
		name    string
		content string
	}{
		{
			name:    "empty",
			content: "",
		},
		{
			name:    "comments_and_blank_lines_only",
			content: "# leading comment\n\n   # indented comment\r\n",
		},
		{
			name: "ipv4_ipv6_zones_multiple_hosts_inline_comments",
			content: "\xef\xbb\xbf# System hosts\r\n" +
				"127.0.0.1 localhost localhost.localdomain # loopback\r\n" +
				"::1 localhost ip6-localhost ip6-loopback\n" +
				"fe80::1%lo0 link-local-host\n" +
				"104.16.132.229 api.example.com cdn_1.example.com.\n",
		},
	}

	for _, tc := range validSamples {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateRawHosts(tc.content); err != nil {
				t.Fatalf("expected valid hosts content, got error: %v", err)
			}
		})
	}

	invalidSamples := []struct {
		name        string
		content     string
		wantContain string
	}{
		{
			name:        "nul_byte",
			content:     "127.0.0.1 localhost\x00\n",
			wantContain: "NUL",
		},
		{
			name:        "oversized_content",
			content:     strings.Repeat("#", maxRawHostsBytes+1),
			wantContain: "maximum size",
		},
		{
			name:        "missing_hostname_line_2",
			content:     "127.0.0.1 localhost\n104.16.132.229\n",
			wantContain: "line 2",
		},
		{
			name:        "invalid_ip_line_3",
			content:     "# header\n127.0.0.1 localhost\n999.999.999.999 bad.example.com\n",
			wantContain: "line 3",
		},
		{
			name:        "invalid_hostname_chars_line_2",
			content:     "127.0.0.1 localhost\n1.1.1.1 https://example.com\n",
			wantContain: "line 2",
		},
		{
			name:        "control_char_in_hostname_line_4",
			content:     "# a\n# b\n127.0.0.1 localhost\n1.1.1.1 bad\x07host\n",
			wantContain: "line 4",
		},
		{
			name:        "overlong_hostname_line_1",
			content:     "1.1.1.1 " + strings.Repeat("a", 256) + "\n",
			wantContain: "line 1",
		},
		{
			name:        "double_dot_hostname",
			content:     "1.1.1.1 example..com\n",
			wantContain: "line 1",
		},
	}

	for _, tc := range invalidSamples {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := ValidateRawHosts(tc.content)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantContain)
			}
			if !strings.Contains(err.Error(), tc.wantContain) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantContain)
			}
		})
	}
}

func TestWriteRawDigestConflictBackupAndAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	initial := "127.0.0.1 localhost\n"
	if err := os.WriteFile(hostsFile, []byte(initial), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	mgr := NewManager(hostsFile, dir)
	ctx := context.Background()

	origBytes, err := mgr.Read()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	origDigest := Digest(origBytes)

	// 1. Stale expectedDigest must fail with ErrDigestMismatch and leave file untouched.
	if _, err := mgr.WriteRaw(ctx, "127.0.0.1 localhost\n1.1.1.1 one.example.test", "stale-digest", true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on stale digest, got %v", err)
	}
	afterConflict, _ := mgr.Read()
	if string(afterConflict) != initial {
		t.Fatalf("hosts modified despite ErrDigestMismatch: %q", string(afterConflict))
	}

	// 2. Invalid syntax must fail before creating backup or touching file.
	if _, err := mgr.WriteRaw(ctx, "not-an-ip bad.example.test\n", origDigest, true); err == nil {
		t.Fatal("expected syntax error on invalid raw hosts")
	}
	if backups := mgr.ListBackups("networkhelper"); len(backups) != 0 {
		t.Fatalf("expected no backups created on failed validation, got %d", len(backups))
	}

	// 3. Valid write with matching expectedDigest and backup=true must succeed, normalize line endings,
	// ensure trailing newline, create backup, and return updated digest.
	newContent := "127.0.0.1 localhost\n104.16.132.229 manual.example.test"
	newDigest, err := mgr.WriteRaw(ctx, newContent, origDigest, true)
	if err != nil {
		t.Fatalf("WriteRaw valid: %v", err)
	}
	if newDigest == "" || newDigest == origDigest {
		t.Fatalf("expected fresh digest, got %q (orig %q)", newDigest, origDigest)
	}

	written, err := mgr.Read()
	if err != nil {
		t.Fatalf("Read after write: %v", err)
	}
	if Digest(written) != newDigest {
		t.Fatalf("returned digest %q != on-disk digest %q", newDigest, Digest(written))
	}
	if runtime.GOOS == "windows" {
		if !strings.HasSuffix(string(written), "\r\n") {
			t.Fatalf("expected CRLF trailing newline on Windows, got %q", string(written))
		}
	} else {
		if !strings.HasSuffix(string(written), "\n") || strings.Contains(string(written), "\r\n") {
			t.Fatalf("expected LF trailing newline on Unix, got %q", string(written))
		}
	}

	backups := mgr.ListBackups("networkhelper")
	if len(backups) < 2 {
		// Expect both immutable initial baseline and rolling backup.
		t.Fatalf("expected initial + rolling backup, got %+v", backups)
	}

	// 4. Subsequent write with empty expectedDigest and backup=false replaces atomically without creating new backup.
	beforeCount := len(backups)
	if _, err := mgr.WriteRaw(ctx, "127.0.0.1 localhost\n", "", false); err != nil {
		t.Fatalf("WriteRaw second: %v", err)
	}
	if afterBackups := mgr.ListBackups("networkhelper"); len(afterBackups) != beforeCount {
		t.Fatalf("expected backup count unchanged (%d) when backup=false, got %d", beforeCount, len(afterBackups))
	}
}
