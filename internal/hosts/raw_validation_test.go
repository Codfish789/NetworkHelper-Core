package hosts

import (
	"strings"
	"testing"
)

func TestValidateRawHostsRejectsInvalidUTF8AndCommentControlBytes(t *testing.T) {
	// Invalid UTF-8 rejected.
	if err := ValidateRawHosts("127.0.0.1 localhost\n# bad " + string([]byte{0xff, 0xfe}) + "\n"); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("expected UTF-8 validation error, got %v", err)
	}

	// ANSI ESC / C0 control / DEL bytes inside comments must be rejected with line number.
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"ansi_in_comment", "# \x1b[31mfake\n127.0.0.1 localhost\n", "line 1"},
		{"bell_in_inline_comment", "127.0.0.1 localhost # bell \x07\n", "line 1"},
		{"del_in_comment_line_2", "127.0.0.1 localhost\n# del \x7f\n", "line 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRawHosts(tc.content)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Tabs and valid UTF-8 comments remain allowed.
	if err := ValidateRawHosts("\xef\xbb\xbf# 日本語・中文コメント\r\n127.0.0.1\tlocalhost\r\n"); err != nil {
		t.Fatalf("expected valid UTF-8 + tab hosts content to pass, got %v", err)
	}
}
