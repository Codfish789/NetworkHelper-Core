package hosts

import (
	"errors"
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestSplitLinesNormalizesBareCR(t *testing.T) {
	// Bare-CR unclosed, stray, and duplicate managed markers must be caught by ParseManaged and ReplaceManagedBlock.
	malformed := []string{
		"127.0.0.1 localhost\r#networkhelper-start\r104.16.132.229 example.com\r",
		"127.0.0.1 localhost\r#networkhelper-end\r",
		"127.0.0.1 localhost\r#networkhelper-start\r#networkhelper-end\r#networkhelper-start\r#networkhelper-end\r",
	}
	for _, raw := range malformed {
		if _, err := ParseManaged([]byte(raw), "networkhelper"); !errors.Is(err, ErrMalformedMarkers) {
			t.Fatalf("ParseManaged: expected ErrMalformedMarkers for bare-CR %q, got %v", raw, err)
		}
		if _, err := ReplaceManagedBlock([]byte(raw), "networkhelper", nil); !errors.Is(err, ErrMalformedMarkers) {
			t.Fatalf("ReplaceManagedBlock: expected ErrMalformedMarkers for bare-CR %q, got %v", raw, err)
		}
	}

	// Valid bare-CR managed block must parse and replace cleanly.
	validCR := "127.0.0.1 localhost\r#networkhelper-start\r104.16.132.229 example.com # rule:r1\r#networkhelper-end\r"
	entries, err := ParseManaged([]byte(validCR), "networkhelper")
	if err != nil {
		t.Fatalf("ParseManaged valid bare-CR: %v", err)
	}
	if len(entries) != 1 || entries[0].IP != "104.16.132.229" || entries[0].Domain != "example.com" || entries[0].RuleID != "r1" {
		t.Fatalf("unexpected parsed entries from bare-CR hosts: %+v", entries)
	}

	replaced, err := ReplaceManagedBlock([]byte(validCR), "networkhelper", []v1.HostsEntry{
		{IP: "104.16.133.229", Domain: "updated.example.com", RuleID: "r2"},
	})
	if err != nil {
		t.Fatalf("ReplaceManagedBlock valid bare-CR: %v", err)
	}
	outStr := string(replaced)
	if strings.Contains(outStr, "example.com # rule:r1") || !strings.Contains(outStr, "updated.example.com # rule:r2") || !strings.Contains(outStr, "127.0.0.1 localhost") {
		t.Fatalf("unexpected ReplaceManagedBlock output:\n%s", outStr)
	}
}
