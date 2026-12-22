package hosts

import (
	"strings"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestReplaceManagedBlockStrictlySkipsWildcards(t *testing.T) {
	base := []byte("127.0.0.1 localhost\n")
	entries := []v1.HostsEntry{
		{Domain: "github.com", IP: "127.0.0.1", RuleID: "gh"},
		{Domain: "*.githubusercontent.com", IP: "127.0.0.1", RuleID: "gh"},
		{Domain: "*.fastly.steamstatic.com", IP: "151.101.1.69", RuleID: "steam"},
	}
	out, err := ReplaceManagedBlock(base, "NetworkHelper", entries)
	if err != nil {
		t.Fatalf("ReplaceManagedBlock failed: %v", err)
	}
	text := string(out)
	parsed, err := ParseManaged(out, "NetworkHelper")
	if err != nil {
		t.Fatalf("ParseManaged failed: %v\n%s", err, text)
	}
	if len(parsed) != 1 || parsed[0].Domain != "github.com" || parsed[0].IP != "127.0.0.1" {
		t.Fatalf("expected only exact domain github.com in parsed hosts, got %+v\n%s", parsed, text)
	}
	if strings.Contains(text, "*.githubusercontent.com") || strings.Contains(text, "*.fastly.steamstatic.com") {
		t.Fatalf("wildcard patterns must NEVER be written to hosts file:\n%s", text)
	}

	// Malformed wildcard must still be rejected.
	if _, err := ReplaceManagedBlock(base, "NetworkHelper", []v1.HostsEntry{
		{Domain: "*.com", IP: "127.0.0.1", RuleID: "bad"},
	}); err == nil {
		t.Fatal("expected malformed wildcard *.com to fail ReplaceManagedBlock")
	}
}
