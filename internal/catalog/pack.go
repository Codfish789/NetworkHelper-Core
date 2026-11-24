package catalog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

const (
	// Strict DoS budgets for external/user rule pack parsing.
	MaxPackBytes     = 4 << 20 // 4 MiB
	MaxPackRules     = 4096
	MaxYAMLDepth     = 32
	MaxExpandedNodes = 100000
	packFetchTimeout = 15 * time.Second
)

// ParsePack parses a YAML or JSON rule pack (either a bare rule array or an object with a `rules` field)
// while enforcing strict payload size, nesting depth, alias expansion, and rule count budgets.
func ParsePack(raw []byte) ([]v1.Rule, error) {
	if len(raw) > MaxPackBytes {
		return nil, fmt.Errorf("rule pack exceeds maximum size of %d bytes", MaxPackBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("empty rule pack")
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode rule pack YAML: %w", err)
	}
	// Reject multi-document streams or trailing garbage.
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("invalid trailing content in rule pack: %w", err)
	} else if err == nil {
		return nil, fmt.Errorf("rule pack must contain a single YAML document")
	}

	visitedNodes := 0
	if err := enforceNodeBudget(&doc, 0, &visitedNodes); err != nil {
		return nil, err
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, fmt.Errorf("malformed YAML document")
	}
	root := doc.Content[0]

	var rules []v1.Rule
	switch root.Kind {
	case yaml.SequenceNode:
		if err := root.Decode(&rules); err != nil {
			return nil, fmt.Errorf("decode rule array: %w", err)
		}
	case yaml.MappingNode:
		var wrapper struct {
			Rules []v1.Rule `yaml:"rules"`
		}
		if err := root.Decode(&wrapper); err != nil {
			return nil, fmt.Errorf("decode rule pack object: %w", err)
		}
		rules = wrapper.Rules
	default:
		return nil, fmt.Errorf("rule pack root must be a sequence or mapping")
	}

	if len(rules) == 0 {
		return nil, fmt.Errorf("rule pack contains zero rules")
	}
	if len(rules) > MaxPackRules {
		return nil, fmt.Errorf("rule pack contains %d rules (limit %d)", len(rules), MaxPackRules)
	}
	for i := range rules {
		normalizeRule(&rules[i])
		if err := ValidateRule(rules[i]); err != nil {
			return nil, fmt.Errorf("rule[%d]: %w", i, err)
		}
	}
	return rules, nil
}

// FetchPackURL downloads and parses an HTTP(S) rule pack with bounded uncompressed body reading.
func FetchPackURL(ctx context.Context, rawURL string) ([]v1.Rule, error) {
	rawURL = strings.TrimSpace(rawURL)
	if !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://") {
		return nil, fmt.Errorf("rule pack URL must use http:// or https://")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetworkHelper-Core/1.0")
	client := &http.Client{Timeout: packFetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch rule pack: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch rule pack returned HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, MaxPackBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read rule pack body: %w", err)
	}
	if len(body) > MaxPackBytes {
		return nil, fmt.Errorf("remote rule pack exceeds maximum size of %d bytes", MaxPackBytes)
	}
	return ParsePack(body)
}

func enforceNodeBudget(n *yaml.Node, depth int, count *int) error {
	if n == nil {
		return nil
	}
	if depth > MaxYAMLDepth {
		return fmt.Errorf("rule pack YAML nesting exceeds depth limit %d", MaxYAMLDepth)
	}
	*count++
	if *count > MaxExpandedNodes {
		return fmt.Errorf("rule pack YAML exceeds expanded node budget %d", MaxExpandedNodes)
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return enforceNodeBudget(n.Alias, depth+1, count)
	}
	for _, child := range n.Content {
		if err := enforceNodeBudget(child, depth+1, count); err != nil {
			return err
		}
	}
	return nil
}
