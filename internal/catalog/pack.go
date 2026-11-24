package catalog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// CloudPack represents a remote or inline acceleration source payload.
// It supports either a bare rule array or an object containing rules plus optional IP pool hints.
type CloudPack struct {
	Name                string    `yaml:"name,omitempty" json:"name,omitempty"`
	Rules               []v1.Rule `yaml:"rules" json:"rules"`
	CloudflareCustomIPs []string  `yaml:"cloudflareCustomIPs,omitempty" json:"cloudflareCustomIPs,omitempty"`
	IPFeeds             []string  `yaml:"ipFeeds,omitempty" json:"ipFeeds,omitempty"`
}

// ParseCloudPack parses a YAML or JSON cloud subscription / rule pack while enforcing strict
// payload size, nesting depth, alias expansion, and rule count budgets.
func ParseCloudPack(raw []byte) (CloudPack, error) {
	if len(raw) > MaxPackBytes {
		return CloudPack{}, fmt.Errorf("rule pack exceeds maximum size of %d bytes", MaxPackBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return CloudPack{}, fmt.Errorf("empty rule pack")
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return CloudPack{}, fmt.Errorf("decode rule pack YAML: %w", err)
	}
	// Reject multi-document streams or trailing garbage.
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return CloudPack{}, fmt.Errorf("invalid trailing content in rule pack: %w", err)
	} else if err == nil {
		return CloudPack{}, fmt.Errorf("rule pack must contain a single YAML document")
	}

	visitedNodes := 0
	if err := enforceNodeBudget(&doc, 0, &visitedNodes); err != nil {
		return CloudPack{}, err
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return CloudPack{}, fmt.Errorf("malformed YAML document")
	}
	root := doc.Content[0]

	var pack CloudPack
	switch root.Kind {
	case yaml.SequenceNode:
		if err := root.Decode(&pack.Rules); err != nil {
			return CloudPack{}, fmt.Errorf("decode rule array: %w", err)
		}
	case yaml.MappingNode:
		if err := root.Decode(&pack); err != nil {
			return CloudPack{}, fmt.Errorf("decode rule pack object: %w", err)
		}
	default:
		return CloudPack{}, fmt.Errorf("rule pack root must be a sequence or mapping")
	}

	if len(pack.Rules) == 0 {
		return CloudPack{}, fmt.Errorf("rule pack contains zero rules")
	}
	if len(pack.Rules) > MaxPackRules {
		return CloudPack{}, fmt.Errorf("rule pack contains %d rules (limit %d)", len(pack.Rules), MaxPackRules)
	}
	for i := range pack.Rules {
		normalizeRule(&pack.Rules[i])
		if err := ValidateRule(pack.Rules[i]); err != nil {
			return CloudPack{}, fmt.Errorf("rule[%d]: %w", i, err)
		}
	}
	pack.Name = strings.TrimSpace(pack.Name)
	pack.CloudflareCustomIPs = dedupeTrim(pack.CloudflareCustomIPs)
	pack.IPFeeds = dedupeTrim(pack.IPFeeds)
	return pack, nil
}

// ParsePack parses a YAML or JSON rule pack (either a bare rule array or an object with a `rules` field).
func ParsePack(raw []byte) ([]v1.Rule, error) {
	pack, err := ParseCloudPack(raw)
	if err != nil {
		return nil, err
	}
	return pack.Rules, nil
}

// FetchCloudPackURL downloads and parses an HTTP(S) cloud subscription pack with conditional ETag support,
// SHA-256 content digesting, and bounded uncompressed body reading.
func FetchCloudPackURL(ctx context.Context, rawURL, ifNoneMatch string) (pack CloudPack, etag, hashHex string, notModified bool, err error) {
	rawURL = strings.TrimSpace(rawURL)
	if !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://") {
		return CloudPack{}, "", "", false, fmt.Errorf("rule pack URL must use http:// or https://")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return CloudPack{}, "", "", false, err
	}
	req.Header.Set("User-Agent", "NetworkHelper-Core/1.0")
	if strings.TrimSpace(ifNoneMatch) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(ifNoneMatch))
	}
	client := &http.Client{Timeout: packFetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return CloudPack{}, "", "", false, fmt.Errorf("fetch cloud subscription: %w", err)
	}
	defer resp.Body.Close()

	etag = strings.TrimSpace(resp.Header.Get("ETag"))
	if resp.StatusCode == http.StatusNotModified {
		return CloudPack{}, etag, "", true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return CloudPack{}, etag, "", false, fmt.Errorf("fetch cloud subscription returned HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, MaxPackBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return CloudPack{}, etag, "", false, fmt.Errorf("read cloud subscription body: %w", err)
	}
	if len(body) > MaxPackBytes {
		return CloudPack{}, etag, "", false, fmt.Errorf("remote cloud subscription exceeds maximum size of %d bytes", MaxPackBytes)
	}
	sum := sha256.Sum256(body)
	hashHex = hex.EncodeToString(sum[:])

	pack, err = ParseCloudPack(body)
	if err != nil {
		return CloudPack{}, etag, hashHex, false, err
	}
	return pack, etag, hashHex, false, nil
}

// FetchPackURL downloads and parses an HTTP(S) rule pack with bounded uncompressed body reading.
func FetchPackURL(ctx context.Context, rawURL string) ([]v1.Rule, error) {
	pack, _, _, _, err := FetchCloudPackURL(ctx, rawURL, "")
	if err != nil {
		return nil, err
	}
	return pack.Rules, nil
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
