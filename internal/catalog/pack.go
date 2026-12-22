package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

const (
	// Strict DoS budgets for external/user rule pack parsing.
	MaxPackBytes           = 4 << 20 // 4 MiB raw input cap
	MaxExpandedScalarBytes = 8 << 20 // 8 MiB cumulative expanded YAML scalar bytes cap
	MaxPackRules           = 4096
	MaxYAMLDepth           = 32
	MaxExpandedNodes       = 100000
	MaxCustomIPsPerPack    = 512
	packFetchTimeout       = 15 * time.Second
)

// CloudPack represents a remote or inline acceleration source payload.
// It supports either a bare rule array or an object containing rules plus optional IP pool hints.
type CloudPack struct {
	Name                string              `yaml:"name,omitempty" json:"name,omitempty"`
	Rules               []v1.Rule           `yaml:"rules" json:"rules"`
	CloudflareCustomIPs []string            `yaml:"cloudflareCustomIPs,omitempty" json:"cloudflareCustomIPs,omitempty"`
	CDNCustomIPs        map[string][]string `yaml:"cdnCustomIPs,omitempty" json:"cdnCustomIPs,omitempty"`
	IPFeeds             []string            `yaml:"ipFeeds,omitempty" json:"ipFeeds,omitempty"`
}

// PackVerifyOptions configures optional cryptographic integrity verification for fetched cloud packs.
type PackVerifyOptions struct {
	ExpectedSHA256   string // hex-encoded SHA-256 of raw response body
	Ed25519PublicKey string // hex or base64 32-byte Ed25519 public key
	Signature        string // hex or base64 64-byte Ed25519 signature (or from X-NH-Signature header)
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
	var expandedScalarBytes int64
	if err := enforceNodeBudget(&doc, 0, &visitedNodes, &expandedScalarBytes); err != nil {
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
	if len(pack.CloudflareCustomIPs) > MaxCustomIPsPerPack {
		return CloudPack{}, fmt.Errorf("rule pack contains %d cloudflareCustomIPs (limit %d)", len(pack.CloudflareCustomIPs), MaxCustomIPsPerPack)
	}
	for i := range pack.Rules {
		// Enforce raw per-rule item counts BEFORE deduplication to prevent CPU spikes on huge duplicate lists.
		if len(pack.Rules[i].Domains) > MaxDomainsPerRule {
			return CloudPack{}, fmt.Errorf("rule[%d] defines %d domains (limit %d)", i, len(pack.Rules[i].Domains), MaxDomainsPerRule)
		}
		if len(pack.Rules[i].ResolveDomains) > MaxResolveDomainsPerRule {
			return CloudPack{}, fmt.Errorf("rule[%d] defines %d resolveDomains (limit %d)", i, len(pack.Rules[i].ResolveDomains), MaxResolveDomainsPerRule)
		}
		if len(pack.Rules[i].StaticIPs) > MaxStaticIPsPerRule {
			return CloudPack{}, fmt.Errorf("rule[%d] defines %d staticIPs (limit %d)", i, len(pack.Rules[i].StaticIPs), MaxStaticIPsPerRule)
		}
		if len(pack.Rules[i].ExcludeDomains) > MaxDomainsPerRule {
			return CloudPack{}, fmt.Errorf("rule[%d] defines %d excludeDomains (limit %d)", i, len(pack.Rules[i].ExcludeDomains), MaxDomainsPerRule)
		}
		normalizeRule(&pack.Rules[i])
		if err := ValidateRule(pack.Rules[i]); err != nil {
			return CloudPack{}, fmt.Errorf("rule[%d]: %w", i, err)
		}
	}
	pack.Name = strings.TrimSpace(pack.Name)
	var cleanCF []string
	for _, rawIP := range dedupeTrim(pack.CloudflareCustomIPs) {
		if ip, ok := netguard.ParseRoutablePublicIP(rawIP); ok {
			cleanCF = append(cleanCF, ip)
		}
	}
	pack.CloudflareCustomIPs = cleanCF
	if len(pack.CDNCustomIPs) > 0 {
		rawKeys := make([]string, 0, len(pack.CDNCustomIPs))
		for k := range pack.CDNCustomIPs {
			rawKeys = append(rawKeys, k)
		}
		sort.Strings(rawKeys)
		cleanCDN := make(map[string][]string, len(pack.CDNCustomIPs))
		for _, rawPID := range rawKeys {
			rawList := pack.CDNCustomIPs[rawPID]
			pid := strings.ToLower(strings.TrimSpace(rawPID))
			if pid == "" {
				continue
			}
			if len(rawList) > MaxCustomIPsPerPack {
				return CloudPack{}, fmt.Errorf("rule pack cdnCustomIPs[%q] contains %d IPs (limit %d)", pid, len(rawList), MaxCustomIPsPerPack)
			}
			merged := append([]string(nil), cleanCDN[pid]...)
			seen := make(map[string]bool, len(merged))
			for _, ip := range merged {
				seen[ip] = true
			}
			for _, rawIP := range dedupeTrim(rawList) {
				if ip, ok := netguard.ParseRoutablePublicIP(rawIP); ok && !seen[ip] {
					if len(merged) >= MaxCustomIPsPerPack {
						return CloudPack{}, fmt.Errorf("rule pack cdnCustomIPs[%q] exceeds limit %d", pid, MaxCustomIPsPerPack)
					}
					seen[ip] = true
					merged = append(merged, ip)
				}
			}
			if len(merged) > 0 {
				cleanCDN[pid] = merged
			}
		}
		if len(cleanCDN) > 0 {
			pack.CDNCustomIPs = cleanCDN
		} else {
			pack.CDNCustomIPs = nil
		}
	}
	dedupedFeeds := dedupeTrim(pack.IPFeeds)
	if len(dedupedFeeds) > maxSubscriptionIPFeeds {
		return CloudPack{}, fmt.Errorf("rule pack contains %d ipFeeds (limit %d)", len(dedupedFeeds), maxSubscriptionIPFeeds)
	}
	var cleanFeeds []string
	for _, rawFeed := range dedupedFeeds {
		if _, ferr := netguard.ValidateOutboundURL(rawFeed, false); ferr != nil {
			return CloudPack{}, fmt.Errorf("invalid pack ipFeed URL %q: %w", rawFeed, ferr)
		}
		cleanFeeds = append(cleanFeeds, rawFeed)
	}
	pack.IPFeeds = cleanFeeds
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

// VerifyPackIntegrity verifies optional SHA-256 checksum pinning and/or Ed25519 signature over raw payload bytes.
// Returns (signatureChecked, error).
func VerifyPackIntegrity(raw []byte, hashHex string, opts PackVerifyOptions, headerSig string) (bool, error) {
	if exp := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256)); exp != "" {
		if subtle.ConstantTimeCompare([]byte(exp), []byte(strings.ToLower(hashHex))) != 1 {
			return false, fmt.Errorf("subscription SHA-256 mismatch: expected %s, got %s", exp, hashHex)
		}
	}
	pubRaw := strings.TrimSpace(opts.Ed25519PublicKey)
	if pubRaw == "" {
		if strings.TrimSpace(opts.Signature) != "" {
			return false, fmt.Errorf("subscription configures signature without ed25519PublicKey")
		}
		return false, nil
	}
	pubBytes, err := decodeKeyOrSig(pubRaw, ed25519.PublicKeySize)
	if err != nil {
		return false, fmt.Errorf("invalid ed25519PublicKey: %w", err)
	}
	sigRaw := strings.TrimSpace(opts.Signature)
	if sigRaw == "" {
		sigRaw = strings.TrimSpace(headerSig)
	}
	if sigRaw == "" {
		return false, fmt.Errorf("subscription requires Ed25519 signature but none was provided")
	}
	sigBytes, err := decodeKeyOrSig(sigRaw, ed25519.SignatureSize)
	if err != nil {
		return false, fmt.Errorf("invalid Ed25519 signature: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), raw, sigBytes) {
		return false, fmt.Errorf("Ed25519 signature verification failed")
	}
	return true, nil
}

func decodeKeyOrSig(s string, expectedLen int) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == expectedLen {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == expectedLen {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == expectedLen {
		return b, nil
	}
	return nil, fmt.Errorf("must decode to %d bytes (hex or base64)", expectedLen)
}

// FetchCloudPackURLVerified downloads, cryptographically verifies (when opts configured),
// and parses an SSRF-protected HTTP(S) cloud subscription pack.
func FetchCloudPackURLVerified(ctx context.Context, rawURL, ifNoneMatch string, opts PackVerifyOptions) (pack CloudPack, etag, hashHex string, sigChecked bool, notModified bool, err error) {
	if _, verr := netguard.ValidateOutboundURL(rawURL, false); verr != nil {
		return CloudPack{}, "", "", false, false, fmt.Errorf("invalid cloud subscription URL: %w", verr)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		return CloudPack{}, "", "", false, false, err
	}
	req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)
	if strings.TrimSpace(ifNoneMatch) != "" {
		req.Header.Set("If-None-Match", strings.TrimSpace(ifNoneMatch))
	}
	client := netguard.NewSafeHTTPClient(packFetchTimeout, 4, false)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return CloudPack{}, "", "", false, false, fmt.Errorf("fetch cloud subscription: %w", err)
	}
	defer resp.Body.Close()

	etag = strings.TrimSpace(resp.Header.Get("ETag"))
	if resp.StatusCode == http.StatusNotModified {
		return CloudPack{}, etag, "", false, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return CloudPack{}, etag, "", false, false, fmt.Errorf("fetch cloud subscription returned HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, MaxPackBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return CloudPack{}, etag, "", false, false, fmt.Errorf("read cloud subscription body: %w", err)
	}
	if len(body) > MaxPackBytes {
		return CloudPack{}, etag, "", false, false, fmt.Errorf("remote cloud subscription exceeds maximum size of %d bytes", MaxPackBytes)
	}
	sum := sha256.Sum256(body)
	hashHex = hex.EncodeToString(sum[:])

	sigChecked, err = VerifyPackIntegrity(body, hashHex, opts, resp.Header.Get("X-NH-Signature"))
	if err != nil {
		return CloudPack{}, etag, hashHex, false, false, err
	}

	pack, err = ParseCloudPack(body)
	if err != nil {
		return CloudPack{}, etag, hashHex, sigChecked, false, err
	}
	return pack, etag, hashHex, sigChecked, false, nil
}

// FetchPackURLVerified downloads, cryptographically verifies (when opts configured), and parses an HTTP(S) rule pack.
func FetchPackURLVerified(ctx context.Context, rawURL string, opts PackVerifyOptions) ([]v1.Rule, error) {
	pack, _, _, _, _, err := FetchCloudPackURLVerified(ctx, rawURL, "", opts)
	if err != nil {
		return nil, err
	}
	return pack.Rules, nil
}

func enforceNodeBudget(n *yaml.Node, depth int, count *int, scalarBytes *int64) error {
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
	if n.Kind == yaml.ScalarNode {
		*scalarBytes += int64(len(n.Value)) + int64(len(n.Tag))
		if *scalarBytes > MaxExpandedScalarBytes {
			return fmt.Errorf("rule pack YAML exceeds expanded scalar byte budget %d", MaxExpandedScalarBytes)
		}
	}
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return fmt.Errorf("malformed YAML alias node")
		}
		return enforceNodeBudget(n.Alias, depth+1, count, scalarBytes)
	}
	for _, child := range n.Content {
		if err := enforceNodeBudget(child, depth+1, count, scalarBytes); err != nil {
			return err
		}
	}
	return nil
}
