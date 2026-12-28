package catalog

import (
	"bufio"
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
	"net"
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
	MaxPackBytes           = 4 << 20 // 4 MiB raw input cap for cloud subscriptions
	MaxRuleImportBytes     = 2 << 20 // 2 MiB raw input cap for multi-format rule import
	MaxExpandedScalarBytes = 8 << 20 // 8 MiB cumulative expanded YAML scalar bytes cap
	MaxPackRules           = 4096
	MaxYAMLDepth           = 32
	MaxExpandedNodes       = 100000
	MaxCustomIPsPerPack    = 512
	maxImportScanLines     = 65536
	maxImportWarnings      = 50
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

// ParseRuleImport auto-detects and safely parses rule imports in any of the following formats
// within the 2 MiB cap while strictly validating every domain and IP:
//  1. Native YAML/JSON CloudPack (mapping with `rules` or sequence of Rule objects)
//  2. Clash / Mihomo rulesets (YAML `payload:` or line-based `DOMAIN,`, `DOMAIN-SUFFIX,`, `+.example.com`)
//  3. Standard Hosts files (`<ip> <domain...>`)
//  4. Geosite-style lists (`domain:example.com`, `full:api.example.com`)
//  5. Plain domain lists (one concrete domain or `*.example.com` per line, `#` comments)
func ParseRuleImport(raw []byte) (CloudPack, []string, error) {
	if len(raw) > MaxRuleImportBytes {
		return CloudPack{}, nil, fmt.Errorf("rule import exceeds maximum size of %d bytes", MaxRuleImportBytes)
	}
	trimmed := bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(trimmed)) == 0 {
		return CloudPack{}, nil, fmt.Errorf("empty rule import")
	}

	// Inspect YAML structure first (with full depth/alias/scalar DoS budgets) to distinguish
	// native CloudPack YAML/JSON and Clash `payload:` YAML from line-oriented text formats.
	if kind, payloadItems, cloudPackErr := inspectYAMLImportKind(trimmed); kind != importKindText {
		switch kind {
		case importKindCloudPack:
			pack, err := ParseCloudPack(trimmed)
			return pack, nil, err
		case importKindCloudPackError:
			return CloudPack{}, nil, cloudPackErr
		case importKindClashPayload:
			return parseLineImportItems(payloadItems, "clash")
		}
	}

	lines, scanErr := scanImportLines(trimmed)
	if scanErr != nil {
		return CloudPack{}, nil, scanErr
	}
	return parseLineImportItems(lines, "")
}

type yamlImportKind int

const (
	importKindText yamlImportKind = iota
	importKindCloudPack
	importKindCloudPackError
	importKindClashPayload
)

func inspectYAMLImportKind(raw []byte) (yamlImportKind, []string, error) {
	// Fast check: only consider YAML/JSON CloudPack or Clash payload when the document parses
	// cleanly as a single bounded YAML document whose root is a mapping or sequence of mappings.
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		// If it clearly begins with JSON syntax ('{' or '['), return parse error rather than falling back to text.
		t := bytes.TrimSpace(raw)
		if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
			return importKindCloudPackError, nil, fmt.Errorf("decode rule import JSON/YAML: %w", err)
		}
		return importKindText, nil, nil
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		// Multi-document YAML is not a valid CloudPack; fall back unless clearly invalid YAML.
		return importKindText, nil, nil
	}
	visited := 0
	var scalarBytes int64
	if err := enforceNodeBudget(&doc, 0, &visited, &scalarBytes); err != nil {
		return importKindCloudPackError, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return importKindText, nil, nil
	}
	root := doc.Content[0]
	switch root.Kind {
	case yaml.SequenceNode:
		if len(root.Content) == 0 {
			return importKindCloudPack, nil, nil
		}
		if root.Content[0].Kind == yaml.MappingNode {
			return importKindCloudPack, nil, nil
		}
		// Sequence of plain scalars (e.g. YAML list of domains or Clash entries).
		var items []string
		for _, n := range root.Content {
			if n.Kind == yaml.ScalarNode {
				items = append(items, n.Value)
			}
		}
		return importKindClashPayload, items, nil
	case yaml.MappingNode:
		hasRules := false
		var payloadNode *yaml.Node
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := strings.ToLower(strings.TrimSpace(root.Content[i].Value))
			v := root.Content[i+1]
			switch k {
			case "rules", "cloudflarecustomips", "cdncustomips", "ipfeeds":
				hasRules = true
			case "payload":
				if v.Kind == yaml.SequenceNode {
					payloadNode = v
				}
			}
		}
		if hasRules {
			return importKindCloudPack, nil, nil
		}
		if payloadNode != nil {
			items := make([]string, 0, len(payloadNode.Content))
			for _, n := range payloadNode.Content {
				if n.Kind == yaml.ScalarNode {
					items = append(items, n.Value)
				}
			}
			return importKindClashPayload, items, nil
		}
		// Note: geosite lines like `domain:example.com` (without space after colon) decode as a
		// YAML scalar, whereas `domain: example.com` decodes as a mapping — handle text fallback cleanly.
		return importKindText, nil, nil
	default:
		return importKindText, nil, nil
	}
}

func scanImportLines(raw []byte) ([]string, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	var lines []string
	for sc.Scan() {
		if len(lines) >= maxImportScanLines {
			return nil, fmt.Errorf("rule import exceeds maximum of %d lines", maxImportScanLines)
		}
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan rule import lines: %w", err)
	}
	return lines, nil
}

func parseLineImportItems(lines []string, forcedHint string) (CloudPack, []string, error) {
	var (
		warnings        []string
		suppressedWarn  int
		generalDomains  []string
		seenGeneral     = map[string]bool{}
		hostsOrderIPs   []string
		hostsByPublicIP = map[string][]string{}
		hostsSeenPerIP  = map[string]map[string]bool{}
		sawHosts        bool
		sawClash        bool
		sawGeosite      bool
		sawPlain        bool
	)

	addWarn := func(msg string) {
		if len(warnings) < maxImportWarnings {
			warnings = append(warnings, msg)
		} else {
			suppressedWarn++
		}
	}
	addGeneralDomain := func(d string) {
		norm := netguard.NormalizeRuleDomainPattern(d)
		if norm == "" || seenGeneral[norm] {
			return
		}
		seenGeneral[norm] = true
		generalDomains = append(generalDomains, norm)
	}
	addHostIPDomain := func(ip, d string) {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if norm == "" {
			return
		}
		if hostsSeenPerIP[ip] == nil {
			hostsSeenPerIP[ip] = map[string]bool{}
			hostsOrderIPs = append(hostsOrderIPs, ip)
		}
		if !hostsSeenPerIP[ip][norm] {
			hostsSeenPerIP[ip][norm] = true
			hostsByPublicIP[ip] = append(hostsByPublicIP[ip], norm)
		}
	}

	if forcedHint == "clash" {
		sawClash = true
	}

	for i, rawLine := range lines {
		lineNum := i + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		// Patterns are opaque. In a regular expression '#' can be literal.
		if idx := strings.IndexByte(line, '#'); idx >= 0 && (!strings.HasPrefix(strings.ToLower(line), "re:") || idx > 0 && (line[idx-1] == ' ' || line[idx-1] == '\t')) {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		// Unquote Clash list entries like '+.example.com' or "DOMAIN,example.com".
		if len(line) >= 2 && ((line[0] == '\'' && line[len(line)-1] == '\'') || (line[0] == '"' && line[len(line)-1] == '"')) {
			line = strings.TrimSpace(line[1 : len(line)-1])
			if line == "" {
				continue
			}
		}
		// Strip leading YAML list marker "- " for plain text Clash payloads.
		if strings.HasPrefix(line, "- ") {
			line = strings.TrimSpace(line[2:])
			if len(line) >= 2 && ((line[0] == '\'' && line[len(line)-1] == '\'') || (line[0] == '"' && line[len(line)-1] == '"')) {
				line = strings.TrimSpace(line[1 : len(line)-1])
			}
			if line == "" {
				continue
			}
		}

		// 1. Clash / Mihomo directive lines: DOMAIN,host / DOMAIN-SUFFIX,host / unsupported types.
		if comma := strings.IndexByte(line, ','); comma > 0 {
			parts := strings.Split(line, ",")
			directive := strings.ToUpper(strings.TrimSpace(parts[0]))
			target := ""
			if len(parts) >= 2 {
				target = strings.TrimSpace(parts[1])
			}
			switch directive {
			case "DOMAIN":
				sawClash = true
				if err := ValidateExactDomain(target); err != nil {
					addWarn(fmt.Sprintf("line %d: skipped invalid DOMAIN entry %q", lineNum, target))
					continue
				}
				addGeneralDomain(target)
				continue
			case "DOMAIN-SUFFIX":
				sawClash = true
				clean := strings.TrimPrefix(strings.TrimPrefix(target, "+."), ".")
				if err := ValidateExactDomain(clean); err != nil {
					addWarn(fmt.Sprintf("line %d: skipped invalid DOMAIN-SUFFIX entry %q", lineNum, target))
					continue
				}
				addGeneralDomain(clean)
				addGeneralDomain("*." + clean)
				continue
			case "DOMAIN-WILDCARD":
				sawClash = true
				if err := ValidateDomain(target); err != nil {
					addWarn(fmt.Sprintf("line %d: skipped invalid DOMAIN-WILDCARD entry %q", lineNum, target))
					continue
				}
				addGeneralDomain(target)
				continue
			case "IP-CIDR", "IP-CIDR6", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "PROCESS-NAME", "GEOIP", "MATCH", "SRC-IP-CIDR", "DST-PORT", "SRC-PORT", "RULE-SET", "GEOSITE":
				sawClash = true
				addWarn(fmt.Sprintf("line %d: skipped unsupported Clash rule type %s", lineNum, directive))
				continue
			}
		}

		// 2. Clash shorthand domain suffix: +.example.com or .example.com
		if strings.HasPrefix(line, "+.") || (strings.HasPrefix(line, ".") && !strings.ContainsAny(line, " \t")) {
			sawClash = true
			base := strings.TrimPrefix(strings.TrimPrefix(line, "+."), ".")
			if err := ValidateExactDomain(base); err != nil {
				addWarn(fmt.Sprintf("line %d: skipped invalid Clash suffix %q", lineNum, line))
				continue
			}
			addGeneralDomain(base)
			addGeneralDomain("*." + base)
			continue
		}

		// 3. Geosite-style lines: full:host, domain:host (with optional trailing @attr tags)
		firstTok := line
		if fields := strings.Fields(line); len(fields) > 0 {
			firstTok = fields[0]
		}
		if colon := strings.IndexByte(firstTok, ':'); colon > 0 && net.ParseIP(firstTok) == nil {
			prefix := strings.ToLower(firstTok[:colon])
			val := strings.TrimSpace(firstTok[colon+1:])
			switch prefix {
			case "full":
				sawGeosite = true
				if err := ValidateExactDomain(val); err != nil {
					addWarn(fmt.Sprintf("line %d: skipped invalid geosite full entry %q", lineNum, val))
					continue
				}
				addGeneralDomain(val)
				continue
			case "domain":
				sawGeosite = true
				if err := ValidateExactDomain(val); err != nil {
					addWarn(fmt.Sprintf("line %d: skipped invalid geosite domain entry %q", lineNum, val))
					continue
				}
				addGeneralDomain(val)
				addGeneralDomain("*." + val)
				continue
			case "keyword", "regexp", "include":
				sawGeosite = true
				addWarn(fmt.Sprintf("line %d: skipped unsupported geosite directive %q", lineNum, prefix))
				continue
			}
		}

		// 4. Hosts format: <ip> <domain1> [domain2 ...]
		fields := strings.Fields(line)
		if len(fields) >= 2 && net.ParseIP(fields[0]) != nil {
			sawHosts = true
			pubIP, isPublic := netguard.ParseRoutablePublicIP(fields[0])
			for _, dom := range fields[1:] {
				if err := ValidateExactDomain(dom); err != nil {
					addWarn(fmt.Sprintf("line %d: skipped invalid hosts domain %q", lineNum, dom))
					continue
				}
				if isPublic {
					addHostIPDomain(pubIP, dom)
				} else {
					addGeneralDomain(dom)
				}
			}
			continue
		}

		// 5. Plain domain list (single exact domain or *.example.com wildcard per line)
		if len(fields) == 1 && ValidateDomain(fields[0]) == nil {
			sawPlain = true
			addGeneralDomain(fields[0])
			continue
		}

		addWarn(fmt.Sprintf("line %d: skipped unrecognized or invalid entry %q", lineNum, truncateImportSample(line)))
	}

	if suppressedWarn > 0 {
		warnings = append(warnings, fmt.Sprintf("... and %d more skipped lines", suppressedWarn))
	}

	var rules []v1.Rule
	// Build hosts-imported rules grouped by public static IP (chunked cleanly to MaxDomainsPerRule).
	for idx, ip := range hostsOrderIPs {
		doms := hostsByPublicIP[ip]
		for off := 0; off < len(doms); off += MaxDomainsPerRule {
			end := off + MaxDomainsPerRule
			if end > len(doms) {
				end = len(doms)
			}
			ruleID := fmt.Sprintf("imported-hosts-%d", len(rules)+1)
			r := v1.Rule{
				ID:        ruleID,
				Name:      fmt.Sprintf("Imported Hosts (%s)", ip),
				Group:     "Imported",
				Enabled:   true,
				Domains:   doms[off:end],
				StaticIPs: []string{ip},
				Note:      fmt.Sprintf("Imported from hosts file (group %d)", idx+1),
			}
			normalizeRule(&r)
			if err := ValidateRule(r); err != nil {
				return CloudPack{}, warnings, err
			}
			rules = append(rules, r)
		}
	}

	// Build general imported domain rules (chunked cleanly to MaxDomainsPerRule).
	if len(generalDomains) > 0 {
		baseID := "imported-domains"
		baseName := "Imported Domains"
		switch {
		case sawClash && !sawGeosite && !sawHosts:
			baseID = "imported-clash"
			baseName = "Imported Clash Rules"
		case sawGeosite && !sawClash && !sawHosts:
			baseID = "imported-geosite"
			baseName = "Imported Geosite Rules"
		case sawHosts && !sawClash && !sawGeosite && !sawPlain:
			baseID = "imported-hosts"
			baseName = "Imported Hosts"
		}
		chunkNum := 0
		for off := 0; off < len(generalDomains); off += MaxDomainsPerRule {
			chunkNum++
			end := off + MaxDomainsPerRule
			if end > len(generalDomains) {
				end = len(generalDomains)
			}
			id := fmt.Sprintf("%s-%d", baseID, chunkNum)
			name := baseName
			if len(generalDomains) > MaxDomainsPerRule {
				name = fmt.Sprintf("%s (%d)", baseName, chunkNum)
			}
			r := v1.Rule{
				ID:      id,
				Name:    name,
				Group:   "Imported",
				Enabled: true,
				Domains: generalDomains[off:end],
			}
			normalizeRule(&r)
			if err := ValidateRule(r); err != nil {
				return CloudPack{}, warnings, err
			}
			rules = append(rules, r)
		}
	}

	if len(rules) == 0 {
		return CloudPack{}, warnings, fmt.Errorf("rule import contains zero valid rules or domains")
	}
	if len(rules) > MaxPackRules {
		return CloudPack{}, warnings, fmt.Errorf("rule import generated %d rules (limit %d)", len(rules), MaxPackRules)
	}
	return CloudPack{
		Name:  "Imported Rules",
		Rules: rules,
	}, warnings, nil
}

func truncateImportSample(s string) string {
	if len(s) > 48 {
		return s[:48] + "..."
	}
	return s
}

// FetchRuleImportURLVerified downloads, verifies integrity (if configured), and parses a remote
// multi-format rule import (CloudPack YAML/JSON, Hosts, Clash/Mihomo, Geosite, or plain domains).
func FetchRuleImportURLVerified(ctx context.Context, rawURL string, opts PackVerifyOptions) (CloudPack, []string, error) {
	if _, verr := netguard.ValidateOutboundURL(rawURL, false); verr != nil {
		return CloudPack{}, nil, fmt.Errorf("invalid rule import URL: %w", verr)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		return CloudPack{}, nil, err
	}
	req.Header.Set("User-Agent", "NetworkHelper-Core/"+buildinfo.Version)
	client := netguard.NewSafeHTTPClient(packFetchTimeout, 4, false)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return CloudPack{}, nil, fmt.Errorf("fetch rule import: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return CloudPack{}, nil, fmt.Errorf("fetch rule import returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxRuleImportBytes+1))
	if err != nil {
		return CloudPack{}, nil, fmt.Errorf("read rule import body: %w", err)
	}
	if len(body) > MaxRuleImportBytes {
		return CloudPack{}, nil, fmt.Errorf("remote rule import exceeds maximum size of %d bytes", MaxRuleImportBytes)
	}
	sum := sha256.Sum256(body)
	hashHex := hex.EncodeToString(sum[:])
	if _, verr := VerifyPackIntegrity(body, hashHex, opts, resp.Header.Get("X-NH-Signature")); verr != nil {
		return CloudPack{}, nil, verr
	}
	return ParseRuleImport(body)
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
