package catalog

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

//go:embed data/builtin.yaml
var builtinCatalogYAML []byte

// SafeIdentifierRe defines the unified canonical identifier format shared across rules, subscriptions, and hosts blocks.
var SafeIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

const (
	// TombstoneMarker hides a deleted built-in rule inside the user overlay file.
	TombstoneMarker = "__deleted__"

	// Per-rule and overlay resource bounds preventing DoS or unreadable oversized rules.yaml files.
	MaxDomainsPerRule        = 256
	MaxResolveDomainsPerRule = 128
	MaxStaticIPsPerRule      = 256
	MaxTotalOverlayRules     = 16384
	MaxRuleNameLen           = 128
	MaxRuleGroupLen          = 64
	MaxRuleNoteLen           = 512
)

// maxOverlayFileBytes is the strict read/write cap for rules.yaml (overridable in package tests).
var maxOverlayFileBytes int64 = 16 << 20

// ErrRuleNotFound indicates the target rule ID does not exist.
var ErrRuleNotFound = errors.New("rule not found")

// ErrRulesVersionConflict means the editor's snapshot is no longer current.
var ErrRulesVersionConflict = errors.New("rules changed since the snapshot; reload and retry")

var errNoOpTransaction = errors.New("no-op rule overlay transaction")

// OverlayRecord stores either a full custom rule, a partial built-in override, or a tombstone.
type OverlayRecord struct {
	ID              string    `yaml:"id" json:"id"`
	Deleted         bool      `yaml:"deleted,omitempty" json:"deleted,omitempty"`
	Name            *string   `yaml:"name,omitempty" json:"name,omitempty"`
	Group           *string   `yaml:"group,omitempty" json:"group,omitempty"`
	Enabled         *bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Domains         *[]string `yaml:"domains,omitempty" json:"domains,omitempty"`
	ResolveDomains  *[]string `yaml:"resolveDomains,omitempty" json:"resolveDomains,omitempty"`
	StaticIPs       *[]string `yaml:"staticIPs,omitempty" json:"staticIPs,omitempty"`
	Port            *int      `yaml:"port,omitempty" json:"port,omitempty"`
	ProbeURL        *string   `yaml:"probeUrl,omitempty" json:"probeUrl,omitempty"`
	ForceCloudflare *bool     `yaml:"forceCloudflare,omitempty" json:"forceCloudflare,omitempty"`
	SNIMode         *string   `yaml:"sniMode,omitempty" json:"sniMode,omitempty"`
	Mode            *string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	PreferFamily    *string   `yaml:"preferFamily,omitempty" json:"preferFamily,omitempty"`
	TLSCheck        *bool     `yaml:"tlsCheck,omitempty" json:"tlsCheck,omitempty"`
	CDNProvider     *string   `yaml:"cdnProvider,omitempty" json:"cdnProvider,omitempty"`
	CustomSNI       *string   `yaml:"customSni,omitempty" json:"customSni,omitempty"`
	ExcludeDomains  *[]string `yaml:"excludeDomains,omitempty" json:"excludeDomains,omitempty"`
	Note            *string   `yaml:"note,omitempty" json:"note,omitempty"`
	SubscriptionID  *string   `yaml:"subscriptionId,omitempty" json:"subscriptionId,omitempty"`
}

var (
	builtinsOnce   sync.Once
	builtinsCached []v1.Rule
	builtinsErr    error
)

func loadBuiltinsCached() ([]v1.Rule, error) {
	builtinsOnce.Do(func() {
		var list []v1.Rule
		if err := yaml.Unmarshal(builtinCatalogYAML, &list); err != nil {
			builtinsErr = fmt.Errorf("corrupt embedded builtin catalog: %w", err)
			return
		}
		for i := range list {
			list[i].Builtin = true
			normalizeRule(&list[i])
		}
		builtinsCached = list
	})
	return builtinsCached, builtinsErr
}

// Builtins returns a deep-cloned copy of the embedded declarative built-in rules (parsed once).
func Builtins() []v1.Rule {
	cached, err := loadBuiltinsCached()
	if err != nil {
		return nil
	}
	out := make([]v1.Rule, len(cached))
	for i, r := range cached {
		out[i] = cloneRule(r)
	}
	return out
}

func cloneRule(r v1.Rule) v1.Rule {
	r.Domains = append([]string(nil), r.Domains...)
	r.ResolveDomains = append([]string(nil), r.ResolveDomains...)
	r.StaticIPs = append([]string(nil), r.StaticIPs...)
	r.ExcludeDomains = append([]string(nil), r.ExcludeDomains...)
	if r.TLSCheck != nil {
		v := *r.TLSCheck
		r.TLSCheck = &v
	}
	return r
}

// Signature computes a deterministic SHA-256 fingerprint of all probe-affecting fields.
// Renaming a rule or changing its group/note does not invalidate cached probe results.
func Signature(r v1.Rule) string {
	h := sha256.New()
	writeSlice := func(tag string, xs []string) {
		// Probe and TLS target selection use the first applicable domain.
		if tag == "s:" || tag == "ex:" {
			xs = append([]string(nil), xs...)
			sort.Strings(xs)
		}
		_, _ = h.Write([]byte(tag))
		for _, x := range xs {
			_, _ = h.Write([]byte(x))
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte{'\n'})
	}
	writeSlice("d:", r.Domains)
	writeSlice("r:", r.ResolveDomains)
	writeSlice("s:", r.StaticIPs)
	writeSlice("ex:", r.ExcludeDomains)
	_, _ = h.Write([]byte("p:" + strconv.Itoa(EffectivePort(r)) + "\n"))
	_, _ = h.Write([]byte("u:" + strings.TrimSpace(r.ProbeURL) + "\n"))
	if r.ForceCloudflare {
		_, _ = h.Write([]byte("cf:1\n"))
	} else {
		_, _ = h.Write([]byte("cf:0\n"))
	}
	_, _ = h.Write([]byte("sni:" + strings.ToLower(strings.TrimSpace(r.SNIMode)) + "\n"))
	_, _ = h.Write([]byte("mode:" + strings.ToLower(strings.TrimSpace(r.Mode)) + "\n"))
	_, _ = h.Write([]byte("fam:" + strings.ToLower(strings.TrimSpace(r.PreferFamily)) + "\n"))
	if r.TLSCheck != nil {
		if *r.TLSCheck {
			_, _ = h.Write([]byte("tls:1\n"))
		} else {
			_, _ = h.Write([]byte("tls:0\n"))
		}
	} else {
		_, _ = h.Write([]byte("tls:\n"))
	}
	_, _ = h.Write([]byte("cdn:" + strings.ToLower(strings.TrimSpace(r.CDNProvider)) + "\n"))
	_, _ = h.Write([]byte("csni:" + strings.ToLower(strings.TrimSpace(r.CustomSNI)) + "\n"))
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// EffectivePort returns the target TCP/TLS probe port (default 443).
func EffectivePort(r v1.Rule) int {
	if r.Port <= 0 {
		return 443
	}
	return r.Port
}

// IsWildcardDomain reports whether d is a prefix wildcard pattern starting with "*.".
func IsWildcardDomain(d string) bool {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	return strings.HasPrefix(d, "*.")
}

// IsDynamicDomainPattern reports whether d is a non-exact pattern (prefix wildcard,
// mid-wildcard glob, or RE2 regex "re:...").
func IsDynamicDomainPattern(d string) bool {
	return !netguard.IsStaticExactDomain(d)
}

// MatchDomainPattern reports whether concrete hostname domain matches an exact domain,
// prefix wildcard (*.example.com), mid-wildcard glob (cdn-*.example.com), or RE2 regex (re:<expr>).
func MatchDomainPattern(domain, pattern string) bool {
	return netguard.MatchRuleDomain(pattern, domain)
}

// RuleMatchesDomain reports whether concrete hostname domain matches r.Domains while not excluded by r.ExcludeDomains.
func RuleMatchesDomain(r v1.Rule, domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return false
	}
	for _, ex := range r.ExcludeDomains {
		if MatchDomainPattern(domain, ex) {
			return false
		}
	}
	for _, pat := range r.Domains {
		if MatchDomainPattern(domain, pat) {
			return true
		}
	}
	return false
}

// EffectiveResolveDomains returns ResolveDomains when specified, otherwise exact domains from Domains
// (falling back to concrete non-wildcard base suffixes of wildcard/glob patterns when no exact domain
// is listed; regex patterns without ResolveDomains are skipped cleanly).
func EffectiveResolveDomains(r v1.Rule) []string {
	if len(r.ResolveDomains) > 0 {
		return r.ResolveDomains
	}
	var exact []string
	var globBases []string
	seen := make(map[string]bool, len(r.Domains))
	for _, raw := range r.Domains {
		d := netguard.NormalizeRuleDomainPattern(raw)
		if d == "" {
			continue
		}
		if netguard.IsStaticExactDomain(d) {
			if !seen[d] {
				seen[d] = true
				exact = append(exact, d)
			}
			continue
		}
		if base := netguard.GlobConcreteSuffix(d); base != "" && !seen[base] {
			globBases = append(globBases, base)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	var out []string
	for _, b := range globBases {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	return out
}

// ValidateExactDomain checks whether d is a safe concrete DNS hostname (no wildcards,
// no IP or legacy numeric IPv4 literals, no underscores, no whitespace/control chars, no reserved local domains).
func ValidateExactDomain(d string) error {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if d == "" || len(d) > 253 {
		return fmt.Errorf("invalid domain %q: empty or exceeds 253 characters", d)
	}
	if strings.Contains(d, "*") {
		return fmt.Errorf("invalid domain %q: wildcards are not permitted here", d)
	}
	if net.ParseIP(d) != nil {
		return fmt.Errorf("invalid domain %q: IP literals are not valid domains", d)
	}
	if d == "localhost" || strings.HasSuffix(d, ".localhost") || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal") {
		return fmt.Errorf("invalid domain %q: reserved local/internal domains are not permitted", d)
	}
	if !netguard.IsValidDNSName(d) {
		return fmt.Errorf("invalid domain %q: must be a valid RFC 1035/1123 DNS hostname", d)
	}
	return nil
}

// ValidateDomain checks whether d is a safe concrete DNS hostname, prefix wildcard (*.example.com),
// mid-wildcard glob (e.g. cdn-*.example.com), or bounded linear-time RE2 regex (re:<expr>).
func ValidateDomain(d string) error {
	_, err := netguard.ValidateRuleDomainPattern(d)
	return err
}

// ValidateRule enforces complete schema and safety checks on a rule.
func ValidateRule(r v1.Rule) error {
	id := strings.TrimSpace(r.ID)
	if !SafeIdentifierRe.MatchString(id) {
		return fmt.Errorf("rule id %q must match ^[A-Za-z0-9._-]{1,64}$", id)
	}
	if len(r.Name) > MaxRuleNameLen {
		return fmt.Errorf("rule %q name exceeds maximum length of %d bytes", id, MaxRuleNameLen)
	}
	if strings.TrimSpace(r.Group) == "*" {
		return fmt.Errorf("rule %q group '*' is reserved for toggle-all", id)
	}
	if len(r.Group) > MaxRuleGroupLen {
		return fmt.Errorf("rule %q group exceeds maximum length of %d bytes", id, MaxRuleGroupLen)
	}
	if len(r.Note) > MaxRuleNoteLen {
		return fmt.Errorf("rule %q note exceeds maximum length of %d bytes", id, MaxRuleNoteLen)
	}
	if len(r.Domains) == 0 {
		return fmt.Errorf("rule %q must define at least one domain", id)
	}
	if len(r.Domains) > MaxDomainsPerRule {
		return fmt.Errorf("rule %q defines %d domains (limit %d)", id, len(r.Domains), MaxDomainsPerRule)
	}
	if len(r.ResolveDomains) > MaxResolveDomainsPerRule {
		return fmt.Errorf("rule %q defines %d resolveDomains (limit %d)", id, len(r.ResolveDomains), MaxResolveDomainsPerRule)
	}
	if len(r.StaticIPs) > MaxStaticIPsPerRule {
		return fmt.Errorf("rule %q defines %d staticIPs (limit %d)", id, len(r.StaticIPs), MaxStaticIPsPerRule)
	}
	if len(r.ExcludeDomains) > MaxDomainsPerRule {
		return fmt.Errorf("rule %q defines %d excludeDomains (limit %d)", id, len(r.ExcludeDomains), MaxDomainsPerRule)
	}
	for _, d := range r.Domains {
		if err := ValidateDomain(d); err != nil {
			return fmt.Errorf("rule %q: %w", id, err)
		}
	}
	for _, d := range r.ResolveDomains {
		if err := ValidateExactDomain(d); err != nil {
			return fmt.Errorf("rule %q resolveDomain: %w", id, err)
		}
	}
	for _, d := range r.ExcludeDomains {
		if err := ValidateDomain(d); err != nil {
			return fmt.Errorf("rule %q excludeDomain: %w", id, err)
		}
	}
	for _, ip := range r.StaticIPs {
		trimmed := strings.TrimSpace(ip)
		if _, _, serr := net.SplitHostPort(trimmed); serr == nil {
			return fmt.Errorf("rule %q staticIP %q must not include a port number", id, ip)
		}
		if _, ok := netguard.ParseRoutablePublicIP(trimmed); !ok {
			return fmt.Errorf("rule %q has invalid or non-public staticIP %q", id, ip)
		}
	}
	if strings.TrimSpace(r.ProbeURL) != "" {
		sampleURL := strings.ReplaceAll(strings.TrimSpace(r.ProbeURL), "{domain}", "example.com")
		if _, err := netguard.ValidateOutboundURL(sampleURL, false); err != nil {
			return fmt.Errorf("rule %q has unsafe probeUrl: %w", id, err)
		}
	}
	if r.Port < 0 || r.Port > 65535 {
		return fmt.Errorf("rule %q port %d out of range [0..65535]", id, r.Port)
	}
	if sm := strings.ToLower(strings.TrimSpace(r.SNIMode)); sm != "" {
		switch sm {
		case "auto", "real", "random", "empty", "fragment", "passthrough", "ech":
		default:
			return fmt.Errorf("rule %q has invalid sniMode %q (use auto, real, random, empty, fragment, passthrough, or ech)", id, r.SNIMode)
		}
	}
	if md := strings.ToLower(strings.TrimSpace(r.Mode)); md != "" {
		switch md {
		case "hosts_optimize", "sni_guard", "combined":
		default:
			return fmt.Errorf("rule %q has invalid mode %q (use hosts_optimize, sni_guard, or combined)", id, r.Mode)
		}
	}
	if pf := strings.ToLower(strings.TrimSpace(r.PreferFamily)); pf != "" {
		switch pf {
		case "auto", "dual", "ipv4", "ipv6", "ipv4_only", "ipv6_only":
		default:
			return fmt.Errorf("rule %q has invalid preferFamily %q (use auto, ipv4, ipv6, ipv4_only, or ipv6_only)", id, r.PreferFamily)
		}
	}
	if cp := strings.ToLower(strings.TrimSpace(r.CDNProvider)); cp != "" {
		if _, ok := netprobe.NormalizeConfigurableCDNProviderID(cp); !ok {
			return fmt.Errorf("rule %q has invalid cdnProvider %q (use built-in %s or custom ID matching ^[a-z0-9][a-z0-9-]{1,31}$)", id, r.CDNProvider, strings.Join(netprobe.CDNProviderOrder(), ", "))
		}
	}
	if cs := strings.TrimSpace(r.CustomSNI); cs != "" {
		if err := ValidateExactDomain(cs); err != nil {
			return fmt.Errorf("rule %q customSni: %w", id, err)
		}
	}
	return nil
}

func normalizeRule(r *v1.Rule) {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		r.Name = r.ID
	}
	r.Group = strings.TrimSpace(r.Group)
	if r.Group == "" {
		r.Group = "Custom"
	}
	r.Domains = dedupePatterns(r.Domains)
	r.ResolveDomains = dedupeLower(r.ResolveDomains)
	r.ExcludeDomains = dedupePatterns(r.ExcludeDomains)
	rawStatic := dedupeTrim(r.StaticIPs)
	if len(rawStatic) > 0 {
		normStatic := make([]string, 0, len(rawStatic))
		seen := make(map[string]bool, len(rawStatic))
		for _, s := range rawStatic {
			if canon, ok := netguard.ParseRoutablePublicIP(s); ok {
				s = canon
			}
			if !seen[s] {
				seen[s] = true
				normStatic = append(normStatic, s)
			}
		}
		r.StaticIPs = normStatic
	} else {
		r.StaticIPs = nil
	}
	r.ProbeURL = strings.TrimSpace(r.ProbeURL)
	r.SNIMode = strings.ToLower(strings.TrimSpace(r.SNIMode))
	r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	r.PreferFamily = strings.ToLower(strings.TrimSpace(r.PreferFamily))
	r.CDNProvider = strings.ToLower(strings.TrimSpace(r.CDNProvider))
	r.CustomSNI = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.CustomSNI)), ".")
	r.Note = strings.TrimSpace(r.Note)
	r.SubscriptionID = strings.TrimSpace(r.SubscriptionID)
}

func dedupePatterns(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = netguard.NormalizeRuleDomainPattern(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func dedupeLower(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func dedupeTrim(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// SummarizeGroups computes stable group counts from a rule slice.
func SummarizeGroups(rules []v1.Rule) []v1.RuleGroup {
	order := make([]string, 0, 16)
	byName := make(map[string]*v1.RuleGroup, 16)
	for _, r := range rules {
		g, ok := byName[r.Group]
		if !ok {
			g = &v1.RuleGroup{Name: r.Group}
			byName[r.Group] = g
			order = append(order, r.Group)
		}
		g.Total++
		if r.Enabled {
			g.Enabled++
		}
	}
	out := make([]v1.RuleGroup, 0, len(order))
	for _, name := range order {
		out = append(out, *byName[name])
	}
	return out
}

// Store manages the transactional merged rule catalog (builtins + rules.yaml overlay).
type Store struct {
	mu      sync.RWMutex
	path    string
	version int64
	overlay []OverlayRecord
	merged  []v1.Rule
}

// OpenStore initializes the rule store bound to rulesPath.
func OpenStore(rulesPath string) (*Store, error) {
	overlay, err := loadOverlay(rulesPath)
	if err != nil {
		return nil, err
	}
	merged, err := mergeBuiltinsAndOverlay(Builtins(), overlay)
	if err != nil {
		return nil, err
	}
	return &Store{
		path:    rulesPath,
		version: 1,
		overlay: overlay,
		merged:  merged,
	}, nil
}

// Path returns the rules.yaml path.
func (s *Store) Path() string {
	return s.path
}

// Version is a cheap generation check for immutable runtime matchers.
func (s *Store) Version() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

// Snapshot returns a deep copy of effective merged rules, group summaries, and current version.
func (s *Store) Snapshot() ([]v1.Rule, []v1.RuleGroup, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := cloneRules(s.merged)
	return cp, SummarizeGroups(cp), s.version
}

// Upsert inserts or fully replaces a rule by ID inside a cross-process transaction.
func (s *Store) Upsert(ctx context.Context, r v1.Rule) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	normalizeRule(&r)
	if err := ValidateRule(r); err != nil {
		return nil, nil, 0, err
	}
	return s.transact(ctx, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		rec := fullOverlayFromRule(r)
		for i := range ov {
			if ov[i].ID == r.ID {
				ov[i] = rec
				return ov, nil
			}
		}
		if len(ov) >= MaxTotalOverlayRules {
			return nil, fmt.Errorf("rules overlay count %d exceeds maximum of %d", len(ov)+1, MaxTotalOverlayRules)
		}
		return append(ov, rec), nil
	})
}

// Patch partially updates an existing rule while supporting explicit clears of optional fields.
// Built-in rules receive a sparse OverlayRecord containing only overridden fields so future
// built-in catalog updates to untouched fields (e.g. domains) continue to flow through.
func (s *Store) Patch(ctx context.Context, id string, p v1.RulePatch) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	if p.ClearTLSCheck && p.TLSCheck != nil {
		return nil, nil, 0, errors.New("tlsCheck and clearTlsCheck cannot both be set")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, nil, 0, fmt.Errorf("empty rule id")
	}
	builtinIDs := builtinIDMap()
	return s.transactVersion(ctx, p.ExpectedVersion, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		curMerged, err := mergeBuiltinsAndOverlay(Builtins(), ov)
		if err != nil {
			return nil, err
		}
		var target *v1.Rule
		for i := range curMerged {
			if curMerged[i].ID == id {
				r := curMerged[i]
				target = &r
				break
			}
		}
		if target == nil {
			return nil, fmt.Errorf("%w: %s", ErrRuleNotFound, id)
		}
		applyRulePatch(target, p)
		normalizeRule(target)
		if err := ValidateRule(*target); err != nil {
			return nil, err
		}
		if builtinIDs[id] {
			var existing OverlayRecord
			existingIdx := -1
			for i := range ov {
				if ov[i].ID == id {
					existing = ov[i]
					existingIdx = i
					break
				}
			}
			existing.ID = id
			existing.Deleted = false
			applyRulePatchToOverlay(&existing, *target, p)
			if existingIdx >= 0 {
				ov[existingIdx] = existing
				return ov, nil
			}
			if len(ov) >= MaxTotalOverlayRules {
				return nil, fmt.Errorf("rules overlay count %d exceeds maximum of %d", len(ov)+1, MaxTotalOverlayRules)
			}
			return append(ov, existing), nil
		}
		rec := fullOverlayFromRule(*target)
		for i := range ov {
			if ov[i].ID == id {
				ov[i] = rec
				return ov, nil
			}
		}
		return append(ov, rec), nil
	})
}

// ResetRule removes any user overlay or tombstone for a built-in rule, restoring its embedded defaults.
func (s *Store) ResetRule(ctx context.Context, id string) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	id = strings.TrimSpace(id)
	builtinIDs := builtinIDMap()
	if !builtinIDs[id] {
		return nil, nil, 0, fmt.Errorf("%w: %s (only built-in rules can be reset)", ErrRuleNotFound, id)
	}
	return s.transact(ctx, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		out := make([]OverlayRecord, 0, len(ov))
		changed := false
		for _, rec := range ov {
			if rec.ID == id {
				changed = true
				continue
			}
			out = append(out, rec)
		}
		if !changed {
			return nil, errNoOpTransaction
		}
		return out, nil
	})
}

// ResetBuiltins removes all user overlays and tombstones for built-in rules while keeping
// custom user rules and subscription-owned rules intact.
func (s *Store) ResetBuiltins(ctx context.Context) (int, []v1.Rule, []v1.RuleGroup, int64, error) {
	builtinIDs := builtinIDMap()
	removed := 0
	rules, groups, ver, err := s.transact(ctx, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		out := make([]OverlayRecord, 0, len(ov))
		removed = 0
		for _, rec := range ov {
			if builtinIDs[strings.TrimSpace(rec.ID)] {
				removed++
				continue
			}
			out = append(out, rec)
		}
		if removed == 0 {
			return nil, errNoOpTransaction
		}
		return out, nil
	})
	return removed, rules, groups, ver, err
}

// Delete removes a custom rule or writes a tombstone for a built-in rule.
func (s *Store) Delete(ctx context.Context, id string) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	id = strings.TrimSpace(id)
	builtinIDs := builtinIDMap()
	return s.transact(ctx, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		if builtinIDs[id] {
			tomb := OverlayRecord{ID: id, Deleted: true}
			for i := range ov {
				if ov[i].ID == id {
					ov[i] = tomb
					return ov, nil
				}
			}
			return append(ov, tomb), nil
		}
		out := make([]OverlayRecord, 0, len(ov))
		found := false
		for _, rec := range ov {
			if rec.ID == id {
				found = true
				continue
			}
			out = append(out, rec)
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrRuleNotFound, id)
		}
		return out, nil
	})
}

// ToggleGroup enables or disables every effective rule belonging to group.
// Pass group="*" to atomically toggle all effective rules across every group in a single transaction.
// Built-in rules without an existing full override receive a sparse {id, enabled} overlay record so
// future built-in domain/staticIP updates are preserved. When changed==0, no disk write or version bump occurs.
func (s *Store) ToggleGroup(ctx context.Context, group string, enabled bool) (changed int, total int, version int64, err error) {
	group = strings.TrimSpace(group)
	if group == "" {
		return 0, 0, 0, fmt.Errorf("group name is required")
	}
	_, _, ver, err := s.updateEnabled(ctx, nil, func(r v1.Rule) (bool, bool) {
		if group != "*" && r.Group != group {
			return false, false
		}
		total++
		if r.Enabled != enabled {
			changed++
		}
		return enabled, true
	}, nil)
	return changed, total, ver, err
}

// ApplySelection deliberately rejects empty and partly stale presets. Disabling
// the entire catalog requires the explicit toggle-all operation.
func (s *Store) ApplySelection(ctx context.Context, req v1.RuleSelectionRequest) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	if req.ExpectedVersion <= 0 || len(req.EnabledRuleIDs) == 0 || len(req.EnabledRuleIDs) > MaxTotalOverlayRules+len(Builtins()) {
		return nil, nil, 0, errors.New("expectedVersion and a non-empty enabledRuleIds list are required")
	}
	wanted := make(map[string]bool, len(req.EnabledRuleIDs))
	for _, id := range req.EnabledRuleIDs {
		if !SafeIdentifierRe.MatchString(id) || wanted[id] {
			return nil, nil, 0, errors.New("enabledRuleIds must contain distinct valid rule IDs")
		}
		wanted[id] = true
	}
	return s.updateEnabled(ctx, &req.ExpectedVersion, func(r v1.Rule) (bool, bool) {
		on := wanted[r.ID]
		delete(wanted, r.ID)
		return on, true
	}, func() error {
		if len(wanted) != 0 {
			return errors.New("enabledRuleIds contains unknown rules")
		}
		return nil
	})
}

func (s *Store) updateEnabled(ctx context.Context, expected *int64, desired func(v1.Rule) (enabled, included bool), validate func() error) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	return s.transactVersion(ctx, expected, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		curMerged, merr := mergeBuiltinsAndOverlay(Builtins(), ov)
		if merr != nil {
			return nil, merr
		}
		idx := make(map[string]int, len(ov))
		for i := range ov {
			idx[ov[i].ID] = i
		}
		changed := false
		for _, r := range curMerged {
			en, include := desired(r)
			if !include || r.Enabled == en {
				continue
			}
			changed = true
			if pos, ok := idx[r.ID]; ok {
				ov[pos].Enabled = &en
			} else {
				if len(ov) >= MaxTotalOverlayRules {
					return nil, fmt.Errorf("rules overlay count exceeds maximum of %d", MaxTotalOverlayRules)
				}
				idx[r.ID] = len(ov)
				ov = append(ov, OverlayRecord{ID: r.ID, Enabled: &en})
			}
		}
		if validate != nil {
			if err := validate(); err != nil {
				return nil, err
			}
		}
		if !changed {
			return nil, errNoOpTransaction
		}
		return ov, nil
	})
}

// ImportOptions controls collision handling when importing external or inline rule packs.
type ImportOptions struct {
	AllowOverwrite bool
	restoreVersion *int64
}

// RestoreRules upserts a local backup without granting pack overwrite rights.
// The same transaction checks the version and protects every existing owner.
func (s *Store) RestoreRules(ctx context.Context, req v1.RuleRestoreRequest) (int, int, int64, error) {
	if req.ExpectedVersion <= 0 {
		return 0, 0, 0, errors.New("expectedVersion must be a positive integer")
	}
	if len(req.Rules) == 0 || len(req.Rules) > MaxTotalOverlayRules {
		return 0, 0, 0, fmt.Errorf("restore requires between 1 and %d custom rules", MaxTotalOverlayRules)
	}
	seen := make(map[string]bool, len(req.Rules))
	for i, r := range req.Rules {
		if !SafeIdentifierRe.MatchString(r.ID) || seen[r.ID] {
			return 0, 0, 0, fmt.Errorf("rules[%d] must have a distinct valid rule ID", i)
		}
		if r.Builtin || r.SubscriptionID != "" {
			return 0, 0, 0, fmt.Errorf("rules[%d] must be a local custom rule", i)
		}
		if strings.TrimSpace(r.Note) == TombstoneMarker {
			return 0, 0, 0, fmt.Errorf("rules[%d] contains a reserved deletion marker", i)
		}
		if len(r.Domains) > MaxDomainsPerRule || len(r.ExcludeDomains) > MaxDomainsPerRule ||
			len(r.ResolveDomains) > MaxResolveDomainsPerRule || len(r.StaticIPs) > MaxStaticIPsPerRule {
			return 0, 0, 0, fmt.Errorf("rules[%d] exceeds per-rule list limits", i)
		}
		seen[r.ID] = true
	}
	return s.ImportRulesWithOptions(ctx, req.Rules, ImportOptions{restoreVersion: &req.ExpectedVersion})
}

// ImportRules merges validated imported rules into the overlay transactionally using safe defaults
// (stripping attacker-supplied SubscriptionID and rejecting built-in / subscription-owned ID collisions).
func (s *Store) ImportRules(ctx context.Context, imported []v1.Rule) (int, int, int64, error) {
	return s.ImportRulesWithOptions(ctx, imported, ImportOptions{})
}

// ImportRulesWithOptions merges validated imported rules into the overlay transactionally.
// Attacker-supplied SubscriptionID is unconditionally stripped; collisions with built-in rules
// or subscription-owned rules are rejected unless opts.AllowOverwrite is explicitly true.
func (s *Store) ImportRulesWithOptions(ctx context.Context, imported []v1.Rule, opts ImportOptions) (int, int, int64, error) {
	if len(imported) == 0 {
		return 0, 0, 0, fmt.Errorf("rule pack contains no rules")
	}
	prepared := make([]v1.Rule, len(imported))
	for i := range imported {
		r := cloneRule(imported[i])
		// Never trust caller-supplied subscription ownership on manual/pack imports.
		r.SubscriptionID = ""
		normalizeRule(&r)
		if err := ValidateRule(r); err != nil {
			return 0, 0, 0, err
		}
		prepared[i] = r
	}
	builtinIDs := builtinIDMap()
	merged, _, ver, err := s.transactVersion(ctx, opts.restoreVersion, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		idx := make(map[string]int, len(ov))
		for i := range ov {
			id := ov[i].ID
			if opts.restoreVersion != nil {
				// The merge step also trims IDs in hand-edited overlays.
				id = strings.TrimSpace(id)
				if _, duplicate := idx[id]; duplicate {
					return nil, fmt.Errorf("ambiguous existing overlay rule ID %q", id)
				}
			}
			idx[id] = i
		}
		for _, r := range prepared {
			if !opts.AllowOverwrite && builtinIDs[r.ID] {
				if opts.restoreVersion != nil {
					return nil, fmt.Errorf("cannot restore a custom rule over built-in rule %q", r.ID)
				}
				return nil, fmt.Errorf("imported rule %q collides with built-in rule ID (pass allowOverwrite=true to override)", r.ID)
			}
			if pos, ok := idx[r.ID]; ok {
				if !opts.AllowOverwrite && ov[pos].SubscriptionID != nil && strings.TrimSpace(*ov[pos].SubscriptionID) != "" {
					return nil, fmt.Errorf("imported rule %q collides with subscription-owned rule (%s)", r.ID, strings.TrimSpace(*ov[pos].SubscriptionID))
				}
				ov[pos] = fullOverlayFromRule(r)
			} else {
				if len(ov) >= MaxTotalOverlayRules {
					return nil, fmt.Errorf("rules overlay count %d exceeds maximum of %d", len(ov)+1, MaxTotalOverlayRules)
				}
				idx[r.ID] = len(ov)
				ov = append(ov, fullOverlayFromRule(r))
			}
		}
		return ov, nil
	})
	return len(prepared), len(merged), ver, err
}

// ReplaceSubscriptionRules atomically replaces all overlay rules previously owned by subID
// with the new validated rule set tagged with subID, leaving user custom rules and built-ins intact.
func (s *Store) ReplaceSubscriptionRules(ctx context.Context, subID string, incoming []v1.Rule) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return nil, nil, 0, fmt.Errorf("subscription id is required")
	}
	prepared := make([]v1.Rule, len(incoming))
	seenIncoming := make(map[string]bool, len(incoming))
	for i := range incoming {
		r := incoming[i]
		r.SubscriptionID = subID
		normalizeRule(&r)
		if err := ValidateRule(r); err != nil {
			return nil, nil, 0, fmt.Errorf("rule[%d]: %w", i, err)
		}
		if seenIncoming[r.ID] {
			return nil, nil, 0, fmt.Errorf("subscription %q contains duplicate rule ID %q", subID, r.ID)
		}
		seenIncoming[r.ID] = true
		prepared[i] = r
	}
	builtinIDs := builtinIDMap()
	return s.transact(ctx, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		kept := make([]OverlayRecord, 0, len(ov)+len(prepared))
		idx := make(map[string]int, len(ov)+len(prepared))
		for _, rec := range ov {
			if rec.SubscriptionID != nil && strings.TrimSpace(*rec.SubscriptionID) == subID {
				continue
			}
			idx[rec.ID] = len(kept)
			kept = append(kept, rec)
		}
		if len(kept)+len(prepared) > MaxTotalOverlayRules {
			return nil, fmt.Errorf("rules overlay count %d exceeds maximum of %d", len(kept)+len(prepared), MaxTotalOverlayRules)
		}
		for _, r := range prepared {
			// Prevent a subscription from hijacking built-in rules or rules owned by the user / another subscription.
			if builtinIDs[r.ID] {
				return nil, fmt.Errorf("subscription %q rule %q collides with built-in rule ID", subID, r.ID)
			}
			if _, ownedElsewhere := idx[r.ID]; ownedElsewhere {
				return nil, fmt.Errorf("subscription %q rule %q collides with an existing rule owned by another source", subID, r.ID)
			}
			rec := fullOverlayFromRule(r)
			idx[r.ID] = len(kept)
			kept = append(kept, rec)
		}
		return kept, nil
	})
}

// DeleteSubscriptionRules removes all overlay rules owned by subID.
func (s *Store) DeleteSubscriptionRules(ctx context.Context, subID string) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return nil, nil, 0, fmt.Errorf("subscription id is required")
	}
	return s.transact(ctx, func(ov []OverlayRecord) ([]OverlayRecord, error) {
		kept := make([]OverlayRecord, 0, len(ov))
		for _, rec := range ov {
			if rec.SubscriptionID != nil && strings.TrimSpace(*rec.SubscriptionID) == subID {
				continue
			}
			kept = append(kept, rec)
		}
		return kept, nil
	})
}

// ExportYAML serializes the active effective merged catalog as clean YAML.
func (s *Store) ExportYAML() ([]byte, error) {
	rules, _, _ := s.Snapshot()
	body, err := yaml.Marshal(rules)
	if err != nil {
		return nil, err
	}
	header := "# NetworkHelper-Core exported rules catalog\n\n"
	return append([]byte(header), body...), nil
}

func (s *Store) transact(ctx context.Context, fn func([]OverlayRecord) ([]OverlayRecord, error)) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	return s.transactVersion(ctx, nil, fn)
}

// Check the version under the same locks used for the write. A second process
// can change rules.yaml without incrementing this daemon's generation.
func (s *Store) transactVersion(ctx context.Context, expected *int64, fn func([]OverlayRecord) ([]OverlayRecord, error)) ([]v1.Rule, []v1.RuleGroup, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return nil, nil, s.version, err
	}
	defer h.Release()

	diskOverlay, err := loadOverlay(s.path)
	if err != nil {
		return nil, nil, s.version, err
	}
	if expected != nil {
		if !reflect.DeepEqual(s.overlay, diskOverlay) {
			current, err := mergeBuiltinsAndOverlay(Builtins(), diskOverlay)
			if err != nil {
				return nil, nil, s.version, err
			}
			if !reflect.DeepEqual(s.merged, current) {
				s.merged, s.overlay = current, diskOverlay
				s.version++
				return nil, nil, s.version, ErrRulesVersionConflict
			}
		}
		if *expected != s.version {
			return nil, nil, s.version, ErrRulesVersionConflict
		}
	}
	nextOverlay, err := fn(diskOverlay)
	if err != nil {
		if errors.Is(err, errNoOpTransaction) {
			cp := cloneRules(s.merged)
			return cp, SummarizeGroups(cp), s.version, nil
		}
		return nil, nil, s.version, err
	}
	nextMerged, err := mergeBuiltinsAndOverlay(Builtins(), nextOverlay)
	if err != nil {
		return nil, nil, s.version, err
	}
	if err := saveOverlay(s.path, nextOverlay); err != nil {
		return nil, nil, s.version, err
	}
	s.overlay = nextOverlay
	s.merged = nextMerged
	s.version++
	cp := cloneRules(s.merged)
	return cp, SummarizeGroups(cp), s.version, nil
}

func loadOverlay(path string) ([]OverlayRecord, error) {
	raw, err := atomic.ReadBoundedSafeConfigFile(path, maxOverlayFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read rules file %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var records []OverlayRecord
	if err := yaml.Unmarshal(raw, &records); err != nil {
		return nil, fmt.Errorf("parse rules file %s: %w", path, err)
	}
	// Older catalogs accepted the all-groups selector as a literal name.
	// Disambiguate existing data without overwriting a real group or writing on read.
	legacy := false
	names := make(map[string]bool)
	for _, rec := range records {
		if rec.Group != nil {
			name := strings.TrimSpace(*rec.Group)
			names[name] = true
			legacy = legacy || name == "*"
		}
	}
	if legacy {
		for _, r := range Builtins() {
			names[r.Group] = true
		}
		name := "Legacy (*)"
		for n := 2; names[name]; n++ {
			name = fmt.Sprintf("Legacy (*) %d", n)
		}
		for i, rec := range records {
			if rec.Group != nil && strings.TrimSpace(*rec.Group) == "*" {
				records[i].Group = &name
			}
		}
	}
	return records, nil
}

func saveOverlay(path string, records []OverlayRecord) error {
	raw, err := yaml.Marshal(records)
	if err != nil {
		return fmt.Errorf("marshal rules overlay: %w", err)
	}
	header := "# NetworkHelper-Core user rules overlay (overrides built-in catalog by ID)\n\n"
	out := append([]byte(header), raw...)
	if int64(len(out)) > maxOverlayFileBytes {
		return fmt.Errorf("rules overlay size %d exceeds maximum of %d bytes: %w", len(out), maxOverlayFileBytes, atomic.ErrFileTooLarge)
	}
	return atomic.WritePrivateFile(path, out)
}

func mergeBuiltinsAndOverlay(builtins []v1.Rule, overlay []OverlayRecord) ([]v1.Rule, error) {
	out := make([]v1.Rule, 0, len(builtins)+len(overlay))
	idx := make(map[string]int, len(builtins)+len(overlay))
	tombstoned := make(map[string]bool)

	for _, b := range builtins {
		idx[b.ID] = len(out)
		out = append(out, b)
	}

	for _, rec := range overlay {
		id := strings.TrimSpace(rec.ID)
		if id == "" {
			continue
		}
		if rec.Deleted || (rec.Note != nil && strings.TrimSpace(*rec.Note) == TombstoneMarker) {
			tombstoned[id] = true
			continue
		}
		delete(tombstoned, id)
		if pos, ok := idx[id]; ok {
			applyOverlay(&out[pos], rec)
			normalizeRule(&out[pos])
			if err := ValidateRule(out[pos]); err != nil {
				return nil, err
			}
		} else {
			r := v1.Rule{ID: id, Builtin: false}
			applyOverlay(&r, rec)
			normalizeRule(&r)
			if err := ValidateRule(r); err != nil {
				return nil, err
			}
			idx[id] = len(out)
			out = append(out, r)
		}
	}

	final := make([]v1.Rule, 0, len(out))
	for _, r := range out {
		if tombstoned[r.ID] {
			continue
		}
		final = append(final, r)
	}
	return final, nil
}

func applyOverlay(r *v1.Rule, ov OverlayRecord) {
	if ov.Name != nil {
		r.Name = *ov.Name
	}
	if ov.Group != nil {
		r.Group = *ov.Group
	}
	if ov.Enabled != nil {
		r.Enabled = *ov.Enabled
	}
	if ov.Domains != nil {
		r.Domains = append([]string(nil), (*ov.Domains)...)
	}
	if ov.ResolveDomains != nil {
		r.ResolveDomains = append([]string(nil), (*ov.ResolveDomains)...)
	}
	if ov.StaticIPs != nil {
		r.StaticIPs = append([]string(nil), (*ov.StaticIPs)...)
	}
	if ov.Port != nil {
		r.Port = *ov.Port
	}
	if ov.ProbeURL != nil {
		r.ProbeURL = *ov.ProbeURL
	}
	if ov.ForceCloudflare != nil {
		r.ForceCloudflare = *ov.ForceCloudflare
	}
	if ov.SNIMode != nil {
		r.SNIMode = *ov.SNIMode
	}
	if ov.Mode != nil {
		r.Mode = *ov.Mode
	}
	if ov.PreferFamily != nil {
		r.PreferFamily = *ov.PreferFamily
	}
	if ov.TLSCheck != nil {
		v := *ov.TLSCheck
		r.TLSCheck = &v
	}
	if ov.CDNProvider != nil {
		r.CDNProvider = *ov.CDNProvider
	}
	if ov.CustomSNI != nil {
		r.CustomSNI = *ov.CustomSNI
	}
	if ov.ExcludeDomains != nil {
		r.ExcludeDomains = append([]string(nil), (*ov.ExcludeDomains)...)
	}
	if ov.Note != nil {
		r.Note = *ov.Note
	}
	if ov.SubscriptionID != nil {
		r.SubscriptionID = *ov.SubscriptionID
	}
}

func applyRulePatch(r *v1.Rule, p v1.RulePatch) {
	if p.Name != nil {
		r.Name = *p.Name
	}
	if p.Group != nil {
		r.Group = *p.Group
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.Domains != nil {
		r.Domains = append([]string(nil), (*p.Domains)...)
	}
	if p.ResolveDomains != nil {
		r.ResolveDomains = append([]string(nil), (*p.ResolveDomains)...)
	}
	if p.StaticIPs != nil {
		r.StaticIPs = append([]string(nil), (*p.StaticIPs)...)
	}
	if p.Port != nil {
		r.Port = *p.Port
	}
	if p.ProbeURL != nil {
		r.ProbeURL = *p.ProbeURL
	}
	if p.ForceCloudflare != nil {
		r.ForceCloudflare = *p.ForceCloudflare
	}
	if p.SNIMode != nil {
		r.SNIMode = *p.SNIMode
	}
	if p.Mode != nil {
		r.Mode = *p.Mode
	}
	if p.PreferFamily != nil {
		r.PreferFamily = *p.PreferFamily
	}
	if p.ClearTLSCheck {
		r.TLSCheck = nil
	} else if p.TLSCheck != nil {
		v := *p.TLSCheck
		r.TLSCheck = &v
	}
	if p.CDNProvider != nil {
		r.CDNProvider = *p.CDNProvider
	}
	if p.CustomSNI != nil {
		r.CustomSNI = *p.CustomSNI
	}
	if p.ExcludeDomains != nil {
		r.ExcludeDomains = append([]string(nil), (*p.ExcludeDomains)...)
	}
	if p.Note != nil {
		r.Note = *p.Note
	}
}

func applyRulePatchToOverlay(ov *OverlayRecord, normalized v1.Rule, p v1.RulePatch) {
	if p.Name != nil {
		v := normalized.Name
		ov.Name = &v
	}
	if p.Group != nil {
		v := normalized.Group
		ov.Group = &v
	}
	if p.Enabled != nil {
		v := normalized.Enabled
		ov.Enabled = &v
	}
	if p.Domains != nil {
		v := append([]string{}, normalized.Domains...)
		ov.Domains = &v
	}
	if p.ResolveDomains != nil {
		v := append([]string{}, normalized.ResolveDomains...)
		ov.ResolveDomains = &v
	}
	if p.StaticIPs != nil {
		v := append([]string{}, normalized.StaticIPs...)
		ov.StaticIPs = &v
	}
	if p.Port != nil {
		v := normalized.Port
		ov.Port = &v
	}
	if p.ProbeURL != nil {
		v := normalized.ProbeURL
		ov.ProbeURL = &v
	}
	if p.ForceCloudflare != nil {
		v := normalized.ForceCloudflare
		ov.ForceCloudflare = &v
	}
	if p.SNIMode != nil {
		v := normalized.SNIMode
		ov.SNIMode = &v
	}
	if p.Mode != nil {
		v := normalized.Mode
		ov.Mode = &v
	}
	if p.PreferFamily != nil {
		v := normalized.PreferFamily
		ov.PreferFamily = &v
	}
	if p.ClearTLSCheck {
		ov.TLSCheck = nil
	} else if p.TLSCheck != nil && normalized.TLSCheck != nil {
		v := *normalized.TLSCheck
		ov.TLSCheck = &v
	}
	if p.CDNProvider != nil {
		v := normalized.CDNProvider
		ov.CDNProvider = &v
	}
	if p.CustomSNI != nil {
		v := normalized.CustomSNI
		ov.CustomSNI = &v
	}
	if p.ExcludeDomains != nil {
		v := append([]string{}, normalized.ExcludeDomains...)
		ov.ExcludeDomains = &v
	}
	if p.Note != nil {
		v := normalized.Note
		ov.Note = &v
	}
}

func fullOverlayFromRule(r v1.Rule) OverlayRecord {
	name := r.Name
	group := r.Group
	enabled := r.Enabled
	domains := append([]string(nil), r.Domains...)
	resolveDoms := append([]string(nil), r.ResolveDomains...)
	staticIPs := append([]string(nil), r.StaticIPs...)
	port := r.Port
	probeURL := r.ProbeURL
	forceCF := r.ForceCloudflare
	note := r.Note
	var sniModePtr *string
	if r.SNIMode != "" {
		v := r.SNIMode
		sniModePtr = &v
	}
	var modePtr *string
	if r.Mode != "" {
		v := r.Mode
		modePtr = &v
	}
	var preferFamPtr *string
	if r.PreferFamily != "" {
		v := r.PreferFamily
		preferFamPtr = &v
	}
	var tlsCheckPtr *bool
	if r.TLSCheck != nil {
		v := *r.TLSCheck
		tlsCheckPtr = &v
	}
	var cdnProvPtr *string
	if r.CDNProvider != "" {
		v := r.CDNProvider
		cdnProvPtr = &v
	}
	var customSNIPtr *string
	if r.CustomSNI != "" {
		v := r.CustomSNI
		customSNIPtr = &v
	}
	var excludePtr *[]string
	if len(r.ExcludeDomains) > 0 {
		v := append([]string(nil), r.ExcludeDomains...)
		excludePtr = &v
	}
	var subPtr *string
	if strings.TrimSpace(r.SubscriptionID) != "" {
		subID := strings.TrimSpace(r.SubscriptionID)
		subPtr = &subID
	}
	return OverlayRecord{
		ID:              r.ID,
		Name:            &name,
		Group:           &group,
		Enabled:         &enabled,
		Domains:         &domains,
		ResolveDomains:  &resolveDoms,
		StaticIPs:       &staticIPs,
		Port:            &port,
		ProbeURL:        &probeURL,
		ForceCloudflare: &forceCF,
		SNIMode:         sniModePtr,
		Mode:            modePtr,
		PreferFamily:    preferFamPtr,
		TLSCheck:        tlsCheckPtr,
		CDNProvider:     cdnProvPtr,
		CustomSNI:       customSNIPtr,
		ExcludeDomains:  excludePtr,
		Note:            &note,
		SubscriptionID:  subPtr,
	}
}

func builtinIDMap() map[string]bool {
	list := Builtins()
	m := make(map[string]bool, len(list))
	for _, r := range list {
		m[r.ID] = true
	}
	return m
}

func cloneRules(in []v1.Rule) []v1.Rule {
	out := make([]v1.Rule, len(in))
	for i, r := range in {
		out[i] = cloneRule(r)
	}
	return out
}
