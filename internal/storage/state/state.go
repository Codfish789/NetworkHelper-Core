package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// CurrentSchemaVersion is the persisted state.json schema version.
const (
	CurrentSchemaVersion      = 1
	MaxStateFileBytes         = 16 << 20 // 16 MiB strict read/write cap for state.json
	maxStateFileBytes         = MaxStateFileBytes
	oversizedPrefixProbeBytes = 4096 // bounded prefix scanned to verify schemaVersion on oversized state.json
	prunedCandidatesPerRule   = 4
)

// ErrNewerSchemaVersion is returned when state.json was written by a newer Core version.
var ErrNewerSchemaVersion = errors.New("state file uses a newer unsupported schemaVersion")

// ErrStateTooLarge is returned when state.json exceeds MaxStateFileBytes even after pruning cached details.
var ErrStateTooLarge = errors.New("state document exceeds maximum file size limit")

// ErrUnreadableState is returned when an existing state.json cannot be safely read.
var ErrUnreadableState = errors.New("existing state file is unreadable")

// ErrCorruptState is returned when an existing state.json contains invalid JSON.
var ErrCorruptState = errors.New("existing state file is corrupt")

// Document is the versioned persisted operational state of NetworkHelper-Core.
type Document struct {
	SchemaVersion           int                    `json:"schemaVersion"`
	UpdatedAt               time.Time              `json:"updatedAt"`
	LastAppliedAt           time.Time              `json:"lastAppliedAt,omitzero"`
	RestoreOnStartup        bool                   `json:"restoreOnStartup,omitempty"`
	ActiveEntries           []v1.HostsEntry        `json:"activeEntries,omitempty"`
	OptimizedUpstreams      map[string][]string    `json:"optimizedUpstreams,omitempty"`
	OptimizedRuleSignatures map[string]string      `json:"optimizedRuleSignatures,omitempty"`
	ActiveDynamicDomains    map[string]string      `json:"activeDynamicDomains,omitempty"`
	OptimizedInterface      string                 `json:"optimizedInterface,omitempty"`
	LastResults             []v1.RuleProbeResult   `json:"lastResults,omitempty"`
	ProbeHistory            []v1.ProbeHistoryPoint `json:"probeHistory,omitempty"`
}

// Store manages transactional persistence of state.json.
type Store struct {
	path string
}

// NewStore returns a state store bound to path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Path returns the backing file path.
func (s *Store) Path() string {
	return s.path
}

// Load reads state.json. Missing files return a fresh empty document; corrupt JSON returns a
// fresh empty document with corrupt=true; oversized, unsafe, or unreadable files and newer
// schema versions return an error.
func (s *Store) Load() (Document, bool, error) {
	data, err := atomic.ReadBoundedRegularFile(s.path, maxStateFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return Document{SchemaVersion: CurrentSchemaVersion}, false, nil
		}
		if errors.Is(err, atomic.ErrFileTooLarge) {
			return Document{SchemaVersion: CurrentSchemaVersion}, false, fmt.Errorf("read state file: %w: %w", ErrStateTooLarge, err)
		}
		return Document{SchemaVersion: CurrentSchemaVersion}, false, fmt.Errorf("read state file: %w: %w", ErrUnreadableState, err)
	}
	if len(data) == 0 {
		return Document{SchemaVersion: CurrentSchemaVersion}, false, nil
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		// Corrupt state is non-fatal for reads, but callers are warned and Save refuses to overwrite it.
		return Document{SchemaVersion: CurrentSchemaVersion}, true, nil
	}
	if doc.SchemaVersion > CurrentSchemaVersion {
		return Document{}, false, fmt.Errorf("%w: file=%d supported=%d", ErrNewerSchemaVersion, doc.SchemaVersion, CurrentSchemaVersion)
	}
	if doc.SchemaVersion <= 0 {
		doc.SchemaVersion = CurrentSchemaVersion
	}
	return doc, false, nil
}

// Save atomically persists doc under an exclusive OS lock while enforcing the forward-compatibility
// version gate, refusing to silently clobber unreadable/corrupt existing files, and guaranteeing
// every written file stays within MaxStateFileBytes.
func (s *Store) Save(ctx context.Context, doc Document) error {
	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()

	// Inspect any existing state.json before overwriting so newer schemas, symlinks/I/O failures,
	// and corrupt JSON files are preserved rather than silently clobbered. When an existing file
	// exceeds MaxStateFileBytes (for example from a prior release before bounded writes), inspect
	// only a bounded leading prefix to confirm it is a JSON object with schemaVersion <= CurrentSchemaVersion
	// so Save can recover cleanly by atomically replacing it with the pruned document.
	existing, err := atomic.ReadBoundedRegularFile(s.path, maxStateFileBytes)
	if err != nil {
		if errors.Is(err, atomic.ErrFileTooLarge) {
			if perr := verifyOversizedExistingState(s.path, err); perr != nil {
				return perr
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect existing state file before overwrite: %w: %w", ErrUnreadableState, err)
		}
	} else if len(existing) > 0 {
		var probe struct {
			SchemaVersion int `json:"schemaVersion"`
		}
		if uerr := json.Unmarshal(existing, &probe); uerr != nil {
			return fmt.Errorf("inspect existing state file before overwrite: %w: %w", ErrCorruptState, uerr)
		}
		if probe.SchemaVersion > CurrentSchemaVersion {
			return fmt.Errorf("%w: refusing overwrite of schemaVersion=%d", ErrNewerSchemaVersion, probe.SchemaVersion)
		}
	}

	doc.SchemaVersion = CurrentSchemaVersion
	doc.UpdatedAt = time.Now().UTC()
	raw, err := encodeBounded(doc)
	if err != nil {
		return err
	}
	return atomic.WritePrivateFile(s.path, raw)
}

// Reset recovers from a corrupt or unreadable state.json by moving the existing regular file
// aside into a timestamped .corrupt backup (when present and non-empty) and writing a fresh
// empty state document atomically under the exclusive OS lock.
func (s *Store) Reset(ctx context.Context) (string, error) {
	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return "", err
	}
	defer h.Release()

	var backupPath string
	if info, serr := os.Lstat(s.path); serr == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() && info.Size() > 0 {
		candidate := fmt.Sprintf("%s.corrupt.%s", s.path, time.Now().UTC().Format("20060102T150405.000Z"))
		if rerr := os.Rename(s.path, candidate); rerr == nil {
			backupPath = candidate
		}
	}
	doc := Document{
		SchemaVersion: CurrentSchemaVersion,
		UpdatedAt:     time.Now().UTC(),
	}
	raw, err := encodeBounded(doc)
	if err != nil {
		return backupPath, err
	}
	if err := atomic.WritePrivateFile(s.path, raw); err != nil {
		return backupPath, err
	}
	return backupPath, nil
}

func verifyOversizedExistingState(path string, origErr error) error {
	f, err := atomic.OpenRegularNoFollow(path)
	if err != nil {
		return fmt.Errorf("inspect oversized existing state file before overwrite: %w: %w", ErrUnreadableState, err)
	}
	defer f.Close()

	prefix, err := io.ReadAll(io.LimitReader(f, oversizedPrefixProbeBytes))
	if err != nil {
		return fmt.Errorf("read oversized existing state file prefix: %w: %w", ErrUnreadableState, err)
	}
	if err := inspectOversizedStatePrefix(prefix); err != nil {
		if errors.Is(err, ErrNewerSchemaVersion) {
			return err
		}
		return fmt.Errorf("inspect oversized existing state file before overwrite: %w: %w: %w", ErrUnreadableState, err, origErr)
	}
	return nil
}

func inspectOversizedStatePrefix(prefix []byte) error {
	dec := json.NewDecoder(bytes.NewReader(prefix))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptState, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("%w: oversized state file does not begin with a JSON object", ErrCorruptState)
	}

	depth := 1
	expectKey := true
	seenTopLevelKey := false
	currentKey := ""
	for {
		tok, err = dec.Token()
		if err != nil {
			if (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && seenTopLevelKey {
				return nil
			}
			return fmt.Errorf("%w: %v", ErrCorruptState, err)
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if depth == 1 && !expectKey && currentKey == "schemaVersion" {
					return fmt.Errorf("%w: schemaVersion must be an integer", ErrCorruptState)
				}
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return nil
				}
				if depth == 1 {
					expectKey = true
					currentKey = ""
				}
			}
			continue
		}
		if depth == 1 {
			if expectKey {
				key, ok := tok.(string)
				if !ok {
					return fmt.Errorf("%w: expected top-level JSON object key", ErrCorruptState)
				}
				seenTopLevelKey = true
				currentKey = key
				expectKey = false
			} else {
				if currentKey == "schemaVersion" {
					num, ok := tok.(json.Number)
					if !ok {
						return fmt.Errorf("%w: schemaVersion must be an integer", ErrCorruptState)
					}
					ver, perr := strconv.ParseInt(string(num), 10, 64)
					if perr != nil {
						return fmt.Errorf("%w: invalid schemaVersion %q", ErrCorruptState, num)
					}
					if ver > CurrentSchemaVersion {
						return fmt.Errorf("%w: refusing overwrite of schemaVersion=%d", ErrNewerSchemaVersion, ver)
					}
					if len(prefix) == oversizedPrefixProbeBytes && dec.InputOffset() >= int64(len(prefix)) {
						return fmt.Errorf("%w: truncated schemaVersion at prefix boundary", ErrCorruptState)
					}
					return nil
				}
				expectKey = true
				currentKey = ""
			}
		}
	}
}

func marshalDocument(doc Document, indent bool) ([]byte, error) {
	var (
		raw []byte
		err error
	)
	if indent {
		raw, err = json.MarshalIndent(doc, "", "  ")
	} else {
		raw, err = json.Marshal(doc)
	}
	if err != nil {
		return nil, fmt.Errorf("encode state: %w", err)
	}
	return append(raw, '\n'), nil
}

// encodeBounded serializes doc within MaxStateFileBytes without mutating caller-owned slices.
func encodeBounded(doc Document) ([]byte, error) {
	// Step 0: Indented JSON.
	raw, err := marshalDocument(doc, true)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) <= maxStateFileBytes {
		return raw, nil
	}

	// Step 1: Compact JSON.
	raw, err = marshalDocument(doc, false)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) <= maxStateFileBytes {
		return raw, nil
	}

	pruned := doc
	if len(doc.LastResults) > 0 {
		pruned.LastResults = make([]v1.RuleProbeResult, len(doc.LastResults))
		copy(pruned.LastResults, doc.LastResults)

		// Step 2: Drop ResolverStats from LastResults.
		for i := range pruned.LastResults {
			pruned.LastResults[i].ResolverStats = nil
		}
		raw, err = marshalDocument(pruned, false)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) <= maxStateFileBytes {
			return raw, nil
		}

		// Step 3: Trim Candidates per rule to top 4 (preserving selected IPs + best valid candidates).
		for i := range pruned.LastResults {
			pruned.LastResults[i].Candidates = trimTopCandidates(pruned.LastResults[i], prunedCandidatesPerRule)
		}
		raw, err = marshalDocument(pruned, false)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) <= maxStateFileBytes {
			return raw, nil
		}

		// Step 4: Drop Candidates from LastResults (preserving Selections and summary metrics).
		for i := range pruned.LastResults {
			pruned.LastResults[i].Candidates = nil
		}
		raw, err = marshalDocument(pruned, false)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) <= maxStateFileBytes {
			return raw, nil
		}

		// Step 5: Drop LastResults entirely (preserving ActiveEntries, OptimizedUpstreams, LastAppliedAt).
		pruned.LastResults = nil
		raw, err = marshalDocument(pruned, false)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) <= maxStateFileBytes {
			return raw, nil
		}
	}
	if len(pruned.ProbeHistory) > 0 {
		pruned.ProbeHistory = nil
		raw, err = marshalDocument(pruned, false)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) <= maxStateFileBytes {
			return raw, nil
		}
	}

	return nil, fmt.Errorf("%w: serialized size %d exceeds limit of %d bytes", ErrStateTooLarge, len(raw), maxStateFileBytes)
}

func trimTopCandidates(res v1.RuleProbeResult, limit int) []v1.CandidateMetric {
	if limit <= 0 || len(res.Candidates) == 0 {
		return nil
	}
	if len(res.Candidates) <= limit {
		out := make([]v1.CandidateMetric, len(res.Candidates))
		copy(out, res.Candidates)
		return out
	}

	selectedIPs := make(map[string]bool, 2+len(res.Selections)*2)
	addSel := func(ip string) {
		if ip = strings.TrimSpace(ip); ip != "" {
			selectedIPs[ip] = true
		}
	}
	addSel(res.SelectedIP)
	addSel(res.SelectedIPv6)
	for _, sel := range res.Selections {
		addSel(sel.IPv4)
		addSel(sel.IPv6)
	}

	out := make([]v1.CandidateMetric, 0, limit)
	seen := make(map[string]bool, limit)
	rest := make([]v1.CandidateMetric, 0, len(res.Candidates))

	for _, c := range res.Candidates {
		ip := strings.TrimSpace(c.IP)
		if selectedIPs[ip] && !seen[ip] && len(out) < limit {
			seen[ip] = true
			out = append(out, c)
			continue
		}
		rest = append(rest, c)
	}
	if len(out) >= limit {
		return out
	}

	sort.SliceStable(rest, func(i, j int) bool {
		a, b := rest[i], rest[j]
		if a.TLSValid != b.TLSValid {
			return a.TLSValid
		}
		if a.TCPReachable != b.TCPReachable {
			return a.TCPReachable
		}
		validScoreA := a.Score > 0 && !math.IsNaN(a.Score) && !math.IsInf(a.Score, 0)
		validScoreB := b.Score > 0 && !math.IsNaN(b.Score) && !math.IsInf(b.Score, 0)
		if validScoreA != validScoreB {
			return validScoreA
		}
		if validScoreA && a.Score != b.Score {
			return a.Score < b.Score
		}
		validLatA := a.TCPLatencyMs > 0 && !math.IsNaN(a.TCPLatencyMs) && !math.IsInf(a.TCPLatencyMs, 0)
		validLatB := b.TCPLatencyMs > 0 && !math.IsNaN(b.TCPLatencyMs) && !math.IsInf(b.TCPLatencyMs, 0)
		if validLatA != validLatB {
			return validLatA
		}
		if validLatA && a.TCPLatencyMs != b.TCPLatencyMs {
			return a.TCPLatencyMs < b.TCPLatencyMs
		}
		return a.IP < b.IP
	})

	for _, c := range rest {
		if len(out) >= limit {
			break
		}
		ip := strings.TrimSpace(c.IP)
		if ip != "" && seen[ip] {
			continue
		}
		if ip != "" {
			seen[ip] = true
		}
		out = append(out, c)
	}
	return out
}
