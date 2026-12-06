package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// CurrentSchemaVersion is the persisted state.json schema version.
const (
	CurrentSchemaVersion = 1
	maxStateFileBytes    = 16 << 20 // 16 MiB strict read cap for state.json
)

// ErrNewerSchemaVersion is returned when state.json was written by a newer Core version.
var ErrNewerSchemaVersion = errors.New("state file uses a newer unsupported schemaVersion")

// Document is the versioned persisted operational state of NetworkHelper-Core.
type Document struct {
	SchemaVersion      int                  `json:"schemaVersion"`
	UpdatedAt          time.Time            `json:"updatedAt"`
	LastAppliedAt      time.Time            `json:"lastAppliedAt,omitzero"`
	ActiveEntries      []v1.HostsEntry      `json:"activeEntries,omitempty"`
	OptimizedUpstreams map[string][]string  `json:"optimizedUpstreams,omitempty"`
	LastResults        []v1.RuleProbeResult `json:"lastResults,omitempty"`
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

// Load reads state.json. Missing or corrupt files return a fresh empty document
// alongside a diagnostic warning, while newer schema versions return ErrNewerSchemaVersion.
func (s *Store) Load() (Document, bool, error) {
	data, err := atomic.ReadBoundedRegularFile(s.path, maxStateFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return Document{SchemaVersion: CurrentSchemaVersion}, false, nil
		}
		return Document{SchemaVersion: CurrentSchemaVersion}, false, fmt.Errorf("read state file: %w", err)
	}
	if len(data) == 0 {
		return Document{SchemaVersion: CurrentSchemaVersion}, false, nil
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		// Corrupt state is non-fatal for reads, but callers are warned.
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

// Save atomically persists doc under an exclusive OS lock while enforcing the forward-compatibility version gate.
func (s *Store) Save(ctx context.Context, doc Document) error {
	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return err
	}
	defer h.Release()

	// Refuse to clobber a file created by a newer Core version.
	if existing, err := atomic.ReadBoundedRegularFile(s.path, maxStateFileBytes); err == nil && len(existing) > 0 {
		var probe struct {
			SchemaVersion int `json:"schemaVersion"`
		}
		if json.Unmarshal(existing, &probe) == nil && probe.SchemaVersion > CurrentSchemaVersion {
			return fmt.Errorf("%w: refusing overwrite of schemaVersion=%d", ErrNewerSchemaVersion, probe.SchemaVersion)
		}
	}

	doc.SchemaVersion = CurrentSchemaVersion
	doc.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	raw = append(raw, '\n')
	return atomic.WritePrivateFile(s.path, raw)
}
