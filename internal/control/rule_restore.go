package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// A restore only accepts expanded, local custom rules. Pack import limits and
// formats remain separate. Keep the existing per-rule POST size bound.
const (
	maxRuleRestoreBytes = 5 << 20
	maxRuleJSONBytes    = 512 << 10
)

// Enforce the count before allocating a potentially much larger []v1.Rule.
// A byte limit alone still admits over a million tiny JSON objects.
type restoreRuleList []v1.Rule

func (rules *restoreRuleList) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errors.New("rules must be an array")
	}
	var list []v1.Rule
	var raw json.RawMessage
	for dec.More() {
		if len(list) >= catalog.MaxTotalOverlayRules {
			return fmt.Errorf("restore exceeds %d rules", catalog.MaxTotalOverlayRules)
		}
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		if len(raw) > maxRuleJSONBytes {
			return fmt.Errorf("rules[%d] exceeds the single-rule size limit", len(list))
		}
		one := json.NewDecoder(bytes.NewReader(raw))
		one.DisallowUnknownFields()
		var rule v1.Rule
		if err := one.Decode(&rule); err != nil {
			return fmt.Errorf("rules[%d]: %w", len(list), err)
		}
		list = append(list, rule)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*rules = list
	return nil
}

func (s *Server) handleRuleRestore(w http.ResponseWriter, r *http.Request) {
	if !s.checkMutationRate(w, r) {
		return
	}
	var req struct {
		ExpectedVersion int64           `json:"expectedVersion"`
		Rules           restoreRuleList `json:"rules"`
	}
	if err := decodeJSON(w, r, &req, maxRuleRestoreBytes); err != nil {
		writeAPIError(w, err)
		return
	}
	store := s.daemon.RuleStore()
	imported, total, ver, err := store.RestoreRules(r.Context(), v1.RuleRestoreRequest{
		ExpectedVersion: req.ExpectedVersion,
		Rules:           req.Rules,
	})
	if err != nil {
		if errors.Is(err, catalog.ErrRulesVersionConflict) {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeVersionConflict, err.Error(), false, map[string]any{"currentVersion": ver}))
		} else {
			writeAPIError(w, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil))
		}
		return
	}
	s.daemon.Planner().InvalidateAll()
	s.daemon.SyncProxyAllowlist()
	s.daemon.RecordAudit("rules.restore", "api", "ok", fmt.Sprintf("imported=%d total=%d version=%d", imported, total, ver), nil)
	rules, groups, current := store.Snapshot()
	s.daemon.Bus().Publish("rules.updated", "", v1.RulesResponse{Version: current, Rules: rules, Groups: groups})
	writeJSON(w, http.StatusOK, v1.RuleImportResponse{Version: ver, Imported: imported, Total: total})
}
