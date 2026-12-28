package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	DefaultPlanTTL = 5 * time.Minute
	maxStoredPlans = 16
)

// PlanRegistry stores single-use, time-bounded hosts apply previews bound to config/rules/hosts versions.
type PlanRegistry struct {
	mu    sync.Mutex
	ttl   time.Duration
	plans map[string]*v1.ApplyPlan
}

// NewPlanRegistry constructs a PlanRegistry with the given TTL (defaults to 5 minutes).
func NewPlanRegistry(ttl time.Duration) *PlanRegistry {
	if ttl <= 0 {
		ttl = DefaultPlanTTL
	}
	return &PlanRegistry{
		ttl:   ttl,
		plans: make(map[string]*v1.ApplyPlan),
	}
}

// Store saves a newly generated preview plan and assigns its ID and expiration timestamp.
func (p *PlanRegistry) Store(plan v1.ApplyPlan) v1.ApplyPlan {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failure generating plan id: %v", err))
	}
	now := time.Now().UTC()
	plan.PlanID = "plan-" + hex.EncodeToString(b[:])
	plan.CreatedAt = now
	plan.ExpiresAt = now.Add(p.ttl)
	plan.Consumed = false

	p.mu.Lock()
	p.pruneLocked(now)
	for len(p.plans) >= maxStoredPlans {
		var oldestID string
		var oldestTime time.Time
		for id, pl := range p.plans {
			if oldestID == "" || pl.CreatedAt.Before(oldestTime) {
				oldestID = id
				oldestTime = pl.CreatedAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(p.plans, oldestID)
	}
	cp := plan
	cp.SelectedRuleIDs = slices.Clone(plan.SelectedRuleIDs)
	p.plans[plan.PlanID] = &cp
	p.mu.Unlock()
	return plan
}

// Get returns a non-expired preview plan if it exists.
func (p *PlanRegistry) Get(planID string) (v1.ApplyPlan, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pl, ok := p.plans[planID]
	if !ok {
		return v1.ApplyPlan{}, false
	}
	if time.Now().UTC().After(pl.ExpiresAt) {
		delete(p.plans, planID)
		return v1.ApplyPlan{}, false
	}
	cp := *pl
	cp.SelectedRuleIDs = slices.Clone(pl.SelectedRuleIDs)
	return cp, true
}

// ValidateForCommit validates TTL, single-use status, and config/rules version match without marking consumed.
func (p *PlanRegistry) ValidateForCommit(planID string, curConfigVer, curRulesVer int64) (v1.ApplyPlan, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.validateLocked(planID, curConfigVer, curRulesVer, false)
}

// MarkConsumed marks planID as consumed after a commit succeeds.
func (p *PlanRegistry) MarkConsumed(planID string) {
	p.mu.Lock()
	if pl, ok := p.plans[planID]; ok {
		pl.Consumed = true
	}
	p.mu.Unlock()
}

// Consume atomically validates TTL, single-use status, and config/rules version match,
// marking the plan consumed so concurrent duplicate commits are rejected.
func (p *PlanRegistry) Consume(planID string, curConfigVer, curRulesVer int64) (v1.ApplyPlan, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.validateLocked(planID, curConfigVer, curRulesVer, true)
}

func (p *PlanRegistry) validateLocked(planID string, curConfigVer, curRulesVer int64, markConsumed bool) (v1.ApplyPlan, error) {
	pl, ok := p.plans[planID]
	if !ok {
		return v1.ApplyPlan{}, v1.NewAPIError(v1.ErrCodeNotFound, "preview plan not found", false, nil)
	}
	if pl.Consumed {
		return v1.ApplyPlan{}, v1.NewAPIError(v1.ErrCodePlanConflict, "preview plan was already committed", false, nil)
	}
	if time.Now().UTC().After(pl.ExpiresAt) {
		delete(p.plans, planID)
		return v1.ApplyPlan{}, v1.NewAPIError(v1.ErrCodePlanExpired, "preview plan has expired; generate a new preview", false, nil)
	}
	if pl.ConfigVersion != curConfigVer || pl.RulesVersion != curRulesVer {
		return v1.ApplyPlan{}, v1.NewAPIError(v1.ErrCodePlanConflict, "config or rules changed since preview was generated", false, map[string]any{
			"planConfigVersion":    pl.ConfigVersion,
			"currentConfigVersion": curConfigVer,
			"planRulesVersion":     pl.RulesVersion,
			"currentRulesVersion":  curRulesVer,
		})
	}
	if markConsumed {
		pl.Consumed = true
	}
	cp := *pl
	cp.SelectedRuleIDs = slices.Clone(pl.SelectedRuleIDs)
	return cp, nil
}

// InvalidateAll clears all unconsumed plans when config, rules, or hosts change,
// retaining TTL-bounded consumed tombstones (stripped of heavy slices) so duplicate
// re-commits reliably return 409 PLAN_CONFLICT instead of 404 NOT_FOUND.
func (p *PlanRegistry) InvalidateAll() {
	now := time.Now().UTC()
	p.mu.Lock()
	for id, pl := range p.plans {
		if pl.Consumed && !now.After(pl.ExpiresAt) {
			pl.Entries = nil
			pl.SelectedRuleIDs = nil
			pl.Changes = nil
			pl.Results = nil
			pl.SkippedRules = nil
			pl.Warnings = nil
			continue
		}
		delete(p.plans, id)
	}
	p.mu.Unlock()
}

func (p *PlanRegistry) pruneLocked(now time.Time) {
	for id, pl := range p.plans {
		if now.After(pl.ExpiresAt) {
			delete(p.plans, id)
		}
	}
}
