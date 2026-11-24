package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const subscriptionCheckInterval = 2 * time.Second

// SubscriptionManager manages CRUD, periodic cloud pulling, rule reconciliation,
// and optional auto-apply for subscription-based acceleration sources.
type SubscriptionManager struct {
	daemon *Daemon

	opMu    sync.Mutex
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	doneCh  chan struct{}
	syncing map[string]bool
}

// NewSubscriptionManager constructs a SubscriptionManager bound to daemon.
func NewSubscriptionManager(d *Daemon) *SubscriptionManager {
	return &SubscriptionManager{
		daemon:  d,
		syncing: make(map[string]bool),
	}
}

// Start begins the lightweight background loop that checks for due subscriptions.
func (m *SubscriptionManager) Start() {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	myDone := make(chan struct{})
	m.running = true
	m.cancel = cancel
	m.doneCh = myDone
	m.mu.Unlock()

	go m.loop(ctx, myDone)
}

// Stop halts the background subscription polling loop cleanly.
func (m *SubscriptionManager) Stop() {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	cancel := m.cancel
	doneCh := m.doneCh
	m.running = false
	m.cancel = nil
	m.doneCh = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
		}
	}
}

func (m *SubscriptionManager) loop(ctx context.Context, myDone chan struct{}) {
	defer func() {
		m.mu.Lock()
		if m.doneCh == myDone {
			m.running = false
			m.cancel = nil
			m.doneCh = nil
		}
		m.mu.Unlock()
		close(myDone)
	}()

	ticker := time.NewTicker(subscriptionCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.syncDue(ctx)
		}
	}
}

func (m *SubscriptionManager) syncDue(ctx context.Context) {
	subs, _ := m.daemon.subStore.Snapshot()
	now := time.Now().UTC()
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		if !sub.Enabled || sub.UpdateIntervalSec <= 0 {
			continue
		}
		if !sub.NextSyncAt.IsZero() && now.Before(sub.NextSyncAt) {
			continue
		}
		if m.isSyncing(sub.ID) {
			continue
		}
		res, err := m.SyncOne(ctx, sub.ID, v1.SubscriptionSyncRequest{})
		if err != nil {
			m.daemon.logs.Warn("subscriptions", fmt.Sprintf("Scheduled sync failed for %s: %v", sub.ID, err), nil)
		} else if res.Changed {
			m.daemon.logs.Info("subscriptions", fmt.Sprintf("Scheduled sync updated %s (%d rules, applied=%v)", sub.ID, res.RuleCount, res.Applied), nil)
		}
	}
}

func (m *SubscriptionManager) isSyncing(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncing[id]
}

func (m *SubscriptionManager) beginSync(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.syncing[id] {
		return false
	}
	m.syncing[id] = true
	return true
}

func (m *SubscriptionManager) endSync(id string) {
	m.mu.Lock()
	delete(m.syncing, id)
	m.mu.Unlock()
}

// List returns all configured subscriptions and the store version.
func (m *SubscriptionManager) List() v1.SubscriptionsResponse {
	subs, ver := m.daemon.subStore.Snapshot()
	return v1.SubscriptionsResponse{Version: ver, Subscriptions: subs}
}

// Upsert creates or updates a subscription definition.
func (m *SubscriptionManager) Upsert(ctx context.Context, sub v1.Subscription) (v1.SubscriptionsResponse, error) {
	subs, ver, err := m.daemon.subStore.Upsert(ctx, sub)
	if err != nil {
		m.daemon.auditLog.Record("subscription.upsert", "api", "error", err.Error(), nil)
		return v1.SubscriptionsResponse{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}
	m.daemon.auditLog.Record("subscription.upsert", "api", "ok", fmt.Sprintf("id=%s version=%d", sub.ID, ver), nil)
	resp := v1.SubscriptionsResponse{Version: ver, Subscriptions: subs}
	m.daemon.bus.Publish("subscriptions.updated", "", resp)
	return resp, nil
}

// Patch partially updates an existing subscription definition.
func (m *SubscriptionManager) Patch(ctx context.Context, id string, patch v1.SubscriptionPatch) (v1.SubscriptionsResponse, error) {
	subs, ver, err := m.daemon.subStore.Patch(ctx, id, patch)
	if err != nil {
		code := v1.ErrCodeValidationFailed
		if errors.Is(err, catalog.ErrSubscriptionNotFound) {
			code = v1.ErrCodeNotFound
		}
		m.daemon.auditLog.Record("subscription.patch", "api", "error", err.Error(), nil)
		return v1.SubscriptionsResponse{}, v1.NewAPIError(code, err.Error(), false, nil)
	}
	m.daemon.auditLog.Record("subscription.patch", "api", "ok", fmt.Sprintf("id=%s version=%d", id, ver), nil)
	resp := v1.SubscriptionsResponse{Version: ver, Subscriptions: subs}
	m.daemon.bus.Publish("subscriptions.updated", "", resp)
	return resp, nil
}

// Delete removes a subscription and optionally deletes all local rules owned by it.
func (m *SubscriptionManager) Delete(ctx context.Context, id string, removeRules bool) (v1.SubscriptionsResponse, error) {
	id = strings.TrimSpace(id)
	if m.isSyncing(id) {
		return v1.SubscriptionsResponse{}, v1.NewAPIError(v1.ErrCodeJobBusy, "cannot delete subscription while sync is in progress: "+id, true, nil)
	}
	subs, ver, err := m.daemon.subStore.Delete(ctx, id)
	if err != nil {
		code := v1.ErrCodeValidationFailed
		if errors.Is(err, catalog.ErrSubscriptionNotFound) {
			code = v1.ErrCodeNotFound
		}
		m.daemon.auditLog.Record("subscription.delete", "api", "error", err.Error(), nil)
		return v1.SubscriptionsResponse{}, v1.NewAPIError(code, err.Error(), false, nil)
	}
	m.daemon.cfPool.SetSubscriptionIPs(id, nil)
	if removeRules {
		rules, groups, rver, rerr := m.daemon.ruleStore.DeleteSubscriptionRules(ctx, id)
		if rerr != nil {
			m.daemon.logs.Warn("subscriptions", fmt.Sprintf("Failed to delete rules owned by removed subscription %s: %v", id, rerr), nil)
			m.daemon.auditLog.Record("subscription.delete", "api", "partial", fmt.Sprintf("id=%s removeRulesErr=%v", id, rerr), nil)
		} else {
			m.daemon.planner.InvalidateAll()
			m.daemon.SyncProxyAllowlist()
			m.daemon.bus.Publish("rules.updated", "", v1.RulesResponse{Version: rver, Rules: rules, Groups: groups})
		}
	}
	m.daemon.auditLog.Record("subscription.delete", "api", "ok", fmt.Sprintf("id=%s removeRules=%v", id, removeRules), nil)
	resp := v1.SubscriptionsResponse{Version: ver, Subscriptions: subs}
	m.daemon.bus.Publish("subscriptions.updated", "", resp)
	return resp, nil
}

// SyncOne pulls cloud configuration from subscription id, reconciles its local rules,
// updates any cloud edge IP pool entries, and optionally applies changes locally.
func (m *SubscriptionManager) SyncOne(ctx context.Context, id string, req v1.SubscriptionSyncRequest) (v1.SubscriptionSyncResult, error) {
	id = strings.TrimSpace(id)
	sub, ok := m.daemon.subStore.Get(id)
	if !ok {
		return v1.SubscriptionSyncResult{}, v1.NewAPIError(v1.ErrCodeNotFound, "subscription not found: "+id, false, nil)
	}
	if !m.beginSync(id) {
		return v1.SubscriptionSyncResult{}, v1.NewAPIError(v1.ErrCodeJobBusy, "subscription sync already in progress for "+id, true, nil)
	}
	defer m.endSync(id)

	now := time.Now().UTC()
	nextSync := time.Time{}
	if sub.Enabled && sub.UpdateIntervalSec > 0 {
		nextSync = now.Add(time.Duration(sub.UpdateIntervalSec) * time.Second)
	}

	ifNoneMatch := sub.LastETag
	if req.Force {
		ifNoneMatch = ""
	}

	recordSync := func(fn func(*v1.Subscription)) {
		rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _, _ = m.daemon.subStore.RecordSync(rCtx, id, fn)
	}

	pack, etag, hashHex, _, notModified, err := catalog.FetchCloudPackURLVerified(ctx, sub.URL, ifNoneMatch, catalog.PackVerifyOptions{
		ExpectedSHA256:   sub.ExpectedSHA256,
		Ed25519PublicKey: sub.Ed25519PublicKey,
		Signature:        sub.Signature,
	})
	if err != nil {
		m.daemon.auditLog.Record("subscription.sync", "subscription:"+id, "error", err.Error(), nil)
		recordSync(func(s *v1.Subscription) {
			s.LastSyncAt = now
			s.NextSyncAt = nextSync
			s.LastError = err.Error()
		})
		m.publishList()
		return v1.SubscriptionSyncResult{
			SubscriptionID: id,
			SyncedAt:       now,
			Error:          err.Error(),
		}, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), true, nil)
	}

	unchanged := notModified || (!req.Force && hashHex != "" && sub.LastHash != "" && hashHex == sub.LastHash)
	if unchanged {
		res := v1.SubscriptionSyncResult{
			SubscriptionID: id,
			Changed:        false,
			NotModified:    true,
			RuleCount:      sub.RuleCount,
			SyncedAt:       now,
		}
		if req.Apply {
			outcome, aerr := m.daemon.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "subscription:" + id}, nil)
			if aerr != nil {
				res.Error = "apply failed: " + aerr.Error()
			} else {
				res.Applied = true
				res.ApplyOutcome = &outcome
			}
		}
		recordSync(func(s *v1.Subscription) {
			s.LastSyncAt = now
			s.LastSuccessAt = now
			s.NextSyncAt = nextSync
			if etag != "" {
				s.LastETag = etag
			}
			if res.Applied {
				s.LastAppliedAt = now
			}
			s.LastError = res.Error
		})
		m.daemon.bus.Publish("subscription.synced", "", res)
		m.publishList()
		return res, nil
	}

	// Prepare incoming rules with optional group prefix and subscription ownership.
	incoming := make([]v1.Rule, len(pack.Rules))
	for i, r := range pack.Rules {
		if sub.GroupPrefix != "" {
			if r.Group == "" {
				r.Group = sub.GroupPrefix
			} else if r.Group != sub.GroupPrefix && !strings.HasPrefix(r.Group, sub.GroupPrefix+"/") {
				r.Group = sub.GroupPrefix + "/" + r.Group
			}
		}
		r.SubscriptionID = id
		incoming[i] = r
	}

	// Re-verify subscription still exists before committing remote rules/IPs (prevents resurrection after Delete).
	if _, stillExists := m.daemon.subStore.Get(id); !stillExists {
		return v1.SubscriptionSyncResult{
			SubscriptionID: id,
			SyncedAt:       now,
			Error:          "subscription was deleted during sync",
		}, v1.NewAPIError(v1.ErrCodeNotFound, "subscription deleted during sync: "+id, false, nil)
	}

	rules, groups, rver, rerr := m.daemon.ruleStore.ReplaceSubscriptionRules(ctx, id, incoming)
	if rerr != nil {
		recordSync(func(s *v1.Subscription) {
			s.LastSyncAt = now
			s.NextSyncAt = nextSync
			s.LastError = rerr.Error()
		})
		m.publishList()
		return v1.SubscriptionSyncResult{
			SubscriptionID: id,
			SyncedAt:       now,
			Error:          rerr.Error(),
		}, v1.NewAPIError(v1.ErrCodeValidationFailed, rerr.Error(), false, nil)
	}

	m.daemon.cfPool.SetSubscriptionIPs(id, pack.CloudflareCustomIPs)
	m.daemon.planner.InvalidateAll()
	m.daemon.SyncProxyAllowlist()
	m.daemon.bus.Publish("rules.updated", "", v1.RulesResponse{Version: rver, Rules: rules, Groups: groups})

	res := v1.SubscriptionSyncResult{
		SubscriptionID: id,
		Changed:        true,
		RuleCount:      len(incoming),
		SyncedAt:       now,
	}

	if sub.AutoApply || req.Apply {
		outcome, aerr := m.daemon.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "subscription:" + id}, nil)
		if aerr != nil {
			res.Error = "rules synced, local apply failed: " + aerr.Error()
		} else {
			res.Applied = true
			res.ApplyOutcome = &outcome
		}
	}

	recordSync(func(s *v1.Subscription) {
		s.LastSyncAt = now
		s.LastSuccessAt = now
		s.NextSyncAt = nextSync
		s.LastETag = etag
		s.LastHash = hashHex
		s.RuleCount = len(incoming)
		if res.Applied {
			s.LastAppliedAt = now
		}
		s.LastError = res.Error
	})

	m.daemon.auditLog.Record("subscription.sync", "subscription:"+id, "ok", fmt.Sprintf("rules=%d applied=%v", len(incoming), res.Applied), map[string]any{"sha256": hashHex})
	m.daemon.logs.Info("subscriptions", fmt.Sprintf("Synced subscription %s (%d rules, changed=true, applied=%v)", id, len(incoming), res.Applied), nil)
	m.daemon.bus.Publish("subscription.synced", "", res)
	m.publishList()
	return res, nil
}

// Preview performs a dry-run pull + cryptographic verification of subscription id and returns
// the added/updated/removed rule IDs without modifying the local catalog or hosts file.
func (m *SubscriptionManager) Preview(ctx context.Context, id string) (v1.SubscriptionPreviewResult, error) {
	id = strings.TrimSpace(id)
	sub, ok := m.daemon.subStore.Get(id)
	if !ok {
		return v1.SubscriptionPreviewResult{}, v1.NewAPIError(v1.ErrCodeNotFound, "subscription not found: "+id, false, nil)
	}
	pack, _, hashHex, sigChecked, _, err := catalog.FetchCloudPackURLVerified(ctx, sub.URL, "", catalog.PackVerifyOptions{
		ExpectedSHA256:   sub.ExpectedSHA256,
		Ed25519PublicKey: sub.Ed25519PublicKey,
		Signature:        sub.Signature,
	})
	if err != nil {
		return v1.SubscriptionPreviewResult{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), true, nil)
	}

	existingRules, _, _ := m.daemon.ruleStore.Snapshot()
	owned := map[string]v1.Rule{}
	for _, r := range existingRules {
		if r.SubscriptionID == id {
			owned[r.ID] = r
		}
	}

	incomingSet := map[string]bool{}
	var added, updated, removed []string
	for _, r := range pack.Rules {
		incomingSet[r.ID] = true
		if _, exists := owned[r.ID]; exists {
			updated = append(updated, r.ID)
		} else {
			added = append(added, r.ID)
		}
	}
	for oldID := range owned {
		if !incomingSet[oldID] {
			removed = append(removed, oldID)
		}
	}
	sort.Strings(added)
	sort.Strings(updated)
	sort.Strings(removed)

	res := v1.SubscriptionPreviewResult{
		SubscriptionID: id,
		SHA256:         hashHex,
		IncomingRules:  len(pack.Rules),
		AddedIDs:       added,
		UpdatedIDs:     updated,
		RemovedIDs:     removed,
		CustomIPsCount: len(pack.CloudflareCustomIPs),
		CheckedAt:      time.Now().UTC(),
	}
	if sub.Ed25519PublicKey != "" {
		v := sigChecked
		res.SignatureValid = &v
	}
	return res, nil
}

// SyncAll synchronizes all enabled subscriptions sequentially and returns per-subscription results.
func (m *SubscriptionManager) SyncAll(ctx context.Context, req v1.SubscriptionSyncRequest) ([]v1.SubscriptionSyncResult, error) {
	subs, _ := m.daemon.subStore.Snapshot()
	results := make([]v1.SubscriptionSyncResult, 0, len(subs))
	for _, sub := range subs {
		if !sub.Enabled {
			continue
		}
		res, err := m.SyncOne(ctx, sub.ID, req)
		if err != nil && res.Error == "" {
			res.SubscriptionID = sub.ID
			res.SyncedAt = time.Now().UTC()
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	return results, nil
}

func (m *SubscriptionManager) publishList() {
	subs, ver := m.daemon.subStore.Snapshot()
	m.daemon.bus.Publish("subscriptions.updated", "", v1.SubscriptionsResponse{Version: ver, Subscriptions: subs})
}
