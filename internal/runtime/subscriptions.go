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
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const subscriptionCheckInterval = 2 * time.Second

// SubscriptionManager manages CRUD, periodic cloud pulling, rule reconciliation,
// and optional auto-apply for subscription-based acceleration sources.
type SubscriptionManager struct {
	daemon *Daemon

	opMu    sync.Mutex
	bg      bgLoop
	mu      sync.Mutex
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

	m.bg.start(nil, func(ctx context.Context) {
		m.runLoop(ctx)
	})
}

// Stop halts the background subscription polling loop cleanly.
func (m *SubscriptionManager) Stop() {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.bg.stop(defaultLoopStopTimeout, nil)
}

func (m *SubscriptionManager) runLoop(ctx context.Context) {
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
			m.daemon.logs.Warn("subscriptions", fmt.Sprintf("Scheduled sync failed for %s: %v", sub.ID, err), map[string]any{"subscriptionId": sub.ID, "error": err.Error()})
		} else if res.Changed {
			m.daemon.logs.Info("subscriptions", fmt.Sprintf("Scheduled sync updated %s", sub.ID), map[string]any{"subscriptionId": sub.ID, "ruleCount": res.RuleCount, "applied": res.Applied})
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

func cloneCDNIPsMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func sanitizePackCDNCustomIPs(raw map[string][]string) (clean map[string][]string, unsupported []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := netprobe.NormalizeCDNProviderID(k); !ok {
			unsupported = append(unsupported, k)
		}
	}
	return netprobe.SanitizeCDNCustomIPs(raw), unsupported
}

func countPackCustomIPs(cfIPs []string, cdnIPs map[string][]string) int {
	total := 0
	cfSeen := make(map[string]bool, len(cfIPs)+len(cdnIPs[netprobe.CDNProviderCloudflare]))
	for _, ip := range netprobe.SanitizeCustomIPs(cfIPs) {
		if !cfSeen[ip] {
			cfSeen[ip] = true
			total++
		}
	}
	for _, pid := range netprobe.CDNProviderOrder() {
		ips := cdnIPs[pid]
		if pid == netprobe.CDNProviderCloudflare {
			for _, ip := range ips {
				if !cfSeen[ip] {
					cfSeen[ip] = true
					total++
				}
			}
			continue
		}
		total += len(ips)
	}
	return total
}

func (m *SubscriptionManager) syncPoolFromSubscription(sub v1.Subscription) {
	if !sub.Enabled {
		m.daemon.cfPool.SetSubscriptionIPs(sub.ID, nil)
		m.daemon.cfPool.SetSubscriptionCDNIPs(sub.ID, nil)
		m.daemon.cfPool.SetSubscriptionFeeds(sub.ID, nil)
		return
	}
	m.daemon.cfPool.SetSubscriptionIPs(sub.ID, sub.CachedCustomIPs)
	m.daemon.cfPool.SetSubscriptionCDNIPs(sub.ID, sub.CachedCDNCustomIPs)
	m.daemon.cfPool.SetSubscriptionFeeds(sub.ID, sub.CachedIPFeeds)
}

// Upsert creates or updates a subscription definition.
// Acquires the per-subscription exclusive sync lock so a concurrent SyncOne cannot race with updates.
func (m *SubscriptionManager) Upsert(ctx context.Context, sub v1.Subscription) (v1.SubscriptionsResponse, error) {
	id := strings.TrimSpace(sub.ID)
	if id != "" {
		if !m.beginSync(id) {
			return v1.SubscriptionsResponse{}, v1.NewAPIError(v1.ErrCodeJobBusy, "cannot update subscription while sync is in progress: "+id, true, nil)
		}
		defer m.endSync(id)
	}
	subs, ver, err := m.daemon.subStore.Upsert(ctx, sub)
	if err != nil {
		m.daemon.auditLog.Record("subscription.upsert", "api", "error", err.Error(), nil)
		return v1.SubscriptionsResponse{}, v1.NewAPIError(v1.ErrCodeValidationFailed, err.Error(), false, nil)
	}
	if saved, ok := m.daemon.subStore.Get(id); ok {
		m.syncPoolFromSubscription(saved)
	}
	m.daemon.auditLog.Record("subscription.upsert", "api", "ok", fmt.Sprintf("id=%s version=%d", id, ver), nil)
	resp := v1.SubscriptionsResponse{Version: ver, Subscriptions: subs}
	m.daemon.bus.Publish("subscriptions.updated", "", resp)
	return resp, nil
}

// Patch partially updates an existing subscription definition.
// Acquires the per-subscription exclusive sync lock so a concurrent SyncOne cannot resurrect mutated fields or rules.
func (m *SubscriptionManager) Patch(ctx context.Context, id string, patch v1.SubscriptionPatch) (v1.SubscriptionsResponse, error) {
	id = strings.TrimSpace(id)
	if id != "" {
		if !m.beginSync(id) {
			return v1.SubscriptionsResponse{}, v1.NewAPIError(v1.ErrCodeJobBusy, "cannot patch subscription while sync is in progress: "+id, true, nil)
		}
		defer m.endSync(id)
	}
	subs, ver, err := m.daemon.subStore.Patch(ctx, id, patch)
	if err != nil {
		code := v1.ErrCodeValidationFailed
		if errors.Is(err, catalog.ErrSubscriptionNotFound) {
			code = v1.ErrCodeNotFound
		}
		m.daemon.auditLog.Record("subscription.patch", "api", "error", err.Error(), nil)
		return v1.SubscriptionsResponse{}, v1.NewAPIError(code, err.Error(), false, nil)
	}
	if saved, ok := m.daemon.subStore.Get(id); ok {
		m.syncPoolFromSubscription(saved)
	}
	m.daemon.auditLog.Record("subscription.patch", "api", "ok", fmt.Sprintf("id=%s version=%d", id, ver), nil)
	resp := v1.SubscriptionsResponse{Version: ver, Subscriptions: subs}
	m.daemon.bus.Publish("subscriptions.updated", "", resp)
	return resp, nil
}

// Delete removes a subscription and optionally deletes all local rules owned by it.
// Holds the per-subscription exclusive sync lock across the entire delete transaction so a
// concurrent SyncOne can never race with Delete and resurrect rules or custom IPs.
func (m *SubscriptionManager) Delete(ctx context.Context, id string, removeRules bool) (v1.SubscriptionsResponse, error) {
	id = strings.TrimSpace(id)
	if !m.beginSync(id) {
		return v1.SubscriptionsResponse{}, v1.NewAPIError(v1.ErrCodeJobBusy, "cannot delete subscription while sync is in progress: "+id, true, nil)
	}
	defer m.endSync(id)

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
	m.daemon.cfPool.SetSubscriptionCDNIPs(id, nil)
	m.daemon.cfPool.SetSubscriptionFeeds(id, nil)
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
// updates any cloud edge IP pool entries & IP feeds, and optionally applies changes locally.
func (m *SubscriptionManager) SyncOne(ctx context.Context, id string, req v1.SubscriptionSyncRequest) (v1.SubscriptionSyncResult, error) {
	res, _, err := m.syncOneInternal(ctx, id, req, false)
	return res, err
}

func (m *SubscriptionManager) syncOneInternal(ctx context.Context, id string, req v1.SubscriptionSyncRequest, deferApply bool) (v1.SubscriptionSyncResult, bool, error) {
	start := time.Now()
	id = strings.TrimSpace(id)
	if !m.beginSync(id) {
		return v1.SubscriptionSyncResult{}, false, v1.NewAPIError(v1.ErrCodeJobBusy, "subscription sync or deletion already in progress for "+id, true, nil)
	}
	defer m.endSync(id)

	sub, ok := m.daemon.subStore.Get(id)
	if !ok {
		return v1.SubscriptionSyncResult{}, false, v1.NewAPIError(v1.ErrCodeNotFound, "subscription not found: "+id, false, nil)
	}
	if !sub.Enabled {
		m.daemon.cfPool.SetSubscriptionIPs(id, nil)
		m.daemon.cfPool.SetSubscriptionCDNIPs(id, nil)
		m.daemon.cfPool.SetSubscriptionFeeds(id, nil)
	}
	m.daemon.logs.Debug("subscriptions", fmt.Sprintf("Starting sync for subscription %s", id), map[string]any{
		"subscriptionId": id,
		"force":          req.Force,
		"apply":          req.Apply || sub.AutoApply,
	})

	now := time.Now().UTC()
	nextSync := time.Time{}
	if sub.Enabled && sub.UpdateIntervalSec > 0 {
		intervalSec := sub.UpdateIntervalSec
		if intervalSec < 60 {
			intervalSec = 60
		} else if intervalSec > 2592000 {
			intervalSec = 2592000
		}
		nextSync = now.Add(time.Duration(intervalSec) * time.Second)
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
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return v1.SubscriptionSyncResult{
				SubscriptionID: id,
				SyncedAt:       now,
				Error:          err.Error(),
			}, false, err
		}
		m.daemon.auditLog.Record("subscription.sync", "subscription:"+id, "error", err.Error(), nil)
		m.daemon.logs.Warn("subscriptions", fmt.Sprintf("Subscription %s sync failed", id), map[string]any{
			"subscriptionId": id,
			"durationMs":     time.Since(start).Milliseconds(),
			"error":          err.Error(),
		})
		if m.daemon.alerts != nil {
			m.daemon.alerts.Notify(
				"subscription_fail",
				id,
				"Subscription Sync Failed",
				fmt.Sprintf("Subscription %s failed to sync: %v", id, err),
				map[string]any{"subscriptionId": id, "error": err.Error()},
			)
		}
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
		}, false, v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), true, nil)
	}

	unchanged := notModified || (!req.Force && hashHex != "" && sub.LastHash != "" && hashHex == sub.LastHash)
	if unchanged {
		// Ensure persisted custom IPs & IP feeds remain hydrated in cfPool only when enabled.
		if sub.Enabled {
			if len(sub.CachedCustomIPs) > 0 {
				m.daemon.cfPool.SetSubscriptionIPs(id, sub.CachedCustomIPs)
			}
			if len(sub.CachedCDNCustomIPs) > 0 {
				m.daemon.cfPool.SetSubscriptionCDNIPs(id, sub.CachedCDNCustomIPs)
			}
			if len(sub.CachedIPFeeds) > 0 {
				_, _ = m.daemon.cfPool.RefreshSubscriptionFeeds(ctx, id, sub.CachedIPFeeds)
			}
		} else {
			m.daemon.cfPool.SetSubscriptionIPs(id, nil)
			m.daemon.cfPool.SetSubscriptionCDNIPs(id, nil)
			m.daemon.cfPool.SetSubscriptionFeeds(id, nil)
		}
		res := v1.SubscriptionSyncResult{
			SubscriptionID: id,
			Changed:        false,
			NotModified:    true,
			RuleCount:      sub.RuleCount,
			SyncedAt:       now,
		}
		wantsApply := sub.Enabled && req.Apply
		if wantsApply && !deferApply {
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
		m.daemon.logs.Debug("subscriptions", fmt.Sprintf("Subscription %s unchanged (not modified)", id), map[string]any{
			"subscriptionId": id,
			"notModified":    true,
			"ruleCount":      res.RuleCount,
			"applied":        res.Applied,
			"durationMs":     time.Since(start).Milliseconds(),
		})
		m.daemon.bus.Publish("subscription.synced", "", res)
		m.publishList()
		return res, wantsApply && deferApply, nil
	}

	cleanCDNIPs, unsupportedProviders := sanitizePackCDNCustomIPs(pack.CDNCustomIPs)
	if len(unsupportedProviders) > 0 {
		m.daemon.logs.Warn("subscriptions", fmt.Sprintf("Subscription %s ignored unsupported cdnCustomIPs providers: %s", id, strings.Join(unsupportedProviders, ", ")), map[string]any{
			"subscriptionId": id,
			"providers":      unsupportedProviders,
		})
	}

	if !sub.Enabled {
		// Disabled subscription: fetch succeeded and metadata is cached, but skip modifying active rules or hosts.
		recordSync(func(s *v1.Subscription) {
			s.LastSyncAt = now
			s.LastSuccessAt = now
			s.NextSyncAt = time.Time{}
			s.LastETag = etag
			s.LastHash = hashHex
			s.RuleCount = len(pack.Rules)
			s.CachedCustomIPs = append([]string(nil), pack.CloudflareCustomIPs...)
			s.CachedCDNCustomIPs = cloneCDNIPsMap(cleanCDNIPs)
			s.CachedIPFeeds = append([]string(nil), pack.IPFeeds...)
			s.LastError = ""
		})
		res := v1.SubscriptionSyncResult{
			SubscriptionID: id,
			Changed:        false,
			RuleCount:      len(pack.Rules),
			SyncedAt:       now,
		}
		m.daemon.bus.Publish("subscription.synced", "", res)
		m.publishList()
		return res, false, nil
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
		}, false, v1.NewAPIError(v1.ErrCodeValidationFailed, rerr.Error(), false, nil)
	}

	if sub.Enabled {
		m.daemon.cfPool.SetSubscriptionIPs(id, pack.CloudflareCustomIPs)
		m.daemon.cfPool.SetSubscriptionCDNIPs(id, cleanCDNIPs)
		_, feedWarnings := m.daemon.cfPool.RefreshSubscriptionFeeds(ctx, id, pack.IPFeeds)
		if len(feedWarnings) > 0 {
			m.daemon.logs.Warn("subscriptions", fmt.Sprintf("Subscription %s ipFeeds partial warnings: %s", id, strings.Join(feedWarnings, "; ")), nil)
		}
	} else {
		m.daemon.cfPool.SetSubscriptionIPs(id, nil)
		m.daemon.cfPool.SetSubscriptionCDNIPs(id, nil)
		m.daemon.cfPool.SetSubscriptionFeeds(id, nil)
	}
	m.daemon.planner.InvalidateAll()
	m.daemon.SyncProxyAllowlist()
	m.daemon.bus.Publish("rules.updated", "", v1.RulesResponse{Version: rver, Rules: rules, Groups: groups})

	res := v1.SubscriptionSyncResult{
		SubscriptionID: id,
		Changed:        true,
		RuleCount:      len(incoming),
		SyncedAt:       now,
	}

	wantsApply := sub.AutoApply || req.Apply
	if wantsApply && !deferApply {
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
		s.CachedCustomIPs = append([]string(nil), pack.CloudflareCustomIPs...)
		s.CachedCDNCustomIPs = cloneCDNIPsMap(cleanCDNIPs)
		s.CachedIPFeeds = append([]string(nil), pack.IPFeeds...)
		if res.Applied {
			s.LastAppliedAt = now
		}
		s.LastError = res.Error
	})

	m.daemon.auditLog.Record("subscription.sync", "subscription:"+id, "ok", fmt.Sprintf("rules=%d applied=%v", len(incoming), res.Applied), map[string]any{"sha256": hashHex})
	m.daemon.logs.Info("subscriptions", fmt.Sprintf("Synced subscription %s", id), map[string]any{
		"subscriptionId": id,
		"ruleCount":      len(incoming),
		"customIPs":      countPackCustomIPs(pack.CloudflareCustomIPs, cleanCDNIPs),
		"cdnProviders":   len(cleanCDNIPs),
		"ipFeeds":        len(pack.IPFeeds),
		"changed":        true,
		"applied":        res.Applied,
		"durationMs":     time.Since(start).Milliseconds(),
	})
	m.daemon.bus.Publish("subscription.synced", "", res)
	m.publishList()
	return res, wantsApply && deferApply, nil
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

	cleanCDNIPs, _ := sanitizePackCDNCustomIPs(pack.CDNCustomIPs)
	res := v1.SubscriptionPreviewResult{
		SubscriptionID: id,
		SHA256:         hashHex,
		IncomingRules:  len(pack.Rules),
		AddedIDs:       added,
		UpdatedIDs:     updated,
		RemovedIDs:     removed,
		CustomIPsCount: countPackCustomIPs(pack.CloudflareCustomIPs, cleanCDNIPs),
		CheckedAt:      time.Now().UTC(),
	}
	if sub.Ed25519PublicKey != "" {
		v := sigChecked
		res.SignatureValid = &v
	}
	return res, nil
}

// SyncAll synchronizes all enabled subscriptions sequentially and returns per-subscription results,
// coalescing any requested or autoApply hosts updates into at most one trailing DirectApply.
func (m *SubscriptionManager) SyncAll(ctx context.Context, req v1.SubscriptionSyncRequest) ([]v1.SubscriptionSyncResult, error) {
	subs, _ := m.daemon.subStore.Snapshot()
	results := make([]v1.SubscriptionSyncResult, 0, len(subs))
	var applyIdxs []int
	for _, sub := range subs {
		if !sub.Enabled {
			continue
		}
		res, wantsApply, err := m.syncOneInternal(ctx, sub.ID, req, true)
		if err != nil && res.Error == "" {
			res.SubscriptionID = sub.ID
			res.SyncedAt = time.Now().UTC()
			res.Error = err.Error()
		}
		if wantsApply {
			applyIdxs = append(applyIdxs, len(results))
		}
		results = append(results, res)
	}
	if len(applyIdxs) > 0 && ctx.Err() == nil {
		outcome, aerr := m.daemon.DirectApply(ctx, v1.ProbeJobRequest{Fresh: true, Source: "subscription:sync-all"}, nil)
		now := time.Now().UTC()
		for _, idx := range applyIdxs {
			subID := results[idx].SubscriptionID
			if aerr != nil {
				results[idx].Error = "apply failed: " + aerr.Error()
			} else {
				cp := outcome
				results[idx].Applied = true
				results[idx].ApplyOutcome = &cp
			}
			rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_, _, _ = m.daemon.subStore.RecordSync(rCtx, subID, func(s *v1.Subscription) {
				if results[idx].Applied {
					s.LastAppliedAt = now
				}
				s.LastError = results[idx].Error
			})
			cancel()
		}
		m.publishList()
	}
	return results, nil
}

func (m *SubscriptionManager) publishList() {
	subs, ver := m.daemon.subStore.Snapshot()
	m.daemon.bus.Publish("subscriptions.updated", "", v1.SubscriptionsResponse{Version: ver, Subscriptions: subs})
}
