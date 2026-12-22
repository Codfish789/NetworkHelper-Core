package catalog

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/netprobe"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

// ErrSubscriptionNotFound indicates the target subscription ID does not exist.
var ErrSubscriptionNotFound = errors.New("subscription not found")

const (
	MaxSubscriptions       = 64
	MaxSubscriptionNameLen = 128
	MaxGroupPrefixLen      = 64
	maxSubscriptionIPFeeds = 16
)

// maxSubscriptionsBytes is the strict read/write cap for subscriptions.yaml (overridable in package tests).
var maxSubscriptionsBytes int64 = 8 << 20

// ValidateSubscription enforces strict schema and URL safety checks on a subscription.
func ValidateSubscription(sub v1.Subscription) error {
	id := strings.TrimSpace(sub.ID)
	if !SafeIdentifierRe.MatchString(id) {
		return fmt.Errorf("subscription id %q must match ^[A-Za-z0-9._-]{1,64}$", id)
	}
	if len(sub.Name) > MaxSubscriptionNameLen {
		return fmt.Errorf("subscription %q name exceeds maximum length of %d bytes", id, MaxSubscriptionNameLen)
	}
	if len(sub.GroupPrefix) > MaxGroupPrefixLen {
		return fmt.Errorf("subscription %q groupPrefix exceeds maximum length of %d bytes", id, MaxGroupPrefixLen)
	}
	if _, err := netguard.ValidateOutboundURL(sub.URL, false); err != nil {
		return fmt.Errorf("subscription %q invalid url: %w", id, err)
	}
	if sub.UpdateIntervalSec < 0 {
		return fmt.Errorf("subscription %q updateIntervalSec cannot be negative", id)
	}
	if sub.UpdateIntervalSec > 0 && (sub.UpdateIntervalSec < 60 || sub.UpdateIntervalSec > 2592000) {
		return fmt.Errorf("subscription %q updateIntervalSec must be 0 or between 60 and 2592000 seconds", id)
	}
	if exp := strings.TrimSpace(sub.ExpectedSHA256); exp != "" {
		if b, err := hex.DecodeString(exp); err != nil || len(b) != 32 {
			return fmt.Errorf("subscription %q expectedSha256 must be a 64-character hex string", id)
		}
	}
	if pub := strings.TrimSpace(sub.Ed25519PublicKey); pub != "" {
		if _, err := decodeKeyOrSig(pub, 32); err != nil {
			return fmt.Errorf("subscription %q invalid ed25519PublicKey: %w", id, err)
		}
	}
	if sig := strings.TrimSpace(sub.Signature); sig != "" {
		if strings.TrimSpace(sub.Ed25519PublicKey) == "" {
			return fmt.Errorf("subscription %q sets signature without ed25519PublicKey", id)
		}
		if _, err := decodeKeyOrSig(sig, 64); err != nil {
			return fmt.Errorf("subscription %q invalid signature: %w", id, err)
		}
	}
	return nil
}

func normalizeSubscription(sub *v1.Subscription) {
	sub.ID = strings.TrimSpace(sub.ID)
	sub.Name = strings.TrimSpace(sub.Name)
	if sub.Name == "" {
		sub.Name = sub.ID
	}
	sub.URL = strings.TrimSpace(sub.URL)
	sub.GroupPrefix = strings.TrimSpace(sub.GroupPrefix)
	sub.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(sub.ExpectedSHA256))
	sub.Ed25519PublicKey = strings.TrimSpace(sub.Ed25519PublicKey)
	sub.Signature = strings.TrimSpace(sub.Signature)

	if len(sub.CachedCustomIPs) > 0 {
		seen := make(map[string]bool, len(sub.CachedCustomIPs))
		cleanIPs := make([]string, 0, len(sub.CachedCustomIPs))
		for _, raw := range sub.CachedCustomIPs {
			if len(cleanIPs) >= MaxCustomIPsPerPack {
				break
			}
			if norm, ok := netguard.ParseRoutablePublicIP(raw); ok && !seen[norm] {
				seen[norm] = true
				cleanIPs = append(cleanIPs, norm)
			}
		}
		sub.CachedCustomIPs = cleanIPs
	}
	sub.CachedCDNCustomIPs = netprobe.SanitizeCDNCustomIPs(sub.CachedCDNCustomIPs)
	if len(sub.CachedIPFeeds) > 0 {
		seen := make(map[string]bool, len(sub.CachedIPFeeds))
		cleanFeeds := make([]string, 0, len(sub.CachedIPFeeds))
		for _, raw := range sub.CachedIPFeeds {
			if len(cleanFeeds) >= maxSubscriptionIPFeeds {
				break
			}
			u := strings.TrimSpace(raw)
			if u == "" || seen[u] {
				continue
			}
			if _, err := netguard.ValidateOutboundURL(u, false); err != nil {
				continue
			}
			seen[u] = true
			cleanFeeds = append(cleanFeeds, u)
		}
		sub.CachedIPFeeds = cleanFeeds
	}
}

// SubscriptionStore manages transactional persistence of cloud subscription sources in subscriptions.yaml.
type SubscriptionStore struct {
	mu      sync.RWMutex
	path    string
	version int64
	items   []v1.Subscription
}

// OpenSubscriptionStore loads subscriptions.yaml (or starts empty if absent).
func OpenSubscriptionStore(path string) (*SubscriptionStore, error) {
	items, err := loadSubscriptions(path)
	if err != nil {
		return nil, err
	}
	return &SubscriptionStore{
		path:    path,
		version: 1,
		items:   items,
	}, nil
}

// Path returns the subscriptions.yaml path.
func (s *SubscriptionStore) Path() string { return s.path }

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

func cloneSubscription(s v1.Subscription) v1.Subscription {
	s.CachedCustomIPs = append([]string(nil), s.CachedCustomIPs...)
	s.CachedCDNCustomIPs = cloneCDNIPsMap(s.CachedCDNCustomIPs)
	s.CachedIPFeeds = append([]string(nil), s.CachedIPFeeds...)
	return s
}

// Snapshot returns a copy of all subscriptions and the current store version.
func (s *SubscriptionStore) Snapshot() ([]v1.Subscription, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make([]v1.Subscription, len(s.items))
	for i, it := range s.items {
		cp[i] = cloneSubscription(it)
	}
	return cp, s.version
}

// Get returns one subscription by ID.
func (s *SubscriptionStore) Get(id string) (v1.Subscription, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id = strings.TrimSpace(id)
	for _, it := range s.items {
		if it.ID == id {
			return cloneSubscription(it), true
		}
	}
	return v1.Subscription{}, false
}

// Upsert inserts or replaces a subscription by ID, unconditionally stripping caller-supplied
// server-managed sync metadata/caches and preserving existing server metadata only when URL,
// verification pins, and groupPrefix are unchanged.
func (s *SubscriptionStore) Upsert(ctx context.Context, sub v1.Subscription) ([]v1.Subscription, int64, error) {
	// Unconditionally zero all server-managed fields so callers can never forge sync metadata or inject unvalidated feeds/IPs.
	sub.LastSyncAt = time.Time{}
	sub.LastSuccessAt = time.Time{}
	sub.LastAppliedAt = time.Time{}
	sub.NextSyncAt = time.Time{}
	sub.LastETag = ""
	sub.LastHash = ""
	sub.RuleCount = 0
	sub.CachedCustomIPs = nil
	sub.CachedCDNCustomIPs = nil
	sub.CachedIPFeeds = nil
	sub.LastError = ""

	normalizeSubscription(&sub)
	if err := ValidateSubscription(sub); err != nil {
		return nil, 0, err
	}
	return s.transact(ctx, func(list []v1.Subscription) ([]v1.Subscription, error) {
		now := time.Now().UTC()
		for i := range list {
			if list[i].ID == sub.ID {
				prev := list[i]
				// Only preserve ETag/hash cache when URL, verification pins, and groupPrefix are all unchanged.
				if prev.URL == sub.URL &&
					prev.ExpectedSHA256 == sub.ExpectedSHA256 &&
					prev.Ed25519PublicKey == sub.Ed25519PublicKey &&
					prev.Signature == sub.Signature &&
					prev.GroupPrefix == sub.GroupPrefix {
					sub.LastSyncAt = prev.LastSyncAt
					sub.LastSuccessAt = prev.LastSuccessAt
					sub.LastAppliedAt = prev.LastAppliedAt
					sub.LastETag = prev.LastETag
					sub.LastHash = prev.LastHash
					sub.RuleCount = prev.RuleCount
					sub.CachedCustomIPs = append([]string(nil), prev.CachedCustomIPs...)
					sub.CachedCDNCustomIPs = cloneCDNIPsMap(prev.CachedCDNCustomIPs)
					sub.CachedIPFeeds = append([]string(nil), prev.CachedIPFeeds...)
					sub.LastError = prev.LastError
				}
				if sub.Enabled && sub.UpdateIntervalSec > 0 {
					sub.NextSyncAt = now.Add(time.Duration(sub.UpdateIntervalSec) * time.Second)
				} else {
					sub.NextSyncAt = time.Time{}
				}
				list[i] = sub
				return list, nil
			}
		}
		if len(list) >= MaxSubscriptions {
			return nil, fmt.Errorf("subscription count exceeds maximum of %d", MaxSubscriptions)
		}
		if sub.Enabled && sub.UpdateIntervalSec > 0 {
			sub.NextSyncAt = now.Add(time.Duration(sub.UpdateIntervalSec) * time.Second)
		}
		return append(list, sub), nil
	})
}

// Patch partially updates an existing subscription by ID.
func (s *SubscriptionStore) Patch(ctx context.Context, id string, p v1.SubscriptionPatch) ([]v1.Subscription, int64, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, 0, fmt.Errorf("empty subscription id")
	}
	return s.transact(ctx, func(list []v1.Subscription) ([]v1.Subscription, error) {
		for i := range list {
			if list[i].ID != id {
				continue
			}
			cur := list[i]
			invalidateCache := false
			urlChanged := false
			if p.Name != nil {
				cur.Name = *p.Name
			}
			if p.URL != nil {
				newURL := strings.TrimSpace(*p.URL)
				if newURL != cur.URL {
					invalidateCache = true
					urlChanged = true
					cur.URL = newURL
				}
			}
			if p.Enabled != nil {
				cur.Enabled = *p.Enabled
			}
			if p.UpdateIntervalSec != nil {
				cur.UpdateIntervalSec = *p.UpdateIntervalSec
			}
			if p.AutoApply != nil {
				cur.AutoApply = *p.AutoApply
			}
			if p.GroupPrefix != nil && strings.TrimSpace(*p.GroupPrefix) != cur.GroupPrefix {
				invalidateCache = true
				cur.GroupPrefix = *p.GroupPrefix
			}
			if p.ExpectedSHA256 != nil && !strings.EqualFold(strings.TrimSpace(*p.ExpectedSHA256), cur.ExpectedSHA256) {
				invalidateCache = true
				cur.ExpectedSHA256 = *p.ExpectedSHA256
			}
			if p.Ed25519PublicKey != nil && strings.TrimSpace(*p.Ed25519PublicKey) != cur.Ed25519PublicKey {
				invalidateCache = true
				cur.Ed25519PublicKey = *p.Ed25519PublicKey
			}
			if p.Signature != nil && strings.TrimSpace(*p.Signature) != cur.Signature {
				invalidateCache = true
				cur.Signature = *p.Signature
			}
			normalizeSubscription(&cur)
			if err := ValidateSubscription(cur); err != nil {
				return nil, err
			}
			if invalidateCache {
				cur.LastETag = ""
				cur.LastHash = ""
				if urlChanged {
					cur.CachedCustomIPs = nil
					cur.CachedCDNCustomIPs = nil
					cur.CachedIPFeeds = nil
				}
			}
			if cur.Enabled && cur.UpdateIntervalSec > 0 {
				if cur.NextSyncAt.IsZero() || p.UpdateIntervalSec != nil || (p.Enabled != nil && *p.Enabled) {
					cur.NextSyncAt = time.Now().UTC().Add(time.Duration(cur.UpdateIntervalSec) * time.Second)
				}
			} else {
				cur.NextSyncAt = time.Time{}
			}
			list[i] = cur
			return list, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrSubscriptionNotFound, id)
	})
}

// Delete removes a subscription entry by ID.
func (s *SubscriptionStore) Delete(ctx context.Context, id string) ([]v1.Subscription, int64, error) {
	id = strings.TrimSpace(id)
	return s.transact(ctx, func(list []v1.Subscription) ([]v1.Subscription, error) {
		out := make([]v1.Subscription, 0, len(list))
		found := false
		for _, it := range list {
			if it.ID == id {
				found = true
				continue
			}
			out = append(out, it)
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrSubscriptionNotFound, id)
		}
		return out, nil
	})
}

// RecordSync updates runtime sync metadata on a subscription transactionally.
func (s *SubscriptionStore) RecordSync(ctx context.Context, id string, mutate func(*v1.Subscription)) (v1.Subscription, int64, error) {
	id = strings.TrimSpace(id)
	var updated v1.Subscription
	_, ver, err := s.transact(ctx, func(list []v1.Subscription) ([]v1.Subscription, error) {
		for i := range list {
			if list[i].ID == id {
				mutate(&list[i])
				normalizeSubscription(&list[i])
				updated = cloneSubscription(list[i])
				return list, nil
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrSubscriptionNotFound, id)
	})
	return updated, ver, err
}

func (s *SubscriptionStore) transact(ctx context.Context, fn func([]v1.Subscription) ([]v1.Subscription, error)) ([]v1.Subscription, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	h, err := lock.Acquire(ctx, lock.LockPath(s.path), lock.DefaultOptions())
	if err != nil {
		return nil, s.version, err
	}
	defer h.Release()

	disk, err := loadSubscriptions(s.path)
	if err != nil {
		return nil, s.version, err
	}
	next, err := fn(disk)
	if err != nil {
		return nil, s.version, err
	}
	if err := saveSubscriptions(s.path, next); err != nil {
		return nil, s.version, err
	}
	stored := make([]v1.Subscription, len(next))
	cp := make([]v1.Subscription, len(next))
	for i, it := range next {
		stored[i] = cloneSubscription(it)
		cp[i] = cloneSubscription(it)
	}
	s.items = stored
	s.version++
	return cp, s.version, nil
}

func loadSubscriptions(path string) ([]v1.Subscription, error) {
	raw, err := atomic.ReadBoundedSafeConfigFile(path, maxSubscriptionsBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read subscriptions file %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var list []v1.Subscription
	if err := yaml.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse subscriptions file %s: %w", path, err)
	}
	for i := range list {
		normalizeSubscription(&list[i])
		if err := ValidateSubscription(list[i]); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func saveSubscriptions(path string, list []v1.Subscription) error {
	raw, err := yaml.Marshal(list)
	if err != nil {
		return fmt.Errorf("marshal subscriptions: %w", err)
	}
	header := "# NetworkHelper-Core cloud subscription acceleration sources\n\n"
	out := append([]byte(header), raw...)
	if int64(len(out)) > maxSubscriptionsBytes {
		return fmt.Errorf("subscriptions file size %d exceeds maximum of %d bytes: %w", len(out), maxSubscriptionsBytes, atomic.ErrFileTooLarge)
	}
	return atomic.WritePrivateFile(path, out)
}
