package catalog

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestValidateSubscriptionIntervalBounds(t *testing.T) {
	base := v1.Subscription{
		ID:      "sub-bounds",
		Name:    "Bounds Test",
		URL:     "https://example.com/rules.yaml",
		Enabled: true,
	}

	for _, valid := range []int{0, 60, 3600, 2592000} {
		s := base
		s.UpdateIntervalSec = valid
		if err := ValidateSubscription(s); err != nil {
			t.Fatalf("expected updateIntervalSec=%d to be valid, got %v", valid, err)
		}
	}

	for _, invalid := range []int{-1, 1, 59, 2592001, 1 << 40} {
		s := base
		s.UpdateIntervalSec = invalid
		if err := ValidateSubscription(s); err == nil {
			t.Fatalf("expected updateIntervalSec=%d to be rejected", invalid)
		}
	}
}

func TestSubscriptionsWriteSizeCapPreservesExistingFile(t *testing.T) {
	ctx := context.Background()
	subPath := filepath.Join(t.TempDir(), "subscriptions.yaml")
	store, err := OpenSubscriptionStore(subPath)
	if err != nil {
		t.Fatalf("OpenSubscriptionStore: %v", err)
	}
	if _, _, err := store.Upsert(ctx, v1.Subscription{
		ID:   "sub-keep",
		Name: "Keep",
		URL:  "https://example.com/keep.yaml",
	}); err != nil {
		t.Fatalf("seed Upsert: %v", err)
	}
	before, err := os.ReadFile(subPath)
	if err != nil {
		t.Fatalf("read subscriptions.yaml: %v", err)
	}

	origCap := maxSubscriptionsBytes
	maxSubscriptionsBytes = int64(len(before)) + 128
	defer func() { maxSubscriptionsBytes = origCap }()

	if _, _, err := store.Upsert(ctx, v1.Subscription{
		ID:   "sub-huge",
		Name: strings.Repeat("s", MaxSubscriptionNameLen),
		URL:  "https://example.com/huge.yaml",
	}); !errors.Is(err, atomic.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge on oversized subscription write, got %v", err)
	}
	after, err := os.ReadFile(subPath)
	if err != nil {
		t.Fatalf("read subscriptions.yaml after failed write: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("oversized subscription Upsert modified existing subscriptions.yaml")
	}
	if _, err := OpenSubscriptionStore(subPath); err != nil {
		t.Fatalf("reopen subscriptions.yaml failed: %v", err)
	}
}
