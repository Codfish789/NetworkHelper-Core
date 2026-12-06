package catalog

import (
	"testing"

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
