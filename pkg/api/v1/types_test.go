package v1

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestControlSecretRedactedFromJSON(t *testing.T) {
	cfg := Config{
		Control: ControlConfig{
			Listen:           "127.0.0.1:35566",
			Secret:           "super-sensitive-secret-value",
			SecretConfigured: true,
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if strings.Contains(string(raw), "super-sensitive-secret-value") {
		t.Fatalf("ControlConfig.Secret leaked in JSON serialization: %s", string(raw))
	}
	if !strings.Contains(string(raw), `"secretConfigured":true`) {
		t.Fatalf("expected secretConfigured=true in JSON: %s", string(raw))
	}
}

func TestAPIErrorHTTPStatusMapping(t *testing.T) {
	cases := map[ErrorCode]int{
		ErrCodeUnauthorized:          401,
		ErrCodeForbidden:             403,
		ErrCodeNotFound:              404,
		ErrCodeVersionConflict:       409,
		ErrCodePlanConflict:          409,
		ErrCodePlanExpired:           410,
		ErrCodeJobBusy:               409,
		ErrCodeValidationFailed:      400,
		ErrCodeUnsupportedPlatform:   501,
		ErrCodeHostsPermissionDenied: 403,
	}
	for code, want := range cases {
		e := NewAPIError(code, "msg", false, nil)
		if e.HTTPStatus() != want {
			t.Fatalf("code %s: got status %d want %d", code, e.HTTPStatus(), want)
		}
	}
}

func TestZeroTimestampsOmittedWithOmitzero(t *testing.T) {
	payload := struct {
		Sub        Subscription            `json:"sub"`
		Proxy      ProxyStatus             `json:"proxy"`
		CA         CAStatus                `json:"ca"`
		Scheduler  SchedulerStatus         `json:"scheduler"`
		IPUpdate   IPAutoUpdateStatus      `json:"ipUpdate"`
		SpeedSched SpeedTestScheduleStatus `json:"speedSched"`
		CDNProv    CDNProviderStatus       `json:"cdnProv"`
		Cloudflare CloudflarePoolStatus    `json:"cloudflare"`
		Job        JobSnapshot             `json:"job"`
		Snap       Snapshot                `json:"snap"`
	}{
		Sub:  Subscription{ID: "s1", Name: "Sub", URL: "https://example.com/p.yaml"},
		Job:  JobSnapshot{JobID: "j1", Kind: "probe", Status: JobRunning, StartedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()},
		Snap: Snapshot{Info: CoreInfo{StartedAt: time.Now().UTC()}},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, "0001-01-01") {
		t.Fatalf("zero time.Time leaked into JSON output: %s", s)
	}
	for _, omittedKey := range []string{
		`"lastSyncAt"`, `"lastSuccessAt"`, `"nextSyncAt"`, `"lastAppliedAt"`,
		`"notBefore"`, `"notAfter"`, `"lastRefreshAt"`, `"nextRefreshAt"`,
		`"lastHealthAt"`, `"lastAttemptAt"`, `"nextAttemptAt"`, `"completedAt"`,
	} {
		if strings.Contains(s, omittedKey) {
			t.Fatalf("expected zero optional timestamp %s to be omitted from JSON: %s", omittedKey, s)
		}
	}

	// Non-zero optional timestamp must still be serialized cleanly.
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	subWithTime := Subscription{ID: "s2", LastSyncAt: now}
	raw2, err := json.Marshal(subWithTime)
	if err != nil {
		t.Fatalf("marshal non-zero sub: %v", err)
	}
	if !strings.Contains(string(raw2), `"lastSyncAt":"2026-12-05T12:00:00Z"`) {
		t.Fatalf("expected non-zero lastSyncAt in JSON, got %s", string(raw2))
	}
}
