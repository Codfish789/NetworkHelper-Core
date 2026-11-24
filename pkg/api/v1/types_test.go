package v1

import (
	"encoding/json"
	"strings"
	"testing"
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
