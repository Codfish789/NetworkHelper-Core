package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestRuleEditAndPresetContracts(t *testing.T) {
	d := newControlTestDaemon(t)
	token := "rule-test-only"
	server := NewServer(Options{Daemon: d, Secret: token, RateLimits: RateLimitConfig{DisableRateLimiting: true}})
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()
	cli := v1.NewClient(ts.URL, v1.WithSecret(token))
	ctx := context.Background()
	off := false
	resp, err := cli.UpsertRule(ctx, v1.Rule{ID: "user", Group: "Test", Domains: []string{"user.audit.test"}, Enabled: true, TLSCheck: &off})
	if err != nil {
		t.Fatal(err)
	}
	v := resp.Version
	get := func(id string) v1.Rule {
		t.Helper()
		s, err := catalog.OpenStore(d.RuleStore().Path())
		if err != nil {
			t.Fatal(err)
		}
		rules, _, _ := s.Snapshot()
		for _, r := range rules {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("rule %s not found", id)
		return v1.Rule{}
	}
	name := "user renamed"
	renamed, err := cli.PatchRule(ctx, "user", v1.RulePatch{Name: &name, ExpectedVersion: &v})
	if err != nil {
		t.Fatal(err)
	}
	if r := get("user"); r.TLSCheck == nil || *r.TLSCheck || r.Name != name {
		t.Fatal("omission should preserve false")
	}
	checkConflict := func(err error) {
		t.Helper()
		var api *v1.APIError
		if !errors.As(err, &api) || api.Code != v1.ErrCodeVersionConflict || api.HTTPStatus() != 409 {
			t.Fatalf("expected 409: %v", err)
		}
	}
	_, err = cli.PatchRule(ctx, "user", v1.RulePatch{Enabled: &off, ExpectedVersion: &v})
	checkConflict(err)
	_, err = cli.ApplyRuleSelection(ctx, v1.RuleSelectionRequest{ExpectedVersion: v, EnabledRuleIDs: []string{"user"}})
	checkConflict(err)
	if !get("user").Enabled {
		t.Fatal("stale edit disabled rule")
	}
	patch := func(body string, want int) {
		t.Helper()
		r, err := http.NewRequest("PATCH", ts.URL+"/api/v1/rules/user", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		res, err := ts.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			var b any
			_ = json.NewDecoder(res.Body).Decode(&b)
			t.Fatalf("%s expected %d got %d %v", body, want, res.StatusCode, b)
		}
	}
	patch(`{"unknown":false}`, 400)
	patch(`{"clearTlsCheck":true,"tlsCheck":false}`, 400)
	patch(fmt.Sprintf(`{"expectedVersion":%d,"tlsCheck":null}`, renamed.Version), 200)
	if get("user").TLSCheck != nil {
		t.Fatal("explicit null did not clear override")
	}
	builtin := resp.Rules[0].ID
	if _, err = cli.PatchRule(ctx, builtin, v1.RulePatch{TLSCheck: &off}); err != nil {
		t.Fatal(err)
	}
	if r := get(builtin); r.TLSCheck == nil || *r.TLSCheck {
		t.Fatal("could not set explicit false")
	}
	cleared, err := cli.PatchRule(ctx, builtin, v1.RulePatch{ClearTLSCheck: true})
	if err != nil || get(builtin).TLSCheck != nil {
		t.Fatalf("clear built-in override: %v", err)
	}
	selected, err := cli.ApplyRuleSelection(ctx, v1.RuleSelectionRequest{ExpectedVersion: cleared.Version, EnabledRuleIDs: []string{"user"}})
	if err != nil || selected.Version != cleared.Version+1 {
		t.Fatalf("apply: %v", err)
	}
	for _, r := range selected.Rules {
		if r.Enabled != (r.ID == "user") {
			t.Fatal("wrong active set")
		}
	}
}
