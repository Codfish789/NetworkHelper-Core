package control

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestRuleRestoreClientTransaction(t *testing.T) {
	d := newControlTestDaemon(t)
	ctx := context.Background()
	s := NewServer(Options{Daemon: d, Secret: "restore-test-only"})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cli := v1.NewClient(ts.URL, v1.WithSecret("restore-test-only"))
	defer cli.Close()

	beforeCfg, cfgVersion := d.ConfigStore().Snapshot()
	base, _, version, err := d.RuleStore().Upsert(ctx, v1.Rule{ID: "local-0", Domains: []string{"previous.audit.test"}})
	if err != nil {
		t.Fatal(err)
	}
	off := false
	req := v1.RuleRestoreRequest{ExpectedVersion: version}
	for i := 0; i < 64; i++ {
		req.Rules = append(req.Rules, v1.Rule{
			ID: fmt.Sprintf("local-%d", i), Name: "restored", Group: "Saved", Enabled: i%2 == 0,
			Domains: []string{fmt.Sprintf("h%d.audit.test", i)}, TLSCheck: &off,
		})
	}
	out, err := cli.RestoreRules(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if out.Imported != 64 || out.Total != len(base)+63 || out.Version != version+1 ||
		out.CustomIPsImported != 0 || out.IPFeedsImported != 0 || len(out.Warnings) != 0 {
		t.Fatalf("unexpected result: %+v", out)
	}
	// No additional writes were made through HTTP. The whole batch must
	// debit exactly one token from the default mutation bucket.
	s.mutLimiter.mu.Lock()
	buckets, remaining := len(s.mutLimiter.buckets), float64(0)
	for _, bucket := range s.mutLimiter.buckets {
		remaining += bucket.tokens
	}
	expected := s.mutLimiter.capacity - 1
	s.mutLimiter.mu.Unlock()
	if buckets != 1 || remaining != expected {
		t.Fatalf("mutation tokens=%v, want %v", remaining, expected)
	}

	if afterCfg, ver := d.ConfigStore().Snapshot(); ver != cfgVersion || !reflect.DeepEqual(beforeCfg, afterCfg) {
		t.Fatal("rule restore changed IP pools or config")
	}
	reopened, err := catalog.OpenStore(d.RuleStore().Path())
	if err != nil {
		t.Fatal(err)
	}
	rules, _, _ := reopened.Snapshot()
	found := 0
	for _, r := range rules {
		if !strings.HasPrefix(r.ID, "local-") {
			continue
		}
		if r.Name != "restored" || r.Builtin || r.SubscriptionID != "" || r.TLSCheck == nil || *r.TLSCheck {
			t.Fatalf("unexpected persisted rule %+v", r)
		}
		found++
	}
	if found != 64 {
		t.Fatalf("found %d restored rules", found)
	}
	req.Rules[0].Name = "stale"
	_, err = cli.RestoreRules(ctx, req)
	var api *v1.APIError
	if !errors.As(err, &api) || api.HTTPStatus() != http.StatusConflict || api.Code != v1.ErrCodeVersionConflict ||
		api.Details["currentVersion"] != float64(out.Version) || d.RuleStore().Version() != out.Version {
		t.Fatalf("expected a 409 with the current version, got %+v", err)
	}
}

func TestRuleRestoreWireLimits(t *testing.T) {
	d := newControlTestDaemon(t)
	s := NewServer(Options{Daemon: d})
	handler := s.HandlerIPC()
	v := d.RuleStore().Version()
	post := func(body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rules/restore", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("size=%d status=%d, want %d response=%s", len(body), rec.Code, want, rec.Body)
		}
	}
	rule := `{"id":"one","domains":["one.audit.test"]}`
	start := fmt.Sprintf(`{"expectedVersion":%d,"rules":[`, v)
	ok := start + rule + "]}"
	for name, bad := range map[string]string{
		"no version":          `{"rules":[` + rule + "]}",
		"nonpositive version": `{"expectedVersion":-1,"rules":[` + rule + "]}",
		"empty":               start + "]}",
		"null":                `{"expectedVersion":1,"rules":null}`,
		"duplicate":           start + rule + "," + rule + "]}",
		"forged builtin":      start + rule + `,{"id":"fake","builtin":true,"domains":["one.audit.test"]}]}`,
		"forged subscription": start + rule + `,{"id":"fake","subscriptionId":"sub","domains":["one.audit.test"]}]}`,
		"unknown rule field":  start + rule + `,{"id":"bad","domains":["one.audit.test"],"deleted":true}]}`,
		"overwrite":           start + rule + `],"allowOverwrite":true}`,
		"remote source":       start + rule + `],"url":"https://unused.invalid/pack"}`,
		"pool":                start + rule + `],"cdnCustomIPs":{}}`,
		"extra input":         ok + "{}",
		"too many rules":      start + strings.Repeat("{},", catalog.MaxTotalOverlayRules) + "{}]}",
		"rule size":           start + `{"id":"long","domains":["one.audit.test"],"note":"` + strings.Repeat(" ", maxRuleJSONBytes) + `"}]}`,
		"body size":           ok + strings.Repeat(" ", maxRuleRestoreBytes-len(ok)+1),
	} {
		t.Run(name, func(t *testing.T) {
			post(bad, http.StatusBadRequest)
			if d.RuleStore().Version() != v {
				t.Fatal("rejected batch changed rules")
			}
		})
	}
	// Legal whitespace reaches the exact wire budget without producing an
	// oversized rule, or requiring megabytes of persistent test data.
	post(ok+strings.Repeat(" ", maxRuleRestoreBytes-len(ok)), http.StatusOK)
	if d.RuleStore().Version() != v+1 {
		t.Fatal("batch did not commit once")
	}
	s = NewServer(Options{Daemon: d, RateLimits: RateLimitConfig{MutationBurst: 1, MutationWindow: time.Hour}})
	handler = s.HandlerIPC()
	post(ok, http.StatusConflict)
	post(ok, http.StatusTooManyRequests)
}
