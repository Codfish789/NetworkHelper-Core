package control

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"gopkg.in/yaml.v3"
)

// Parse the checked-in contract so CI catches stale API versions and omitted
// wire fields in addition to checking for the presence of route names.
func TestPhase5OpenAPIContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi-v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	type operation struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Ref string `yaml:"$ref"`
				}
			}
		} `yaml:"requestBody"`
		Responses map[string]any
	}
	var doc struct {
		Info struct {
			Version  string
			Protocol string `yaml:"x-protocol-version"`
		}
		Components struct {
			Schemas map[string]struct{ Properties map[string]any }
		}
		Paths map[string]map[string]operation
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != buildinfo.Version || doc.Info.Protocol != buildinfo.ProtocolVersion {
		t.Fatalf("document and protocol versions %+v, want %s/%s", doc.Info, buildinfo.Version, buildinfo.ProtocolVersion)
	}
	for _, value := range []any{v1.RulePatch{}, v1.RuleSelectionRequest{}, v1.RuleRestoreRequest{}, v1.RuleImportResponse{}, v1.SpeedTestRunRequest{}, v1.HostsStatus{}, v1.ApplyOutcome{}, v1.DomainDiagnoseReport{}} {
		typ := reflect.TypeOf(value)
		props := doc.Components.Schemas[typ.Name()].Properties
		want := map[string]bool{}
		for i := 0; i < typ.NumField(); i++ {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			want[name] = true
			if _, ok := props[name]; !ok {
				t.Errorf("missing %s.%s", typ.Name(), name)
			}
		}
		for name := range props {
			if !want[name] {
				t.Errorf("unknown field %s.%s", typ.Name(), name)
			}
		}
	}
	for _, route := range []struct{ method, path, schema string }{
		{"post", "/api/v1/speed-test/run", "SpeedTestRunRequest"},
		{"patch", "/api/v1/rules/{id}", "RulePatch"},
		{"post", "/api/v1/rules/selection", "RuleSelectionRequest"},
		{"post", "/api/v1/rules/restore", "RuleRestoreRequest"},
	} {
		op := doc.Paths[route.path][route.method]
		if ref := op.RequestBody.Content["application/json"].Schema.Ref; ref != "#/components/schemas/"+route.schema {
			t.Errorf("%s %s request schema = %q", route.method, route.path, ref)
		}
		if _, ok := op.Responses["409"]; !ok {
			t.Errorf("missing version or replay conflict on %s", route.path)
		}
	}
}
