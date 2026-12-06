package proxy

import (
	"context"
	"strings"
	"testing"
)

type emptyUpstreamResolver struct{}

func (emptyUpstreamResolver) CandidatesForDomain(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

func TestDialUpstreamZeroCandidatesNoNilWrap(t *testing.T) {
	srv := &Server{
		upstreamResolver: emptyUpstreamResolver{},
	}
	_, _, err := srv.dialUpstreamTCPExcluding(context.Background(), "empty.invalid", 443, nil)
	if err == nil {
		t.Fatal("expected error when upstream resolver returns zero candidates")
	}
	if strings.Contains(err.Error(), "%!w(<nil>)") {
		t.Fatalf("error message formatted nil error with %%w: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "no upstream candidates for empty.invalid") {
		t.Fatalf("unexpected error message: %q", err.Error())
	}
}
