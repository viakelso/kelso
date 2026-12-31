package policy

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

type failingSource struct{ err error }

func (s failingSource) ActivePolicy(context.Context, core.WorkspaceID) (*Policy, error) {
	return nil, s.err
}
func (s failingSource) LatestPolicy(context.Context, core.WorkspaceID) (*Policy, error) {
	return nil, s.err
}
func (s failingSource) PolicyByHash(context.Context, core.WorkspaceID, [32]byte) (*Policy, error) {
	return nil, s.err
}

// A policy that can't be read denies; only when the database was busy does the refusal say that trying again may help.
func TestDecideWithAnUnreadablePolicy(t *testing.T) {
	for _, c := range []struct {
		err  error
		code string
	}{
		{fmt.Errorf("store: begin: %w", store.ErrBusy), string(problem.Transient)},
		{errors.New("broken"), DenyPolicy},
	} {
		d := NewEngine(failingSource{c.err}).Decide(context.Background(), core.Descriptor{}, core.DecisionContext{})
		if d.Outcome != core.OutcomeDeny || d.DenyCode != c.code || d.Rules[0] != policyErrorRuleID {
			t.Errorf("%v: %+v", c.err, d)
		}
	}
}
