package tokens_test

import (
	"context"
	"errors"
	"maps"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// limitRule is the two-person rule as the limits use it: whether it holds, and what it was asked to hold.
type limitRule struct {
	holding bool
	held    []core.Approval
}

func (r *limitRule) Holds(context.Context, *store.Queries, core.WorkspaceID) (bool, error) {
	return r.holding, nil
}

func (r *limitRule) HoldFor(_ context.Context, p core.Principal, op string, bind map[string]string, _ string, _ []string) (core.Approval, error) {
	a := core.Approval{ID: "apr_limits", Workspace: p.Workspace, Op: op, Bind: bind, Requester: p.Chain, Status: core.ApprovalPending}
	r.held = append(r.held, a)
	return a, nil
}

// Under the two-person rule one admin alone lifts no limit, also not together with a shorter one. A shorter one never waits.
func TestALongerLimitWaitsForASecondPerson(t *testing.T) {
	e := setup(t)
	was := tokens.WorkspaceLimits{IdleMax: 20 * dayS, AgeMax: 90 * dayS}
	e.own(was)
	rule := &limitRule{holding: true}
	a := e.limiter().Under(rule)
	now := func() tokens.WorkspaceLimits {
		t.Helper()
		s, err := a.OwnLimits(e.ctx, e.wsp)
		if err != nil {
			t.Fatal(err)
		}
		return s.Own
	}
	for name, want := range map[string]tokens.WorkspaceLimits{
		"longer":           {IdleMax: 21 * dayS, AgeMax: 90 * dayS},
		"none":             {AgeMax: 90 * dayS},
		"one of each kind": {IdleMax: 10 * dayS},
	} {
		rule.held = nil
		if _, err := a.SetOwnLimits(e.ctx, e.web(e.owner), was, want, false); code(err) != problem.StepUpRequired || len(rule.held) != 0 {
			t.Errorf("%s without a confirmation: %v, held %d", name, err, len(rule.held))
		}
		_, err := a.SetOwnLimits(e.ctx, e.web(e.owner), was, want, true)
		if h, ok := errors.AsType[*core.HeldError](err); !ok || h.Approval.Op != core.OpSettingsAccess || now() != was {
			t.Errorf("%s: %v, limits %+v", name, err, now())
		}
	}
	rule.held = nil
	if c, err := a.PreviewOwnLimits(e.ctx, e.web(e.owner), tokens.WorkspaceLimits{}); err != nil || !c.Loosens || len(rule.held) != 0 {
		t.Errorf("a preview asked somebody: %+v %v", c, err)
	}
	shorter := tokens.WorkspaceLimits{IdleMax: 19 * dayS, AgeMax: 90 * dayS}
	if _, err := a.SetOwnLimits(e.ctx, e.web(e.owner), was, shorter, false); err != nil || now() != shorter || len(rule.held) != 0 {
		t.Errorf("a shorter one waited: %v", err)
	}
	if _, err := e.limiter().Under(nil).SetOwnLimits(e.ctx, e.web(e.owner), shorter, tokens.WorkspaceLimits{}, true); code(err) != problem.Internal || now() != shorter {
		t.Errorf("without the rule: %v", err)
	}
}

// What a second person approved holds exactly as it was asked, and only in place of the limits it was asked against: an old request
// can't lift a limit that somebody shortened since.
func TestAnApprovedLimitReplacesOnlyWhatItWasAskedAgainst(t *testing.T) {
	e := setup(t)
	was := tokens.WorkspaceLimits{IdleMax: 20 * dayS}
	e.own(was)
	rule := &limitRule{holding: true}
	a := e.limiter().Under(rule)
	want := tokens.WorkspaceLimits{IdleMax: 60 * dayS, AgeMax: 90 * dayS}
	if _, err := a.SetOwnLimits(e.ctx, e.web(e.owner), was, want, true); len(rule.held) != 1 {
		t.Fatal(err)
	}
	run := func(ap core.Approval) error {
		return e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			_, err := a.Ops()[core.OpSettingsAccess].Execute(e.ctx, q, ap)
			return err
		})
	}
	asked := rule.held[0]
	limits := func() tokens.WorkspaceLimits {
		t.Helper()
		s, err := a.OwnLimits(e.ctx, e.wsp)
		if err != nil {
			t.Fatal(err)
		}
		return s.Own
	}
	for name, change := range map[string]func(map[string]string){
		"no base":            func(b map[string]string) { delete(b, "base") },
		"one limit left out": func(b map[string]string) { delete(b, "age_max_s") },
		"another key":        func(b map[string]string) { b["idle_default_s"] = "0" },
		"no number":          func(b map[string]string) { b["idle_max_s"] = "never" },
	} {
		other := asked
		other.Bind = maps.Clone(asked.Bind)
		change(other.Bind)
		if err := run(other); code(err) != problem.Conflict || limits() != was {
			t.Errorf("%s: %v, limits %+v", name, err, limits())
		}
	}
	shorter := tokens.WorkspaceLimits{IdleMax: 5 * dayS}
	e.own(shorter)
	if err := run(asked); code(err) != problem.Conflict || limits() != shorter {
		t.Errorf("after another change: %v, limits %+v", err, limits())
	}
	e.own(was)
	host := tokens.AccessLimits{IdleDefault: 30 * dayS, IdleMax: 40 * dayS}
	e.ask(host)
	e.apply(host)
	if err := run(asked); code(err) != problem.InvalidInput || limits() != was {
		t.Errorf("longer than the host allows by now: %v, limits %+v", err, limits())
	}
	e.ask(tokens.AccessLimits{IdleDefault: 30 * dayS})
	if err := run(asked); err != nil || limits() != want {
		t.Errorf("approved: %v, limits %+v", err, limits())
	}
}
