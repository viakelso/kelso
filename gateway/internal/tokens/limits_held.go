package tokens

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// While the two-person rule holds, a longer time for a workspace's accesses, or none, waits as kelso.settings.access@1 for a second
// owner or admin (05 A workspace's own limits). Once approved it runs only against the limits it was asked to replace.

// LimitRule is the two-person rule as the limits use it (*twoperson.Service).
type LimitRule interface {
	// Holds reports, in q's transaction, whether a loosening waits for a second person now.
	Holds(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (bool, error)
	// HoldFor holds p's change as an approval of op for another owner or admin.
	HoldFor(ctx context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error)
}

// Under sets the rule. Without one no longer time is set.
func (a *AccessLimiter) Under(r LimitRule) *AccessLimiter {
	a.rule = r
	return a
}

// LimitOpNames lists the internal ops of the limits, for approvals.Config: InternalOps, and RuleOps, by which the requester never
// decides them.
func LimitOpNames() []string { return []string{core.OpSettingsAccess} }

// Ops returns them, for pipeline.Config.InternalOps.
func (a *AccessLimiter) Ops() core.InternalOps {
	return core.InternalOps{core.OpSettingsAccess: ownLimitsOp{a}}
}

const (
	bindIdleMax = "idle_max_s"
	bindAgeMax  = "age_max_s"
	bindBase    = "base" // the limits that the change replaces
)

func (l WorkspaceLimits) base() string { return fmt.Sprintf("%d-%d", l.IdleMax, l.AgeMax) }

// mustWait decides, in the transaction that would change the limits, whether a loosening waits.
func (a *AccessLimiter) mustWait(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (bool, error) {
	if a.rule == nil {
		return false, kelso.New(problem.Internal, "tokens: the two-person rule is not wired")
	}
	return a.rule.Holds(ctx, q, wsp)
}

// hold asks a second person for want in place of was. It answers core.HeldError with the approval.
func (a *AccessLimiter) hold(ctx context.Context, p core.Principal, was, want WorkspaceLimits) error {
	var why []string
	for _, c := range []struct {
		what     string
		was, now int32
	}{{"the longest time without use", was.IdleMax, want.IdleMax}, {"the longest time in all", was.AgeMax, want.AgeMax}} {
		if c.was != c.now {
			why = append(why, fmt.Sprintf("%s: %s in place of %s", c.what, ownLimitText(c.now), ownLimitText(c.was)))
		}
	}
	held, err := a.rule.HoldFor(ctx, p, core.OpSettingsAccess, map[string]string{bindIdleMax: strconv.Itoa(int(want.IdleMax)),
		bindAgeMax: strconv.Itoa(int(want.AgeMax)), bindBase: was.base()}, "Change how long agents, apps and devices keep their access", why)
	if err != nil {
		return err
	}
	return &core.HeldError{Approval: held}
}

func ownLimitText(s int32) string {
	switch {
	case s == 0:
		return "no limit"
	case s == 86400:
		return "1 day"
	case s%86400 == 0:
		return fmt.Sprintf("%d days", s/86400)
	}
	return limitText(s)
}

// ownLimitsOp runs an approved kelso.settings.access@1 in the execution's transaction, as its requester. That they are still an owner or
// admin is checked by the approval service, which runs no rule op otherwise.
type ownLimitsOp struct{ a *AccessLimiter }

func (o ownLimitsOp) Execute(ctx context.Context, q *store.Queries, ap core.Approval) ([]byte, error) {
	idle, errIdle := strconv.ParseInt(ap.Bind[bindIdleMax], 10, 32)
	age, errAge := strconv.ParseInt(ap.Bind[bindAgeMax], 10, 32)
	if q == nil || ap.Connection != "" || len(ap.Bind) != 3 || ap.Bind[bindBase] == "" || errIdle != nil || errAge != nil {
		return nil, kelso.New(problem.Conflict, "the change of the limits does not match its approval")
	}
	want := WorkspaceLimits{IdleMax: int32(idle), AgeMax: int32(age)}
	fields := map[string]any{"via": "workspace", "by": string(ap.Requester.Root()), "approval": string(ap.ID)}
	var reached []store.HoldAccessesOffRow
	_, err := o.a.changeIn(ctx, q, ap.Workspace, fields, func(s LimitsState, _ bool) (LimitsState, error) {
		if s.Own.base() != ap.Bind[bindBase] {
			return s, kelso.New(problem.Conflict, "these limits changed since this was asked; ask again")
		}
		if err := want.within(s.Holds, s.Own); err != nil {
			return s, err
		}
		s.Own = want
		return s, nil
	}, &reached)
	if err != nil {
		return nil, asKelso(err)
	}
	return json.Marshal(want)
}
