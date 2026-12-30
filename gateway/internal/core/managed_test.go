package core_test

import (
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Of several causes the first of design 37's order is told. A stop that was read holds whatever the other side says, and
// nothing that may be of another past is told as the truth.
func TestLiveCheckOrder(t *testing.T) {
	stopped, suspended := kelso.New(problem.AppStopped, ""), kelso.New(problem.WorkspaceSuspended, "by_app")
	unread := core.CheckUnavailable(nil)
	row := func(refusal *kelso.Error) core.Standing {
		return core.Standing{App: "app_a", Refusal: refusal, ActKids: []string{"k"}, History: "h"}
	}
	side := core.ManagedSide{App: "app_a", History: "h", Kid: "k"}
	with := func(edit func(*core.ManagedSide)) core.ManagedSide { s := side; edit(&s); return s }
	old := func(s *core.ManagedSide) { s.History = "older" }
	retired := func(s *core.ManagedSide) { s.Kid = "gone" }
	for name, c := range map[string]struct {
		s       core.Standing
		w       core.ManagedSide
		revoked bool
		code    problem.Code
	}{
		"ordinary":                         {},
		"in use":                           {s: row(nil), w: side},
		"stopped, the rest wrong":          {s: row(stopped), w: core.ManagedSide{NoUser: true}, code: problem.AppStopped},
		"only the identity side names it":  {s: row(nil), w: with(func(s *core.ManagedSide) { s.App = "" }), code: problem.CheckUnavailable},
		"only the workspace names it":      {w: side, code: problem.CheckUnavailable},
		"another app":                      {s: row(nil), w: with(func(s *core.ManagedSide) { s.App = "app_b" }), code: problem.CheckUnavailable},
		"identity side unread":             {s: core.Standing{Refusal: unread}, code: problem.CheckUnavailable},
		"unread, key not known to work":    {s: core.Standing{App: "app_a", Refusal: unread}, w: side, code: problem.CheckUnavailable},
		"another history before the key":   {s: row(nil), w: with(func(s *core.ManagedSide) { old(s); retired(s) }), code: problem.CheckUnavailable},
		"another history before the state": {s: row(suspended), w: with(old), code: problem.CheckUnavailable},
		"key retired before the state":     {s: row(suspended), w: with(retired), revoked: true},
		"key retired before the stop":      {s: row(stopped), w: with(retired), revoked: true},
		"stopped":                          {s: row(stopped), w: with(func(s *core.ManagedSide) { s.NoUser = true }), code: problem.AppStopped},
		"no key kept":                      {s: row(nil), w: with(func(s *core.ManagedSide) { s.Kid = "" }), revoked: true},
		"state before the user":            {s: row(suspended), w: with(func(s *core.ManagedSide) { s.NoUser = true }), code: problem.WorkspaceSuspended},
		"no user":                          {s: row(nil), w: with(func(s *core.ManagedSide) { s.NoUser = true }), code: problem.UserUnknown},
		"kelso's own work, key retired":    {s: row(nil), w: core.ManagedSide{App: "app_a", History: "h", NoToken: true}},
	} {
		revoked, refusal := c.s.Check(c.w)
		if revoked != c.revoked || (refusal != nil) != (c.code != "") || refusal != nil && refusal.Code != c.code {
			t.Errorf("%s: revoked %v, %v", name, revoked, refusal)
		}
		if refusal != nil && (refusal.History != "") != (c.code == problem.UserUnknown) {
			t.Errorf("%s: history %q", name, refusal.History)
		}
	}
}

// A fault of the workspace's side names nothing but itself, except for a stop, and that only to the token's holder.
func TestFaultOfTheWorkspaceSide(t *testing.T) {
	fault, conflict := errors.New("disk"), kelso.New(problem.Conflict, "")
	stopped := core.Standing{App: "app_a", Refusal: kelso.New(problem.AppStopped, "")}
	for name, c := range map[string]struct {
		s      core.Standing
		err    error
		proven bool
		want   problem.Code
	}{
		"ordinary":           {err: fault, proven: true, want: problem.Internal},
		"managed":            {s: core.Standing{App: "app_a"}, err: fault, proven: true, want: problem.CheckUnavailable},
		"stopped":            {s: stopped, err: fault, proven: true, want: problem.AppStopped},
		"stopped, not known": {s: stopped, err: fault, want: problem.CheckUnavailable},
		"an answer":          {s: stopped, err: conflict, proven: true, want: problem.Conflict},
	} {
		if err := c.s.Fault(c.err, c.proven); kelso.CodeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	if err := stopped.Fault(nil, true); err != nil {
		t.Errorf("no fault: %v", err)
	}
}
