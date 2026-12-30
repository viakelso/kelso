package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// accessByWait is an approval service whose n-th Wait answers with the n-th of scopes as the caller's access, the last one
// from then on; "" is an access that has ended.
type accessByWait struct {
	core.ApprovalService
	scopes func(n int) string
	waits  int
}

func (a *accessByWait) Wait(_ context.Context, p core.Principal, id core.ApprovalID, _ time.Duration) (core.Approval, core.ApprovalAccess, error) {
	a.waits++
	s := a.scopes(a.waits)
	if s == "" {
		return core.Approval{}, core.ApprovalAccess{}, kelso.New(problem.Unauthenticated, "")
	}
	p.Scopes = []string{s}
	return core.Approval{ID: id, Status: core.ApprovalExecuted}, core.ApprovalAccess{Principal: p}, nil
}

// onceStore holds one result that is handed out once.
type onceStore struct {
	there bool
	gone  func() bool // somebody else takes it between Look and Use
}

func (o *onceStore) Look(context.Context, core.WorkspaceID, core.Principal, core.Approval) (pipeline.Result, bool) {
	if !o.there {
		return pipeline.Result{}, false
	}
	return pipeline.Result{Response: pipeline.CallResponse{Call: "call_a"}, Once: true}, true
}

func (o *onceStore) Use(core.WorkspaceID, core.ApprovalID) bool {
	if o.gone != nil && o.gone() {
		o.there = false
	}
	was := o.there
	o.there = false
	return was
}

// An answer goes out only with the access it was prepared with: a change means another preparation, an end the refusal, and
// one change after another no answer. A result that is handed out once is used up by the answer that has it and by nothing
// else.
func TestAnswersFollowTheAccessTheyLeaveWith(t *testing.T) {
	list := func(s ...string) func(int) string { return func(n int) string { return s[min(n, len(s))-1] } }
	for name, c := range map[string]struct {
		scopes   func(int) string
		timeout  time.Duration
		taken    bool // by somebody else, at the last moment
		fails    bool // the preparation
		prepared []string
		want     problem.Code
		left     bool // the result is still there
		without  bool // the answer has no result
	}{
		"the same":           {scopes: list("wide"), prepared: []string{"wide"}},
		"narrower":           {scopes: list("wide", "narrow"), timeout: time.Minute, prepared: []string{"wide", "narrow"}},
		"narrower, no time":  {scopes: list("wide", "narrow"), prepared: []string{"wide"}, want: problem.Transient, left: true},
		"ended":              {scopes: list("wide", ""), timeout: time.Minute, prepared: []string{"wide"}, want: problem.Unauthenticated, left: true},
		"narrower and ended": {scopes: list("wide", "narrow", ""), timeout: time.Minute, prepared: []string{"wide", "narrow"}, want: problem.Unauthenticated, left: true},
		"never the same": {scopes: func(n int) string { return fmt.Sprint(n) }, timeout: time.Minute, prepared: []string{"1", "2", "3"},
			want: problem.Transient, left: true},
		"taken meanwhile": {scopes: list("wide"), taken: true, prepared: []string{"wide", "wide"}, without: true},
		"not prepared":    {scopes: list("wide"), fails: true, prepared: []string{"wide"}, want: problem.Internal, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			store := &onceStore{there: true}
			store.gone = func() bool { return c.taken }
			var prepared []string
			out, err := pipeline.AnswerWait(t.Context(), &accessByWait{scopes: c.scopes}, store, core.Principal{Workspace: "wsp_a", ID: "usr_a"}, "apr_a", c.timeout,
				func(ctx context.Context, w pipeline.Waited) (string, error) {
					if p, _ := core.PrincipalFrom(ctx); !core.SameAccess(p, w.Principal) {
						t.Errorf("the context has access %v, the answer is for %v", p.Scopes, w.Principal.Scopes)
					}
					if !store.there && !c.taken {
						t.Error("a preparation used the result up")
					}
					prepared = append(prepared, w.Principal.Scopes[0])
					if c.fails {
						return "", kelso.New(problem.Internal, "")
					}
					return fmt.Sprint(w.Principal.Scopes[0], " ", w.HasResult), nil
				})
			if !slices.Equal(prepared, c.prepared) {
				t.Errorf("prepared with %q, want %q", prepared, c.prepared)
			}
			var ke *kelso.Error
			if c.want != "" {
				if !errors.As(err, &ke) || ke.Code != c.want || out != "" {
					t.Errorf("%q %v, want %s", out, err, c.want)
				}
			} else if want := fmt.Sprint(prepared[len(prepared)-1], " ", !c.without); err != nil || out != want {
				t.Errorf("%q %v, want %q", out, err, want)
			}
			if store.there != c.left {
				t.Errorf("the result is there: %v, want %v", store.there, c.left)
			}
		})
	}
}

// views is an approval service whose n-th Wait ends with the n-th of them, the last one from then on.
type views struct {
	core.ApprovalService
	list  []view
	waits int
}

type view struct {
	core.Approval
	core.ApprovalAccess
}

func (a *views) Wait(_ context.Context, _ core.Principal, _ core.ApprovalID, _ time.Duration) (core.Approval, core.ApprovalAccess, error) {
	a.waits++
	v := a.list[min(a.waits, len(a.list))-1]
	return v.Approval, v.ApprovalAccess, nil
}

// An answer leaves only while its caller would be shown the same: whatever changes in the approval, or in the rights beside it,
// means another preparation from what the last check found.
func TestAnswersFollowWhatTheCallerIsShown(t *testing.T) {
	p := core.Principal{Workspace: "wsp_a", ID: "usr_a"}
	all := view{core.Approval{ID: "apr_a", Status: core.ApprovalPending, Preview: kit.Preview{Text: "mail review@example.com"},
		Bind: map[string]string{"sha": "2fd4e1"}}, core.ApprovalAccess{Principal: p, Decides: true, Connection: true}}
	for name, change := range map[string]func(*view){
		"the preview":    func(v *view) { v.Preview = kit.Preview{Text: "mail ***@example.com"} },
		"a bind":         func(v *view) { v.Bind = map[string]string{"sha": ""} },
		"the status":     func(v *view) { v.Status = core.ApprovalApproved },
		"the decision":   func(v *view) { v.Decides = false },
		"the connection": func(v *view) { v.ApprovalAccess.Connection = false },
	} {
		t.Run(name, func(t *testing.T) {
			after := all
			change(&after)
			for _, c := range []struct {
				timeout time.Duration
				list    []view
				want    problem.Code
			}{
				{time.Minute, []view{all, after}, ""},
				{0, []view{all, after}, problem.Transient},
				{time.Minute, []view{all, after, all, after}, problem.Transient},
			} {
				store := &onceStore{there: true}
				for i := range c.list {
					if c.list[i].Status = core.ApprovalExecuted; name == "the status" && i%2 == 1 {
						c.list[i].Status = core.ApprovalUnknown
					}
				}
				last := c.list[len(c.list)-1]
				out, err := pipeline.AnswerWait(t.Context(), &views{list: c.list}, store, p, "apr_a", c.timeout,
					func(_ context.Context, w pipeline.Waited) (view, error) {
						return view{w.Approval, w.ApprovalAccess}, nil
					})
				if c.want != "" {
					if kelso.CodeOf(err) != c.want || !reflect.DeepEqual(out, view{}) || !store.there {
						t.Errorf("%d views in %v: %+v %v, the result is there: %v", len(c.list), c.timeout, out, err, store.there)
					}
				} else if err != nil || !reflect.DeepEqual(out, last) || store.there {
					t.Errorf("answered with %+v, %v, the result is there: %v", out, err, store.there)
				}
			}
		})
	}
}
