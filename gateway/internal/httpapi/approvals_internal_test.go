package httpapi

import (
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// An agent or an app sees a file download's approval without the service's hash of the file, unless it may decide the
// approval; a person sees it, and everyone sees the sha of any other approval (the commit a merge is pinned to).
func TestApprovalWithoutBlobHash(t *testing.T) {
	person := core.Principal{Kind: ids.KindUser}
	agent := core.Principal{Kind: ids.KindAgent}
	app := core.Principal{Kind: ids.KindUser, App: "app_x"}
	const github, gitlab, merge = "github.file.download@1", "gitlab.file.download@1", "github.pull.merge@1"
	for _, c := range []struct {
		name   string
		p      core.Principal
		op     string
		may    mayDecide
		listed bool // CanDecide of the view
		want   bool
	}{
		{"a person", person, github, mayDecide{}, false, true},
		{"an agent", agent, github, mayDecide{}, false, false},
		{"an agent, gitlab", agent, gitlab, mayDecide{}, false, false},
		{"an app acting as a person", app, github, mayDecide{}, false, false},
		{"an app that may decide", app, github, mayDecide{ok: true}, true, true},
		{"an app that may decide, decided", app, github, mayDecide{ok: true}, false, true},
		{"an app that sees the approval of a person", app, github, mayDecide{}, true, false},
		{"an app, not known", app, github, mayDecide{ok: true, err: errors.New("the database is away")}, true, false},
		{"an agent, a merge", agent, merge, mayDecide{}, false, true},
	} {
		s := &Server{cfg: Config{Approvals: c.may}}
		bind := map[string]string{"owner": "acme", "sha": "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"}
		a := core.Approval{Op: c.op, Bind: bind, File: &core.ApprovalFile{Deliver: "handle"}}
		for _, out := range []gen.Approval{s.genApprovalView(t.Context(), c.p, core.ApprovalView{Approval: a, CanDecide: c.listed}),
			s.genApprovalFor(t.Context(), c.p, a, nil)} {
			if _, ok := (*out.Bind)["sha"]; ok != c.want || (*out.Bind)["owner"] != "acme" || len(bind) != 2 {
				t.Errorf("%s: bind %v", c.name, *out.Bind)
			}
		}
	}
}

// mayDecide is an approval service that answers MayDecide alone.
type mayDecide struct {
	core.ApprovalService
	ok  bool
	err error
}

func (m mayDecide) MayDecide(context.Context, core.Principal, core.ApprovalID) (bool, error) {
	return m.ok, m.err
}

// The answer to a wait shows the hash by the access the wait ended with, not by the one the request came with.
func TestWaitedApprovalFollowsTheAccessByThen(t *testing.T) {
	came := core.Principal{Kind: ids.KindUser, App: "app_x", Roles: []string{"approver"}}
	now := came
	now.Roles = nil
	s := &Server{cfg: Config{Approvals: waited{now: now}}}
	res, err := s.WaitApproval(core.WithPrincipal(t.Context(), came), gen.WaitApprovalRequestObject{Approval: "apr_x"})
	if err != nil {
		t.Fatal(err)
	}
	if out := res.(gen.WaitApproval200JSONResponse); out.Approval.Bind == nil || (*out.Approval.Bind)["sha"] != "" {
		t.Fatalf("bind %v", out.Approval.Bind)
	}
}

// waited is an approval service whose wait ends with the principal now, and where approvers decide.
type waited struct {
	core.ApprovalService
	now core.Principal
}

func (w waited) Wait(context.Context, core.Principal, core.ApprovalID, time.Duration) (core.Approval, core.Principal, error) {
	return core.Approval{Op: "github.file.download@1", Status: core.ApprovalPending,
		Bind: map[string]string{"owner": "acme", "sha": "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"}}, w.now, nil
}

func (w waited) MayDecide(_ context.Context, p core.Principal, _ core.ApprovalID) (bool, error) {
	return len(p.Roles) > 0, nil
}
