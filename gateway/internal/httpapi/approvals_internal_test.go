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

// The answer to a wait shows the hash by the access it leaves with: not by the one the request came with, and not by one
// that ended while the answer was prepared.
func TestWaitedApprovalFollowsTheAccessByThen(t *testing.T) {
	p := core.Principal{Kind: ids.KindUser, App: "app_x", Roles: []string{"approver"}}
	came := core.ApprovalAccess{Principal: p, Decides: true}
	without := p
	without.Roles = nil
	for name, now := range map[string]core.ApprovalAccess{
		"the role":        {Principal: without},
		"the app's grant": {Principal: p}, // the caller stays the same
	} {
		for lostAt := range 3 { // the Wait that finds it gone; the second is the check after the preparation
			s := &Server{cfg: Config{Approvals: &waited{came: came, now: now, lostAt: lostAt + 1}}}
			res, err := s.WaitApproval(core.WithPrincipal(t.Context(), p), gen.WaitApprovalRequestObject{Approval: "apr_x"})
			if err != nil {
				t.Fatal(err)
			}
			out := res.(gen.WaitApproval200JSONResponse)
			if out.Approval.Bind == nil || ((*out.Approval.Bind)["sha"] != "") != (lostAt == 2) || (out.Approval.Preview != nil) != (lostAt == 2) {
				t.Errorf("%s lost at wait %d: bind %v, preview %v", name, lostAt+1, out.Approval.Bind, out.Approval.Preview)
			}
		}
	}
}

// waited is an approval service whose Wait number lostAt and those after it end with the access now, those before it with
// came.
type waited struct {
	core.ApprovalService
	came, now     core.ApprovalAccess
	waits, lostAt int
}

func (w *waited) Wait(context.Context, core.Principal, core.ApprovalID, time.Duration) (core.Approval, core.ApprovalAccess, error) {
	access := w.came
	if w.waits++; w.waits >= w.lostAt {
		access = w.now
	}
	a := core.Approval{Op: "github.file.download@1", Status: core.ApprovalPending,
		Bind: map[string]string{"owner": "acme", "sha": "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"}}
	if access.Decides {
		a.Preview.Text = "what it does"
	}
	return a, access, nil
}

func TestServiceQuestionTextIsOnlyReturnedToACurrentDecider(t *testing.T) {
	for _, c := range []struct {
		name     string
		may      mayDecide
		withheld bool
		want     bool
	}{
		{"requester", mayDecide{}, false, false},
		{"eligible person", mayDecide{ok: true}, false, true},
		{"access unavailable", mayDecide{ok: true, err: errors.New("offline")}, false, false},
		{"content withheld", mayDecide{ok: true}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := core.Approval{Kind: "service", ServiceCall: true, ServiceStatus: "unknown", ServiceCode: "unknown_outcome", ServiceQuestion: &core.ServiceQuestionView{
				Questions: []core.ServiceQuestionForm{{Message: "The service's private question", Choices: []core.ServiceQuestionChoice{{Index: 0, Label: "Same answer", Lifetime: "once", Available: true}, {Index: 1, Label: "Same answer", Lifetime: "unknown", Reason: "settings required"}}}},
			}}
			if c.withheld {
				a.Withheld = &core.Withheld{}
			}
			server := &Server{cfg: Config{Approvals: c.may}}
			out := server.genApprovalFor(t.Context(), core.Principal{Kind: ids.KindUser}, a, nil)
			if (out.ServiceQuestion != nil) != c.want {
				t.Fatal("service words exposed without current eligibility")
			}
			if out.ServiceStatus == nil || *out.ServiceStatus != "unknown" {
				t.Fatal("an unknown outcome disappeared")
			}
			if c.want {
				choices := out.ServiceQuestion.Questions[0].Choices
				if len(choices) != 2 || choices[1].Index != 1 || choices[1].Available || choices[1].Label != choices[0].Label {
					t.Fatal("choice positions or authority changed")
				}
			}
		})
	}
}
