package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/screen"
)

// An approved call's result is read, not used up, by the principal that made the call and by its chain root's own
// devices (the user the call acts for, `kelso approvals wait` from their profile), as often as they ask while it is
// kept. Another agent of the same user, an app acting for the user, a web session (a decider's inbox) and another user
// see none. An internal op's value (a content release) is still taken once, by the session the release raised. A reader
// in another work session than the call's has that session's taint raised to the result's, as any other content read
// does.
func TestResultsFor(t *testing.T) {
	const wsp, id = core.WorkspaceID("wsp_a"), core.ApprovalID("apr_a")
	chain := func(ids ...core.PrincipalID) core.Chain { return core.Chain{IDs: ids} }
	agent := core.Principal{ID: "agt_a", Kind: ids.KindAgent, Chain: chain("usr_a", "dev_a", "agt_a"), Session: "ses_a"}
	a := core.Approval{ID: id, Requester: agent.Chain, Session: "ses_a", Op: "github.issue.create@1"}
	taints := &fakes.Taints{}
	r := NewResults(nil, 0, 0)
	r.taints = taints
	r.put(wsp, id, CallResponse{Call: "call_a", Screening: &screen.Screening{Session: &screen.SessionState{ID: "ses_a", Taint: string(core.TaintHigh)}}}, nil, false)
	for name, c := range map[string]struct {
		p    core.Principal
		want bool
	}{
		"maker":               {agent, true},
		"maker again":         {agent, true},
		"root's device":       {core.Principal{ID: "dev_b", Kind: ids.KindDevice, Chain: chain("usr_a", "dev_b"), Session: "ses_b"}, true},
		"root at top level":   {core.Principal{ID: "usr_a", Kind: ids.KindUser, Chain: chain("usr_a")}, true},
		"root's web session":  {core.Principal{ID: "usr_a", Kind: ids.KindUser, Chain: chain("usr_a"), WebSession: "wss_a"}, false},
		"another agent":       {core.Principal{ID: "agt_b", Kind: ids.KindAgent, Chain: chain("usr_a", "dev_a", "agt_b")}, false},
		"another user":        {core.Principal{ID: "dev_c", Kind: ids.KindDevice, Chain: chain("usr_c", "dev_c")}, false},
		"an app for the root": {core.Principal{ID: "usr_a", Kind: ids.KindUser, Chain: chain("usr_a"), App: "app_x"}, false},
		"an app on a device":  {core.Principal{ID: "dev_b", Kind: ids.KindDevice, Chain: chain("usr_a", "dev_b"), App: "app_x"}, false},
		"root's device again": {core.Principal{ID: "dev_b", Kind: ids.KindDevice, Chain: chain("usr_a", "dev_b")}, true},
	} {
		resp, err, ok := r.For(t.Context(), wsp, c.p, a, nil)
		if err != nil || ok != c.want || (ok && resp.Call != "call_a") {
			t.Errorf("%s: %v %v %+v", name, ok, err, resp)
		}
	}
	if got, _ := taints.Current(t.Context(), wsp, "ses_b"); got != core.TaintHigh {
		t.Fatalf("the root's device read the result in session ses_b, whose taint is %q", got)
	}
	in := core.Approval{ID: "apr_b", Requester: agent.Chain, Session: "ses_a", Op: core.InternalOpPrefix + "content.release@1"}
	r.put(wsp, in.ID, CallResponse{Call: "call_b"}, nil, false)
	if _, _, ok := r.For(t.Context(), wsp, core.Principal{ID: "dev_b", Kind: ids.KindDevice, Chain: chain("usr_a", "dev_b")}, in, nil); ok {
		t.Fatal("the root read an internal op's value")
	}
	if _, _, ok := r.For(t.Context(), wsp, agent, in, nil); !ok {
		t.Fatal("the session the release raised did not get its value")
	}
	if _, _, ok := r.For(t.Context(), wsp, agent, in, nil); ok {
		t.Fatal("an internal op's value was handed out twice")
	}
}

// The results kept have fair parts too: many results of one workspace, or large ones, push out its own older ones and none
// of another workspace.
func TestResultsHaveFairParts(t *testing.T) {
	const a, b = core.WorkspaceID("wsp_a"), core.WorkspaceID("wsp_b")
	kept := func(r *Results, wsp core.WorkspaceID) (out string) {
		for i := range 10 {
			if _, ok := r.entries[resultKey{wsp, core.ApprovalID(fmt.Sprint(i))}]; ok {
				out += fmt.Sprint(i)
			}
		}
		return out
	}
	put := func(r *Results, clock *fakes.Clock, wsp core.WorkspaceID, i, size int) {
		clock.Advance(time.Second)
		r.put(wsp, core.ApprovalID(fmt.Sprint(i)), CallResponse{Output: make(json.RawMessage, size-1<<10)}, nil, true)
	}
	want := func(r *Results, wa, wb string) {
		t.Helper()
		if ka, kb := kept(r, a), kept(r, b); ka != wa || kb != wb {
			t.Fatalf("kept %q and %q, want %q and %q", ka, kb, wa, wb)
		}
	}

	clock := fakes.NewClock(time.Unix(1_800_000_000, 0))
	r := NewResults(clock, 0, 4)
	put(r, clock, b, 0, 2<<10)
	for i := range 5 {
		put(r, clock, a, i, 2<<10)
	}
	want(r, "234", "0") // b's is the oldest
	put(r, clock, b, 1, 2<<10)
	want(r, "34", "01") // for a new one of b's too, a gives up its own

	// With a place for fewer results than workspaces, a new one costs somebody its only one.
	r = NewResults(clock, 0, 2)
	put(r, clock, a, 0, 2<<10)
	put(r, clock, b, 0, 2<<10)
	put(r, clock, "wsp_c", 0, 2<<10)
	if n := len(kept(r, a)) + len(kept(r, b)); n != 1 || kept(r, "wsp_c") != "0" {
		t.Fatalf("%d of the others kept", n)
	}

	const mib = 1 << 20
	r = NewResults(clock, 0, 0)
	r.size = 4 * mib
	put(r, clock, b, 0, mib)
	for i := range 4 {
		put(r, clock, a, i, mib)
	}
	want(r, "123", "0")
	put(r, clock, a, 6, 3*mib)
	want(r, "6", "0")
	put(r, clock, a, 7, 20*mib) // larger than everything: a workspace always keeps its latest
	want(r, "7", "0")
	put(r, clock, a, 8, 20*mib)
	want(r, "8", "0")
	put(r, clock, b, 1, mib)
	want(r, "8", "01")
	clock.Advance(DefaultResultTTL + time.Second)
	put(r, clock, b, 2, mib)
	want(r, "", "2")
	if n := r.held.Held(); n != mib {
		t.Fatalf("%d bytes counted", n)
	}
}

// Clients that ask for one large result again and again, and read none of the answers, get no more copies than fit. Another
// workspace still gets its own result, and a refused one is kept.
func TestResultsBeingReadCount(t *testing.T) {
	const a, b, id, size = core.WorkspaceID("wsp_a"), core.WorkspaceID("wsp_b"), core.ApprovalID("apr"), 1 << 20
	r := NewResults(nil, 0, 0)
	r.size = 6 * size
	for _, wsp := range []core.WorkspaceID{a, b} {
		r.put(wsp, id, CallResponse{Output: make(json.RawMessage, size-1<<10)}, nil, false)
	}
	take := func(wsp core.WorkspaceID, once bool) (answered func(), err error) {
		t.Helper()
		ctx, answered := core.HoldAnswers(t.Context(), core.APICopies)
		e, ok := r.read(ctx, resultKey{wsp, id}, once)
		if !ok {
			t.Fatal("the result is gone")
		}
		return answered, e.err
	}
	var answered []func()
	for range 2 {
		end, err := take(a, false)
		if err != nil {
			t.Fatal(err)
		}
		answered = append(answered, end)
	}
	_, err := take(a, true)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.RateLimited || !ke.Sent || ke.ReachedService() == kelso.ReachedNo {
		t.Fatalf("a third reader: %v", err)
	}
	if _, err := take(b, false); err != nil {
		t.Fatalf("another workspace: %v", err)
	}
	for _, end := range answered {
		end()
	}
	if _, err := take(a, true); err != nil {
		t.Fatalf("after the others were answered: %v", err)
	}
}

// The access is asked last. When it has ended by then, nothing is handed out, and nothing is used up: a value that is
// released once is still there for whoever may have it.
func TestResultsAskForTheAccessLast(t *testing.T) {
	const wsp = core.WorkspaceID("wsp_a")
	p := core.Principal{ID: "usr_a", Kind: ids.KindUser, Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}, Session: "ses_b"}
	refused := kelso.New(problem.Unauthenticated, "")
	for name, a := range map[string]core.Approval{
		"a call's result": {ID: "apr_a", Requester: p.Chain, Session: "ses_a", Op: "github.issue.create@1"},
		"a value once":    {ID: "apr_b", Requester: p.Chain, Session: "ses_b", Op: core.InternalOpPrefix + "content.release@1"},
	} {
		tr := &fakes.Taints{}
		r := NewResults(nil, 0, 0)
		r.taints = tr
		r.put(wsp, a.ID, CallResponse{Call: "call_a", Screening: &screen.Screening{Session: &screen.SessionState{ID: "ses_a", Taint: string(core.TaintHigh)}}}, nil, false)
		resp, err, ok := r.For(t.Context(), wsp, p, a, func(context.Context) error {
			if got, _ := tr.Current(t.Context(), wsp, p.Session); a.Session != p.Session && got != core.TaintHigh {
				t.Errorf("%s: asked before the reader's session was raised, which can take long", name)
			}
			return refused
		})
		if !ok || !errors.Is(err, refused) || resp.Call != "" {
			t.Errorf("%s: %+v %v %v after the access ended", name, resp, err, ok)
		}
		if resp, err, ok := r.For(t.Context(), wsp, p, a, func(context.Context) error { return nil }); !ok || err != nil || resp.Call != "call_a" {
			t.Errorf("%s: %+v %v %v for a caller with access", name, resp, err, ok)
		}
	}
}
