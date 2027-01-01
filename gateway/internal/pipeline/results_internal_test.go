package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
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
func TestResultsLook(t *testing.T) {
	const wsp, id = core.WorkspaceID("wsp_a"), core.ApprovalID("apr_a")
	chain := func(ids ...core.PrincipalID) core.Chain { return core.Chain{IDs: ids} }
	agent := core.Principal{ID: "agt_a", Kind: ids.KindAgent, Chain: chain("usr_a", "dev_a", "agt_a"), Session: "ses_a"}
	a := core.Approval{ID: id, Requester: agent.Chain, Session: "ses_a", Op: "github.issue.create@1"}
	taints := &fakes.Taints{}
	r := NewResults(nil, 0, 0)
	r.taints = taints
	r.put(wsp, id, core.OfNoService(), resultEntry{resp: CallResponse{Call: "call_a", Screening: &screen.Screening{Session: &screen.SessionState{ID: "ses_a", Taint: string(core.TaintHigh)}}}})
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
		got, ok := r.Look(t.Context(), wsp, c.p, a)
		if got.Err != nil || got.Once || ok != c.want || (ok && got.Response.Call != "call_a") {
			t.Errorf("%s: %v %v %+v", name, ok, got.Err, got.Response)
		}
	}
	if got, _ := taints.Current(t.Context(), wsp, "ses_b"); got != core.TaintHigh {
		t.Fatalf("the root's device read the result in session ses_b, whose taint is %q", got)
	}
	in := core.Approval{ID: "apr_b", Requester: agent.Chain, Session: "ses_a", Op: core.InternalOpPrefix + "content.release@1"}
	r.put(wsp, in.ID, core.OfNoService(), resultEntry{resp: CallResponse{Call: "call_b"}})
	if _, ok := r.Look(t.Context(), wsp, core.Principal{ID: "dev_b", Kind: ids.KindDevice, Chain: chain("usr_a", "dev_b")}, in); ok {
		t.Fatal("the root read an internal op's value")
	}
	for range 2 { // looking uses nothing up
		if got, ok := r.Look(t.Context(), wsp, agent, in); !ok || !got.Once {
			t.Fatal("the session the release raised did not get its value")
		}
	}
	if !r.Use(wsp, in.ID) || r.Use(wsp, in.ID) {
		t.Fatal("two may hand the value out")
	}
	if _, ok := r.Look(t.Context(), wsp, agent, in); ok {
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
		r.put(wsp, core.ApprovalID(fmt.Sprint(i)), core.OfNoService(), resultEntry{resp: CallResponse{Output: make(json.RawMessage, size-1<<10)}, read: true})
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
		r.put(wsp, id, core.OfNoService(), resultEntry{resp: CallResponse{Output: make(json.RawMessage, size-1<<10)}})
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

func TestASealedServiceResultUsesTheSameCurrentChecksAndOnlyItsRequester(t *testing.T) {
	const wsp = core.WorkspaceID("wsp_service")
	agent := core.Principal{Workspace: wsp, ID: "agt_service", Kind: ids.KindAgent, Chain: core.Chain{IDs: []core.PrincipalID{"usr_service", "agt_service"}}}
	a := core.Approval{ID: "apr_service", Workspace: wsp, Kind: "service", ServiceCall: true, Requester: agent.Chain}
	r := NewResults(nil, 0, 0)
	origin := core.CameBy("con_service", agent.Consumer(), "mcp")
	payload, err := json.Marshal(serviceResult{V: 1, Response: CallResponse{Call: "call_service", Status: StatusOK, Output: json.RawMessage(`{"value":"kept"}`)}, Read: true})
	if err != nil {
		t.Fatal(err)
	}
	loaded, checked := 0, 0
	r.service = func(context.Context, core.Principal, core.Approval) (core.ServiceStoredResult, bool, error) {
		loaded++
		return core.ServiceStoredResult{Payload: bytes.Clone(payload), Origin: origin, Status: "completed"}, true, nil
	}
	withdrawn := false
	r.may = func(_ context.Context, _ core.Principal, made bool, e resultEntry) error {
		checked++
		if !made || !slices.Equal(e.origin.Slots, []string{"mcp"}) {
			t.Fatal("durable result lost its requesting principal or actual origin")
		}
		if withdrawn {
			return kelso.New(problem.UseNotPermitted, "sign-in withdrawn")
		}
		return nil
	}
	for _, person := range []core.Principal{
		{Workspace: wsp, ID: "usr_service", Kind: ids.KindUser, Chain: core.Chain{IDs: []core.PrincipalID{"usr_service"}}},
		{Workspace: wsp, ID: "agt_other", Kind: ids.KindAgent, Chain: core.Chain{IDs: []core.PrincipalID{"usr_service", "agt_other"}}},
	} {
		if _, found := r.Look(t.Context(), wsp, person, a); found {
			t.Fatal("another principal could read the service result")
		}
	}
	if loaded != 0 {
		t.Fatal("opened private result for somebody else")
	}
	got, found := r.Look(t.Context(), wsp, agent, a)
	if !found || got.Err != nil || string(got.Response.Output) != `{"value":"kept"}` || checked != 1 {
		t.Fatal("durable result skipped the ordinary checks", got.Err)
	}
	withdrawn = true
	got, found = r.Look(t.Context(), wsp, agent, a)
	if !found || kelso.CodeOf(got.Err) != problem.UseNotPermitted || len(got.Response.Output) != 0 {
		t.Fatal("withdrawn content escaped through durable results", got.Err)
	}
	withdrawn = false
	got, found = r.Look(t.Context(), wsp, agent, a)
	if !found || got.Err != nil || len(got.Response.Output) == 0 {
		t.Fatal("withholding consumed the retained result", got.Err)
	}
}

func TestALiveQuestionEndingIsAnUnknownOutcomeForItsRequester(t *testing.T) {
	wsp := core.WorkspaceID("wsp_a")
	agent := core.Principal{Workspace: wsp, ID: "agt_a", Kind: ids.KindAgent, Chain: core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_a"}}}
	approval := core.Approval{Workspace: wsp, ID: "apr_a", Requester: agent.Chain, ServiceCall: true, Op: "demo.page.create@1"}
	results := NewResults(nil, 0, 0)
	results.service = func(context.Context, core.Principal, core.Approval) (core.ServiceStoredResult, bool, error) {
		return core.ServiceStoredResult{Status: "unknown", Code: core.ServiceQuestionEndedCode, Detail: "The service no longer waits. No response was sent.", Payload: []byte(`{"ended":true}`)}, true, nil
	}
	got, found := results.Look(t.Context(), wsp, agent, approval)
	if !found || kelso.CodeOf(got.Err) != problem.UnknownOutcome || !strings.Contains(got.Err.Error(), "No response was sent") || len(got.Response.Output) != 0 {
		t.Fatal("requester lost the ending or received it as a result", got.Err)
	}
	another := agent
	another.ID = "agt_b"
	another.Chain.IDs = []core.PrincipalID{"usr_a", "agt_b"}
	if _, found := results.Look(t.Context(), wsp, another, approval); found {
		t.Fatal("another agent saw the kept ending")
	}
}
