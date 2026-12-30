package pipeline

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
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
		resp, err, ok := r.For(t.Context(), wsp, c.p, a)
		if err != nil || ok != c.want || (ok && resp.Call != "call_a") {
			t.Errorf("%s: %v %v %+v", name, ok, err, resp)
		}
	}
	if got, _ := taints.Current(t.Context(), wsp, "ses_b"); got != core.TaintHigh {
		t.Fatalf("the root's device read the result in session ses_b, whose taint is %q", got)
	}
	in := core.Approval{ID: "apr_b", Requester: agent.Chain, Session: "ses_a", Op: core.InternalOpPrefix + "content.release@1"}
	r.put(wsp, in.ID, CallResponse{Call: "call_b"}, nil, false)
	if _, _, ok := r.For(t.Context(), wsp, core.Principal{ID: "dev_b", Kind: ids.KindDevice, Chain: chain("usr_a", "dev_b")}, in); ok {
		t.Fatal("the root read an internal op's value")
	}
	if _, _, ok := r.For(t.Context(), wsp, agent, in); !ok {
		t.Fatal("the session the release raised did not get its value")
	}
	if _, _, ok := r.For(t.Context(), wsp, agent, in); ok {
		t.Fatal("an internal op's value was handed out twice")
	}
}
