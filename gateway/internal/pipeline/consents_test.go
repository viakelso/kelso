package pipeline_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Nobody is asked to approve a call that the broker would refuse anyway, and its caller learns at once who can change that. One
// that the policy denies says only that.
func TestACallNobodyAgreedToIsntHeld(t *testing.T) {
	for name, call := range map[string]func(w *world) (pipeline.CallResponse, error){
		"an op": func(w *world) (pipeline.CallResponse, error) {
			return w.call("github.issue.comment.create", commentIn)
		},
		"a raw request": func(w *world) (pipeline.CallResponse, error) {
			return w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"x"}`), ContentType: "application/json"})
		},
		"a service's tool": func(w *world) (pipeline.CallResponse, error) { return w.callTool("frobnicate", `{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.app = "app_planner"
			sent := w.mcpServer(`{"result":{"content":[]}}`)
			w.agreed(appuse.SlotEntry{Apps: []string{"app_other"}}) // for that product only
			_, err := call(w)
			if got := consents.Withheld(err); got == nil || got.Reason != string(appuse.NotAuthorizedForConsumer) || got.Detail == "" {
				t.Fatalf("answered %v", err)
			}
			if list, _, err := w.approvals.List(t.Context(), w.principal(), core.ApprovalFilter{}); err != nil || len(list) != 0 {
				t.Errorf("held %d, %v", len(list), err)
			}
			if name != "a service's tool" && len(w.router.Requests) != 0 || len(*sent) != 0 {
				t.Errorf("sent %d requests and %d calls", len(w.router.Requests), len(*sent))
			}
			es := w.audit.Entries()
			if got := es[len(es)-1].Fields["consumer"]; got != "app_planner" {
				t.Errorf("the log has it for %v", got)
			}

			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if d.Op != nil && d.Op.ID == "github.repo.get" { // which finds the target
					return allowAll(d, dc)
				}
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no"}}
			}
			if _, err := call(w); kelso.CodeOf(err) != problem.PolicyDenied {
				t.Errorf("denied: %v", err)
			}
		})
	}
}

// An agent of the workspace has no person, and the workspace's consent is still asked for it, and the log says for whom it called.
func TestAWorkspaceAgentsCallNeedsTheWorkspacesConsent(t *testing.T) {
	w := newWorld(t)
	w.router.Func, w.policy.Func = okRepo, allowAll
	p := w.principal()
	p.ID, p.Kind, p.Family = "agt_nightly", ids.KindAgent, "fam_nightly"
	p.Chain = core.Chain{IDs: []core.PrincipalID{p.ID}}
	for _, c := range []struct {
		name    string
		entries []appuse.SlotEntry
		sent    int
	}{
		{"the workspace agreed", []appuse.SlotEntry{{Workspace: true}}, 1},
		{"it withdrew", []appuse.SlotEntry{{Workspace: true, Withdrawn: true}}, 0},
		{"for a product only", []appuse.SlotEntry{{Apps: []string{"app_planner"}}}, 0},
	} {
		w.agreed(c.entries...)
		before := len(w.router.Requests)
		_, err := w.p.Call(t.Context(), pipeline.CallRequest{Principal: p, Connection: "work-github", Op: "github.repo.get", Input: []byte(`{"owner":"acme","name":"api"}`)})
		if (err == nil) != (c.sent > 0) || err != nil && consents.Withheld(err) == nil || len(w.router.Requests)-before != c.sent {
			t.Errorf("%s: %v, sent %d", c.name, err, len(w.router.Requests)-before)
		}
		es := w.audit.Entries()
		if got := es[len(es)-1].Fields["consumer"]; got != grant.ConsumerPrograms {
			t.Errorf("%s: the log has it for %v", c.name, got)
		}
	}
}

// A long read that the service ties to the app is refused like that too where the host hasn't opened it, and runs where somebody
// uses their own app on their own installation: no approval and no request is spent on it.
func TestATiedHistoryIsntHeldWhereItIsClosed(t *testing.T) {
	for mode, want := range map[appuse.Mode]appuse.Reason{appuse.Hosted: appuse.OwnAppNotEnabled, appuse.Standalone: appuse.Permitted} {
		w := newWorldWith(t, nil, func(m *manifest.Manifest) {
			m.TiedUses = []string{manifest.UseHistory}
		})
		w.consents = consents.Known{w.conn.Ref.ID: {"default": {Mode: mode, Occupied: true, Caller: appuse.CallerNamed, App: appuse.OwnApp,
			Entries: []appuse.SlotEntry{{Workspace: true}}}}}
		w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
		}
		_, err := w.call("github.repo.activity.list", map[string]any{"owner": "acme", "name": "api", "since": "2026-01-01T00:00:00Z"})
		got := consents.Withheld(err)
		if want == appuse.Permitted && got != nil || want != appuse.Permitted && (got == nil || got.Reason != string(want) || len(w.router.Requests) != 0) {
			t.Errorf("%s: %v after %d requests, want %q", mode, err, len(w.router.Requests), want)
		}
		held, _, err := w.approvals.List(t.Context(), w.principal(), core.ApprovalFilter{})
		if err != nil || (len(held) == 1) != (want == appuse.Permitted) {
			t.Errorf("%s: held %d, %v", mode, len(held), err)
		}
	}
}

// agreed says for whom people agreed to the connection's own credential, in place of what was said before.
func (w *world) agreed(entries ...appuse.SlotEntry) {
	w.consents = consents.Known{w.conn.Ref.ID: {"default": {Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed, Entries: entries}}}
}

// What a call brought is withheld while whoever it came for has withdrawn: a result waits at the gateway, and a person may have
// withdrawn in between. Once they agree again it is there again. Nothing else that refuses them a new call withholds it.
func TestAKeptResultFollowsItsConsent(t *testing.T) {
	const app = "app_planner"
	w := newWorld(t)
	w.app, w.router.Func = app, okRepo
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if !dc.Approved {
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
		}
		return allowAll(d, dc)
	}
	resp, err := w.call("github.repo.get", repoIn)
	if err != nil || resp.Approval == nil {
		t.Fatalf("not held: %+v %v", resp, err)
	}
	done, err := w.approveAndExecute(resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.approvals.Get(t.Context(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	workspace := appuse.SlotEntry{Workspace: true}
	for _, c := range []struct {
		name     string
		entries  []appuse.SlotEntry
		withheld bool
	}{
		{"agreed", []appuse.SlotEntry{{Apps: []string{app}}}, false},
		{"withdrawn", []appuse.SlotEntry{workspace, {Apps: []string{app}, Withdrawn: true}}, true},
		{"agreed again", []appuse.SlotEntry{{Apps: []string{app}}}, false},
		{"another withdrew", []appuse.SlotEntry{{Workspace: true, Withdrawn: true}, {Apps: []string{app}}}, false},
		{"a later sign-in is the workspace's", []appuse.SlotEntry{workspace}, false},
	} {
		w.agreed(c.entries...)
		got, ok := w.results.Look(t.Context(), w.wsp, w.principal(), a)
		if c.withheld {
			if why := consents.Withheld(got.Err); !ok || why == nil || why.Detail == "" || got.Response.Output != nil {
				t.Errorf("%s: %v %+v", c.name, ok, got)
			}
		} else if !ok || got.Err != nil || string(got.Response.Output) != string(done.Output) {
			t.Errorf("%s: %v %+v", c.name, ok, got)
		}
	}
}

// A released value waits for its requester like any answer, and is the service's like the answer that it was withheld from.
func TestAReleasedValueFollowsItsConsent(t *testing.T) {
	results, known := pipeline.NewResults(nil, 0, 0), consents.Known(nil)
	w, p, _ := screenWorld(t, func(c *pipeline.Config) {
		c.Results = results
		c.Consents = func(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
			return known, nil
		}
		c.InternalOps = core.InternalOps{"kelso.content.release@1": fakes.InternalOp(func(core.Approval) ([]byte, error) {
			return []byte(`{"released":1}`), nil
		})}
	})
	id := holdInternal(t, w, "kelso.content.release", core.CameBy(w.conn.Ref.ID, "app_planner", "mcp"))
	if _, err := p.ExecuteApproved(t.Context(), w.wsp, id); err != nil {
		t.Fatal(err)
	}
	a, err := w.approvals.Get(t.Context(), w.wsp, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, withdrawn := range []bool{false, true, false} {
		known = consents.Known{w.conn.Ref.ID: {"mcp": {Mode: appuse.Standalone, Caller: appuse.CallerNamed,
			Entries: []appuse.SlotEntry{{Apps: []string{"app_planner"}, Withdrawn: withdrawn}}}}}
		got, ok := results.Look(t.Context(), w.wsp, w.principal(), a)
		if withdrawn {
			if !ok || consents.Withheld(got.Err) == nil || got.Response.Internal != nil || got.Once {
				t.Errorf("withdrawn: %v %+v", ok, got)
			}
		} else if !ok || got.Err != nil || got.Response.Internal == nil || !got.Once {
			t.Errorf("agreed: %v %+v", ok, got)
		}
	}
}

// A broker's different manifest may choose the other sign-in. A kept answer follows the reported sign-in alone,
// even after the call has finished and somebody withdraws from either sign-in.
func TestKeptMCPResultFollowsTheReportedSlotAcrossManifestVersions(t *testing.T) {
	for _, oneApp := range []bool{false, true} {
		predicted, actual := manifest.MCPSignIn, "default"
		if oneApp {
			predicted, actual = actual, predicted
		}
		t.Run("predicted_"+predicted+"_used_"+actual, func(t *testing.T) {
			w := newWorldWith(t, func(c *catalog.Connection) {
				if oneApp {
					c.Config["one_app"] = manifest.OneClientStated
				}
			}, func(m *manifest.Manifest) {
				m.Config = append(m.Config, manifest.ConfigField{Name: "one_app", Pattern: "yes", Optional: true})
				m.MCP[0].Client, m.MCP[0].OneClient = manifest.MCPClientOwn, "one_app"
				m.Fence[manifest.MCPSignIn] = slices.Clone(m.Fence["default"])
			})
			w.app = "app_planner"
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if !dc.Approved {
					return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
				}
				return allowAll(d, dc)
			}
			w.mcpServer(`{"result":{"content":[{"type":"text","text":"octocat"}]}}`)
			w.pins.pin("get_me", toolHash(t, vendorTools[0]))
			next := w.router.Func
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if !slices.Equal(req.Slots, []string{predicted}) {
					t.Errorf("predicted %v, want %s", req.Slots, predicted)
				}
				res, err := next(req)
				res.Result.CredentialSlot = actual
				return res, err
			}
			agreed := appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed,
				Entries: []appuse.SlotEntry{{Apps: []string{w.app}}}}
			w.consents = consents.Known{w.conn.Ref.ID: {"default": agreed, manifest.MCPSignIn: agreed}}
			resp, err := w.callTool("get_me", `{}`)
			if err != nil || resp.Approval == nil {
				t.Fatalf("not held: %+v %v", resp, err)
			}
			done, err := w.approveAndExecute(resp.Approval.ID)
			if err != nil {
				t.Fatal(err)
			}
			a, err := w.approvals.Get(t.Context(), w.wsp, resp.Approval.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, withdrawnSlot := range []string{actual, predicted} {
				for _, withdrawn := range []bool{false, true, false} {
					changed := agreed
					changed.Entries = []appuse.SlotEntry{{Apps: []string{w.app}, Withdrawn: withdrawn}}
					w.consents[w.conn.Ref.ID][withdrawnSlot] = changed
					got, ok := w.results.Look(t.Context(), w.wsp, w.principal(), a)
					if withdrawn && withdrawnSlot == actual {
						if !ok || consents.Withheld(got.Err) == nil || got.Response.Output != nil {
							t.Errorf("%s withdrawn: %v %+v", withdrawnSlot, ok, got)
						}
					} else if !ok || got.Err != nil || string(got.Response.Output) != string(done.Output) {
						t.Errorf("%s withdrawn=%v: %v %+v", withdrawnSlot, withdrawn, ok, got)
					}
				}
			}
		})
	}
}
