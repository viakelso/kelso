package pipeline_test

import (
	"reflect"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/appuse"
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
			var asked []core.Origin
			w.permits = func(o core.Origin) error {
				asked = append(asked, o)
				return consents.Refusal(appuse.NotAuthorizedForConsumer)
			}
			_, err := call(w)
			if got := consents.Withheld(err); got == nil || got.Reason != string(appuse.NotAuthorizedForConsumer) || got.Detail == "" {
				t.Fatalf("answered %v", err)
			}
			if len(asked) != 1 || asked[0].Connection != w.conn.Ref.ID || asked[0].Consumer != "app_planner" {
				t.Errorf("asked for %+v", asked)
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
			if _, err := call(w); kelso.CodeOf(err) != problem.PolicyDenied || len(asked) != 1 {
				t.Errorf("denied: %v, asked %d times", err, len(asked))
			}
		})
	}
}

// What a call brought is handed out only while whoever it came for may use the connection's credential: a result waits at the
// gateway, and a person may have withdrawn in between. Once they agree again it is there again.
func TestAKeptResultFollowsItsConsent(t *testing.T) {
	w := newWorld(t)
	w.app, w.router.Func = "app_planner", okRepo
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if !dc.Approved {
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
		}
		return allowAll(d, dc)
	}
	var asked []core.Origin
	withdrawn := false
	w.permits = func(o core.Origin) error {
		asked = append(asked, o)
		if withdrawn {
			return consents.Refusal(appuse.NotAuthorizedForConsumer)
		}
		return nil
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
	for _, withdrawn = range []bool{false, true, false} {
		got, ok := w.results.Look(t.Context(), w.wsp, w.principal(), a)
		if withdrawn {
			if why := consents.Withheld(got.Err); !ok || why == nil || why.Detail == "" || got.Response.Output != nil {
				t.Errorf("withdrawn: %v %+v", ok, got)
			}
		} else if !ok || got.Err != nil || string(got.Response.Output) != string(done.Output) {
			t.Errorf("agreed: %v %+v", ok, got)
		}
	}
	for _, o := range asked {
		if !reflect.DeepEqual(o, asked[0]) || o.Connection != w.conn.Ref.ID || o.Consumer != "app_planner" {
			t.Errorf("asked for %+v, first for %+v", o, asked[0])
		}
	}
}

// A service's own tools are called with the sign-in for them, if there is one, and consent counts for that one.
func TestAToolCallIsDecidedByItsSlots(t *testing.T) {
	w := newWorld(t)
	w.mcpServer(`{"result":{"content":[{"type":"text","text":"done"}]}}`)
	w.policy.Func = allowAll
	var asked []string
	w.permits = func(o core.Origin) error { asked = o.Slots; return nil }
	if _, err := w.callTool("get_me", `{}`); err != nil {
		t.Fatal(err)
	}
	m, ok := w.cat.Registry().Manifest("github", 1)
	if !ok {
		t.Fatal("no manifest")
	}
	want := m.SlotsOf(&m.MCP[0])
	if got := lastCallEntry(t, w)["slots"]; !slices.Equal(asked, want) || !reflect.DeepEqual(got, want) {
		t.Errorf("asked for %v, the log has %v, want %v", asked, got, want)
	}
}
