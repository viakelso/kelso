package pipeline_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
)

// worldOutbound is the world's step 4: w.outbound as it is at the call.
type worldOutbound struct{ w *world }

func (o worldOutbound) CheckOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error {
	if o.w.outbound == nil {
		return nil
	}
	return o.w.outbound.CheckOutbound(ctx, d, input)
}

const ownGateway = "https://gw.example"

// carrying are raw HTTP bodies with secret in them, as the services get them.
func carrying(secret string) map[string]reach.Input {
	post := func(contentType, body string) reach.Input {
		return reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(body), ContentType: contentType}
	}
	return map[string]reach.Input{
		"text":         post("text/plain; charset=utf-8", "use "+secret+" now"),
		"JSON":         post("application/json", `{"title":"use `+secret+` now"}`),
		"escaped JSON": post("application/json", `{"title":"`+strings.Replace(secret, "e", `\u0065`, 1)+`"}`),
		"binary":       post("image/png", "\x89PNG\r\n\x1a\n\x00\xff\xfe"+secret+"\x80\x00"),
	}
}

func ownTokens() map[string]string {
	return map[string]string{"access token": canary.JWT("own", "at+jwt", ownGateway), "opaque token": "kelso_pat_" + canary.New("own")}
}

// The body of a raw request is checked as it is sent, in whatever form kelso keeps it.
func TestRawBodyWithAKelsoTokenIsRefused(t *testing.T) {
	for kind, secret := range ownTokens() {
		for form, in := range carrying(secret) {
			t.Run(kind+" in "+form, func(t *testing.T) {
				w := newWorld(t)
				w.outbound = pipeline.SecretCheck{Issuer: ownGateway}
				w.router.Func = okJSON(`{}`)
				w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
					return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}
				}
				resp, err := w.raw(core.TierHTTP, in)
				if kelso.CodeOf(err) != problem.InvalidInput || resp.Approval != nil {
					t.Fatalf("%+v %v, want a refusal", resp, err)
				}
				if strings.Contains(err.Error(), secret) {
					t.Error("the refusal shows the token")
				}
				if n := len(w.router.Requests); n != 0 {
					t.Fatalf("%d requests were sent", n)
				}
			})
		}
	}
	for form, in := range carrying(canary.JWT("theirs", "at+jwt", "https://idp.example")) {
		w := newWorld(t)
		w.outbound = pipeline.SecretCheck{Issuer: ownGateway}
		if resp, err := w.raw(core.TierHTTP, in); err != nil || resp.Approval == nil {
			t.Errorf("another issuer's token in %s: %+v %v, want it held for approval", form, resp, err)
		}
	}
}

// An approved call passes the check as it is when the call runs, not only as it was when it was held.
func TestApprovedCallIsCheckedAgain(t *testing.T) {
	for kind, secret := range ownTokens() {
		calls := map[string]func(w *world) (pipeline.CallResponse, error){
			"operation": func(w *world) (pipeline.CallResponse, error) {
				return w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "use " + secret})
			},
			"GraphQL request": func(w *world) (pipeline.CallResponse, error) {
				return w.raw(core.TierGraphQL, reach.Input{GraphQL: `mutation($b:String!){addComment(input:{subjectId:"I_1",body:$b}){clientMutationId}}`,
					Variables: map[string]any{"b": secret}})
			},
			"MCP tool": func(w *world) (pipeline.CallResponse, error) {
				return w.callTool("frobnicate", `{"note":"`+secret+`"}`)
			},
		}
		for form, in := range carrying(secret) {
			calls["raw request with "+form] = func(w *world) (pipeline.CallResponse, error) { return w.raw(core.TierHTTP, in) }
		}
		for name, call := range calls {
			t.Run(kind+" in "+name, func(t *testing.T) {
				w, ctx := newWorld(t), context.Background()
				w.mcpServer(`{"result":{}}`)
				resp, err := call(w)
				if err != nil || resp.Approval == nil {
					t.Fatalf("held: %+v %v", resp, err)
				}
				id := resp.Approval.ID
				other := w.principal()
				other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
				if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: "approve", Evidence: []byte{1}}); err != nil {
					t.Fatal(err)
				}
				before := w.repos.sent()
				w.outbound = pipeline.SecretCheck{Issuer: ownGateway}
				if _, err := w.p.ExecuteApproved(ctx, w.wsp, id); kelso.CodeOf(err) != problem.InvalidInput {
					t.Fatalf("%v, want a refusal", err)
				}
				if n := w.repos.sent() - before; n != 0 {
					t.Fatalf("%d requests were sent, lookups included", n)
				}
				a, err := w.approvals.Get(ctx, w.wsp, id)
				if err != nil || a.Status != core.ApprovalFailed || a.Result == nil || a.Result.Code != string(problem.InvalidInput) ||
					!strings.Contains(a.Result.Summary, "carries a kelso token") || strings.Contains(a.Result.Summary, secret) {
					t.Fatalf("approval %s %+v %v, want failed with the reason and without the token", a.Status, a.Result, err)
				}
				for _, e := range w.audit.Entries() {
					if b, _ := json.Marshal(e.Fields); strings.Contains(string(b), secret) {
						t.Fatalf("the log holds the token: %s", e.Event)
					}
				}
			})
		}
	}
}

// sent counts what reached the broker, the lookups of a repository included.
func (r *repoLookups) sent() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lookups) + len(r.Requests)
}
