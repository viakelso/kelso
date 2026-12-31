package apps_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// TestPolicyAndAuditSeeTheApp: the principal of an app's token is "app X for user Y": the root is the user and the
// app is X, so a policy rule on principal.app matches only that app, and the audit's chain and client_id name both.
func TestPolicyAndAuditSeeTheApp(t *testing.T) {
	e := setup(t)
	x := e.register(nil)
	other := tokenstest.NewES256()
	reg := registration(other)
	z := e.register(&reg)
	px := e.mustVerify(x.connect(e.owner, "ops:read", nil).AccessToken)
	pz := e.mustVerify(z.connect(e.owner, "ops:read", nil).AccessToken)
	if px.Root() != core.PrincipalID(e.owner) || px.App != string(x.app.App) || px.ClientID != string(x.app.App) {
		t.Fatalf("app principal %+v", px)
	}
	doc, err := policy.ParseDocument([]byte(`
version: 1
defaults:
  unmatched: deny
connections:
  ` + string(e.conA) + `:
    shortcut: approve-writes
rules:
  - id: board-x-never-writes
    match: { principal: { app: [` + string(x.app.App) + `] }, op: { kind: write } }
    outcome: deny
`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(p core.Principal) core.Outcome {
		d := core.Descriptor{Workspace: e.wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: p,
			Connection: core.ConnectionRef{ID: e.conA, Label: "work", Connector: "github", Scope: "shared", Access: "read_write"},
			Op: &core.OpRef{ID: "github.issue.comment.create", Version: 1, Kind: "write", Risk: 2,
				Effects: []string{"outward"}, Wire: "single"},
			Args: map[string]any{}, Targets: map[string][]string{}, Session: core.SessionRef{Taint: core.TaintNone},
			Now: time.Now()}
		return policy.Evaluate(pol, d, core.DecisionContext{}).Decision.Outcome
	}
	if got := decide(px); got != core.OutcomeDeny {
		t.Fatalf("app X: %s", got)
	}
	if got := decide(pz); got != core.OutcomeAsk {
		t.Fatalf("app Z matched X's rule: %s", got)
	}
	user := px
	user.App, user.ClientID = "", "kelso-cli"
	if got := decide(user); got != core.OutcomeAsk {
		t.Fatalf("the user without the app matched: %s", got)
	}
}
