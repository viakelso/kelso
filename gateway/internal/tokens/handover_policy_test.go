package tokens_test

import (
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
)

func (e *env) handoverPolicy(source string) {
	e.t.Helper()
	s := policy.NewStore(policy.StoreConfig{WithWorkspace: e.st.WithWorkspace, Clock: e.clock, Audit: e.audit})
	v, err := s.Create(e.ctx, e.wsp, core.PrincipalID(e.owner), source)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := s.Activate(e.ctx, e.wsp, v.Version, core.PrincipalID(e.owner), "", true); err != nil {
		e.t.Fatal(err)
	}
}

// The person cannot read private policy through an offer. The accepting administrator sees the identity changes, including newly added rules.
func TestHandOverConfirmsChangedPolicyRules(t *testing.T) {
	e := setup(t)
	o := e.offeredAgent()
	outside := e.connection("elsewhere")
	source := fmt.Sprintf(`version: 1
rules:
  - { id: person-deny, match: { connection: %s, principal: { of: person } }, outcome: deny }
  - { id: person-ask, match: { connection: %s, principal: { of: person } }, outcome: ask }
  - { id: former-person, match: { connection: %s }, when: 'principal.root == "%s"', outcome: deny }
  - { id: elsewhere, match: { connection: %s, principal: { of: person } }, outcome: ask }
`, o.work, o.work, o.work, o.ada, outside)
	e.handoverPolicy(source)
	own, err := e.svc.AgentOfferStepUpDetails(e.ctx, e.web(o.ada), o.offer.Agent, core.AgentOfferRequest{Choice: core.ConnectionChoice{Connections: []string{o.work}}})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(own, "\n")
	if strings.Contains(text, "person-deny") || !strings.Contains(text, "whoever accepts sees") {
		t.Fatal("the personal preview reveals policy or hides the identity change")
	}
	personal := e.signedInAs(e.web(o.ada), "nightly")
	if personal.Offer == nil || len(personal.Offer.PolicyWarnings) != 1 || strings.Contains(strings.Join(personal.Offer.PolicyWarnings, "\n"), "person-deny") {
		t.Fatal("the personal offer exposes private policy rules")
	}
	req := core.AgentOfferAnswer{Offer: o.offer.ID}
	lines, err := e.svc.AgentAcceptStepUpDetails(e.ctx, e.admin(), o.offer.Agent, req)
	if err != nil {
		t.Fatal(err)
	}
	text = strings.Join(lines, "\n")
	for _, rule := range []string{"person-deny", "person-ask", "former-person"} {
		if !strings.Contains(text, rule) {
			t.Errorf("missing warning for %s", rule)
		}
	}
	if strings.Contains(text, "elsewhere") {
		t.Error("a rule outside the offer was shown")
	}
	list, err := e.svc.ListAgentOffers(e.ctx, e.admin())
	if err != nil || len(list) != 1 || len(list[0].PolicyWarnings) != 3 {
		t.Fatal("the offer page doesn't receive its policy warnings")
	}
	ctx := e.confirming(lines, nil)
	e.handoverPolicy(source + fmt.Sprintf("  - { id: added, match: { connection: %s, principal: { of: person } }, outcome: ask }\n", o.work))
	if _, err := e.svc.AcceptAgentOffer(ctx, e.admin(), o.offer.Agent, req); code(err) != problem.Conflict {
		t.Fatalf("accepted without confirming the new rule: %v", err)
	}
	if _, err := e.accept(o.offer, ""); err != nil {
		t.Fatal(err)
	}
}

// An administrator handing over their own agent sees policy changes in the combined confirmation too.
func TestHandOverOnesOwnConfirmsPolicyRules(t *testing.T) {
	e := setup(t)
	work := e.connection("work")
	a, _ := e.agent(e.web(e.owner), "own")
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{}); err != nil {
		t.Fatal(err)
	}
	e.handoverPolicy(fmt.Sprintf("version: 1\nrules:\n  - { id: own-person, match: { connection: %s, principal: { of: person } }, outcome: deny }\n", work))
	req := core.AgentOfferRequest{Accept: true, Choice: core.ConnectionChoice{Connections: []string{work}}}
	lines, err := e.svc.AgentOfferStepUpDetails(e.ctx, e.admin(), a.ID, req)
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "own-person") {
		t.Fatalf("combined confirmation: %v", err)
	}
	if _, err := e.svc.OfferAgent(e.confirming(lines, nil), e.admin(), a.ID, req); err != nil {
		t.Fatal(err)
	}
}
