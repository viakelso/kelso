package app

import (
	"context"
	"net/http"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Handing a person's agent over to the workspace (05 Handing an agent over): its person offers it, an owner or admin accepts. Both are
// passkey step-ups after kelso login --admin.

var agentOfferColumns = []output.Column{
	{Header: "AGENT", Path: "agent"}, {Header: "NAME", Path: "name"}, {Header: "FROM", Path: "by"}, {Header: "CONNECTIONS", Path: "connections"},
	{Header: "UNTIL", Path: "expires_at"},
}

func init() {
	agentArg := []argv.Arg{{Name: "agent", Required: true}}
	register(&command{
		name: "agent offer",
		summary: "Offer one of your agents to the workspace (step-up), with the shared connections it is to keep. It stays yours until an " +
			"owner or admin accepts; then you can't take it back, and it goes on when you leave",
		examples: []string{"kelso agent offer nightly --connections github,jira --read-only jira", "kelso agent offer nightly --withdraw",
			"kelso agent offer nightly --connections github --accept"},
		spec: argv.Spec{Args: agentArg, Flags: append([]argv.Flag{
			{Name: "withdraw", Kind: argv.Bool, Help: "take back the offer that nobody has accepted yet"},
			{Name: "accept", Kind: argv.Bool, Help: "accept it for the workspace in the same step, as an owner or admin"},
			{Name: "name", Kind: argv.String, Help: "with --accept: its name from then on"},
			noBrowser,
		}, givenFlags...)},
		run: runAgentOffer,
	})
	register(&command{
		name:     "team agent offers",
		summary:  "List the agents that their persons offer to the workspace",
		examples: []string{"kelso team agent offers", "kelso team agent offers --json"},
		run:      runAgentOffers,
	})
	register(&command{
		name: "team agent accept",
		summary: "Accept an offered agent for the workspace (step-up) and show a code for its new key. Its old key, its logins and what it is " +
			"doing end at once",
		examples: []string{"kelso team agent accept nightly", "kelso team agent accept agt_… --name reports"},
		spec: argv.Spec{Args: agentArg, Flags: []argv.Flag{{Name: "name", Kind: argv.String, Help: "its name from then on (default: the one it has)"},
			noBrowser}},
		run: runAgentAccept,
	})
	register(&command{
		name:     "team agent decline",
		summary:  "Decline an offered agent: it stays its person's, as it was",
		examples: []string{"kelso team agent decline nightly", "kelso team agent decline agt_…"},
		spec:     argv.Spec{Args: agentArg},
		run:      runAgentDecline,
	})
	register(&command{
		name:     "team agent responsible",
		summary:  "Name another person to ask about an agent of the workspace. It gives them no right",
		examples: []string{"kelso team agent responsible nightly usr_…", "kelso team agent responsible agt_… usr_…"},
		spec:     argv.Spec{Args: append(agentArg[:1:1], argv.Arg{Name: "user", Required: true})},
		run:      runAgentResponsible,
	})
}

func runAgentOffer(ctx context.Context, inv *invocation) error {
	withdraw, accept := inv.flag("withdraw"), inv.flag("accept")
	switch {
	case withdraw && (accept || inv.str("connections") != "" || len(inv.list("read_only")) > 0):
		return clierr.Usage("--withdraw takes no other choice")
	case inv.str("name") != "" && !accept:
		return clierr.Usage("--name needs --accept: otherwise whoever accepts the agent names it")
	}
	var c api.WorkspaceAgentChoice
	if !withdraw {
		var err error
		if c, err = inv.given(); err != nil {
			return err
		}
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	ref := output.Clean(inv.str("agent"))
	id, err := idByName(ctx, inv.str("agent"), agentsNamed(s))
	if err != nil {
		return err
	}
	if withdraw {
		r, err := s.admin().WithdrawAgentOfferWithResponse(ctx, id)
		if err := check(r, err, http.StatusNoContent); err != nil {
			return err
		}
		inv.note("Took back the offer of %s. It stays yours, as it was.", ref)
		return inv.print(map[string]any{"withdrawn": id}, nil)
	}
	if c, err = byID(ctx, s, c); err != nil {
		return err
	}
	inv.note("Existing action limits on individual connections need named shared connections; every shared connection cannot keep them.")
	inv.noteHandoverRules(ctx, s, id, c, accept)
	if accept {
		inv.noteRoleRules(ctx, s, c)
	}
	body := api.AgentOfferCreate{Connections: c.Connections, EveryShared: c.EveryShared, May: c.May}
	what := "Offer the agent " + ref + " to the workspace"
	if accept {
		body.Accept, what = &accept, "Hand the agent "+ref+" over to the workspace"
		if v := inv.str("name"); v != "" {
			body.Name = &v
		}
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/agents/{agent}/offer", map[string]string{"agent": id}, body, what)
	if err != nil {
		return err
	}
	r, err := s.admin().OfferAgentWithResponse(ctx, id, &api.OfferAgentParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	if r.JSON201.Key != nil {
		inv.noteHandedOver(id)
		return inv.print(r.JSON201.Key, nil)
	}
	inv.note("Offered %s to the workspace for 7 days. It stays yours until an owner or admin accepts it, with `kelso team agent accept %s` or in the web "+
		"admin. Take the offer back with `kelso agent offer %s --withdraw`.", ref, id, id)
	return inv.print(r.JSON201.Offer, nil)
}

func (inv *invocation) noteHandedOver(id string) {
	inv.note("It belongs to the workspace now. Its old key and logins no longer work. Within 10 minutes, run `kelso agent key %s --out <a new directory>` on "+
		"its machine and enter the code; if that is too late, `kelso team agent key %s` gives another one.", id, id)
	inv.note("Its watches wait until an owner or admin lets them go on in the web admin (Watches).")
}

func agentOffers(ctx context.Context, s *session) ([]api.AgentOffer, error) {
	r, err := s.admin().ListAgentOffersWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return r.JSON200.Items, nil
}

// offered opens the session and finds the open offer of the agent that the command names.
func (inv *invocation) offered(ctx context.Context) (*session, api.AgentOffer, error) {
	s, err := inv.open()
	if err != nil {
		return nil, api.AgentOffer{}, err
	}
	list, err := agentOffers(ctx, s)
	if err != nil {
		return nil, api.AgentOffer{}, err
	}
	var found []api.AgentOffer
	for _, o := range list {
		if ref := inv.str("agent"); o.Agent == ref || o.Name == ref {
			found = append(found, o)
		}
	}
	switch len(found) {
	case 1:
		return s, found[0], nil
	case 0:
		return nil, api.AgentOffer{}, clierr.Usage("no open offer of an agent " + output.Clean(inv.str("agent")) + "; `kelso team agent offers` lists them")
	}
	return nil, api.AgentOffer{}, clierr.Usage("several offered agents have this name; give the id from `kelso team agent offers`")
}

func runAgentOffers(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	list, err := agentOffers(ctx, s)
	if err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(list, nil)
	}
	rows := make([]map[string]any, 0, len(list))
	for _, o := range list {
		rows = append(rows, map[string]any{"agent": o.Agent, "name": o.Name, "by": o.By, "connections": offeredLine(o), "expires_at": o.ExpiresAt})
	}
	return inv.print(rows, agentOfferColumns)
}

func offeredLine(o api.AgentOffer) string {
	a := api.WorkspaceAgent{EveryShared: o.EveryShared}
	for _, c := range o.Connections {
		a.Connections = append(a.Connections, api.GivenConnection{Label: c.Label, May: c.May, Usable: true})
	}
	return givenLine(a)
}

func runAgentAccept(ctx context.Context, inv *invocation) error {
	s, o, err := inv.offered(ctx)
	if err != nil {
		return err
	}
	c := api.WorkspaceAgentChoice{}
	if o.EveryShared {
		c.EveryShared = &o.EveryShared
	} else {
		c.Connections = &[]string{}
		for _, g := range o.Connections {
			*c.Connections = append(*c.Connections, g.Id)
		}
	}
	inv.noteRoleRules(ctx, s, c)
	if o.PolicyWarnings != nil {
		for _, line := range *o.PolicyWarnings {
			inv.note("%s", output.Clean(line))
		}
	}
	if o.RequiresNamedConnections != nil && *o.RequiresNamedConnections {
		inv.note("Its existing action limits require named shared connections.")
	}
	body := api.AgentOfferAnswer{Offer: o.Id}
	if v := inv.str("name"); v != "" {
		body.Name = &v
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/agent-offers/{agent}/accept", map[string]string{"agent": o.Agent}, body,
		"Accept the agent "+output.Clean(o.Name)+" for the workspace")
	if err != nil {
		return err
	}
	r, err := s.admin().AcceptAgentOfferWithResponse(ctx, o.Agent, &api.AcceptAgentOfferParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	inv.noteHandedOver(o.Agent)
	inv.noteUnusable(ctx, s, o.Agent)
	return inv.print(r.JSON201, nil)
}

func runAgentDecline(ctx context.Context, inv *invocation) error {
	s, o, err := inv.offered(ctx)
	if err != nil {
		return err
	}
	r, err := s.admin().DeclineAgentOfferWithResponse(ctx, o.Agent, api.AgentOfferAnswer{Offer: o.Id})
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	inv.note("Declined. %s stays its person's agent.", output.Clean(o.Name))
	return inv.print(map[string]any{"declined": o.Agent}, nil)
}

func runAgentResponsible(ctx context.Context, inv *invocation) error {
	s, id, err := inv.workspaceAgent(ctx)
	if err != nil {
		return err
	}
	r, err := s.admin().SetWorkspaceAgentResponsibleWithResponse(ctx, id, api.SetWorkspaceAgentResponsibleJSONRequestBody{User: inv.str("user")})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	inv.note("Ask %s about %s from now on. They got no right by this.", inv.str("user"), output.Clean(r.JSON200.Name))
	return inv.print(r.JSON200, nil)
}

func (inv *invocation) noteHandoverRules(ctx context.Context, s *session, agent string, choice api.WorkspaceAgentChoice, accepting bool) {
	me, err := s.admin().GetMeWithResponse(ctx)
	if check(me, err, http.StatusOK) != nil || me.JSON200 == nil {
		return
	}
	canRead := false
	for _, scope := range me.JSON200.Scopes {
		canRead = canRead || scope == "admin:policy"
	}
	if !canRead && !accepting {
		inv.note("Workspace rules about you no longer hold for the agent after handover; whoever accepts sees which rules change.")
		return
	}
	person := me.JSON200.Principal
	if chain := me.JSON200.Chain; chain != nil && len(*chain) > 0 {
		person = (*chain)[0]
	}
	q := api.AgentRulesQuery{Connections: choice.Connections, EveryShared: choice.EveryShared, HandoverFrom: &person, HandoverAgent: &agent}
	r, err := s.admin().PreviewAgentRulesWithResponse(ctx, q)
	if err := check(r, err, http.StatusOK); err != nil {
		inv.note("Which personal rules change could not be read: %v", err)
		return
	}
	if r.JSON200.HandoverWarnings != nil {
		for _, line := range *r.JSON200.HandoverWarnings {
			inv.note("%s", output.Clean(line))
		}
	}
}
