package tokens_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const cliScope = "ops:read ops:write catalog:read approvals:wait"

// An agent that a person sets up with the CLI gets a login of its own: it goes on when the CLI signs out, and ends by lack of use.
func TestAnAgentFromTheCLIOutlivesItsLogin(t *testing.T) {
	e := setup(t)
	con := e.connection("mail")
	dev, _, dp := e.device(cliScope)
	a, k := e.agent(dp, "worker")
	l, err := e.svc.CreateAgentLogin(e.ctx, dp, a.ID, core.AgentLoginRequest{Connections: []string{"mail"}, Ops: []string{"mail.*"}})
	if err != nil {
		t.Fatal(err)
	}
	if l.ExpiresAt != nil || l.Agent.Parent != core.PrincipalID(e.owner) || !slices.Equal(l.Connections, []string{con}) {
		t.Fatalf("%+v", l)
	}
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	if p.Root() != core.PrincipalID(e.owner) || len(p.Chain.IDs) != 2 || !slices.Equal(p.Constraints.Ops, []string{"mail.*"}) {
		t.Fatalf("it acts as %+v", p)
	}
	if err := e.svc.Revoke(e.ctx, e.wsp, dev.RefreshToken, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev.AccessToken, e.keyOf[dev.AccessToken], "/v1"); err == nil {
		t.Fatal("the CLI is still signed in")
	}
	storetest.PassTime(t, e.db, 20*day)
	tok = e.mustRefreshAt(k, tok.RefreshToken)
	e.mustVerify(tok.AccessToken, k)
	if end := e.endOf(core.PrincipalID(a.ID)); end == nil || !end.UnlessUsed || end.Chosen {
		t.Errorf("its end: %+v", end)
	}
}

// A signed-in CLI sees and removes the agents that belong to its person, those of its own and those of another CLI, and nobody else's.
func TestACLIRemovesThePersonsOwnAgents(t *testing.T) {
	e := setup(t)
	_, _, dp := e.device(cliScope)
	_, _, other := e.device(cliScope)
	own, k := e.agent(dp, "own")
	l, err := e.svc.CreateAgentLogin(e.ctx, dp, own.ID, core.AgentLoginRequest{})
	if err != nil {
		t.Fatal(err)
	}
	lent, _ := e.agent(dp, "lent")
	page, _ := e.agent(e.web(e.owner), "from-the-page")
	bobs, _ := e.agent(e.web(e.addUser("bob")), "bobs")
	names := func(p core.Principal) (out []string) {
		t.Helper()
		list, _, err := e.svc.ListAgents(e.ctx, p, core.TokenPage{})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			out = append(out, a.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(dp); !slices.Equal(got, []string{"from-the-page", "lent", "own"}) {
		t.Errorf("the CLI that made them lists %v", got)
	}
	if got := names(other); !slices.Equal(got, []string{"from-the-page", "own"}) {
		t.Errorf("another CLI lists %v", got)
	}
	ap := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	if got := names(ap); len(got) != 0 {
		t.Errorf("the agent itself lists %v", got)
	}
	for _, x := range []struct {
		p core.Principal
		a core.AgentID
	}{{other, lent.ID}, {other, bobs.ID}, {ap, page.ID}, {ap, own.ID}} {
		if err := e.svc.DeleteAgent(e.ctx, x.p, x.a); code(err) != problem.NotFound {
			t.Errorf("%s removes %s: %v", x.p.ID, x.a, err)
		}
	}
	if err := e.svc.DeleteAgent(e.ctx, other, own.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.refreshAt(k, l.RefreshTokens["/mcp"]); err == nil {
		t.Error("a removed agent goes on")
	}
}

// Only a person's web session or signed-in CLI gives an agent a login of its own, for an agent it registered, and never more than it
// holds itself. A refusal leaves the agent as it was.
func TestWhoMayGiveAnAgentALogin(t *testing.T) {
	e := setup(t)
	e.connection("mail")
	e.connection("git")
	_, _, dp := e.device(cliScope)
	_, _, other := e.device(cliScope)
	_, _, reader := e.device("ops:read catalog:read")
	a, _ := e.agent(dp, "worker")
	narrow, _ := e.agent(reader, "narrow")
	page, _ := e.agent(e.web(e.owner), "from-the-page")
	first, fk := e.agent(dp, "first")
	fl, err := e.svc.CreateAgentLogin(e.ctx, dp, first.ID, core.AgentLoginRequest{})
	if err != nil {
		t.Fatal(err)
	}
	agent := e.mustVerify(e.mustRefreshAt(fk, fl.RefreshTokens["/v1"]).AccessToken, fk)
	helper, _ := e.agent(agent, "helper")
	twin, _ := e.agent(dp, "from-the-page")
	k := tokenstest.NewEd25519()
	e.signedIn(e.owner, k)
	top := e.mustVerify(e.topToken(k).AccessToken, k)
	for name, x := range map[string]struct {
		p    core.Principal
		a    core.AgentID
		req  core.AgentLoginRequest
		want problem.Code
	}{
		"another CLI of the person":      {p: other, a: a.ID, want: problem.NotFound},
		"an agent of the page":           {p: dp, a: page.ID, want: problem.NotFound},
		"an agent for its helper":        {p: agent, a: helper.ID, want: problem.InsufficientScope},
		"the top level":                  {p: top, a: a.ID, want: problem.InsufficientScope},
		"more scopes than the CLI has":   {p: reader, a: narrow.ID, req: core.AgentLoginRequest{Scopes: []string{"ops:write"}}, want: problem.InsufficientScope},
		"an admin scope":                 {p: dp, a: a.ID, req: core.AgentLoginRequest{Scopes: []string{"admin:policy"}}, want: problem.InsufficientScope},
		"longer than on the page":        {p: dp, a: a.ID, req: core.AgentLoginRequest{TTL: 721 * time.Hour}, want: problem.InvalidInput},
		"shorter than on the page":       {p: dp, a: a.ID, req: core.AgentLoginRequest{TTL: time.Second}, want: problem.InvalidInput},
		"no such connection":             {p: dp, a: a.ID, req: core.AgentLoginRequest{Connections: []string{"chat"}}, want: problem.InvalidInput},
		"ops that are none":              {p: dp, a: a.ID, req: core.AgentLoginRequest{Ops: []string{"Not An Op"}}, want: problem.InvalidInput},
		"a right that is none":           {p: dp, a: a.ID, req: core.AgentLoginRequest{Connections: []string{"mail"}, May: map[string][]string{"mail": {"all"}}}, want: problem.InvalidInput},
		"no ops":                         {p: dp, a: a.ID, req: core.AgentLoginRequest{Ops: []string{}}, want: problem.InvalidInput},
		"the name of an agent of theirs": {p: dp, a: twin.ID, want: problem.Conflict},
	} {
		if _, err := e.svc.CreateAgentLogin(e.ctx, x.p, x.a, x.req); code(err) != x.want {
			t.Errorf("%s: %v, want %s", name, err, x.want)
		}
		if x.p.Kind == dp.Kind { // refused before the person is asked
			if _, err := e.svc.AgentLoginStepUpDetails(e.ctx, x.p, x.a, x.req); code(err) != x.want {
				t.Errorf("%s: the confirmation says %v, want %s", name, err, x.want)
			}
		}
	}
	if n := countEvents(e, "agent.login_issued"); n != 1 {
		t.Errorf("%d logins in the audit log, want the first agent's alone", n)
	}
	list, _, err := e.svc.ListAgents(e.ctx, dp, core.TokenPage{})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.ID == a.ID && x.Parent != dp.ID {
			t.Errorf("a refused login moved the agent to %s", x.Parent)
		}
	}
	l, err := e.svc.CreateAgentLogin(e.ctx, reader, narrow.ID, core.AgentLoginRequest{})
	if err != nil || !slices.Equal(l.Scopes, []string{"catalog:read", "ops:read"}) {
		t.Errorf("without a scope the agent gets %v (%v), want what the CLI has", l.Scopes, err)
	}
}

// The person may confirm on a phone, away from the machine that asks. So the confirmation says which agent, on which machine, what it
// may do, for which connections and until when, also what the request leaves out.
func TestWhatAPersonConfirmsForAnAgentLogin(t *testing.T) {
	e := setup(t)
	mail := e.connection("mail")
	_, _, dp := e.device(cliScope)
	a, _ := e.agent(dp, "worker")
	for name, c := range map[string]struct {
		req  core.AgentLoginRequest
		want []string
	}{
		"the default":  {want: []string{"rights: may read and write\n", "all that you can use", "hasn't worked for 30 days", "whoever runs kelso"}},
		"until ended":  {req: core.AgentLoginRequest{UntilEnded: true}, want: []string{"until: you end it, also"}},
		"a chosen end": {req: core.AgentLoginRequest{TTL: 48 * time.Hour, Connections: []string{"mail"}}, want: []string{"48h0m0s", "mail (", mail}},
		"limited": {req: core.AgentLoginRequest{Scopes: []string{"ops:read"}, Ops: []string{"mail.*", "git.*"}, Resources: []string{"mcp"}},
			want: []string{"rights: may read, not write (ops:read)\n", "only these operations: git.*, mail.*\n", "only over mcp"}},
		"limited on a connection": {req: core.AgentLoginRequest{Connections: []string{"mail"}, May: map[string][]string{"mail": {"read"}}},
			want: []string{mail + "), where it may only read\n"}},
		"more than reading there": {req: core.AgentLoginRequest{Connections: []string{"mail"}, May: map[string][]string{"mail": {"outward", "read"}}},
			want: []string{mail + "), where it may only read, send to others\n"}},
	} {
		lines, err := e.svc.AgentLoginStepUpDetails(e.ctx, dp, a.ID, c.req)
		if err != nil {
			t.Fatal(err)
		}
		again, _ := e.svc.AgentLoginStepUpDetails(e.ctx, dp, a.ID, c.req)
		if !slices.Equal(lines, again) {
			t.Errorf("%s: %q, and then %q: the confirmation would be refused", name, lines, again)
		}
		text := strings.ToLower(strings.Join(lines, "\n"))
		for _, want := range append(c.want, "worker", string(a.ID), string(dp.ID)) {
			if !strings.Contains(text, strings.ToLower(want)) {
				t.Errorf("%s: %q is missing in\n%s", name, want, text)
			}
		}
	}
	if countEvents(e, "agent.login_issued") != 0 {
		t.Error("asking made a login")
	}
}

// What the request leaves out comes from the CLI's own sign-in: the confirmation says it, and when it changes before the confirmation
// is used, no login is made.
func TestAnAgentLoginGivesWhatWasConfirmed(t *testing.T) {
	for name, c := range map[string]struct {
		change string // of the CLI's sign-in, while the person is asked
		want   []string
	}{
		"nothing changes":      {want: []string{"Rights: may read and write", "Only these operations: mail.*", "Only from these addresses: 10.0.0.0/8"}},
		"fewer rights":         {change: `scopes = '{ops:read,catalog:read,approvals:wait}'`},
		"no limit any more":    {change: `constraints = constraints - 'ops' - 'ip_allow'`},
		"another limit":        {change: `constraints = jsonb_set(constraints, '{ops}', '["git.*"]')`},
		"more on a connection": {change: `constraints = jsonb_set(constraints, '{connections,0,may}', '["read","write"]')`},
		"from other places":    {change: `constraints = jsonb_set(constraints, '{ip_allow}', '["0.0.0.0/0"]')`},
		"a smaller scope":      {change: `scopes = '{ops:read,ops:write}'`},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			mail := e.connection("mail")
			_, _, dp := e.device(cliScope)
			a, _ := e.agent(dp, "worker")
			set := func(what string) {
				t.Helper()
				if err := storetest.TryAdmin(t, e.db, `UPDATE token_families SET `+what+` WHERE id = '`+string(dp.Family)+`'`); err != nil {
					t.Fatal(err)
				}
			}
			set(`reach = 'fixed', constraints = '{"connections":[{"id":"` + mail + `","may":["read"]}],"ops":["mail.*"],"ip_allow":["10.0.0.0/8"]}'`)
			lines, err := e.svc.AgentLoginStepUpDetails(e.ctx, dp, a.ID, core.AgentLoginRequest{})
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range c.want {
				if !slices.Contains(lines, want) {
					t.Errorf("%q is missing in %q", want, lines)
				}
			}
			ctx, _ := core.WithStepUpShown(e.ctx)
			core.VerifiedStepUpShown(ctx, lines)
			if c.change != "" {
				set(c.change)
			}
			l, err := e.svc.CreateAgentLogin(ctx, dp, a.ID, core.AgentLoginRequest{})
			if c.change == "" {
				if err != nil || len(l.RefreshTokens) != 2 || !slices.Equal(l.May[mail], []string{"read"}) {
					t.Errorf("%v", err)
				}
				return
			}
			if code(err) != problem.Conflict || countEvents(e, "agent.login_issued") != 0 {
				t.Errorf("%v, with %d logins", err, countEvents(e, "agent.login_issued"))
			}
		})
	}
}

// A child profile keeps its key when its login is replaced: the one it was lent and the new one of its own live side by side until the
// CLI removes the old one, which leaves the new one alone.
func TestALoginOfItsOwnReplacesALentOneWithTheSameKey(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device(cliScope)
	lent, k := e.agent(dp, "child")
	old := e.mustExchange(dev.AccessToken, lent, k, exch{scope: "ops:read", session: "new"})
	own, err := e.svc.CreateAgent(e.ctx, dp, "child-2", k.JKT())
	if err != nil {
		t.Fatal(err)
	}
	l, err := e.svc.CreateAgentLogin(e.ctx, dp, own.ID, core.AgentLoginRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.mustVerify(old.AccessToken, k)
	if err := e.svc.DeleteAgent(e.ctx, dp, lent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(old.AccessToken, k, "/v1"); err == nil {
		t.Error("the replaced login works on")
	}
	e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
}
