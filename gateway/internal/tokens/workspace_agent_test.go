package tokens_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// workspaceAgent is an agent of the workspace with an access of its own: its id, a token of it and its key.
func (e *env) workspaceAgent(every bool, connections ...string) (core.AgentID, core.TokenResult, *tokenstest.Key) {
	e.t.Helper()
	l, k := e.ownAgent(30 * 24 * time.Hour)
	storetest.ToWorkspace(e.t, e.db, string(l.Agent.ID), every, connections...)
	return l.Agent.ID, e.mustRefreshAt(k, l.RefreshTokens["/v1"]), k
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if err := storetest.Exec(e.t, e.db, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

// An agent of the workspace starts its own chain: it works and renews with nobody behind it, also when the person who made it is
// gone, and holds no role and no scope of theirs.
func TestWorkspaceAgentIsItsOwnRoot(t *testing.T) {
	e := setup(t)
	a, tok, k := e.workspaceAgent(true)
	e.exec(`UPDATE token_families SET scopes = scopes || '{admin:read,admin:policy,approvals:decide,events:watch}' WHERE principal_id = $1`, string(a))
	p := e.mustVerify(tok.AccessToken, k)
	if p.Root() != core.PrincipalID(a) || p.ID != p.Root() || len(p.Chain.IDs) != 1 || p.Kind != ids.KindAgent || p.Of() != core.OfWorkspace {
		t.Fatalf("%+v", p)
	}
	if len(p.Roles) != 0 || !slices.Contains(p.Scopes, core.ScopeOpsRead) {
		t.Fatalf("roles %v, scopes %v", p.Roles, p.Scopes)
	}
	for _, s := range p.Scopes {
		if !slices.Contains(tokens.WorkspaceAgentScopes, s) {
			t.Errorf("it holds %s", s)
		}
	}
	e.exec(`UPDATE users SET status = 'left' WHERE id = $1`, string(e.owner))
	tok = e.mustRefreshAt(k, tok.RefreshToken)
	e.mustVerify(tok.AccessToken, k)
	e.exec(`UPDATE agents SET status = 'revoked' WHERE id = $1`, string(a))
	if _, err := e.verify(tok.AccessToken, k, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("a revoked agent: %v", err)
	}
	if _, err := e.refreshAt(k, tok.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("a revoked agent renews: %v", err)
	}
}

// A chain with an agent of somebody else in it is refused, whichever way round, and so is one that starts at an agent with a
// person or with an app, or in a workspace that an app manages: nobody vouches for it there.
func TestWorkspaceAgentChainsStayApart(t *testing.T) {
	for name, spoil := range map[string]string{
		"an agent with a person as root": `UPDATE agents SET owner_user_id = $2, parent_id = $2, every_shared = false WHERE id = $1`,
		"a person's access of its agent": `UPDATE token_families SET root_principal_id = $2 WHERE principal_id = $1`,
		"another principal at the root":  `UPDATE token_families SET principal_id = $2 WHERE principal_id = $1`,
		"a helper as root":               `UPDATE agents SET parent_id = 'agt_' || repeat('b', 26) WHERE id = $1 AND $2 <> ''`,
		"a root of a kind that has none": `UPDATE token_families SET root_principal_id = 'app_' || repeat('b', 26) WHERE principal_id = $1 AND $2 <> ''`,
		"another agent of the workspace": `UPDATE token_families SET root_principal_id = 'agt_' || repeat('b', 26) WHERE principal_id = $1 AND $2 <> ''`,
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			a, tok, k := e.workspaceAgent(true)
			e.mustVerify(tok.AccessToken, k)
			e.exec(spoil, string(a), string(e.owner))
			if _, err := e.verify(tok.AccessToken, k, "/v1"); err == nil {
				t.Error("its token works")
			}
			if _, err := e.refreshAt(k, tok.RefreshToken); err == nil {
				t.Error("it renews")
			}
		})
	}
	t.Run("managed", func(t *testing.T) {
		var tok core.TokenResult
		var k *tokenstest.Key
		// The tokens of the workspace's people work there: the setup verifies one.
		m := setupManagedAfter(t, func(m *managedEnv) { _, tok, k = m.workspaceAgent(true) })
		if _, err := m.verify(tok.AccessToken, k, "/v1"); code(err) != problem.Unauthenticated {
			t.Errorf("its token: %v", err)
		}
		if _, err := m.refreshAt(k, tok.RefreshToken); oauthCode(err) != "invalid_grant" {
			t.Errorf("it renews: %v", err)
		}
	})
}

// A helper that it registers is the workspace's too and never more than it: its chain starts at the same agent, it ends with it, and
// no agent of a person can act in that chain.
func TestHelperOfAWorkspaceAgent(t *testing.T) {
	e := setup(t)
	a, tok, k := e.workspaceAgent(true)
	p := e.mustVerify(tok.AccessToken, k)
	h, hk := e.agent(p, "helper")
	if owner, parent := storetest.AgentOwner(t, e.db, string(h.ID)); owner != "" || parent != string(a) {
		t.Fatalf("owner %q, parent %s", owner, parent)
	}
	ht := e.mustExchange(tok.AccessToken, h, hk, exch{scope: "ops:read"})
	hp := e.mustVerify(ht.AccessToken, hk)
	if want := []core.PrincipalID{core.PrincipalID(a), core.PrincipalID(h.ID)}; !slices.Equal(hp.Chain.IDs, want) || len(hp.Roles) != 0 {
		t.Fatalf("chain %v, roles %v", hp.Chain.IDs, hp.Roles)
	}
	persons, pk := e.agent(e.web(e.owner), "persons")
	if _, err := e.exchange(tok.AccessToken, persons, pk, exch{scope: "ops:read"}); err == nil {
		t.Error("an agent of a person acts for an agent of the workspace")
	}
	dev, _, _ := e.device("ops:read")
	if _, err := e.exchange(dev.AccessToken, h, hk, exch{scope: "ops:read"}); err == nil {
		t.Error("a helper of the workspace's agent acts for a person")
	}
	e.exec(`UPDATE agents SET status = 'revoked' WHERE id = $1`, string(a))
	if _, err := e.verify(ht.AccessToken, hk, "/v1"); err == nil {
		t.Error("the helper outlives the agent")
	}
}

// What it can use is read at each use: a connection taken from it is gone for the token it already has.
func TestWorkspaceAgentLosesAConnectionAtOnce(t *testing.T) {
	e := setup(t)
	given, other, personal := e.connection("given"), e.connection("other"), e.connection("mail", e.owner)
	a, tok, k := e.workspaceAgent(false, given)
	p, m := e.mustVerify(tok.AccessToken, k), team.NewMembership(e.st)
	sees := func(con string) bool {
		t.Helper()
		ok, err := m.Visible(e.ctx, p, core.ConnectionID(con))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !sees(given) || sees(other) || sees(personal) {
		t.Fatalf("given %v, other %v, personal %v", sees(given), sees(other), sees(personal))
	}
	e.exec(`DELETE FROM agent_connections WHERE agent_id = $1`, string(a))
	if sees(given) {
		t.Error("it still uses the connection")
	}
}

// It decides nothing and manages nobody's access: each of these belongs to a person.
func TestWorkspaceAgentIsNoPerson(t *testing.T) {
	e := setup(t)
	_, tok, k := e.workspaceAgent(true)
	p := e.mustVerify(tok.AccessToken, k)
	persons, _ := e.agent(e.web(e.owner), "persons")
	for name, err := range map[string]error{
		"list devices":    second(e.svc.ListSignedIn(e.ctx, p)),
		"end a device":    e.svc.RevokeSignedIn(e.ctx, p, core.PrincipalID(persons.ID)),
		"keep an access":  second(e.svc.KeepAccess(e.ctx, p, string(p.ID), core.KeepUntilEnded)),
		"give an access":  second(e.svc.CreateAgentLogin(e.ctx, p, persons.ID, core.AgentLoginRequest{TTL: time.Hour})),
		"give itself one": second(e.svc.CreateAgentLogin(e.ctx, p, core.AgentID(p.ID), core.AgentLoginRequest{TTL: time.Hour})),
		"a new key":       second(e.svc.ResetAgentKey(e.ctx, p, core.AgentID(p.ID))),
		"delete another":  e.svc.DeleteAgent(e.ctx, p, persons.ID),
	} {
		if err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	list, _, err := e.svc.ListAgents(e.ctx, p, core.TokenPage{})
	if err != nil || slices.ContainsFunc(list, func(a core.AgentRecord) bool { return a.ID == persons.ID }) {
		t.Errorf("it lists a person's agents: %+v, %v", list, err)
	}
	if list, _, err = e.svc.ListAgents(e.ctx, e.web(e.owner), core.TokenPage{}); err != nil ||
		slices.ContainsFunc(list, func(a core.AgentRecord) bool { return core.PrincipalID(a.ID) == p.ID }) {
		t.Errorf("a person lists it among their own: %+v, %v", list, err)
	}
}
