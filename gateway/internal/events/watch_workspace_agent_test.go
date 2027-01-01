package events

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// workspaceAgent is an agent of the workspace with a login of its own.
func (w *world) workspaceAgent() core.Principal {
	w.t.Helper()
	id := ids.New(ids.PrefixAgent)
	if err := storetest.Exec(w.t, w.db, `INSERT INTO agents (workspace_id, id, parent_id, name, jkt, every_shared) VALUES ($1, $2, $1, $2, $2, true)`,
		string(w.wsp), id); err != nil {
		w.t.Fatal(err)
	}
	p := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(id), Kind: ids.KindAgent, Level: "standard", ClientID: "cli",
		Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead, core.ScopeOpsRead}, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(id)}}}
	w.login(&p)
	return p
}

// login gives p a login of its own, as the first one and as the one with its new key.
func (w *world) login(p *core.Principal) {
	w.t.Helper()
	id, root := ids.New(ids.PrefixFamily), string(p.Root())
	w.q(func(q *store.Queries) error {
		_, err := q.InsertTokenFamily(w.ctx, store.InsertTokenFamilyParams{WorkspaceID: string(w.wsp), ID: id, PrincipalID: string(p.ID),
			RootPrincipalID: &root, Level: "standard", Scopes: p.Scopes, Constraints: json.RawMessage(`{}`), Refreshable: true})
		return err
	})
	p.Family = core.FamilyID(id)
	if w.holders == nil {
		w.holders = map[core.FamilyID]core.Principal{}
	}
	w.holders[p.Family] = *p
}

// An agent of the workspace has watches with a source of its own, and no person's standing ends them: only its own does.
func TestWatchesOfAnAgentOfTheWorkspace(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	agent := w.workspaceAgent()
	wt := w.mustCreate(agent, w.subscription(agent, "full"), project42, "issue.updated")
	person := w.user(w.owner, "")
	w.family(&person, person.Scopes...)
	if other := w.mustCreate(person, w.subscription(person, "full"), project42, "issue.updated"); other.Source == wt.Source {
		t.Error("it shares a source with a person")
	}
	w.round()
	if n, err := w.watches.Enforce(w.ctx, w.wsp); err != nil || n != 0 {
		t.Fatalf("paused %d: %v", n, err)
	}
	if st, r := w.status(agent, wt.ID); st != core.WatchActive {
		t.Fatalf("the watch: %s %s", st, r)
	}
	if err := storetest.Exec(w.t, w.db, `UPDATE agents SET status = 'revoked' WHERE id = $1`, string(agent.ID)); err != nil {
		t.Fatal(err)
	}
	if n, err := w.watches.Enforce(w.ctx, w.wsp); err != nil || n != 1 {
		t.Fatalf("after its end: paused %d: %v", n, err)
	}
	if st, r := w.status(agent, wt.ID); st != core.WatchPaused || r != core.PauseMembership {
		t.Errorf("after its end: %s %s", st, r)
	}
}

// After a new key an owner or admin lets each of its watches go on, in their own web session. A colleague doesn't even see them, and
// neither the agent nor an admin's token does it.
func TestAnAdminLetsTheWatchOfAWorkspaceAgentGoOn(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	agent := w.workspaceAgent()
	wt := w.mustCreate(agent, w.subscription(agent, "full"), project42, "issue.updated")
	w.reset(agent)
	w.round()
	next := agent
	w.login(&next)
	web := func(scopes ...string) core.Principal {
		p := w.user(w.newUser(), "")
		p.ClientID, p.WebSession, p.Scopes = "", "web_test", append([]string{core.ScopeEventsRead}, scopes...)
		return p
	}
	token := web(core.ScopeAdminUsers, core.ScopeAdminConnections, core.ScopeEventsWatch)
	token.WebSession, token.ClientID = "", "cli"
	for name, c := range map[string]struct {
		p    core.Principal
		want problem.Code
	}{
		"a colleague":                   {web(core.ScopeEventsWatch), problem.NotFound},
		"one who only runs connections": {web(core.ScopeAdminConnections, core.ScopeEventsWatch), problem.NotFound},
		"an admin's token":              {token, problem.NotFound},
		"the agent, which can't tell":   {next, problem.Conflict},
		"one who only runs the team":    {web(core.ScopeAdminUsers, core.ScopeEventsWatch), problem.NotFound},
	} {
		if _, err := w.watches.Resume(w.ctx, c.p, wt.ID); kelso.CodeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	admin := web(core.ScopeAdminUsers, core.ScopeAdminConnections)
	if got, err := w.watches.Resume(w.ctx, admin, wt.ID); err != nil || got.Status != core.WatchActive {
		t.Fatalf("an admin: %+v %v", got, err)
	}
	w.round()
	if st, r := w.status(next, wt.ID); st != core.WatchActive || w.watchFamily(wt.ID) != next.Family {
		t.Errorf("after a round: %s %s, of %s", st, r, w.watchFamily(wt.ID))
	}
	if es := w.audited(core.EventWatchResumed); len(es) != 1 || es[0].Fields["by"] != string(admin.ID) {
		t.Errorf("audited %+v", es)
	}
}

// Whoever lets the watch of a workspace's agent go on doesn't lend it their own use: a web session is without an agent, the watch never is.
// So a rule of the service about agents holds for it, and no owner or admin gets it past that.
func TestTheWatchOfAWorkspaceAgentReadsForAnAgent(t *testing.T) {
	w := newWorld(t)
	w.ruled(time.Hour)
	w.activate(1)
	agent := w.workspaceAgent()
	wt := w.mustCreate(agent, w.subscription(agent, "full"), project42, "issue.updated")
	w.reset(agent)
	w.round()
	next := agent
	w.login(&next)
	admin := w.user(w.newUser(), "")
	admin.ClientID, admin.WebSession = "", "web_test"
	admin.Scopes = []string{core.ScopeEventsRead, core.ScopeAdminUsers, core.ScopeAdminConnections}
	got, err := w.watches.Resume(w.ctx, admin, wt.ID)
	if err != nil || got.Use != core.UseAgent || w.source(got.Source).WithoutAgent {
		t.Fatalf("let go on by an admin: %+v, %v", got, err)
	}
	w.reset(next)
	w.round()
	last := next
	w.login(&last)
	w.clock.Advance(time.Hour)
	if _, err := w.watches.Resume(w.ctx, admin, wt.ID); codeOf(err) != problem.ProviderRule {
		t.Errorf("once the rule holds: %v", err)
	}
}
