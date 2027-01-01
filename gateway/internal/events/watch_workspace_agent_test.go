package events

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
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

// A change on another gateway must end standing polls even when the principal and policy version are unchanged.
func TestWatchLosesCurrentConnectionVisibility(t *testing.T) {
	for _, change := range []string{"another selection", "agent member list", "person member list"} {
		t.Run(change, func(t *testing.T) {
			w := newWorld(t)
			w.activate(1)
			p := w.workspaceAgent()
			if change == "person member list" {
				p = w.user(w.owner, "")
				w.family(&p, p.Scopes...)
			}
			wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
			w.round()
			w.sync()
			if change == "another selection" {
				other := core.ConnectionID(ids.New(ids.PrefixConnection))
				if err := storetest.Exec(t, w.db, `INSERT INTO connections
					(workspace_id, id, label, connector, connector_major, scope, broker_group_id, config, status, health, origin)
					SELECT workspace_id, $2, 'other', connector, connector_major, scope, broker_group_id, config, status, health, origin
					FROM connections WHERE workspace_id = $1 AND id = $3`, string(w.wsp), string(other), string(w.con)); err != nil {
					t.Fatal(err)
				}
				if err := storetest.Exec(t, w.db, `UPDATE agents SET every_shared = false WHERE workspace_id = $1 AND id = $2`,
					string(w.wsp), string(p.ID)); err != nil {
					t.Fatal(err)
				}
				if err := storetest.Exec(t, w.db, `INSERT INTO agent_connections (workspace_id, agent_id, connection_id) VALUES ($1, $2, $3)`,
					string(w.wsp), string(p.ID), string(other)); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := storetest.Exec(t, w.db, `INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access)
					VALUES ($1, $2, $3, $4, 'read_write')`, string(w.wsp), ids.New(ids.PrefixMember), string(w.con), string(w.newUser())); err != nil {
					t.Fatal(err)
				}
			}
			if sees, err := team.NewMembership(w.st).Visible(w.ctx, p, w.con); err != nil || sees {
				t.Fatalf("current visibility: %v, %v", sees, err)
			}
			w.round()
			if status, reason := w.status(p, wt.ID); status != core.WatchPaused || reason != core.PauseMembership {
				t.Fatalf("after withdrawal: %s %s", status, reason)
			}
			w.sync()
			proposals := w.tunnel.proposals()
			if len(proposals) != 2 || !isRemoval(t, proposals[1]) || w.liveSources() != 0 {
				t.Fatalf("withdrawal left a poll: %d proposals, %d sources", len(proposals), w.liveSources())
			}
			w.clock.Advance(2 * time.Hour)
			if err := w.sources.Renew(w.ctx, w.wsp); err != nil || len(w.tunnel.Renewals) != 0 {
				t.Fatalf("withdrawn source renewed: %v, %d renewals", err, len(w.tunnel.Renewals))
			}
		})
	}
}

// The committed revocation survives a failed cleanup and a new queue instance; no caller has to retry ending the agent.
func TestEndedWorkspaceAgentCleanupRetries(t *testing.T) {
	w := newWorld(t)
	p := w.workspaceAgent()
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	person := w.user(w.owner, "")
	kept := w.subscription(person, "full")
	if err := storetest.Exec(t, w.db, `UPDATE agents SET status = 'revoked' WHERE workspace_id = $1 AND id = $2`,
		string(w.wsp), string(p.ID)); err != nil {
		t.Fatal(err)
	}
	failed := false
	w.audit.Fail = func(e core.AuditEntry) error {
		if e.Event == core.EventSubscriptionDeleted && !failed {
			failed = true
			return errors.New("cleanup unavailable")
		}
		return nil
	}
	if _, err := w.sink.Sweep(w.ctx, w.wsp); err == nil || !failed {
		t.Fatalf("first cleanup: %v, failed %v", err, failed)
	}
	if _, err := w.watches.Get(w.ctx, p, wt.ID); err != nil {
		t.Fatalf("failed deletion did not roll back: %v", err)
	}
	restarted, err := NewQueue(w.sink.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Get(w.ctx, p, sub); codeOf(err) != problem.NotFound {
		t.Fatalf("subscription survives cleanup: %v", err)
	}
	if _, err := w.watches.Get(w.ctx, p, wt.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("watch survives cleanup: %v", err)
	}
	if _, err := restarted.Get(w.ctx, person, kept); err != nil {
		t.Fatalf("a person's subscription was deleted: %v", err)
	}
	w.sync()
	if w.liveSources() != 0 {
		t.Fatal("the ended agent still holds a source")
	}
}

// A listed person, their workspace role, and a listed workspace agent keep their standing polls.
func TestWatchKeepsCurrentConnectionVisibility(t *testing.T) {
	for _, member := range []string{"agent", "person", "role"} {
		t.Run(member, func(t *testing.T) {
			w := newWorld(t)
			w.activate(1)
			p := w.workspaceAgent()
			if member != "agent" {
				p = w.user(w.owner, "")
				w.family(&p, p.Scopes...)
			}
			wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
			var err error
			if member == "role" {
				err = storetest.Exec(t, w.db, `INSERT INTO connection_members (workspace_id, id, connection_id, role_id, access)
					SELECT $1, $2, $3, b.role_id, 'read_write' FROM role_bindings b
					WHERE b.workspace_id = $1 AND b.user_id = $4 AND b.scope = 'workspace' LIMIT 1`,
					string(w.wsp), ids.New(ids.PrefixMember), string(w.con), string(p.Root()))
			} else {
				err = storetest.Exec(t, w.db, `INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access)
					VALUES ($1, $2, $3, $4, 'read_write')`, string(w.wsp), ids.New(ids.PrefixMember), string(w.con), string(p.Root()))
			}
			if err != nil {
				t.Fatal(err)
			}
			w.round()
			if status, reason := w.status(p, wt.ID); status != core.WatchActive {
				t.Fatalf("listed member: %s %s", status, reason)
			}
		})
	}
}
