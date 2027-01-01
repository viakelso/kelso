package approvals_test

import (
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

type managedClient struct {
	*clientApp
	registry  *managed.Registry
	decisions *managed.DecisionClients
	live      *managed.Standings
	manageKey *tokenstest.Key
}

func newManagedClient(w *world) *managedClient {
	w.t.Helper()
	ordinary, err := apps.New(apps.Config{Tx: w.store.WithWorkspace, Audit: w.audit, Clock: w.clock, Issuer: origin})
	if err != nil {
		w.t.Fatal(err)
	}
	registry, err := managed.New(managed.Config{Identity: w.idn, Home: w.wsp, Connectors: []string{"github"}, Clock: w.clock, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		w.t.Fatal(err)
	}
	act, management := tokenstest.NewES256(), tokenstest.NewES256()
	keys := func(key *tokenstest.Key, kid string) tokens.ClientKeys {
		jwk := key.JWK()
		jwk["kid"] = kid
		raw, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
		parsed, err := tokens.ParseClientJWKS(raw)
		if err != nil {
			w.t.Fatal(err)
		}
		return parsed
	}
	app, err := registry.Add(w.ctx, "Product", managed.Ceiling{Automation: core.AutomationInteractive, MintTaintFloor: core.TaintNone, Steering: "ask", Scopes: []string{core.ScopeOpsWrite, core.ScopeApprovalsRead, core.ScopeApprovalsDecide}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"}, Loosest: managed.Loosest{Read: core.OutcomeAllow, Write: core.OutcomeAsk, Outward: core.OutcomeAsk, HighRisk: core.OutcomeAsk}, UsersPerHour: managed.Unlimited, DestructionsPerHour: managed.Unlimited}, map[managed.Set]tokens.ClientKeys{managed.SetAct: keys(act, "a1"), managed.SetManage: keys(management, "m1")})
	if err != nil {
		w.t.Fatal(err)
	}
	storetest.Manage(w.t, w.db, string(w.wsp), string(app.ID))
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if err := q.EnsureManagedApp(w.ctx, string(w.wsp), string(app.ID)); err != nil {
			return err
		}
		return q.EnsureManagedClient(w.ctx, store.EnsureManagedClientParams{WorkspaceID: string(w.wsp), AppID: string(app.ID), Scopes: tokens.AllScopes, Floor: "none"})
	}); err != nil {
		w.t.Fatal(err)
	}
	live, err := managed.NewStandings(w.ctx, w.store, w.idn, core.WorkspaceID(ids.New(ids.PrefixWorkspace)), w.clock)
	if err != nil {
		w.t.Fatal(err)
	}
	decisions, err := managed.NewDecisionClients(managed.DecisionConfig{Registry: registry, Store: w.store, Live: live, Ordinary: ordinary, Issuer: origin, KeysSeen: ordinary.RecordManagedDecisionKeys})
	if err != nil {
		w.t.Fatal(err)
	}
	w.svc = w.service(approvals.Config{Clients: decisions})
	return &managedClient{clientApp: &clientApp{w: w, reg: ordinary, app: core.App{AppClient: core.AppClient{App: app.ID, ClientID: string(app.ID)}}, key: act, kid: "a1"}, registry: registry, decisions: decisions, live: live, manageKey: management}
}

// A product acts for a user with no approval role: the personal rule names that user, not an owner or a kelso sign-in.
func TestManagedClientApprovesWithActKey(t *testing.T) {
	w := newWorld(t)
	c := newManagedClient(w)
	p := c.token(w.ownerID)
	p.ActingUser = &core.ActingUser{ID: w.ownerID, ExternalID: "customer", StatedBy: c.app.App}
	x := c.ask("confirmed in the product")
	x.by = p
	x.spec.Users = []core.UserID{w.ownerID}
	a := w.hold(x)
	got, err := c.decide(p, a.ID, "approve", nil)
	if err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("approve: %v", err)
	}
	if len(got.Decisions) != 1 || got.Decisions[0].ViaApp != c.app.App {
		t.Fatal("the product decision was not recorded")
	}
	seen := false
	for _, entry := range w.audit.Entries() {
		if entry.Event == core.EventAppKeysSeen {
			seen = true
		}
		if entry.Event == "approval.decided" && !seen {
			t.Fatal("the decision precedes the public key's audit entry")
		}
	}
	if !seen {
		t.Fatal("the act keys were not recorded for offline verification")
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatalf("claim: %v", err)
	}
}

// Losing the last transaction cannot approve anything or make the spent global signature reusable.
func TestManagedDecisionSurvivesFailedWorkspaceCommit(t *testing.T) {
	w := newWorld(t)
	c := newManagedClient(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("last transaction fails"))
	statement := c.statement(p, a.ID)
	signed := c.sign(w.ownerID, statement, "approve", nil)
	fail := errors.New("test: decision audit unavailable")
	w.audit.Fail = func(entry core.AuditEntry) error {
		if entry.Event == "approval.decided" {
			return fail
		}
		return nil
	}
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, signed); err == nil {
		t.Fatal("the failed transaction approved the request")
	}
	w.audit.Fail = nil
	if w.row(a.ID).Status != string(core.ApprovalPending) || len(w.decisions(a.ID)) != 0 {
		t.Fatal("a decision escaped the rolled-back transaction")
	}
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, signed); kelso.CodeOf(err) != problem.ClientDecisionInvalid || detailOf(err) != "replayed" {
		t.Fatalf("spent signature: %v", err)
	}
	fresh := c.sign(w.ownerID, statement, "approve", nil)
	got, err := w.svc.ClientDecide(w.ctx, p, a.ID, fresh)
	if err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("fresh signature: %v", err)
	}
	if len(w.decisions(a.ID)) != 1 {
		t.Fatal("the decision was recorded more than once")
	}
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, fresh); kelso.CodeOf(err) != problem.ClientDecisionInvalid || detailOf(err) != "replayed" {
		t.Fatalf("successful replay: %v", err)
	}
}

// Manage keys and retired act keys cannot decide, and an operator's current approval scope is asked again.
func TestManagedDecisionUsesLiveActKeysAndScope(t *testing.T) {
	w := newWorld(t)
	c := newManagedClient(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("act keys only"))
	statement := c.statement(p, a.ID)
	valid := c.sign(w.ownerID, statement, "approve", nil)
	c.key, c.kid = c.manageKey, "m1"
	wrong := c.sign(w.ownerID, statement, "approve", nil)
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, wrong); kelso.CodeOf(err) != problem.ClientDecisionInvalid || detailOf(err) != "signature" {
		t.Fatalf("manage key: %v", err)
	}
	if _, err := c.registry.RetireKey(w.ctx, c.app.App, "a1"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, valid); kelso.CodeOf(err) != problem.ClientDecisionInvalid || detailOf(err) != "signature" {
		t.Fatalf("retired act key: %v", err)
	}
	if _, err := c.registry.SetCeiling(w.ctx, c.app.App, func(ceiling *managed.Ceiling) { ceiling.Scopes = []string{core.ScopeOpsWrite} }); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.ClientStatement(w.ctx, p, a.ID); kelso.CodeOf(err) != problem.ClientApprovalDisabled {
		t.Fatalf("removed approval scope: %v", err)
	}
	if len(w.decisions(a.ID)) != 0 {
		t.Fatal("a refused signature made a decision")
	}
}

// The same app's jti is global, even when a newly signed decision names another workspace and person.
func TestManagedDecisionReplayCrossesWorkspaces(t *testing.T) {
	w := newWorld(t)
	c := newManagedClient(w)
	p := c.token(w.ownerID, "owner")
	first := w.hold(c.ask("first"))
	st := c.statement(p, first.ID)
	jti := tokenstest.Random()
	if _, err := w.svc.ClientDecide(w.ctx, p, first.ID, c.sign(w.ownerID, st, "approve", func(m map[string]any) { m["jti"] = jti })); err != nil {
		t.Fatal(err)
	}
	fix := team.New(t, w.db)
	other := core.WorkspaceID(fix.Workspace("another"))
	storetest.Manage(t, w.db, string(other), string(c.app.App))
	if err := w.store.WithWorkspace(w.ctx, other, func(q *store.Queries) error {
		if err := q.EnsureManagedApp(w.ctx, string(other), string(c.app.App)); err != nil {
			return err
		}
		return q.EnsureManagedClient(w.ctx, store.EnsureManagedClientParams{WorkspaceID: string(other), AppID: string(c.app.App), Scopes: tokens.AllScopes, Floor: "none"})
	}); err != nil {
		t.Fatal(err)
	}
	otherUser := core.UserID(fix.Member(string(other), fix.Account("another user"), "another", "owner"))
	otherWorld := *w
	otherWorld.wsp, otherWorld.ownerID = other, otherUser
	otherWorld.con = core.ConnectionID(ids.New(ids.PrefixConnection))
	group := ids.New(ids.PrefixBrokerGroup)
	fix.Exec(`INSERT INTO broker_groups (workspace_id,id,name) VALUES ($1,$2,'default')`, string(other), group)
	fix.Exec(`INSERT INTO connections (workspace_id,id,label,connector,connector_major,broker_group_id,status,origin)
        VALUES ($1,$2,'github','github',1,$3,'active','tunnel')`, string(other), string(otherWorld.con), group)
	if err := w.store.WithWorkspace(w.ctx, other, func(q *store.Queries) error { return w.keys.Provision(w.ctx, q, other) }); err != nil {
		t.Fatal(err)
	}
	otherWorld.svc = otherWorld.service(approvals.Config{Clients: c.decisions})
	secondClient := &clientApp{w: &otherWorld, reg: c.reg, app: c.app, key: c.key, kid: c.kid}
	second := otherWorld.hold(secondClient.ask("another workspace"))
	secondPrincipal := secondClient.token(otherUser, "owner")
	secondStatement := secondClient.statement(secondPrincipal, second.ID)
	raw := secondClient.sign(otherUser, secondStatement, "approve", func(m map[string]any) { m["jti"] = jti })
	if _, err := otherWorld.svc.ClientDecide(w.ctx, secondPrincipal, second.ID, raw); kelso.CodeOf(err) != problem.ClientDecisionInvalid || detailOf(err) != "replayed" {
		t.Fatalf("cross-workspace replay: %v", err)
	}
	if len(otherWorld.decisions(second.ID)) != 0 {
		t.Fatal("a replay made a decision in another workspace")
	}
}

// A valid signature for somebody else's request cannot spend its jti before eligibility is established.
func TestManagedDecisionEligibilityPrecedesSpending(t *testing.T) {
	w := newWorld(t)
	c := newManagedClient(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("only its user"))
	st := c.statement(p, a.ID)
	jti := tokenstest.Random()
	other := c.token(w.aliceID, "approver")
	signed := c.sign(w.aliceID, st, "approve", func(m map[string]any) { m["jti"] = jti })
	if _, err := w.svc.ClientDecide(w.ctx, other, a.ID, signed); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("other user: %v", err)
	}
	fresh := c.sign(w.ownerID, st, "approve", func(m map[string]any) { m["jti"] = jti })
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, fresh); err != nil {
		t.Fatalf("an ineligible attempt spent the jti: %v", err)
	}
}

// Stopping or narrowing voids a recorded product approval even when the operator undoes the change before execution.
func TestManagedApprovalDoesNotReturnAfterOperatorUndo(t *testing.T) {
	for _, stop := range []bool{false, true} {
		name := "scope"
		if stop {
			name = "stop"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c := newManagedClient(w)
			p := c.token(w.ownerID, "owner")
			a := w.hold(c.ask("before the operator's change"))
			if _, err := c.decide(p, a.ID, "approve", nil); err != nil {
				t.Fatal(err)
			}
			want := approvals.CodeNarrowed
			if stop {
				want = approvals.CodeStopped
				if _, err := c.registry.Stop(w.ctx, c.app.App); err != nil {
					t.Fatal(err)
				}
				if _, err := c.registry.Start(w.ctx, c.app.App); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := c.registry.SetCeiling(w.ctx, c.app.App, func(ceiling *managed.Ceiling) { ceiling.Scopes = []string{core.ScopeOpsWrite} }); err != nil {
					t.Fatal(err)
				}
				if _, err := c.registry.SetCeiling(w.ctx, c.app.App, func(ceiling *managed.Ceiling) {
					ceiling.Scopes = []string{core.ScopeOpsWrite, core.ScopeApprovalsRead, core.ScopeApprovalsDecide}
				}); err != nil {
					t.Fatal(err)
				}
			}
			current := c.live.Standing(w.ctx, w.wsp)
			w.tokens.Epoch, w.tokens.Lowered = current.Epoch, current.Narrowings
			if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err == nil {
				t.Fatal("an ended approval ran after the change was undone")
			}
			row := w.row(a.ID)
			if row.Status != string(core.ApprovalFailed) || (row.ResultCode == nil || *row.ResultCode != want) {
				t.Fatalf("approval after undo: %s, expected %s", row.Status, want)
			}
		})
	}
}

// Adding the managed dispatcher must leave ordinary apps' per-event approval-inbox checks inside their transaction.
func TestOrdinaryClientInboxThroughManagedDispatcher(t *testing.T) {
	w := newWorld(t)
	c := newClientApp(w)
	registry, err := managed.New(managed.Config{Identity: w.idn, Home: w.wsp, Clock: w.clock, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	live, err := managed.NewStandings(w.ctx, w.store, w.idn, w.wsp, w.clock)
	if err != nil {
		t.Fatal(err)
	}
	clients, err := managed.NewDecisionClients(managed.DecisionConfig{Registry: registry, Store: w.store, Live: live, Ordinary: c.reg, Issuer: origin, KeysSeen: c.reg.RecordManagedDecisionKeys})
	if err != nil {
		t.Fatal(err)
	}
	w.svc = w.service(approvals.Config{Clients: clients})
	a := w.hold(w.comment("ordinary approval inbox"))
	p := c.inbox(w.ownerID, "owner")
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		visible, err := w.svc.InboxVisible(w.ctx, q, p, a.ID)
		if err != nil {
			return err
		}
		if !visible {
			t.Fatal("the ordinary client's inbox lost the approval")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
