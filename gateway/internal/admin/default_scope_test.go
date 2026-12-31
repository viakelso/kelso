package admin_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// createPlain creates a connection as a request does that names neither a scope nor a shortcut.
func (w *world) createPlain(label string) gen.Connection {
	w.t.Helper()
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: label}})
	if err != nil {
		w.t.Fatal(err)
	}
	return gen.Connection(res.(gen.CreateConnection201JSONResponse))
}

// defaultScope is the default a client is told, which must be the one a create gets.
func (w *world) defaultScope() string {
	w.t.Helper()
	res, err := w.admin.ListConnectors(w.as(), gen.ListConnectorsRequestObject{})
	if err != nil {
		w.t.Fatal(err)
	}
	return string(res.(gen.ListConnectors200JSONResponse).DefaultScope)
}

// The only member's new connection is theirs without a question: what the passkey signs, the broker's record and the
// default a client is told all say personal, and somebody who joins later neither lists nor reads it. From then on the
// default is shared again.
func TestNewConnectionOfTheOnlyMemberIsPersonal(t *testing.T) {
	w := newWorldOfOne(t, nil)
	body := map[string]any{"label": "mine", "connector": "github", "broker_group": "default"}
	if lines, err := w.connDetails("/v1/admin/connections", nil, body); err != nil || !mentions(lines, "Personal: only you") {
		t.Fatalf("the step-up: %q %v", lines, err)
	}
	if got := w.defaultScope(); got != brokerlocal.ScopePersonal {
		t.Fatalf("default_scope %q", got)
	}
	c := w.createPlain("mine")
	rec := w.broker.records[c.Id]
	if rec.Scope != brokerlocal.ScopePersonal || rec.Owner != string(w.owner) ||
		len(rec.Ceiling.RootPrincipals) != 1 || rec.Ceiling.RootPrincipals[0] != rec.Owner {
		t.Fatalf("record %+v", rec)
	}

	second := w.join("second")
	ctx := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: second, Kind: ids.KindUser, Roles: []string{"member"},
		Scopes: roleScopes("member"), Chain: core.Chain{IDs: []core.PrincipalID{second}}})
	list, err := w.admin.ListConnections(ctx, gen.ListConnectionsRequestObject{})
	if err != nil || len(list.(gen.ListConnections200JSONResponse).Items) != 0 {
		t.Fatalf("the second member lists %+v %v", list, err)
	}
	if _, err := w.admin.GetConnection(ctx, gen.GetConnectionRequestObject{Connection: c.Id}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("the second member reads it: %v, want not_found", err)
	}

	if got := w.defaultScope(); got != brokerlocal.ScopeShared {
		t.Fatalf("default_scope with two members: %q", got)
	}
	if lines, err := w.connDetails("/v1/admin/connections", nil, body); err != nil || !mentions(lines, "Shared") {
		t.Fatalf("the step-up with two members: %q %v", lines, err)
	}
	if rec := w.broker.records[w.createPlain("ours").Id]; rec.Scope != brokerlocal.ScopeShared || rec.Owner != "" {
		t.Fatalf("record with two members %+v", rec)
	}
}

// The scope the passkey showed is the one that is made: somebody who joins after the step-up was verified, before the
// create reads the members, doesn't open the connection to themselves. A scope the request names still wins.
func TestCreateKeepsTheScopeTheStepUpShowed(t *testing.T) {
	w := newWorldOfOne(t, nil)
	lines, err := w.connDetails("/v1/admin/connections", nil, map[string]any{"label": "mine", "connector": "github", "broker_group": "default"})
	if err != nil || !mentions(lines, "Personal: only you") {
		t.Fatalf("the step-up: %q %v", lines, err)
	}
	ctx, _ := core.WithStepUpShown(w.as())
	core.VerifiedStepUpShown(ctx, lines)
	w.join("second")
	create := func(ctx context.Context, label string, scope *gen.ConnectionCreateScope) (brokerlocal.ConnectionRecord, error) {
		res, err := w.admin.CreateConnection(ctx, gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
			BrokerGroup: "default", Connector: "github", Label: label, Scope: scope}})
		if err != nil {
			return brokerlocal.ConnectionRecord{}, err
		}
		return w.broker.records[res.(gen.CreateConnection201JSONResponse).Id], nil
	}
	if rec, err := create(ctx, "mine", nil); err != nil || rec.Scope != brokerlocal.ScopePersonal || rec.Owner != string(w.owner) {
		t.Fatalf("record %+v %v", rec, err)
	}
	if rec, err := create(ctx, "ours", ptr(gen.ConnectionCreateScopeShared)); err != nil || rec.Scope != brokerlocal.ScopeShared {
		t.Fatalf("a named scope: record %+v %v", rec, err)
	}
	// The scope a setup mode logged is kept the same way.
	if rec, err := create(core.WithConnectionScope(w.as(), brokerlocal.ScopePersonal), "logged", nil); err != nil || rec.Scope != brokerlocal.ScopePersonal {
		t.Fatalf("a logged scope: record %+v %v", rec, err)
	}
	// A verified step-up that showed no scope isn't guessed about.
	blank, _ := core.WithStepUpShown(w.as())
	core.VerifiedStepUpShown(blank, []string{"something else"})
	if _, err := create(blank, "blank", nil); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a step-up without a scope: %v, want conflict", err)
	}
}

// Alone, a member may still share a connection, by saying so.
func TestTheOnlyMemberMayShareByName(t *testing.T) {
	w := newWorldOfOne(t, nil)
	shared := gen.ConnectionCreateScopeShared
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "work", Scope: &shared}})
	if err != nil {
		t.Fatal(err)
	}
	if rec := w.broker.records[res.(gen.CreateConnection201JSONResponse).Id]; rec.Scope != brokerlocal.ScopeShared || rec.Owner != "" {
		t.Fatalf("record %+v", rec)
	}
	// An owner without a scope is a contradiction to answer, not one to guess about.
	_, err = w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "whose", Owner: ptr(string(w.owner))}})
	if kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("an owner without a scope: %v", err)
	}
}

// A new connection that names no shortcut does what the workspace's permissions say, for a personal one and a shared
// one alike: under full access a write runs without a question, under read-only it is refused.
func TestNewConnectionFollowsTheWorkspace(t *testing.T) {
	for _, tc := range []struct {
		shortcut string
		want     core.Outcome
	}{{"full-access", core.OutcomeAllow}, {"read-only", core.OutcomeDeny}} {
		for name, world := range map[string]func(*testing.T, func(*admin.Config)) *world{"personal": newWorldOfOne, "shared": newWorldWith} {
			t.Run(tc.shortcut+" "+name, func(t *testing.T) {
				var ps *policy.Store
				w := world(t, func(c *admin.Config) {
					ps = policy.NewStore(policy.StoreConfig{WithWorkspace: policy.TxRunner(c.Tx), Clock: c.Clock, Audit: &fakes.AuditLog{}})
					c.Policy = ps
				})
				v, err := ps.Create(w.ctx, w.wsp, w.owner, "version: 1\npermissions: { shortcut: "+tc.shortcut+" }\n")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ps.Activate(w.ctx, w.wsp, v.Version, w.owner, "", true); err != nil {
					t.Fatal(err)
				}
				c := w.createPlain("gh")
				if string(c.Scope) != name {
					t.Fatalf("scope %s", c.Scope)
				}
				if got := w.decideWrite(policy.NewEngine(ps), c); got != tc.want {
					t.Fatalf("a write: %s, want %s", got, tc.want)
				}
			})
		}
	}
}

// decideWrite is the policy's answer to the owner's harmless write on a connection.
func (w *world) decideWrite(e *policy.Engine, c gen.Connection) core.Outcome {
	p, _ := core.PrincipalFrom(w.as())
	con := core.ConnectionRef{ID: core.ConnectionID(c.Id), Label: c.Label, Connector: c.Connector, Scope: string(c.Scope), Access: "read_write"}
	if c.Owner != nil {
		con.Owner = core.UserID(*c.Owner)
	}
	return e.Decide(context.Background(), core.Descriptor{Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: p,
		Connection: con, Op: &core.OpRef{ID: "github.issue.label.add", Version: 1, Kind: "write", Risk: 2, Wire: "single"},
		Args: map[string]any{}, Targets: map[string][]string{}, Session: core.SessionRef{Taint: core.TaintNone},
		Now: w.clock.Now()}, core.DecisionContext{}).Outcome
}
