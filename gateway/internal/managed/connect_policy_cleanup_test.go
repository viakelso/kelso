package managed_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
)

// The staging fixture persists its remote activation before the gateway's result transaction. Initialization uses
// the real policy store, with the response lost at the same boundary as a gateway ending after that commit.
type initializingConnectPort struct {
	managed.ConnectPort
	tx       policy.TxRunner
	policies *policy.Store
	clock    core.Clock
	lose     bool
}

func (p *initializingConnectPort) Prepare(ctx context.Context, q *store.Queries, w core.WorkspaceID, b *managed.StagingBinding) (map[string]string, error) {
	fixed, err := p.ConnectPort.Prepare(ctx, q, w, b)
	if err != nil {
		return nil, err
	}
	_, err = q.ConnectionRename(ctx, store.ConnectionRenameParams{WorkspaceID: string(w), ID: string(b.Connection), OldLabel: string(b.Connection), Label: "pending-" + string(b.Connection)[4:], Now: p.clock.Now()})
	return fixed, err
}

func (p *initializingConnectPort) Action(ctx context.Context, w core.WorkspaceID, a managed.StagingAction) (managed.StagingResult, error) {
	r, err := p.ConnectPort.Action(ctx, w, a)
	if err != nil || a.Op != "staging.activate" || r.Account == nil || r.AccessEnded {
		return r, err
	}
	var ref core.ConnectionRef
	if err = p.tx(ctx, w, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(w), string(r.Connection))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return errors.New("test connection missing")
		}
		c := rows[0]
		ref = core.ConnectionRef{ID: core.ConnectionID(c.ID), Label: c.Label, Connector: c.Connector, Scope: c.Scope, Owner: core.UserID(*c.OwnerUserID)}
		return nil
	}); err != nil {
		return r, err
	}
	if _, err = p.policies.EnsureConnection(ctx, w, ref, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, core.PrincipalID(a.Binding.Owner)); err != nil {
		return r, err
	}
	if p.lose {
		p.lose = false
		return managed.StagingResult{}, errors.New("activation answer unavailable")
	}
	return r, nil
}

type noCleanupRenewal struct{}

func (noCleanupRenewal) Renew(context.Context, pipeline.Renewal) (pipeline.RenewResult, error) {
	return pipeline.RenewResult{}, errors.New("unexpected renewal")
}
func (noCleanupRenewal) End(context.Context, pipeline.Renewal) (pipeline.RenewResult, error) {
	return pipeline.RenewResult{}, errors.New("unexpected item")
}

type noCleanupLineage struct{}

func (noCleanupLineage) CheckLineage(context.Context, core.WorkspaceID, core.FamilyID, core.Descriptor) (core.Principal, error) {
	return core.Principal{}, errors.New("unexpected lineage")
}

func TestConnectPolicyCleanupSurvivesRestartAndSessionPruning(t *testing.T) {
	w := newConnectWorld(t)
	ctx := t.Context()
	ps := policy.NewStore(policy.StoreConfig{WithWorkspace: w.st.WithWorkspace, Clock: w.clock, Audit: w.audit})
	port := &initializingConnectPort{ConnectPort: w.pool, tx: w.st.WithWorkspace, policies: ps, clock: w.clock, lose: true}
	w.cfg.Port = port
	var err error
	w.engine, err = managed.NewConnectSessions(w.cfg)
	if err != nil {
		t.Fatal(err)
	}
	session := w.create()
	cookie, state := w.start(session)
	code := w.stage(session, cookie, state)
	if _, err = w.engine.Complete(ctx, w.by, w.workspace.ID, session.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	if err = w.engine.Run(ctx, w.workspace.ID, session.ID); err == nil {
		t.Fatal("lost activation answer reported success")
	}
	w.pool.mu.Lock()
	id := w.pool.sessions[session.ID].binding.Connection
	w.pool.mu.Unlock()
	present := func(s *policy.Store, want bool) {
		t.Helper()
		p, err := s.ActivePolicy(ctx, w.workspace.ID)
		if err != nil {
			t.Fatal(err)
		}
		d := p.Document()
		_, entry := d.Connections[string(id)]
		lock := false
		if d.Masking != nil {
			for _, l := range d.Masking.Locks {
				lock = lock || l.Connection == string(id)
			}
		}
		if entry != want || lock != want {
			t.Fatalf("entry=%t lock=%t, want %t", entry, lock, want)
		}
	}
	present(ps, true)
	if w.get(session.ID).State == "completed" {
		t.Fatal("lost result was published")
	}
	if _, err = w.reg.Stop(ctx, w.by.App); err != nil {
		t.Fatal(err)
	}
	// A new engine can settle the remote outcome after the app ended; publication must not recover with it.
	w.engine, err = managed.NewConnectSessions(w.cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(31 * time.Second)
	w.run(session.ID)
	if state := w.fix.Scalar(`SELECT state FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), session.ID); state != "cancelled" {
		t.Fatalf("ended attempt: %v", state)
	}
	if n := w.fix.Count(`SELECT count(*) FROM connections WHERE workspace_id=$1 AND id=$2 AND status='removed' AND label=id AND account_id IS NULL`, string(w.workspace.ID), string(id)); n != 1 {
		t.Fatal("proposal was not durably abandoned")
	}
	w.clock.Advance(8 * 24 * time.Hour)
	if err = w.engine.Round(ctx, w.workspace.ID); err != nil {
		t.Fatal(err)
	}
	if n := w.fix.Count(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2`, string(w.workspace.ID), session.ID); n != 0 {
		t.Fatal("session was not pruned")
	}
	fresh := func() *policy.Store {
		return policy.NewStore(policy.StoreConfig{WithWorkspace: w.st.WithWorkspace, Clock: w.clock, Audit: w.audit})
	}
	sweep := func(p *policy.Store) error {
		k, err := keeper.New(keeper.Config{Items: keeper.Store{Tx: w.st.WithWorkspace}, Renewer: noCleanupRenewal{}, Lineage: noCleanupLineage{}, Clock: w.clock, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds, MayKeep: func(context.Context, core.WorkspaceID) (bool, error) { return false, nil }, ReconcilePolicies: p.ReconcileAbandoned})
		if err != nil {
			return err
		}
		_, err = k.Sweep(ctx, w.workspace.ID)
		return err
	}
	w.audit.Fail = func(core.AuditEntry) error { return errors.New("audit unavailable") }
	if err = sweep(fresh()); err == nil {
		t.Fatal("failed policy cleanup reported success")
	}
	present(fresh(), true)
	w.audit.Fail = nil
	restarted := fresh()
	if err = sweep(restarted); err != nil {
		t.Fatal(err)
	}
	present(restarted, false)
	if n := w.fix.Count(`SELECT count(*) FROM connections WHERE workspace_id=$1 AND id=$2 AND stops_confirmed < stops`, string(w.workspace.ID), string(id)); n != 1 {
		t.Fatal("offline broker disabling debt disappeared")
	}
}
