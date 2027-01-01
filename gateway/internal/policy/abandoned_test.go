package policy

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

func TestEnsureConnectionCannotWriteAfterEnding(t *testing.T) {
	for _, status := range []string{"removed", "missing", "ending"} {
		t.Run(status, func(t *testing.T) {
			e := newStoreEnv(t, nil)
			ctx := context.Background()
			con := core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail"}
			if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
				if status == "missing" {
					con.ID = conID("missing")
					return nil
				}
				if status == "ending" {
					return q.ConnectionsEnding(ctx, string(e.ta), []string{string(con.ID)})
				}
				return q.ConnectionSetStatus(ctx, status, e.clock.Now(), string(e.ta), string(con.ID))
			}); err != nil {
				t.Fatal(err)
			}
			_, err := e.s.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner)
			if code(err) != problem.Conflict {
				t.Fatalf("ended connection policy write: %v", err)
			}
			if _, err := e.s.Active(ctx, e.ta); code(err) != problem.NotFound {
				t.Fatalf("ended connection created a policy: %v", err)
			}
		})
	}
}

func abandonPolicyConnection(t *testing.T, e *storeEnv, con core.ConnectionRef) {
	t.Helper()
	ctx := context.Background()
	if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
		ids, err := q.ConnectProposalAbandon(ctx, e.clock.Now(), true, string(e.ta), string(con.ID))
		if err == nil && len(ids) != 1 {
			t.Error("proposal not abandoned")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func assertPolicyConnectionGone(t *testing.T, s *Store, wsp core.WorkspaceID, id core.ConnectionID) {
	t.Helper()
	p, err := s.ActivePolicy(context.Background(), wsp)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Document()
	if _, ok := d.Connections[string(id)]; ok {
		t.Error("abandoned entry remains")
	}
	if d.Permissions != nil {
		if _, ok := d.Permissions.Services[string(id)]; ok {
			t.Error("abandoned service permissions remain")
		}
	}
	if d.Masking != nil {
		for _, l := range d.Masking.Locks {
			if l.Connection == string(id) {
				t.Error("abandoned default lock remains")
			}
		}
	}
}

func TestReconcileAbandonedPolicy(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	con := pendingPolicyConnection(t, e, "pending-proposal", "")
	if _, err := e.s.EnsureConnection(ctx, e.ta, con, "read-only", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner); err != nil {
		t.Fatal(err)
	}
	abandonPolicyConnection(t, e, con)
	g := &recordingGate{}
	restarted := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit, Gate: g})
	if err := restarted.ReconcileAbandoned(ctx, e.ta); err != nil {
		t.Fatal(err)
	}
	assertPolicyConnectionGone(t, restarted, e.ta, con.ID)
	if len(g.holds) != 0 {
		t.Fatal("cleanup asked for approval")
	}
	v, err := restarted.Active(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.ReconcileAbandoned(ctx, e.ta); err != nil {
		t.Fatal(err)
	}
	again, err := restarted.Active(ctx, e.ta)
	if err != nil || again.Version != v.Version {
		t.Fatalf("repeated cleanup changed policy: %v", err)
	}
	if err := restarted.ReconcileAbandoned(ctx, e.tb); err != nil {
		t.Fatalf("workspace without a policy: %v", err)
	}
}

func TestLateEnsureCannotRestoreAbandonedPolicy(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	con := pendingPolicyConnection(t, e, "pending-proposal", "")
	if _, err := e.s.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner); err != nil {
		t.Fatal(err)
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	late := NewStore(StoreConfig{WithWorkspace: func(ctx context.Context, w core.WorkspaceID, f func(*store.Queries) error) error {
		close(entered)
		<-release
		return e.tx(ctx, w, f)
	}, Clock: e.clock})
	go func() {
		_, err := late.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner)
		done <- err
	}()
	<-entered
	abandonPolicyConnection(t, e, con)
	if err := e.s.ReconcileAbandoned(ctx, e.ta); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-done; code(err) != problem.Conflict {
		t.Fatalf("late writer: %v", err)
	}
	assertPolicyConnectionGone(t, e.s, e.ta, con.ID)
}

func TestPublishedConnectTargetKeepsPolicy(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	con := pendingPolicyConnection(t, e, "pending-proposal", "")
	if _, err := e.s.EnsureConnection(ctx, e.ta, con, "read-only", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner); err != nil {
		t.Fatal(err)
	}
	before, err := e.s.Active(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.tx(ctx, e.ta, func(q *store.Queries) error {
		// Publication by another attempt makes this row active before the first settles.
		if err := q.ConnectionSetStatus(ctx, "active", e.clock.Now(), string(e.ta), string(con.ID)); err != nil {
			return err
		}
		ids, err := q.ConnectProposalAbandon(ctx, e.clock.Now(), true, string(e.ta), string(con.ID))
		if len(ids) != 0 {
			t.Error("published target was abandoned")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err = e.s.ReconcileAbandoned(ctx, e.ta); err != nil {
		t.Fatal(err)
	}
	after, err := e.s.Active(ctx, e.ta)
	if err != nil || after.Version != before.Version {
		t.Fatalf("published policy changed: %v", err)
	}
}

func TestAbandonedCleanupKeepsPersonalEntry(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	con := pendingPolicyConnection(t, e.storeEnv, "pending-personal", e.bob)
	if _, err := e.s.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, core.PrincipalID(e.bob)); err != nil {
		t.Fatal(err)
	}
	v, _, err := e.s.SetPersonalPolicy(ctx, e.bobP(), con.ID, []byte(`{"shortcut":"read-only"}`), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	abandonPolicyConnection(t, e.storeEnv, con)
	if err = e.s.ReconcileAbandoned(ctx, e.ta); err != nil {
		t.Fatal(err)
	}
	if err = e.tx(ctx, e.ta, func(q *store.Queries) error {
		rows, err := q.PersonalPolicyEntry(ctx, string(e.ta), string(con.ID))
		if len(rows) != 1 || int(rows[0].Version) != v.Version {
			t.Error("owner's permission entry was changed or lost")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAbandonedCleanupSerializesPermissionSave(t *testing.T) {
	for _, saveFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("save_first=%t", saveFirst), func(t *testing.T) {
			e := newStoreEnv(t, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			con := pendingPolicyConnection(t, e, "pending-proposal", "")
			if _, err := e.s.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner); err != nil {
				t.Fatal(err)
			}
			abandonPolicyConnection(t, e, con)
			before, err := e.s.Active(ctx, e.ta)
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			looks := !saveFirst // the clean-up's first transaction only looks whether there is anything to do
			blocked := NewStore(StoreConfig{Clock: e.clock, WithWorkspace: func(ctx context.Context, w core.WorkspaceID, f func(*store.Queries) error) error {
				if looks {
					looks = false
					return e.tx(ctx, w, f)
				}
				return e.tx(ctx, w, func(q *store.Queries) error {
					if err := q.PolicyLock(ctx, string(w)); err != nil {
						return err
					}
					close(entered)
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-release:
					}
					return f(q)
				})
			}})
			settings := []byte(`{"read":"allow","write":"deny","outward":"ask","high_risk":"ask"}`)
			save := func(s *Store) error {
				_, err := s.PutPermissions(ctx, e.ta, owner, settings, nil, before.ETag, false, "en")
				return err
			}
			first, second := make(chan error, 1), make(chan error, 1)
			if saveFirst {
				go func() { first <- save(blocked) }()
			} else {
				go func() { first <- blocked.ReconcileAbandoned(ctx, e.ta) }()
			}
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("first write did not acquire the policy lock")
			}
			if saveFirst {
				go func() { second <- e.s.ReconcileAbandoned(ctx, e.ta) }()
			} else {
				go func() { second <- save(e.s) }()
			}
			once.Do(func() { close(release) })
			if err := <-first; err != nil {
				t.Fatal(err)
			}
			err = <-second
			if saveFirst {
				if err != nil {
					t.Fatal(err)
				}
				p, err := e.s.ActivePolicy(ctx, e.ta)
				if err != nil {
					t.Fatal(err)
				}
				if p.Document().Permissions.Write != "deny" {
					t.Fatal("cleanup overwrote the saved permission")
				}
			} else if code(err) != problem.Conflict {
				t.Fatalf("stale save overwrote cleanup: %v", err)
			}
			assertPolicyConnectionGone(t, e.s, e.ta, con.ID)
		})
	}
}

func pendingPolicyConnection(t *testing.T, e *storeEnv, label string, owner core.UserID) core.ConnectionRef {
	t.Helper()
	con := core.ConnectionRef{ID: conID(label), Label: label, Connector: "github", Scope: "shared", Owner: owner}
	if owner != "" {
		con.Scope = "personal"
	}
	f := team.New(t, e.db)
	f.Exec(`INSERT INTO connections (workspace_id,id,label,connector,connector_major,broker_group_id,status,origin,scope,owner_user_id)
 SELECT workspace_id,$2,$3,'github',1,broker_group_id,'pending','local',$4,NULLIF($5,'') FROM connections WHERE workspace_id=$1 LIMIT 1`, string(e.ta), string(con.ID), con.Label, con.Scope, string(owner))
	return con
}

// Disabled while it is being created isn't ended: whoever enables it later finds it with its entry.
func TestEnsureConnectionServesADisabledConnection(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	con := pendingPolicyConnection(t, e, "pending-proposal", "")
	if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
		return q.ConnectionSetStatus(ctx, "disabled", e.clock.Now(), string(e.ta), string(con.ID))
	}); err != nil {
		t.Fatal(err)
	}
	if v, err := e.s.EnsureConnection(ctx, e.ta, con, "", nil, owner); err != nil || !v.Active {
		t.Fatalf("a disabled connection's entry: %+v %v", v, err)
	}
}

// Only a proposal that never became an account loses its entry: a removed connection that had a name or an account keeps it.
func TestReconcileKeepsRemovedAccounts(t *testing.T) {
	for name, set := range map[string]string{
		"with its name":    `status = 'removed'`,
		"with its account": `status = 'removed', label = id, account_id = 'acct-1'`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newStoreEnv(t, nil)
			ctx := context.Background()
			con := pendingPolicyConnection(t, e, "once-connected", "")
			before, err := e.s.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner)
			if err != nil {
				t.Fatal(err)
			}
			// A proposal beside it that is cleaned up, so that the round gets as far as choosing.
			other := pendingPolicyConnection(t, e, "given-up", "")
			if _, err := e.s.EnsureConnection(ctx, e.ta, other, "", nil, owner); err != nil {
				t.Fatal(err)
			}
			team.New(t, e.db).Exec(`UPDATE connections SET `+set+` WHERE workspace_id = $1 AND id = $2`, string(e.ta), string(con.ID))
			if err := e.s.ReconcileAbandoned(ctx, e.ta); err != nil {
				t.Fatal(err)
			}
			if v, err := e.s.Active(ctx, e.ta); err != nil || v.Version == before.Version {
				t.Fatalf("a round without a proposal changed the policy: %+v %v", v, err)
			}
			abandonPolicyConnection(t, e, other)
			if err := e.s.ReconcileAbandoned(ctx, e.ta); err != nil {
				t.Fatal(err)
			}
			assertPolicyConnectionGone(t, e.s, e.ta, other.ID)
			p, err := e.s.ActivePolicy(ctx, e.ta)
			if err != nil {
				t.Fatal(err)
			}
			d := p.Document()
			if _, ok := d.Connections[string(con.ID)]; !ok || d.Masking == nil || len(d.Masking.Locks) != 1 {
				t.Fatalf("the entry or lock of a removed account is gone: %+v", d)
			}
		})
	}
}

// The log says what was cleaned and doesn't call it a loosening, also where an earlier version becomes active again.
func TestReconcileIsLoggedAsACleanup(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	first := pendingPolicyConnection(t, e, "kept", "")
	earlier, err := e.s.EnsureConnection(ctx, e.ta, first, "", nil, owner)
	if err != nil {
		t.Fatal(err)
	}
	con := pendingPolicyConnection(t, e, "given-up", "")
	if _, err := e.s.EnsureConnection(ctx, e.ta, con, "", []core.DefaultLock{{NeverPass: []string{"otp"}}}, owner); err != nil {
		t.Fatal(err)
	}
	abandonPolicyConnection(t, e, con)
	n := len(e.audit.Entries())
	if err := e.s.ReconcileAbandoned(ctx, e.ta); err != nil {
		t.Fatal(err)
	}
	v, err := e.s.Active(ctx, e.ta)
	if err != nil || v.Version != earlier.Version {
		t.Fatalf("the earlier version isn't active again: %+v %v", v, err)
	}
	var cleaned, activated bool
	for _, a := range e.audit.Entries()[n:] {
		switch a.Event {
		case "policy.abandoned_connections_removed":
			cleaned = fmt.Sprint(a.Fields["connections"]) == fmt.Sprint([]string{string(con.ID)})
		case "policy.activated":
			if activated = true; a.Fields["widening"] != false {
				t.Errorf("the clean-up counts as a loosening: %+v", a.Fields)
			}
		}
	}
	if !cleaned || !activated {
		t.Fatalf("the clean-up isn't in the log: %+v", e.audit.Entries()[n:])
	}
}

// A round with nothing to clean takes no policy lock, keeps the cached policy, and doesn't need a policy that loads.
func TestIdleReconcileLeavesThePolicyAlone(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	con := pendingPolicyConnection(t, e, "kept", "")
	if _, err := e.s.EnsureConnection(ctx, e.ta, con, "", nil, owner); err != nil {
		t.Fatal(err)
	}
	cached, err := e.s.ActivePolicy(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
		if err := q.PolicyLock(ctx, string(e.ta)); err != nil { // somebody is saving
			return err
		}
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- e.s.ReconcileAbandoned(wait, e.ta) }()
		return <-done
	}); err != nil {
		t.Fatalf("an idle round waits for a save: %v", err)
	}
	if again, err := e.s.ActivePolicy(ctx, e.ta); err != nil || again != cached {
		t.Fatalf("an idle round dropped the cached policy: %v", err)
	}
	// An active version that no longer loads.
	team.New(t, e.db).Exec(`UPDATE policy_versions SET document = '{"version": 99, "connections": null}', format = 1, hash = sha256('x')
		WHERE workspace_id = $1 AND id = (SELECT version_id FROM policy_active WHERE workspace_id = $1)`, string(e.ta))
	e.s.Invalidate(e.ta)
	if _, err := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock}).ActivePolicy(ctx, e.ta); err == nil {
		t.Fatal("the version still loads")
	}
	if err := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock}).ReconcileAbandoned(ctx, e.ta); err != nil {
		t.Fatalf("an idle round needs a policy that loads: %v", err)
	}
}
