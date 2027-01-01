package admin_test

import (
	"net/url"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A settled proposal owes the same durable disabling as an ordinary removal, even when its pool is away and the
// session is pruned before a fresh gateway and keeper can reach the pool again.
func TestConnectAbandonedProposalReachesKeeperAfterPruning(t *testing.T) {
	w := newPortWorld(t)
	kept := w.create("kept", gen.ShortcutReadOnly, nil)
	id := string(w.binding.Connection)
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='started', action='begin', attempt=1 WHERE workspace_id=$1 AND id=$2`, string(w.wsp), w.binding.Session); err != nil {
		t.Fatal(err)
	}
	state := string(w.binding.Broker) + "." + id + "." + canary.New("connect-state")
	w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 5, Status: "begun", Connection: id, Oauth: &brokerv1.CredentialResult{State: state, AuthorizeUrl: "https://auth.fakes.test/authorize?state=" + url.QueryEscape(state)}}
	if _, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding}); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		n, err := q.ConnectionsAtBroker(w.ctx, string(w.wsp), string(w.binding.Broker))
		if n != 1 {
			t.Errorf("pending proposal counted as an account: %d", n)
		}
		return err
	})
	if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state='cancelled', ended_at=$1, action='drop', generation='5' WHERE workspace_id=$2 AND id=$3`, w.clock.Now(), string(w.wsp), w.binding.Session); err != nil {
		t.Fatal(err)
	}
	w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 5, Status: "dropped", Code: "cancelled", Connection: id}
	if _, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingDrop, Binding: w.binding, Generation: 5}); err != nil {
		t.Fatal(err)
	}
	// An activation that was never published can already have pinned the broker record. Disabling preserves that
	// immutable protocol pin, but must not restore the abandoned account's display metadata at the gateway.
	rec := w.broker.records[id]
	rec.Account = "42"
	w.broker.records[id] = rec
	raw, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		_, err := routing.Applied(w.ctx, q, w.wsp, w.binding.Broker, id, rec, raw, core.RecordPlace{Run: 1, Revision: places.Add(1)}, w.clock.Now())
		return err
	})
	w.broker.online = false
	if err := storetest.Exec(t, w.db, `UPDATE connections SET account_id='unaccepted', account_label='unaccepted' WHERE workspace_id=$1 AND id=$2`, string(w.wsp), id); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		if _, err := q.ConnectionLockAll(w.ctx, string(w.wsp), []string{id}); err != nil {
			return err
		}
		r, err := q.ConnectSessionLock(w.ctx, string(w.wsp), w.binding.Session)
		if err != nil {
			return err
		}
		ids, err := q.ConnectProposalAbandon(w.ctx, w.clock.Now(), true, string(w.wsp), id)
		if err != nil {
			return err
		}
		if len(ids) != 1 {
			t.Fatal("proposal was not abandoned")
		}
		if err = keeper.MarkEnding(w.ctx, q, w.wsp, ids, w.clock.Now()); err != nil {
			return err
		}
		return q.ConnectSessionSave(w.ctx, store.ConnectSessionSaveParams{WorkspaceID: r.WorkspaceID, ID: r.ID, State: r.State, Reason: r.Reason, Deadline: r.Deadline, EndedAt: r.EndedAt, Generation: r.Generation, LeaseUntil: r.LeaseUntil, RetryAt: r.RetryAt, Attempt: r.Attempt, PrivateEnc: r.PrivateEnc, PrivateWdek: r.PrivateWdek, PrivateKref: r.PrivateKref})
	})
	makeKeeper := func() *keeper.Keeper {
		t.Helper()
		restarted, err := admin.New(w.cfg)
		if err != nil {
			t.Fatal(err)
		}
		k, err := keeper.New(keeper.Config{Items: keeper.Store{Tx: w.st.WithWorkspace}, Renewer: &services{}, Lineage: noLineage{}, Clock: w.clock, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds, MayKeep: core.AlwaysUsable, TellBroker: restarted.TellBroker, Connected: w.broker.Connected})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	w.clock.Advance(2 * time.Minute)
	if _, err := makeKeeper().Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if w.broker.records[id].Status != brokerlocal.StatusActive {
		t.Fatal("an unreachable pool was reported as disabled")
	}
	w.q(func(q *store.Queries) error {
		debt, err := q.ConnectionsOwed(w.ctx, store.ConnectionsOwedParams{WorkspaceID: string(w.wsp), Before: w.clock.Now(), Brokers: []string{string(w.binding.Broker)}, Lim: 100})
		if len(debt) != 1 || debt[0].ID != id {
			t.Errorf("broker debt: %+v", debt)
		}
		if err != nil {
			return err
		}
		n, err := q.ConnectionsAtBroker(w.ctx, string(w.wsp), string(w.binding.Broker))
		if n != 1 {
			t.Errorf("abandoned proposal counted as an account: %d", n)
		}
		if err != nil {
			return err
		}
		accounts, err := q.ManagedConnections(w.ctx, store.ManagedConnectionsParams{WorkspaceID: string(w.wsp), Lim: 100})
		if len(accounts) != 0 {
			t.Error("unaccepted account appeared in management")
		}
		if err != nil {
			return err
		}
		rows, err := q.ConnectionListWithRemoved(w.ctx, string(w.wsp))
		for _, c := range rows {
			if c.ID == id {
				t.Error("abandoned proposal appeared among accepted connections")
			}
		}
		return err
	})
	w.clock.Advance(8 * 24 * time.Hour)
	w.q(func(q *store.Queries) error {
		before := w.clock.Now().Add(-7 * 24 * time.Hour)
		n, err := q.ConnectSessionPrune(w.ctx, string(w.wsp), &before, w.clock.Now())
		if n != 1 {
			t.Errorf("session pruning: %d", n)
		}
		return err
	})
	w.broker.online = true
	if _, err := makeKeeper().Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if w.broker.records[id].Status != brokerlocal.StatusDisabled || w.broker.records[kept.Id].Status != brokerlocal.StatusActive {
		t.Fatal("keeper did not disable exactly the abandoned proposal")
	}
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), id)
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].Status != "removed" || rows[0].StopsConfirmed != rows[0].Stops || rows[0].AccountID != nil || rows[0].AccountLabel != nil {
			t.Fatal("disabling lost the abandonment or its cleared metadata")
		}
		return nil
	})
}
