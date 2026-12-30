package keeper_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// kept_items in Postgres (keeper.Store): an item kept by a call is due at its renew time; a claim
// takes it once (a second gateway's claim of the same read loses) and moves it a lease ahead; a failure counts and
// sets its next try and notification time; a renewal of the same id clears the failures; unkeep drops it; and the
// items of a removed connection are never due and are dropped. A tentative record commits on its own, a renewal's
// pend only on the input it read, and Drop drops an item. Who hears about an item without a user at its root:
// a personal connection's owner, else the workspace's owners.
func TestStore(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	km := keys.New(st, fakes.NewKeyWrapper())
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := core.WorkspaceID(res.WorkspaceID)
	now := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	group := ids.New(ids.PrefixBrokerGroup)
	cons := []string{ids.New(ids.PrefixConnection), ids.New(ids.PrefixConnection)}
	s := keeper.Store{Tx: st.WithWorkspace}
	tx := func(fn func(q *store.Queries) error) {
		t.Helper()
		if err := st.WithWorkspace(ctx, w, fn); err != nil {
			t.Fatal(err)
		}
	}
	tx(func(q *store.Queries) error {
		if _, err := q.BrokerGroupInsert(ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w), ID: group,
			Name: "default", Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: now}); err != nil {
			return err
		}
		for _, c := range cons {
			if _, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(w), ID: c,
				Label: c, Connector: "slack", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &group,
				Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: now}); err != nil {
				return err
			}
		}
		fam := "fam_1"
		for i, c := range cons {
			if err := s.Keep(ctx, q, store.KeptPutParams{WorkspaceID: string(w), ConnectionID: c, Op: "slack.draft.renew",
				Item: "Q1", Input: json.RawMessage(`{"channel":"C1","id":"Q1"}`), RenewAt: now.Add(time.Duration(i) * time.Minute),
				CallID: "call_1", Chain: []string{string(res.OwnerID), "agt_1"}, FamilyID: &fam, Now: now}); err != nil {
				return err
			}
		}
		return nil
	})
	due, err := s.Due(ctx, w, now.Add(-time.Second), 10)
	if err != nil || len(due) != 0 {
		t.Fatalf("before its time: %v %v", due, err)
	}
	due, err = s.Due(ctx, w, now.Add(time.Minute), 10)
	if err != nil || len(due) != 2 || due[0].ConnectionID != cons[0] || *due[0].FamilyID != "fam_1" ||
		len(due[0].Chain) != 2 || !due[0].RenewAt.Equal(now) {
		t.Fatalf("due %+v %v", due, err)
	}
	if ok, err := s.Claim(ctx, w, due[0], now.Add(5*time.Minute)); !ok || err != nil {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if ok, _ := s.Claim(ctx, w, due[0], now.Add(5*time.Minute)); ok {
		t.Fatal("claimed twice from one read")
	}
	if due, _ = s.Due(ctx, w, now.Add(time.Minute), 10); len(due) != 1 || due[0].ConnectionID != cons[1] {
		t.Fatalf("a claimed item is due: %+v", due)
	}
	if err := s.Failed(ctx, w, due[0], "upstream_error", now.Add(3*time.Minute), &now); err != nil {
		t.Fatal(err)
	}
	if err := s.Failed(ctx, w, due[0], "broker_unavailable", now.Add(4*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	due, _ = s.Due(ctx, w, now.Add(4*time.Minute), 10)
	if len(due) != 1 || due[0].Attempts != 2 || *due[0].LastError != "broker_unavailable" || due[0].NotifiedAt == nil ||
		!due[0].NotifiedAt.Equal(now) {
		t.Fatalf("after two failures: %+v", due)
	}
	// Kept again under the same id (a renewal that kept it): the failures are cleared.
	tx(func(q *store.Queries) error {
		return s.Keep(ctx, q, store.KeptPutParams{WorkspaceID: string(w), ConnectionID: cons[1], Op: "slack.draft.renew",
			Item: "Q1", Input: json.RawMessage(`{"channel":"C1","id":"Q1"}`), RenewAt: now.Add(time.Hour), CallID: "call_2",
			Chain: []string{string(res.OwnerID)}, Now: now})
	})
	due, _ = s.Due(ctx, w, now.Add(time.Hour), 10)
	if len(due) != 2 || due[1].Attempts != 0 || due[1].LastError != nil || due[1].NotifiedAt != nil || due[1].CallID != "call_2" {
		t.Fatalf("kept again: %+v", due)
	}
	tx(func(q *store.Queries) error {
		// Another conversation's draft of the same id is not this item: nothing is dropped.
		if err := s.Unkeep(ctx, q, w, core.ConnectionID(cons[1]), "slack.draft.renew", "Q1", json.RawMessage(`{"channel":"C2"}`)); err != nil {
			return err
		}
		if due, err := q.KeptDue(ctx, string(w), now.Add(time.Hour), 10); err != nil || len(due) != 2 {
			t.Errorf("an unkeep in another channel dropped the item: %d left, %v", len(due), err)
		}
		return s.Unkeep(ctx, q, w, core.ConnectionID(cons[1]), "slack.draft.renew", "Q1", json.RawMessage(`{"channel":"C1"}`))
	})
	// The first connection is removed: its item is never due, and is dropped.
	tx(func(q *store.Queries) error {
		return q.ConnectionSetStatus(ctx, "removed", now, string(w), cons[0])
	})
	if due, _ = s.Due(ctx, w, now.Add(time.Hour), 10); len(due) != 0 {
		t.Fatalf("due after unkeep and removal: %+v", due)
	}
	if n, err := s.DropRemoved(ctx, w); n != 1 || err != nil {
		t.Fatalf("dropped %d %v", n, err)
	}
	// Recipients: the shared connection's are the workspace's owners; a personal connection's, its owner.
	if got, err := s.Recipients(ctx, w, core.ConnectionID(cons[1])); err != nil || len(got) != 1 || got[0] != core.UserID(res.OwnerID) {
		t.Fatalf("shared connection's recipients %v %v", got, err)
	}
	member, personal := ids.New(ids.PrefixUser), ids.New(ids.PrefixConnection)
	tx(func(q *store.Queries) error {
		if _, err := q.TeamInsertUser(ctx, store.TeamInsertUserParams{WorkspaceID: string(w), ID: member, Handle: "member",
			DisplayName: "Member"}); err != nil {
			return err
		}
		_, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(w), ID: personal,
			Label: personal, Connector: "slack", ConnectorMajor: 1, Scope: "personal", OwnerUserID: &member,
			BrokerGroupID: &group, Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: now})
		return err
	})
	if got, err := s.Recipients(ctx, w, core.ConnectionID(personal)); err != nil || len(got) != 1 || got[0] != core.UserID(member) {
		t.Fatalf("personal connection's recipients %v %v", got, err)
	}

	// A tentative record commits in its own transaction; a renewal pends fields on the item it renews (merged into
	// its input, nothing else changed); one of an item gone meanwhile is refused; Drop drops it.
	tent := store.KeptPutParams{WorkspaceID: string(w), ConnectionID: cons[1], Op: "slack.draft.renew",
		Item: "tentative:call_3", Input: json.RawMessage(`{"channel":"C1","pending_at":"2027-04-12T09:00:00Z"}`),
		RenewAt: now.Add(2 * time.Hour), CallID: "call_3", Chain: []string{string(res.OwnerID)}, Now: now}
	if err := s.Tentative(ctx, w, tent); err != nil {
		t.Fatal(err)
	}
	if err := s.Pend(ctx, w, core.ConnectionID(cons[1]), "slack.draft.renew", "tentative:call_3", tent.Input,
		json.RawMessage(`{"pending_at":"2027-04-13T09:00:00Z"}`)); err != nil {
		t.Fatal(err)
	}
	// A second renewal that read the same input pends nothing: the first pended meanwhile.
	if err := s.Pend(ctx, w, core.ConnectionID(cons[1]), "slack.draft.renew", "tentative:call_3", tent.Input,
		json.RawMessage(`{"pending_at":"2027-04-14T09:00:00Z"}`)); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a racing pend: %v", err)
	}
	due, _ = s.Due(ctx, w, now.Add(2*time.Hour), 10)
	var in map[string]string
	if len(due) == 1 {
		_ = json.Unmarshal(due[0].Input, &in)
	}
	if len(due) != 1 || due[0].Item != "tentative:call_3" || in["channel"] != "C1" || in["pending_at"] != "2027-04-13T09:00:00Z" ||
		!due[0].RenewAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("pended: %+v %v", due, in)
	}
	if err := s.Pend(ctx, w, core.ConnectionID(cons[1]), "slack.draft.renew", "Q404", json.RawMessage(`{}`), json.RawMessage(`{}`)); err == nil {
		t.Fatal("pended on no item")
	}
	if err := s.Drop(ctx, w, due[0]); err != nil {
		t.Fatal(err)
	}
	if due, _ = s.Due(ctx, w, now.Add(2*time.Hour), 10); len(due) != 0 {
		t.Fatalf("after drop: %+v", due)
	}
}
