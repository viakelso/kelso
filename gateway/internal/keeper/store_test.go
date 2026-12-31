package keeper_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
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
				CallID: "call_1", Chain: []string{string(res.OwnerID), "agt_1"}, FamilyID: &fam, Consumer: "app_1", Now: now}); err != nil {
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
	if err != nil || len(due) != 2 || due[0].ConnectionID != cons[0] || *due[0].FamilyID != "fam_1" || due[0].Consumer != "app_1" ||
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
	// The first connection is removed: its item is never due, but is there to be ended.
	if got, err := s.Ending(ctx, w); err != nil || len(got) != 0 {
		t.Fatalf("connections to end: %v %v", got, err)
	}
	tx(func(q *store.Queries) error {
		_, err := q.ConnectionEnd(ctx, now, string(w), cons[0])
		return err
	})
	if due, _ = s.Due(ctx, w, now.Add(time.Hour), 10); len(due) != 0 {
		t.Fatalf("due after unkeep and removal: %+v", due)
	}
	if got, err := s.Ending(ctx, w); err != nil || !slices.Equal(got, []core.ConnectionID{core.ConnectionID(cons[0])}) {
		t.Fatalf("connections to end: %v %v", got, err)
	}
	// Recipients: the shared connection's are the workspace's owners; a personal connection's, its owner.
	if got, err := s.Recipients(ctx, w, core.ConnectionID(cons[1]), "app_tool"); err != nil || len(got) != 1 || got[0] != core.UserID(res.OwnerID) {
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
	if got, err := s.Recipients(ctx, w, core.ConnectionID(personal), "app_tool"); err != nil || len(got) != 1 || got[0] != core.UserID(member) {
		t.Fatalf("personal connection's recipients %v %v", got, err)
	}
	// The item's own user hears of it while they are active. Once they have left, the workspace's owners and admins do,
	// for a shared connection and for the personal one they left behind; a member never does.
	admin, bystander := ids.New(ids.PrefixUser), ids.New(ids.PrefixUser)
	tx(func(q *store.Queries) error {
		for u, role := range map[string]string{admin: "admin", bystander: "member"} {
			if _, err := q.TeamInsertUser(ctx, store.TeamInsertUserParams{WorkspaceID: string(w), ID: u, Handle: "kept-" + role, DisplayName: role}); err != nil {
				return err
			}
			roles, err := q.TeamRoleID(ctx, string(w), role)
			if err != nil || len(roles) != 1 {
				return fmt.Errorf("role %s: %v %w", role, roles, err)
			}
			if _, err := q.CreateRoleBinding(ctx, store.CreateRoleBindingParams{WorkspaceID: string(w), ID: ids.New(ids.PrefixRoleBinding), UserID: u,
				RoleID: roles[0], Scope: "workspace"}); err != nil {
				return err
			}
		}
		return nil
	})
	managers := []core.UserID{core.UserID(res.OwnerID), core.UserID(admin)}
	slices.Sort(managers)
	for _, con := range []string{cons[1], personal} {
		if got, err := s.Recipients(ctx, w, core.ConnectionID(con), core.PrincipalID(member)); err != nil || !slices.Equal(got, []core.UserID{core.UserID(member)}) {
			t.Fatalf("an active member's item: %v %v", got, err)
		}
	}
	tx(func(q *store.Queries) error { _, err := q.MemberLeave(ctx, now, string(w), member); return err })
	for _, con := range []string{cons[1], personal} {
		if got, err := s.Recipients(ctx, w, core.ConnectionID(con), core.PrincipalID(member)); err != nil || !slices.Equal(got, managers) {
			t.Fatalf("the item of a member who left: %v %v, want %v", got, err, managers)
		}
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

	// Ending: the items of the named connections are due at once, whenever they were to be renewed, with their failures
	// forgotten, and no renewal is due any more; one a renewal may have claimed keeps its claim; marking twice changes
	// nothing, and only a broker that is away starts the time anew.
	acts := now.Add(100 * 24 * time.Hour)
	put := func(con, item string, renewAt time.Time) {
		tx(func(q *store.Queries) error {
			return s.Keep(ctx, q, store.KeptPutParams{WorkspaceID: string(w), ConnectionID: con, Op: "slack.draft.renew", Item: item,
				Input: json.RawMessage(`{"channel":"C1"}`), RenewAt: renewAt, ActsAt: &acts, CallID: "call_4", Chain: []string{member}, Now: now})
		})
	}
	end := []core.ConnectionID{core.ConnectionID(personal)}
	put(personal, "QCLAIMED", now)
	due, _ = s.Due(ctx, w, now, 10)
	if len(due) != 1 {
		t.Fatalf("due %+v", due)
	}
	if ok, err := s.Claim(ctx, w, due[0], now.Add(5*time.Minute)); !ok || err != nil {
		t.Fatal(ok, err)
	}
	put(personal, "QLATER", now.Add(50*24*time.Hour))
	put(cons[1], "QOTHER", now)
	tx(func(q *store.Queries) error {
		if row, err := q.KeptWaiting(ctx, string(w), personal); err != nil || row.Items != 2 || !row.FirstActs.Equal(acts) {
			t.Errorf("waiting %+v %v", row, err)
		}
		return keeper.MarkEnding(ctx, q, w, []string{personal}, now)
	})
	if err := s.End(ctx, w, end, now.Add(time.Minute), now.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	next := func() map[string]store.KeptItem {
		rows, err := s.Of(ctx, w, end)
		if err != nil || len(rows) != 2 {
			t.Fatalf("items of the connection: %+v %v", rows, err)
		}
		return map[string]store.KeptItem{rows[0].Item: rows[0], rows[1].Item: rows[1]}
	}
	got := next()
	if !got["QCLAIMED"].NextTry.Equal(now.Add(5*time.Minute)) || !got["QLATER"].NextTry.Equal(now) || !got["QLATER"].EndingSince.Equal(now) {
		t.Fatalf("marked: %+v", got)
	}
	if due, _ = s.Due(ctx, w, now.Add(60*24*time.Hour), 10); len(due) != 1 || due[0].Item != "QOTHER" {
		t.Fatalf("to renew while the connection ends: %+v", due)
	}
	if err := s.EndWaits(ctx, w, end[0], now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got = next(); !got["QLATER"].EndingSince.Equal(now.Add(time.Hour)) {
		t.Fatalf("after waiting for the broker: %+v", got)
	}
	if err := s.Failed(ctx, w, got["QLATER"], "transient", now.Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.EndRefused(ctx, w, got["QLATER"], "app_stopped", now.Add(2*time.Hour), now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	was := got["QCLAIMED"]
	got = next()
	later, claimed := got["QLATER"], got["QCLAIMED"]
	if later.Attempts != 0 || later.LastError == nil || *later.LastError != "app_stopped" || !later.NextTry.Equal(now.Add(3*time.Hour)) ||
		!later.EndingSince.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("after a refusal: %+v", later)
	}
	if claimed.LastError != nil || !claimed.NextTry.Equal(was.NextTry) || !claimed.EndingSince.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("another item of the connection: %+v", claimed)
	}
	want := []core.ConnectionID{core.ConnectionID(cons[0]), end[0]}
	slices.Sort(want)
	if cs, err := s.Ending(ctx, w); err != nil || !slices.Equal(cs, want) {
		t.Fatalf("connections to end: %v %v, want %v", cs, err, want)
	}
}
