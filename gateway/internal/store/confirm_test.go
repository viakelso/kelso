package store_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// The rules of confirm_challenges (queries/confirm.sql) for step-up, approval and connection
// challenges: a challenge spends once, only before it expires, only as its own purpose and method, never once denied,
// and only in its own workspace. A hand-off deposit follows the same rules and happens once.
func TestConfirmChallengeRules(t *testing.T) {
	db, st, _ := openBoth(t)
	ctx := context.Background()
	f := team.New(t, db)
	w1, w2 := f.Workspace("one"), f.Workspace("two")
	alice := f.Member(w1, f.Account("Alice"), "alice", "owner")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	create := func(wsp, purpose, method string) string {
		t.Helper()
		id := ids.New(ids.PrefixConfirmChallenge)
		var user *string
		if wsp == w1 {
			user = &alice
		}
		err := st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
			_, err := q.ConfirmCreate(ctx, store.ConfirmCreateParams{WorkspaceID: wsp, ID: id, Purpose: purpose,
				Method: method, Challenge: []byte("c"), UserID: user, BoundHash: []byte("b"), ExpiresAt: now.Add(time.Minute),
				Now: now})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	spend := func(wsp, id, purpose, method string, at time.Time) error {
		return st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
			_, err := q.ConfirmSpend(ctx, store.ConfirmSpendParams{Now: at, WorkspaceID: wsp, ID: id, Purpose: purpose,
				Method: method})
			return err
		})
	}
	deposit := func(wsp, id, purpose, method string, at time.Time) error {
		return st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
			_, err := q.ConfirmDepositHandoff(ctx, store.ConfirmDepositHandoffParams{Handoff: []byte("a"), Now: at,
				WorkspaceID: wsp, ID: id, Purpose: purpose, Method: method})
			return err
		})
	}
	deny := func(wsp, id, purpose string) error {
		return st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
			_, err := q.ConfirmDeny(ctx, now, wsp, id, purpose)
			return err
		})
	}
	notFound := func(what string, err error) {
		t.Helper()
		if !store.IsNotFound(err) {
			t.Errorf("%s: %v, want no row", what, err)
		}
	}

	// Single use, of its own purpose and method only.
	a := create(w1, "step_up", "passkey")
	notFound("other purpose", spend(w1, a, "approval", "passkey", now))
	notFound("other method", spend(w1, a, "step_up", "upstream", now))
	notFound("other workspace", spend(w2, a, "step_up", "passkey", now))
	if err := spend(w1, a, "step_up", "passkey", now); err != nil {
		t.Fatalf("spend: %v", err)
	}
	notFound("second spend", spend(w1, a, "step_up", "passkey", now))

	// Never at or after expiry.
	b := create(w1, "approval", "passkey")
	notFound("at expiry", spend(w1, b, "approval", "passkey", now.Add(time.Minute)))

	// A challenge created in one method is never spent or deposited as another (a method switch invalidates it).
	u := create(w1, "step_up", "upstream")
	notFound("upstream challenge deposited as a passkey", deposit(w1, u, "step_up", "passkey", now))
	notFound("upstream challenge spent as a passkey", spend(w1, u, "step_up", "passkey", now))

	// A deposit happens once, of the challenge's purpose, and a deposited challenge can't be denied.
	c := create(w1, "step_up", "passkey")
	notFound("deposit as another purpose", deposit(w1, c, "connection", "passkey", now))
	if err := deposit(w1, c, "step_up", "passkey", now); err != nil {
		t.Fatalf("deposit: %v", err)
	}
	notFound("second deposit", deposit(w1, c, "step_up", "passkey", now))
	notFound("deny after deposit", deny(w1, c, "step_up"))

	// A denied challenge is never deposited or spent.
	d := create(w1, "step_up", "passkey")
	notFound("deny in another workspace", deny(w2, d, "step_up"))
	if err := deny(w1, d, "step_up"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	notFound("second deny", deny(w1, d, "step_up"))
	notFound("deposit after deny", deposit(w1, d, "step_up", "passkey", now))
	notFound("spend after deny", spend(w1, d, "step_up", "passkey", now))

	// Another workspace doesn't see the row at all, even by id.
	err := st.WithWorkspace(ctx, ids.WorkspaceID(w2), func(q *store.Queries) error {
		_, err := q.ConfirmGet(ctx, w2, b)
		return err
	})
	notFound("get from another workspace", err)
}
