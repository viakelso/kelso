package managed_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// A stop followed by a start cannot revive signed managed authority from before a declared restore, even with clock skew.
func TestRestoredRefusesEarlierManagedSignatures(t *testing.T) {
	u := newUse(t)
	manageKey, key := tokenstest.NewES256(), tokenstest.NewEd25519()
	mj, aj := manageKey.JWK(), key.JWK()
	mj["kid"], aj["kid"] = "manage", "act"
	app := u.add(map[managed.Set]tokens.ClientKeys{managed.SetManage: parse(t, mj), managed.SetAct: parse(t, aj)})
	at := u.clock.Now()
	old := func(k *tokenstest.Key, kid string) string {
		return u.client(k, kid, app.ID, "old-client", func(c map[string]any) { c["iat"] = at.Add(5 * time.Second).Unix() })
	}
	storetest.SetManagedRestoreCutoff(t, u.db, at)
	_, err := u.reg.Stop(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = u.reg.Start(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	u.clock.Advance(6 * time.Second)
	for _, tc := range []struct {
		set managed.Set
		key *tokenstest.Key
		kid string
	}{{managed.SetManage, manageKey, "manage"}, {managed.SetAct, key, "act"}} {
		_, err = u.reg.VerifyClient(t.Context(), tc.set, gwIssuer, tokens.ClientAssertionType, old(tc.key, tc.kid))
		want(t, err, problem.InvalidClient)
	}
	want(t, u.reg.MayManage(t.Context(), app.ID, "manage", at.Add(5*time.Second)), problem.Unauthenticated)
	if err := u.reg.MayManage(t.Context(), app.ID, "manage", u.clock.Now()); err != nil {
		t.Fatal(err)
	}
	fresh := u.client(key, "act", app.ID, "fresh-client", nil)
	client, err := u.reg.VerifyActing(t.Context(), gwIssuer, tokens.ClientAssertionType, fresh)
	if err != nil {
		t.Fatal(err)
	}
	user := func(issued time.Time) string {
		return key.Sign(map[string]any{"typ": tokens.UserAssertionType, "kid": "act"}, map[string]any{
			"iss": string(app.ID), "sub": "person", "aud": gwIssuer, "wsp": ids.New(ids.PrefixWorkspace), "scope": "ops:read",
			"iat": issued.Unix(), "exp": issued.Add(time.Minute).Unix(), "jti": tokenstest.Random(),
		})
	}
	_, _, err = client.Assertion(t.Context(), user(at.Add(5*time.Second)))
	want(t, err, problem.AssertionInvalid)
	if _, _, err = client.Assertion(t.Context(), user(u.clock.Now())); err != nil {
		t.Fatal(err)
	}
}

// RFC 7523's optional iat stays optional: an expiry bound proves freshness conservatively when it is absent.
func TestRestoredClientWithoutIssueTimeUsesItsExpiryBound(t *testing.T) {
	u := newUse(t)
	key, app := u.keyed(managed.SetManage, "key")
	at := u.clock.Now()
	storetest.SetManagedRestoreCutoff(t, u.db, at)
	u.clock.Advance(6 * time.Second)
	for _, tc := range []struct {
		exp time.Duration
		ok  bool
	}{
		{time.Minute, false},
		{305 * time.Second, false},
		{306 * time.Second, true},
	} {
		a := u.client(key, "key", app.ID, tokenstest.Random(), func(c map[string]any) {
			delete(c, "iat")
			c["exp"] = at.Add(tc.exp).Unix()
		})
		_, err := u.reg.VerifyClient(t.Context(), managed.SetManage, gwIssuer, tokens.ClientAssertionType, a)
		if tc.ok {
			if err != nil {
				t.Fatal(err)
			}
		} else {
			want(t, err, problem.InvalidClient)
		}
	}
}

// A second operator with a clock behind the first must not revive an earlier signed assertion.
func TestRestoredDoesNotReviveAnEarlierSignatureOnARepeatedCommand(t *testing.T) {
	u := newUse(t)
	key, app := u.keyed(managed.SetManage, "key")
	home := ids.WorkspaceID(ids.New(ids.PrefixWorkspace))
	u.fix.Exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'home', 'home')`, string(home))
	at := u.clock.Now()
	assertion := u.client(key, "key", app.ID, "before-restore", func(c map[string]any) {
		c["iat"], c["exp"] = at.Add(-10*time.Second).Unix(), at.Add(time.Minute).Unix()
	})
	first, err := store.RestoreManagedDSN(t.Context(), u.db.OwnerDSN, store.Options{}, home, func() time.Time { return at }, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	u.clock.Advance(6 * time.Second)
	if _, err := u.reg.Start(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	_, err = u.reg.VerifyClient(t.Context(), managed.SetManage, gwIssuer, tokens.ClientAssertionType, assertion)
	want(t, err, problem.InvalidClient)
	_, err = store.RestoreManagedDSN(t.Context(), u.db.OwnerDSN, store.Options{}, home, func() time.Time { return at.Add(-30 * time.Second) }, false, nil)
	if err == nil {
		if _, err := u.reg.Start(t.Context(), app.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := u.reg.VerifyClient(t.Context(), managed.SetManage, gwIssuer, tokens.ClientAssertionType, assertion); err == nil {
			t.Fatal("a repeated reset with an earlier cutoff revived the old signature")
		}
		t.Fatal("a reset accepted an earlier host clock")
	}
	if u.fix.Scalar(`SELECT kelso_history()`) != first.History {
		t.Fatal("a refused reset changed the history")
	}
	if u.fix.Count(`SELECT count(*) FROM `+u.fix.Ident("managing_apps")+` WHERE id=$1 AND status='active'`, string(app.ID)) != 1 {
		t.Fatal("a refused reset stopped the app")
	}
	_, err = u.reg.VerifyClient(t.Context(), managed.SetManage, gwIssuer, tokens.ClientAssertionType, assertion)
	want(t, err, problem.InvalidClient)
}

// The explicit clock-repair option gives up the later cutoff only on the owner's instruction.
func TestRestoredCanCorrectAnIncorrectRecordedTime(t *testing.T) {
	u := newUse(t)
	key, app := u.keyed(managed.SetManage, "key")
	home := ids.WorkspaceID(ids.New(ids.PrefixWorkspace))
	u.fix.Exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'home', 'home')`, string(home))
	at := u.clock.Now()
	assertion := u.client(key, "key", app.ID, "before-restore", func(c map[string]any) {
		c["iat"], c["exp"] = at.Add(-10*time.Second).Unix(), at.Add(time.Minute).Unix()
	})
	if _, err := store.RestoreManagedDSN(t.Context(), u.db.OwnerDSN, store.Options{}, home, func() time.Time { return at }, false, nil); err != nil {
		t.Fatal(err)
	}
	u.clock.Advance(6 * time.Second)
	corrected := at.Add(-30 * time.Second)
	out, err := store.RestoreManagedDSN(t.Context(), u.db.OwnerDSN, store.Options{}, home, func() time.Time { return corrected }, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out.At.Equal(corrected) {
		t.Fatalf("wrong cutoff: %v", out.At)
	}
	if _, err := u.reg.Start(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := u.reg.VerifyClient(t.Context(), managed.SetManage, gwIssuer, tokens.ClientAssertionType, assertion); err != nil {
		t.Fatal(err)
	}
}
