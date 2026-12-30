package state_test

import (
	"context"
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A manifest gets a steadier account id. A connection pinned with the earlier one moves to it at its next check or
// credential, once, in the record, the index and the report. Another account's credential is refused as before.
func TestAPinMovesToTheSteadyID(t *testing.T) {
	ctx := context.Background()
	commit := func(e *env, con, secret string) (state.Committed, error) {
		return e.st.CommitCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
			Secret: []byte(secret), Source: state.SourceLocal})
	}
	add := func(t *testing.T, e *env) string {
		t.Helper()
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
		if err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	// before pins the earlier id "bot", then lets the probe answer with the steady one.
	before := func(t *testing.T) (e *env, con, secret string) {
		t.Helper()
		e, secret = newEnv(t), canary.New("steady")
		con = add(t, e)
		e.prober.set(secret, "bot")
		if _, err := commit(e, con, secret); err != nil {
			t.Fatal(err)
		}
		report(t, e) // the outcome of the pin itself
		e.prober.set(secret, "space:person")
		e.prober.earlier = map[string]string{"space:person": "bot"}
		return e, con, secret
	}
	pinned := func(t *testing.T, e *env, con, want string) {
		t.Helper()
		if rec, _, err := e.st.Record(con); err != nil || rec.Account != want {
			t.Errorf("pinned %q, %v; want %q", rec.Account, err, want)
		}
	}
	moves := map[string]func(e *env, con, secret string) (state.Committed, error){
		"check":      func(e *env, con, _ string) (state.Committed, error) { return e.st.Check(ctx, con, "default") },
		"credential": commit,
	}
	for name, move := range moves {
		t.Run(name, func(t *testing.T) {
			e, con, secret := before(t)
			got, err := move(e, con, secret)
			if err != nil || got.Account.ID != "space:person" || got.AccountWas != "bot" {
				t.Fatalf("%+v, %v", got, err)
			}
			pinned(t, e, con, "space:person")
			var reported bool
			for _, c := range report(t, e).GetChanges() {
				if rec, err := brokerlocal.DecodeRecord(c.GetObject()); err == nil && rec.Account == "space:person" {
					reported = true
				}
			}
			if !reported {
				t.Error("the gateway isn't told of the new record")
			}
			if got, err = move(e, con, secret); err != nil || got.AccountWas != "" {
				t.Errorf("a second time: %+v, %v", got, err)
			}
			// The index has moved too: the same person with another app, whose earlier id is another one.
			e.prober.earlier = map[string]string{"space:person": "other bot"}
			if _, err := commit(e, add(t, e), secret); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
				t.Errorf("a second connection: %v", err)
			}
		})
	}
	t.Run("another account", func(t *testing.T) {
		e, con, secret := before(t)
		e.prober.earlier = map[string]string{"space:person": "other bot"}
		for name, move := range moves {
			if _, err := move(e, con, secret); state.Code(err) != brokerlocal.CodeAccountMismatch {
				t.Errorf("%s: %v", name, err)
			}
		}
		pinned(t, e, con, "bot")
	})
	// A connection that hasn't moved yet holds the account under its earlier id.
	t.Run("a second connection before the move", func(t *testing.T) {
		e, con, secret := before(t)
		var ce *state.ChangeError
		if _, err := commit(e, add(t, e), secret); !errors.As(err, &ce) || ce.Code != brokerlocal.CodeAccountPinnedElsewhere || ce.Reason != con {
			t.Errorf("%v", err)
		}
	})
	// The same person signed in with another app before the first connection moved: nothing tied the two together then.
	// The first can't become the second's account unnoticed; the operator allows sharing or removes one.
	t.Run("another connection has the steady id already", func(t *testing.T) {
		e, con, secret := before(t)
		e.prober.earlier = map[string]string{"space:person": "other bot"}
		if _, err := commit(e, add(t, e), secret); err != nil {
			t.Fatal(err)
		}
		e.prober.earlier = map[string]string{"space:person": "bot"}
		for name, move := range moves {
			if _, err := move(e, con, secret); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
				t.Errorf("%s: %v", name, err)
			}
		}
		pinned(t, e, con, "bot")
	})
	// Another account's earlier id is the same string as the steady id of this one. Ids are the service's to choose, so
	// what a pin says is known only with the form it has.
	t.Run("only once", func(t *testing.T) {
		e, con, secret := before(t)
		if _, err := e.st.Check(ctx, con, "default"); err != nil {
			t.Fatal(err)
		}
		e.prober.set(secret, "space:other")
		e.prober.earlier = map[string]string{"space:other": "space:person"}
		for name, move := range moves {
			if _, err := move(e, con, secret); state.Code(err) != brokerlocal.CodeAccountMismatch {
				t.Errorf("%s: %v", name, err)
			}
		}
		pinned(t, e, con, "space:person")
	})
	// Two connections share an account under its earlier id, and one of them has moved. The other one can only follow it.
	t.Run("not to another account than the one that moved", func(t *testing.T) {
		e, con, secret := before(t)
		e.prober.set(secret, "bot")
		e.prober.earlier = nil
		other := add(t, e)
		if _, err := e.st.LocalEditConnection(ctx, other, state.LocalEdit{AllowSharedAccount: ptr(true)}); err != nil {
			t.Fatal(err)
		}
		if _, err := commit(e, other, secret); err != nil {
			t.Fatal(err)
		}
		e.prober.set(secret, "space:person")
		e.prober.earlier = map[string]string{"space:person": "bot", "space:other": "bot"}
		if _, err := e.st.Check(ctx, con, "default"); err != nil {
			t.Fatal(err)
		}
		e.prober.set(secret, "space:other")
		for name, move := range moves {
			if _, err := move(e, other, secret); state.Code(err) != brokerlocal.CodeAccountMismatch {
				t.Errorf("%s: %v", name, err)
			}
		}
		pinned(t, e, other, "bot")
	})
	// The operator takes the pin off while a check waits: the check doesn't put it back.
	t.Run("overtaken", func(t *testing.T) {
		e, con, _ := before(t)
		e.prober.during = func() {
			if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Account: ptr("")}); err != nil {
				t.Error(err)
			}
		}
		if _, err := e.st.Check(ctx, con, "default"); err == nil {
			t.Error("not refused")
		}
		pinned(t, e, con, "")
	})
}

// The operator takes the connection to another server while a check waits: what the old one said about the account moves
// nothing.
func TestACheckMovesNoPinAtAnotherServer(t *testing.T) {
	e := newEnv(t)
	ctx, secret := context.Background(), canary.New("steady-moved")
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1,
		Config: map[string]string{"host": "git.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	e.prober.set(secret, "bot")
	if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken, Secret: []byte(secret)}); err != nil {
		t.Fatal(err)
	}
	e.prober.set(secret, "space:person")
	e.prober.earlier = map[string]string{"space:person": "bot"}
	e.prober.during = func() {
		if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Config: map[string]string{"host": "other.example.org"}, Account: ptr("bot")}); err != nil {
			t.Error(err)
		}
	}
	if _, err := e.st.Check(ctx, rec.ID, "default"); state.Code(err) != grant.RefusalRequestMismatch {
		t.Errorf("not refused: %v", err)
	}
	if now, _, err := e.st.Record(rec.ID); err != nil || now.Account != "bot" {
		t.Errorf("pinned to %q, %v", now.Account, err)
	}
}

func report(t *testing.T, e *env) *brokerv1.StateReport {
	t.Helper()
	r, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	return r
}
