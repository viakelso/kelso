package state_test

import (
	"context"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A Google account keeps its stable id when its address changes, and the old address can become somebody else's. Rules
// name the address: a check must not take the new one unnoticed, only a sign-in does, and it keeps the pin.
func TestAnAccountsNewAddressNeedsASignIn(t *testing.T) {
	ctx := context.Background()
	const sub, old, renamed = "1100", "ann@example.com", "ann.new@example.com"
	secret := canary.New("renamed")
	setup := func(t *testing.T, pin string) (*env, string) {
		t.Helper()
		e := newEnv(t)
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
		if err != nil {
			t.Fatal(err)
		}
		e.prober.set(secret, sub)
		e.prober.earlier, e.prober.actsAs = map[string]string{sub: old}, map[string]string{sub: old}
		if pin != "" {
			if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Account: &pin}); err != nil {
				t.Fatal(err)
			}
		}
		return e, rec.ID
	}
	signIn := func(e *env, con string) (state.Committed, error) {
		return e.st.CommitCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
			Secret: []byte(secret), Source: state.SourceLocal})
	}
	holds := func(t *testing.T, e *env, con, account, address string) {
		t.Helper()
		if rec, _, err := e.st.Record(con); err != nil || rec.Account != account || rec.AccountActsAs != address {
			t.Errorf("record has %q, %q, %v; want %q, %q", rec.Account, rec.AccountActsAs, err, account, address)
		}
	}

	t.Run("new address", func(t *testing.T) {
		e, con := setup(t, "")
		if _, err := signIn(e, con); err != nil {
			t.Fatal(err)
		}
		holds(t, e, con, sub, old)
		if _, err := e.st.Check(ctx, con, "default"); err != nil {
			t.Fatalf("with the same address: %v", err)
		}
		e.prober.earlier[sub], e.prober.actsAs[sub] = renamed, renamed
		for range 2 {
			if _, err := e.st.Check(ctx, con, "default"); state.Code(err) != brokerlocal.CodeAccountRenamed {
				t.Fatalf("a check: %v", err)
			}
		}
		g := grant.Grant{Con: con, Act: grant.Action{K: grant.ActionCredential, Op: state.OpCheck, Slot: "default"}}
		if _, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"}); grant.RefusalCode(err) != grant.RefusalAccountRenamed {
			t.Errorf("the gateway is told %v", err)
		}
		holds(t, e, con, sub, old)
		got, err := signIn(e, con)
		if err != nil || got.AccountWas != "" || got.ActsAsWas != old || got.Account.ActsAs != renamed {
			t.Fatalf("a sign-in: %+v, %v", got, err)
		}
		holds(t, e, con, sub, renamed)
		if rec, err := brokerlocal.DecodeRecord(got.Record); err != nil || rec.AccountActsAs != renamed {
			t.Errorf("the gateway gets %+v, %v", rec, err)
		}
		if _, err := e.st.Check(ctx, con, "default"); err != nil {
			t.Errorf("a check after the sign-in: %v", err)
		}
	})
	// The operator knows an account by its address, and may know its stable id.
	for name, pin := range map[string]string{"address by hand": old, "stable id by hand": sub} {
		t.Run(name, func(t *testing.T) {
			e, con := setup(t, pin)
			if _, err := signIn(e, con); err != nil {
				t.Fatal(err)
			}
			holds(t, e, con, sub, old)
			if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Account: &pin}); err != nil {
				t.Fatal(err)
			}
			holds(t, e, con, pin, "")
			if _, err := e.st.Check(ctx, con, "default"); err != nil {
				t.Fatal(err)
			}
			holds(t, e, con, sub, old)
		})
	}
	// Pinned by the address before the stable id was known, and the address has changed since: nothing says that it is
	// the same account.
	t.Run("renamed before the move", func(t *testing.T) {
		e, con := setup(t, old)
		e.prober.earlier[sub], e.prober.actsAs[sub] = renamed, renamed
		if _, err := signIn(e, con); state.Code(err) != brokerlocal.CodeAccountMismatch {
			t.Errorf("%v", err)
		}
		holds(t, e, con, old, "")
	})
	// The address may be somebody else's by now. Only the credential the connection has shows whose connection it is, so a
	// new one with the same address doesn't open it, unless the operator says so.
	t.Run("a new sign-in is no proof", func(t *testing.T) {
		e, con := setup(t, "")
		e.prober.set(secret, old) // a connection from before the stable id
		e.prober.earlier, e.prober.actsAs = nil, nil
		if _, err := signIn(e, con); err != nil {
			t.Fatal(err)
		}
		e.prober.set(secret, sub)
		e.prober.earlier, e.prober.actsAs = map[string]string{sub: old}, map[string]string{sub: old}
		if _, err := signIn(e, con); state.Code(err) != brokerlocal.CodeAccountMismatch {
			t.Fatalf("not refused: %v", err)
		}
		holds(t, e, con, old, "")
		t.Run("its own credential is", func(t *testing.T) {
			if got, err := e.st.Check(ctx, con, "default"); err != nil || got.AccountWas != old {
				t.Fatalf("%+v, %v", got, err)
			}
			holds(t, e, con, sub, old)
		})
	})
	t.Run("the operator gives the same address again", func(t *testing.T) {
		e, con := setup(t, "")
		e.prober.set(secret, old)
		e.prober.earlier, e.prober.actsAs = nil, nil
		if _, err := signIn(e, con); err != nil {
			t.Fatal(err)
		}
		e.prober.set(secret, sub)
		e.prober.earlier, e.prober.actsAs = map[string]string{sub: old}, map[string]string{sub: old}
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Account: ptr(old)}); err != nil {
			t.Fatal(err)
		}
		if _, err := signIn(e, con); err != nil {
			t.Fatal(err)
		}
		holds(t, e, con, sub, old)
	})
}
