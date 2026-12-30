package state_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// The operator names a connection's account by its address, and a credential then confirms it. The operator's word is used up:
// if the connector gets a stable id later, a sign-in of the address's next owner must not take the connection.
func TestAConfirmedAccountIsNoLongerTheOperatorsWord(t *testing.T) {
	ctx := context.Background()
	const address, next = "ann@example.com", "2200"
	first, second := canary.New("first"), canary.New("second")
	signIn := func(e *env, con, secret string) error {
		_, err := e.st.CommitCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
			Secret: []byte(secret), Source: state.SourceLocal})
		return err
	}
	name := func(e *env, con string) error {
		_, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Account: ptr(address)})
		return err
	}
	for by, confirm := range map[string]func(e *env, con string) error{
		"a sign-in": func(e *env, con string) error {
			if err := name(e, con); err != nil {
				return err
			}
			return signIn(e, con, first)
		},
		"a check": func(e *env, con string) error {
			if err := signIn(e, con, first); err != nil {
				return err
			}
			if err := name(e, con); err != nil {
				return err
			}
			_, err := e.st.Check(ctx, con, "default")
			return err
		},
	} {
		t.Run(by, func(t *testing.T) {
			e := newEnv(t)
			rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
			if err != nil {
				t.Fatal(err)
			}
			e.prober.set(first, address)
			if err := confirm(e, rec.ID); err != nil {
				t.Fatal(err)
			}
			e.prober.set(second, next)
			e.prober.earlier, e.prober.actsAs = map[string]string{next: address}, map[string]string{next: address}
			if err := signIn(e, rec.ID, second); state.Code(err) != brokerlocal.CodeAccountMismatch {
				t.Errorf("the address's next owner: %v", err)
			}
			if got, _, err := e.st.Record(rec.ID); err != nil || got.Account != address {
				t.Errorf("pinned to %q, %v", got.Account, err)
			}
		})
	}
}

// The operator gives the stable id itself. A check confirms that too, and the broker can say what form the id has.
func TestACheckConfirmsAStableIDGivenByHand(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, steadyBy(t, manifest.SteadyStableID))
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	secret := canary.New("given")
	e.prober.set(secret, "bot")
	if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindOAuth2,
		Secret: []byte(secret), Source: state.SourceLocal}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Account: ptr("space:person")}); err != nil {
		t.Fatal(err)
	}
	e.prober.set(secret, "space:person")
	e.prober.earlier = map[string]string{"space:person": "bot"}
	got, err := e.st.Check(ctx, rec.ID, "default")
	if err != nil {
		t.Fatal(err)
	}
	if said := word(e.st.Result(rec.ID, got).AccountIdSteady); said != "steady" {
		t.Errorf("after the check the broker says %s", said)
	}
}
