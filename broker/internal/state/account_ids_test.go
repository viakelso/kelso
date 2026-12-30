package state_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// answer lets the probe name an account by its steady id and an earlier one.
func (p *poolEnv) answer(account, earlier string) {
	p.prober.set(theToken, account)
	p.prober.earlier = map[string]string{account: earlier}
}

// shared adds a connection that may use an account another one has.
func (p *poolEnv) shared() string {
	con := p.add(nil)
	p.share(con)
	return con
}

// An id has one meaning: the steady id of one account isn't the earlier id of another, whatever text a service chooses.
// Learning it would join two accounts, and take the limit away from who is still pinned to the first one's earlier id.
func TestAnIDIsOfOneAccount(t *testing.T) {
	const other = "another account"
	for name, tc := range map[string]struct{ account, earlier string }{
		"the steady id as an earlier one":  {other, steadyAccount},
		"an earlier id as the steady one":  {theAccount, "another bot"},
		"both ids of the account, swapped": {theAccount, steadyAccount},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPool(t)
			moved, old, con := p.shared(), p.shared(), p.shared()
			p.mustSignIn(moved)
			p.mustSignIn(old)
			p.steady()
			if err := p.check(moved); err != nil {
				t.Fatal(err)
			}
			p.lock(moved, state.LockOptions{Access: "read"})
			p.answer(tc.account, tc.earlier)
			if _, err := p.signIn(con); state.Code(err) != brokerlocal.CodeAccountMismatch {
				t.Errorf("not refused: %v", err)
			}
			p.wantPin(con, "")
			p.want(old, brokerlocal.AccessRead, "still pinned to the earlier id")
			p.want(moved, brokerlocal.AccessRead, "the one that moved")
		})
	}
	// Nothing tied an earlier id to this account, so only its pin says that the id is a steady one.
	t.Run("known from a pin alone", func(t *testing.T) {
		p := newPool(t)
		a, con := p.shared(), p.shared()
		p.address(steadyAccount)
		p.mustSignIn(a)
		p.lock(a, state.LockOptions{Access: "read"})
		p.answer(other, steadyAccount)
		if _, err := p.signIn(con); state.Code(err) != brokerlocal.CodeAccountMismatch {
			t.Errorf("not refused: %v", err)
		}
		p.want(a, brokerlocal.AccessRead, "the account's own connection")
	})
	// The connection that moved is gone. What it was pinned to is known only as the id that the earlier one leads to.
	t.Run("known from an earlier id alone", func(t *testing.T) {
		p := newPool(t)
		moved, old, con := p.shared(), p.shared(), p.shared()
		p.mustSignIn(moved)
		p.mustSignIn(old)
		p.steady()
		if err := p.check(moved); err != nil {
			t.Fatal(err)
		}
		p.lock(moved, state.LockOptions{Access: "read"})
		p.deleteConnection(moved)
		p.answer(other, steadyAccount)
		if _, err := p.signIn(con); state.Code(err) != brokerlocal.CodeAccountMismatch {
			t.Errorf("not refused: %v", err)
		}
		p.want(old, brokerlocal.AccessRead, "still pinned to the earlier id")
	})
}

// Two accounts name the same earlier id. It stays with the first, whose limits hold for who is pinned to it.
func TestAnEarlierIDStaysWithItsAccount(t *testing.T) {
	const other = "another account"
	p := newPool(t)
	moved, old, con := p.shared(), p.shared(), p.shared()
	p.mustSignIn(moved)
	p.mustSignIn(old)
	p.steady()
	if err := p.check(moved); err != nil {
		t.Fatal(err)
	}
	p.answer(other, theAccount)
	p.mustSignIn(con)
	p.wantPin(con, other)
	p.lock(moved, state.LockOptions{Access: "read"})
	p.want(old, brokerlocal.AccessRead, "pinned to the earlier id")
	p.want(con, brokerlocal.AccessReadWrite, "the other account")
}

// A connection without a credential has no say in the limit of an account that others use, also when it is pinned to the
// account's earlier id and they to the new one.
func TestAnUnusedConnectionDoesNotWidenTheAccount(t *testing.T) {
	p := newPool(t)
	a, b, old := p.shared(), p.shared(), p.shared()
	p.mustSignIn(a)
	p.mustSignIn(b)
	n := p.mustSignIn(old)
	p.steady()
	for _, con := range []string{a, b} {
		if err := p.check(con); err != nil {
			t.Fatal(err)
		}
	}
	narrow := wide()
	readOnly(&narrow)
	if err := p.apply(a, narrow); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(old, n)
	p.wantPin(old, theAccount)
	if err := p.apply(old, wide()); err != nil {
		t.Fatal(err)
	}
	p.want(b, brokerlocal.AccessRead, "after the unused one was widened")
}

// The connection moves to another server, where the operator names its account by the same id. It is a steady id there
// too, so another account's answer with this earlier id doesn't take the pin.
func TestAPinStaysSteadyAtAnotherServer(t *testing.T) {
	e, secret := newEnv(t), canary.New("steady")
	e.prober.earlier = map[string]string{"1": "old"}
	con := e.ghesWithToken(t, secret)
	id := "1"
	if _, err := e.st.LocalEditConnection(context.Background(), con, state.LocalEdit{
		Config: map[string]string{"host": "other.example.org"}, Account: &id}); err != nil {
		t.Fatal(err)
	}
	e.prober.set(secret, "2")
	e.prober.earlier = map[string]string{"2": "1"}
	if _, err := e.st.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(secret)}); state.Code(err) != brokerlocal.CodeAccountMismatch {
		t.Errorf("not refused: %v", err)
	}
	if rec, _, err := e.st.Record(con); err != nil || rec.Account != "1" {
		t.Errorf("pinned to %q, %v", rec.Account, err)
	}
}

// One connection locked the account under its earlier id by the host's order, left it, and later got a copy of the lock
// under the new id. When the two become one, the host's lock is what stays: destroying the credential doesn't end it.
func TestAHostsLockIsNotTakenForACopy(t *testing.T) {
	p := newPool(t)
	a, b, c := p.shared(), p.shared(), p.shared()
	p.mustSignIn(a)
	p.mustSignIn(c)
	p.lock(a, state.LockOptions{Access: "read"})
	p.pin(a, "")
	p.clear(a, true)
	p.prober.set(theToken, steadyAccount)
	p.mustSignIn(b)
	p.lock(b, state.LockOptions{Access: "read"})
	n := p.mustSignIn(a)
	p.steady()
	if err := p.check(c); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, n)
	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 1 || !slices.Contains(locks[0].Connections, a) {
		t.Errorf("locked accounts %+v, %v; want one, by %s too", locks, err, a)
	}
}
