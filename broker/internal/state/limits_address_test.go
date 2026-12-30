package state_test

import (
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// address lets the probe answer as a service whose earlier id can be given to somebody else (account.acts_as_fixed): the
// account's steady id, with theAccount as its address.
func (p *poolEnv) address(account string) {
	p.prober.set(theToken, account)
	p.prober.earlier = map[string]string{account: theAccount}
	p.prober.actsAs = map[string]string{account: theAccount}
}

// Somebody signs in with an address that an earlier connection is pinned to. It can be the same person or the address's
// next owner: what limited the address holds for the new account, and the two stay two accounts.
func TestLimitsOfAnAddressHoldForWhoHasItNow(t *testing.T) {
	t.Run("the earlier connection is in use", func(t *testing.T) {
		p := newPool(t)
		a := p.add(nil)
		p.mustSignIn(a)
		p.address(steadyAccount)
		if _, err := p.signIn(p.add(nil)); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
			t.Fatalf("a second connection of what may be one account: %v", err)
		}
	})
	t.Run("its credential is destroyed", func(t *testing.T) {
		p := newPool(t)
		a, b := p.add(nil), p.add(nil)
		n := p.mustSignIn(a)
		p.lock(a, state.LockOptions{Access: "read"})
		p.mustDestroy(a, n)
		p.address(steadyAccount)
		p.mustSignIn(b)
		p.wantPin(a, theAccount)
		p.wantPin(b, steadyAccount)
		p.want(b, brokerlocal.AccessRead, "with the address")
		// The host ends the lock of the new account. The address keeps its own, and no sign-in brings it back.
		p.clearAccount(b, true)
		if err := p.apply(b, wide()); err != nil {
			t.Fatal(err)
		}
		p.mustSignIn(b)
		if err := p.check(b); err != nil {
			t.Fatal(err)
		}
		p.want(b, brokerlocal.AccessReadWrite, "after the lock was cleared")
		if l, ok, err := p.st.AccountLockOf(a); err != nil || !ok || l.Lock.Max.Access != brokerlocal.AccessRead {
			t.Errorf("the lock of the address: %+v, %t, %v", l, ok, err)
		}
	})
	t.Run("the connection is deleted", func(t *testing.T) {
		p := newPool(t)
		a := p.add(nil)
		p.mustSignIn(a)
		p.lock(a, state.LockOptions{Full: true})
		p.deleteConnection(a)
		p.address(steadyAccount)
		b := p.add(nil)
		if _, err := p.signIn(b); state.Code(err) != brokerlocal.CodeCeilingLocked {
			t.Fatalf("signed in to a locked account: %v", err)
		}
	})
	// Nothing is pinned to the address any more, so its limit goes to the new account for good.
	t.Run("a limit that was taken over", func(t *testing.T) {
		p := newPool(t)
		a := p.add(nil)
		p.mustSignIn(a)
		p.lock(a, state.LockOptions{Access: "read"})
		p.deleteConnection(a)
		p.address(steadyAccount)
		b := p.add(nil)
		p.mustSignIn(b)
		p.want(b, brokerlocal.AccessRead, "with the address")
		p.clearAccount(b, true)
		if err := p.apply(b, wide()); err != nil {
			t.Fatal(err)
		}
		p.deleteConnection(b)
		c := p.add(nil)
		p.mustSignIn(c)
		p.want(c, brokerlocal.AccessReadWrite, "for the next connection")
	})
}

// The host lets a second connection share the account. The first one still has the address and its own limit, which mustn't
// go away with the copy the second one gets.
func TestAnAddressInUseKeepsItsLimit(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.share(b)
	p.mustSignIn(a)
	p.lock(a, state.LockOptions{Access: "read"})
	p.address(steadyAccount)
	p.mustSignIn(b)
	p.want(a, brokerlocal.AccessRead, "the one with the address")
	p.want(b, brokerlocal.AccessRead, "the new one")
	p.clearAccount(b, true)
	if l, ok, err := p.st.AccountLockOf(a); err != nil || !ok || l.Lock.Max.Access != brokerlocal.AccessRead {
		t.Errorf("clearing the new account's lock ended the address's: %+v, %t, %v", l, ok, err)
	}
}

// A check with the connection's own credential proves the pair, so the account has one limit for all that are pinned to
// either id. When the address then goes to somebody else, their account is another one.
func TestAProvenAddressIsOneAccount(t *testing.T) {
	const next = "the next owner"
	split := func(t *testing.T) (p *poolEnv, moved, old string) {
		t.Helper()
		p = newPool(t)
		moved, old = p.add(nil), p.add(nil)
		p.share(moved)
		p.share(old)
		p.mustSignIn(moved)
		p.mustSignIn(old)
		p.address(steadyAccount)
		if err := p.check(moved); err != nil {
			t.Fatal(err)
		}
		p.wantPin(moved, steadyAccount)
		p.wantPin(old, theAccount)
		return p, moved, old
	}
	t.Run("one limit", func(t *testing.T) {
		p, moved, old := split(t)
		p.lock(moved, state.LockOptions{Access: "read"})
		p.want(old, brokerlocal.AccessRead, "the one that hasn't moved")
	})
	t.Run("the next owner", func(t *testing.T) {
		p, moved, old := split(t)
		p.deleteConnection(old)
		p.lock(moved, state.LockOptions{Access: "read"})
		p.address(next)
		con := p.add(nil)
		p.mustSignIn(con)
		p.wantPin(con, next)
		p.want(con, brokerlocal.AccessReadWrite, "of another account")
		p.want(moved, brokerlocal.AccessRead, "of the first one")
	})
	t.Run("given to the next owner by the host", func(t *testing.T) {
		p, _, old := split(t)
		p.deleteConnection(old)
		con := p.add(nil)
		p.pin(con, theAccount)
		p.address(next)
		p.mustSignIn(con)
		p.wantPin(con, next)
	})
}
