package state_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

const steadyAccount = "space:person"

// steady lets the probe answer with the account's steady id, and with theAccount as the one it had before.
func (p *poolEnv) steady() {
	p.prober.set(theToken, steadyAccount)
	p.prober.earlier = map[string]string{steadyAccount: theAccount}
}

func (p *poolEnv) check(con string) error {
	_, err := p.st.Check(context.Background(), con, brokerlocal.SlotDefault)
	return err
}

func (p *poolEnv) wantPin(con, account string) {
	p.t.Helper()
	if rec, _, err := p.st.StoredRecord(con); err != nil || rec.Account != account {
		p.t.Fatalf("pinned to %q, %v; want %q", rec.Account, err, account)
	}
}

// An account gets another id. What limits it does so under the new id as well, whichever connection comes first.
func TestLimitsFollowTheAccountsNewID(t *testing.T) {
	limits := map[string]func(t *testing.T, p *poolEnv) (con string){ // the connection that is left, or ""
		"narrowed through another connection": func(t *testing.T, p *poolEnv) string {
			a, b := p.add(nil), p.add(nil)
			p.share(b)
			n := p.mustSignIn(a)
			p.mustSignIn(b)
			rec, _, err := p.st.Record(a)
			if err != nil {
				t.Fatal(err)
			}
			readOnly(&rec.Ceiling)
			if out := p.narrow(rec); out.GetStatus() != brokerlocal.OutcomeApplied {
				t.Fatalf("narrow: %v", out)
			}
			p.mustDestroy(a, n)
			return b
		},
		"of a destroyed connection": func(_ *testing.T, p *poolEnv) string {
			a := p.add(readOnly)
			p.mustDestroy(a, p.mustSignIn(a))
			return ""
		},
		"of a deleted connection": func(_ *testing.T, p *poolEnv) string {
			a := p.add(readOnly)
			p.mustSignIn(a)
			p.deleteConnection(a)
			return ""
		},
		"set by the pool's host": func(t *testing.T, p *poolEnv) string {
			a := p.add(nil)
			p.mustSignIn(a)
			host := wide()
			readOnly(&host)
			if err := p.limits.SetHost(p.names(), host); err != nil {
				t.Fatal(err)
			}
			return a
		},
		"a lock": func(_ *testing.T, p *poolEnv) string {
			a := p.add(nil)
			n := p.mustSignIn(a)
			p.lock(a, state.LockOptions{Access: "read"})
			p.mustDestroy(a, n)
			p.deleteConnection(a)
			return ""
		},
	}
	for name, limit := range limits {
		t.Run(name, func(t *testing.T) {
			p := newPool(t)
			con := limit(t, p)
			if con == "" {
				p.steady()
				con = p.add(nil)
				p.mustSignIn(con)
			} else {
				p.want(con, brokerlocal.AccessRead, "before")
				p.steady()
				if err := p.check(con); err != nil {
					t.Fatal(err)
				}
			}
			p.wantPin(con, steadyAccount)
			p.want(con, brokerlocal.AccessRead, "under the new id")
			// It stays with the account, not with the connection that brought it.
			p.deleteConnection(con)
			p.prober.earlier = nil
			next := p.add(nil)
			p.mustSignIn(next)
			p.want(next, brokerlocal.AccessRead, "for the next connection")
		})
	}
}

// Both ids have a limit, because the same person signed in through another app before: what is left is what both allow.
func TestLimitsOfBothIDsHold(t *testing.T) {
	p := newPool(t)
	a := p.add(readOnly)
	p.mustDestroy(a, p.mustSignIn(a))
	p.prober.set(theToken, steadyAccount)
	b := p.add(func(c *brokerlocal.Ceiling) { c.Raw = brokerlocal.TierDeny })
	p.mustDestroy(b, p.mustSignIn(b))
	p.lock(b, state.LockOptions{})
	p.steady()
	c := p.add(nil)
	p.mustSignIn(c)
	if rec, _, err := p.st.Record(c); err != nil || rec.Ceiling.Access != brokerlocal.AccessRead || rec.Ceiling.Raw != brokerlocal.TierDeny {
		t.Fatalf("access %s, raw %s, %v: a limit is gone", rec.Ceiling.Access, rec.Ceiling.Raw, err)
	}
	if l, ok, err := p.st.AccountLockOf(c); err != nil || !ok || l.Lock.Max.Raw != brokerlocal.TierDeny {
		t.Fatalf("the lock of the new id: %+v, %t, %v", l, ok, err)
	}
}

// A full lock keeps the gateway out of the account under its new id too. It doesn't stop the move of a connection that
// works, and ends once, with nothing left under the earlier id.
func TestLockFollowsTheAccountsNewID(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	n := p.mustSignIn(a)
	p.lock(a, state.LockOptions{Full: true})
	p.steady()
	if err := p.check(a); err != nil {
		t.Fatal(err)
	}
	p.wantPin(a, steadyAccount)
	if l, ok, err := p.st.AccountLockOf(a); err != nil || !ok || !l.Lock.Full {
		t.Fatalf("lock %+v, %t, %v", l, ok, err)
	}
	p.mustDestroy(a, n)
	b := p.add(nil)
	if _, err := p.signIn(b); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("signed in to a locked account: %v", err)
	}
	if locks, err := p.st.AccountLocks(); err != nil || len(locks) != 1 {
		t.Fatalf("locked accounts %+v, %v, want one", locks, err)
	}
	p.clear(a, true)
	p.mustSignIn(b)
	p.want(b, brokerlocal.AccessReadWrite, "after the lock was cleared")
}

// Another connection of the account hasn't moved yet: it keeps the limit it has.
func TestLimitStaysForWhoHasNotMoved(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.share(a)
	p.share(b)
	p.mustSignIn(a)
	p.mustSignIn(b)
	p.lock(a, state.LockOptions{Access: "read"})
	p.want(b, brokerlocal.AccessRead, "before")
	p.steady()
	if err := p.check(a); err != nil {
		t.Fatal(err)
	}
	p.wantPin(b, theAccount)
	p.want(b, brokerlocal.AccessRead, "the other one moved")
	if err := p.check(b); err != nil {
		t.Fatal(err)
	}
	p.want(b, brokerlocal.AccessRead, "both moved")
	if locks, err := p.st.AccountLocks(); err != nil || len(locks) != 1 {
		t.Fatalf("locked accounts %+v, %v, want one", locks, err)
	}
}

// The connection that locked the account fully is gone when somebody signs in under the new id for the first time.
func TestFullLockOfADeletedConnectionFollows(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	n := p.mustSignIn(a)
	p.lock(a, state.LockOptions{Full: true})
	p.mustDestroy(a, n)
	p.deleteConnection(a)
	p.steady()
	if _, err := p.signIn(p.add(nil)); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("signed in to a locked account: %v", err)
	}
	// The host's own token goes in, and brings the lock to the new id.
	b := p.add(nil)
	if _, err := p.st.CommitCredential(context.Background(), state.Commit{Connection: b, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(theToken), Source: state.SourceLocal}); err != nil {
		t.Fatal(err)
	}
	p.deleteConnection(b)
	p.prober.earlier = nil
	if _, err := p.signIn(p.add(nil)); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("signed in under the new id: %v", err)
	}
}

// The pool's host limited both ids. Neither limit replaces the other, also once the earlier id isn't in the answer.
func TestHostLimitsOfBothIDsHold(t *testing.T) {
	p := newPool(t)
	byHost := func(account string, edit func(*brokerlocal.Ceiling)) {
		t.Helper()
		k, err := p.limits.Account(context.Background(), workspace, "github", "", account)
		if err != nil {
			t.Fatal(err)
		}
		c := wide()
		edit(&c)
		if err := p.limits.SetHost(k, c); err != nil {
			t.Fatal(err)
		}
	}
	byHost(theAccount, readOnly)
	byHost(steadyAccount, func(c *brokerlocal.Ceiling) { c.Raw = brokerlocal.TierDeny })
	p.steady()
	for _, step := range []string{"with both ids", "with the new one"} {
		a := p.add(nil)
		p.mustSignIn(a)
		if rec, _, err := p.st.Record(a); err != nil || rec.Ceiling.Access != brokerlocal.AccessRead || rec.Ceiling.Raw != brokerlocal.TierDeny {
			t.Errorf("%s: access %s, raw %s, %v", step, rec.Ceiling.Access, rec.Ceiling.Raw, err)
		}
		p.deleteConnection(a)
		p.prober.earlier = nil
	}
}

// Two limits without a person in common can't be said in one ceiling. Then nothing moves, and nothing is lost.
func TestLimitsThatExcludeEachOtherStopTheMove(t *testing.T) {
	p := newPool(t)
	p.prober.set(theToken, steadyAccount)
	b := p.add(only(usrB))
	p.mustDestroy(b, p.mustSignIn(b))
	p.prober.set(theToken, theAccount)
	a := p.add(only(usrA))
	p.mustSignIn(a)
	p.steady()
	if err := p.check(a); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("not refused: %v", err)
	}
	p.wantPin(a, theAccount)
	if rec, _, err := p.st.Record(a); err != nil || rec.Status != brokerlocal.StatusActive {
		t.Fatalf("%s, %v", rec.Status, err)
	}
}

// In a pool a connection without a credential doesn't keep the account from one that has one.
func TestMoveToAnAccountNobodyUses(t *testing.T) {
	p := newPool(t)
	p.prober.set(theToken, steadyAccount)
	b := p.add(nil)
	n := p.mustSignIn(b)
	p.prober.set(theToken, theAccount)
	a := p.add(nil)
	p.mustSignIn(a)
	p.steady()
	if err := p.check(a); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
		t.Fatalf("moved to an account in use: %v", err)
	}
	// Its credential may still exist while the key backend hasn't destroyed the key. Two would then exist for the account.
	p.keys.broken(true)
	if err := p.destroy(b, n); err == nil {
		t.Fatal("destroyed without the key backend")
	}
	if err := p.check(a); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
		t.Fatalf("moved while the destruction is pending: %v", err)
	}
	p.wantPin(a, theAccount)
	p.keys.broken(false)
	p.mustDestroy(b, n)
	if err := p.check(a); err != nil {
		t.Fatal(err)
	}
	p.wantPin(a, steadyAccount)
}

// One connection of an account has moved to its new id, another one still has the earlier one. The broker knows that they
// are one account, so what limits it afterwards holds for both at once, whichever it was set through.
func TestLimitsReachAnAccountUnderBothIDs(t *testing.T) {
	split := func(t *testing.T) (p *poolEnv, moved, old string) {
		t.Helper()
		p = newPool(t)
		moved, old = p.add(nil), p.add(nil)
		p.share(moved)
		p.share(old)
		p.mustSignIn(moved)
		p.mustSignIn(old)
		p.steady()
		if err := p.check(moved); err != nil {
			t.Fatal(err)
		}
		p.wantPin(moved, steadyAccount)
		p.wantPin(old, theAccount)
		p.want(moved, brokerlocal.AccessReadWrite, "before")
		p.want(old, brokerlocal.AccessReadWrite, "before")
		return p, moved, old
	}
	names := func(t *testing.T, p *poolEnv, account string) store.AccountKeys {
		t.Helper()
		k, err := p.limits.Account(context.Background(), workspace, "github", "", account)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	narrowed := wide()
	readOnly(&narrowed)
	limits := map[string]func(t *testing.T, p *poolEnv, con, account string){
		"a lock": func(_ *testing.T, p *poolEnv, con, _ string) { p.lock(con, state.LockOptions{Access: "read"}) },
		"the gateway's narrowing": func(t *testing.T, p *poolEnv, con, _ string) {
			rec, _, err := p.st.Record(con)
			if err != nil {
				t.Fatal(err)
			}
			readOnly(&rec.Ceiling)
			if out := p.narrow(rec); out.GetStatus() != brokerlocal.OutcomeApplied {
				t.Fatalf("narrow: %v", out)
			}
		},
		"the host's ceiling": func(t *testing.T, p *poolEnv, con, _ string) {
			if err := p.apply(con, narrowed); err != nil {
				t.Fatal(err)
			}
		},
		"the pool host's limit": func(t *testing.T, p *poolEnv, _, account string) {
			if err := p.limits.SetHost(names(t, p, account), narrowed); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, limit := range limits {
		t.Run(name+", through the one that moved", func(t *testing.T) {
			p, moved, old := split(t)
			limit(t, p, moved, steadyAccount)
			p.want(old, brokerlocal.AccessRead, "the one that hasn't moved")
			p.reopen(true) // with a new key for the names of the limits
			p.want(old, brokerlocal.AccessRead, "after a restart")
			p.want(moved, brokerlocal.AccessRead, "after a restart")
		})
		t.Run(name+", through the one that hasn't", func(t *testing.T) {
			p, moved, old := split(t)
			limit(t, p, old, theAccount)
			p.want(moved, brokerlocal.AccessRead, "the one that moved")
		})
	}
	t.Run("a full lock", func(t *testing.T) {
		p, moved, old := split(t)
		p.lock(moved, state.LockOptions{Full: true})
		if _, err := p.signIn(old); state.Code(err) != brokerlocal.CodeCeilingLocked {
			t.Errorf("the other one signed in: %v", err)
		}
	})
	// The host ends the lock of the account, through either connection. No sign-in or check brings it back.
	for _, through := range []string{"moved", "old"} {
		t.Run("cleared through the "+through+" one", func(t *testing.T) {
			p, moved, old := split(t)
			p.lock(moved, state.LockOptions{Access: "read"})
			p.lock(old, state.LockOptions{Access: "read"})
			con := map[string]string{"moved": moved, "old": old}[through]
			p.clearAccount(con, true)
			for _, c := range []string{moved, old} {
				if err := p.apply(c, wide()); err != nil {
					t.Fatal(err)
				}
			}
			p.mustSignIn(moved)
			if err := p.check(old); err != nil {
				t.Fatal(err)
			}
			p.wantPin(old, steadyAccount)
			p.mustSignIn(old)
			p.want(moved, brokerlocal.AccessReadWrite, "after a sign-in")
			p.want(old, brokerlocal.AccessReadWrite, "after its move")
			if locks, err := p.st.AccountLocks(); err != nil || len(locks) != 0 {
				t.Errorf("locked accounts %+v, %v", locks, err)
			}
		})
	}
	// Another integration of the same person has yet another earlier id. The account is still in use under the first.
	t.Run("a third connection", func(t *testing.T) {
		p, moved, _ := split(t)
		p.deleteConnection(moved)
		p.prober.earlier = map[string]string{steadyAccount: "another bot"}
		if _, err := p.signIn(p.add(nil)); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
			t.Errorf("not refused: %v", err)
		}
	})
}

// Two connections with different earlier ids moved to the account, a third one is still pinned to one of those. It is held by
// a limit under any of the ids, also when the connections that proved them are gone.
func TestAHostLimitOutlivesTheConnectionsThatMoved(t *testing.T) {
	const otherBot = "another bot"
	for name, leave := range map[string]func(p *poolEnv, con string){
		"deleted":     func(p *poolEnv, con string) { p.deleteConnection(con) },
		"pin cleared": func(p *poolEnv, con string) { p.pin(con, "") },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPool(t)
			a, b, c := p.add(nil), p.add(nil), p.add(nil)
			for _, con := range []string{a, b, c} {
				p.share(con)
			}
			p.mustSignIn(a)
			p.prober.set(theToken, otherBot)
			p.mustSignIn(b)
			p.mustSignIn(c)
			p.steady()
			if err := p.check(a); err != nil {
				t.Fatal(err)
			}
			p.prober.earlier = map[string]string{steadyAccount: otherBot}
			if err := p.check(b); err != nil {
				t.Fatal(err)
			}
			p.wantPin(a, steadyAccount)
			p.wantPin(b, steadyAccount)
			p.wantPin(c, otherBot)
			host := wide()
			readOnly(&host)
			if err := p.limits.SetHost(p.names(), host); err != nil { // under the id only a had
				t.Fatal(err)
			}
			p.want(c, brokerlocal.AccessRead, "before")
			leave(p, a)
			leave(p, b)
			p.want(c, brokerlocal.AccessRead, "without the others")
			p.reopen(false)
			p.want(c, brokerlocal.AccessRead, "after a restart")
			// Its own pin is the last one, and moves.
			p.steady()
			p.prober.earlier = map[string]string{steadyAccount: otherBot}
			if err := p.check(c); err != nil {
				t.Fatal(err)
			}
			p.wantPin(c, steadyAccount)
			p.want(c, brokerlocal.AccessRead, "after its own move")
		})
	}
}

// A connection that signs in to a locked account gets a copy of the lock, which goes with its credential. Joining the
// limits of both ids must neither make the host's lock a copy, or destroying a credential would end it, nor a copy the host's.
func TestJoinedLocksStayWhatTheyWere(t *testing.T) {
	p := newPool(t)
	signedIn := func() (string, uint64) {
		con := p.add(nil)
		p.share(con)
		return con, p.mustSignIn(con)
	}
	host, n := signedIn()
	host2, n2 := signedIn()
	p.lock(host, state.LockOptions{Access: "read"})
	p.lock(host2, state.LockOptions{Access: "read"})
	copied, m := signedIn()
	p.steady()
	if err := p.check(copied); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(copied, m)
	p.mustDestroy(host, n)
	p.mustDestroy(host2, n2)
	want := []string{host, host2}
	slices.Sort(want)
	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 1 || !slices.Equal(locks[0].Connections, want) {
		t.Fatalf("locked accounts %+v, %v; want one, by %v alone", locks, err, want)
	}
}

// Google's earlier id is an address, which rules go on naming. The record keeps it beside the new id, and the limits it
// had stay, also when the account gets another address later.
func TestLimitsStayWithAnAccountThatIsRenamed(t *testing.T) {
	p := newPool(t)
	con := p.add(readOnly)
	p.mustSignIn(con)
	p.steady()
	address := func(want string) {
		t.Helper()
		p.wantPin(con, steadyAccount)
		p.want(con, brokerlocal.AccessRead, "with the address "+want)
		if rec, _, err := p.st.StoredRecord(con); err != nil || rec.AccountActsAs != want {
			t.Fatalf("the record names %q, %v; want %q", rec.AccountActsAs, err, want)
		}
	}
	p.prober.actsAs = map[string]string{steadyAccount: theAccount}
	if err := p.check(con); err != nil {
		t.Fatal(err)
	}
	address(theAccount)

	const renamed = "ann.new@example.com"
	p.prober.earlier[steadyAccount], p.prober.actsAs[steadyAccount] = renamed, renamed
	p.mustSignIn(con)
	address(renamed)
	p.deleteConnection(con)
	next := p.add(nil)
	p.mustSignIn(next)
	p.want(next, brokerlocal.AccessRead, "for the next connection")
}
