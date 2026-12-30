package state_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func (p *poolEnv) lock(con string, o state.LockOptions) {
	p.t.Helper()
	if _, _, err := p.st.SetLock(con, o); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolEnv) clear(con string, want bool) {
	p.t.Helper()
	if ok, err := p.st.ClearLock(con); err != nil || ok != want {
		p.t.Fatalf("clear: %t, %v, want %t", ok, err, want)
	}
}

// share lets a connection use an account that another one has.
func (p *poolEnv) share(con string) {
	p.t.Helper()
	yes := true
	if _, err := p.st.LocalEditConnection(context.Background(), con, state.LocalEdit{AllowSharedAccount: &yes}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolEnv) deleteConnection(con string) {
	p.t.Helper()
	if err := p.st.LocalDeleteConnection(context.Background(), con); err != nil {
		p.t.Fatal(err)
	}
}

// pin gives a connection an account on the host.
func (p *poolEnv) pin(con, account string) {
	p.t.Helper()
	if _, err := p.st.LocalEditConnection(context.Background(), con, state.LocalEdit{Account: &account}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolEnv) clearAccount(of string, want bool) {
	p.t.Helper()
	if ok, err := p.st.ClearAccountLock(of); err != nil || ok != want {
		p.t.Fatalf("clear the lock of the account of %s: %t, %v, want %t", of, ok, err, want)
	}
}

// left returns the ids of the accounts a connection locked and left.
func (p *poolEnv) left(con string, want int) []string {
	p.t.Helper()
	ids, _, err := p.st.LocksLeftBy(con)
	if err != nil || len(ids) != want {
		p.t.Fatalf("locks left behind: %v, %v, want %d", ids, err, want)
	}
	return ids
}

// damage makes the limit of theAccount unreadable.
func (p *poolEnv) damage() {
	p.t.Helper()
	if err := p.store.Update(func(tx *store.Tx) error {
		return tx.PutLimitNamed(p.names().Workspace[0], store.AccountLimit{Ceiling: wide(), Locks: map[string]brokerlocal.Lock{"con_x": {}}})
	}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolEnv) fullyLocked(when string) {
	p.t.Helper()
	if l := p.accountLock(); l == nil || !l.Full {
		p.t.Fatalf("%s: lock %+v, want a full one", when, l)
	}
	if _, err := p.signIn(p.add(nil)); state.Code(err) != brokerlocal.CodeCeilingLocked {
		p.t.Fatalf("%s: the locked account signed in over the tunnel: %v", when, err)
	}
}

// The gateway can take the credential of a locked connection. What the host then does with another connection of the
// account must not end the lock, or the gateway connects the account anew.
func TestLockSurvivesAChangeOfAnotherConnection(t *testing.T) {
	changes := map[string]func(p *poolEnv, b string){
		"lesser lock": func(p *poolEnv, b string) { p.lock(b, state.LockOptions{Access: "read"}) },
		"clear":       func(p *poolEnv, b string) { p.clear(b, false) },
		"lock and clear": func(p *poolEnv, b string) {
			p.lock(b, state.LockOptions{Access: "read"})
			p.clear(b, true)
		},
	}
	for name, change := range changes {
		for _, deleted := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", deleted"}[deleted], func(t *testing.T) {
				p := newPool(t)
				a, b := p.add(nil), p.add(nil)
				p.share(b)
				na, nb := p.mustSignIn(a), p.mustSignIn(b)
				p.lock(a, state.LockOptions{Full: true})
				p.mustDestroy(a, na)
				if deleted {
					p.deleteConnection(a)
				}
				change(p, b)
				p.mustDestroy(b, nb)
				p.fullyLocked("after the change")

				locks, err := p.st.AccountLocks()
				if err != nil || len(locks) != 1 || !locks[0].Lock.Full {
					t.Fatalf("listed: %+v, %v", locks, err)
				}
				if slices.Contains(locks[0].Gone, a) != deleted || slices.Contains(locks[0].Connections, a) == deleted {
					t.Fatalf("listed: %+v, deleted %t", locks[0], deleted)
				}
				if deleted { // its id alone doesn't end what it left
					if _, err := p.st.ClearLock(a); state.Code(err) != brokerlocal.CodeCeilingLocked {
						t.Fatalf("clear by the deleted connection: %v", err)
					}
					if ok, err := p.st.ClearAccountLock(a); err != nil || !ok {
						t.Fatalf("clear the account's lock: %t, %v", ok, err)
					}
				} else {
					p.clear(a, true)
				}
				if name == "lesser lock" && !deleted {
					if l := p.accountLock(); l == nil || l.Full || l.Max.Access != brokerlocal.AccessRead {
						t.Fatalf("lock %+v, want the other connection's", l)
					}
				} else if l := p.accountLock(); l != nil {
					t.Fatalf("lock %+v, want none", l)
				}
				p.mustSignIn(p.add(nil))
			})
		}
	}
}

// Setting a lock only adds, on the connection that has one too, and whether or not the connection has a credential.
func TestLockOnlyAdds(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.mustDestroy(a, p.mustSignIn(a))
	p.mustSignIn(b)
	p.lock(a, state.LockOptions{Full: true})
	p.lock(a, state.LockOptions{Access: "read"})
	if l := p.accountLock(); l == nil || !l.Full || l.Max.Access != brokerlocal.AccessRead {
		t.Fatalf("lock %+v, want both", l)
	}
	if m, err := p.st.Management(); err != nil || !m.Locks[a].Full {
		t.Fatalf("the connection's lock %+v, %v: less than what it does to the account", m.Locks[a], err)
	}
	p.want(b, brokerlocal.AccessRead, "the account was locked through another connection")
	// A reset of the management takes the connections' locks away, not the account's.
	if err := p.st.ResetManagement(brokerlocal.ModeRemote); err != nil {
		t.Fatal(err)
	}
	p.lock(a, state.LockOptions{Access: "read"})
	l, ok, err := p.st.AccountLockOf(b)
	if err != nil || !ok || !l.Lock.Full || !slices.Equal(l.Connections, []string{a}) {
		t.Fatalf("lock of the account: %+v, %t, %v", l, ok, err)
	}
}

// What only the account still has, after a reset or from a deleted connection, ends with a trace in the log and a true
// answer, though no connection's lock changes.
func TestClearingWhatOnlyTheAccountHasIsLogged(t *testing.T) {
	for name, clearLock := range map[string]func(p *poolEnv, con string) (bool, error){
		"connection": func(p *poolEnv, con string) (bool, error) { return p.st.ClearLock(con) },
		"account":    func(p *poolEnv, con string) (bool, error) { return p.st.ClearAccountLock(con) },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPool(t)
			a := p.add(nil)
			p.mustSignIn(a)
			p.lock(a, state.LockOptions{Full: true})
			if err := p.st.ResetManagement(brokerlocal.ModeRemote); err != nil {
				t.Fatal(err)
			}
			before, err := p.st.ChangeLog(0)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := clearLock(p, a); err != nil || !ok || p.accountLock() != nil {
				t.Fatalf("%t, %v, lock %+v", ok, err, p.accountLock())
			}
			after, err := p.st.ChangeLog(0)
			if err != nil || len(after) != len(before)+1 || after[len(after)-1].ID != a {
				t.Fatalf("%d entries after %d, %v", len(after), len(before), err)
			}
		})
	}
}

// A connection that signed in under the account's lock shows a copy of it. While it does, the account is locked, whatever
// becomes of the lock it came from.
func TestInheritedLockCounts(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	n := p.mustSignIn(a)
	p.lock(a, state.LockOptions{Access: "read"})
	p.mustDestroy(a, n)
	p.mustSignIn(b)
	p.clear(a, true)
	if m, err := p.st.Management(); err != nil || m.Locks[b].Max.Access != brokerlocal.AccessRead {
		t.Fatalf("locks %+v, %v", m.Locks, err)
	}
	if l := p.accountLock(); l == nil || l.Max.Access != brokerlocal.AccessRead {
		t.Fatalf("lock %+v, want the one the connection shows", l)
	}
	p.clear(b, true)
	if l := p.accountLock(); l != nil {
		t.Fatalf("lock %+v, want none", l)
	}
}

// Ending an account's lock ends it for all its connections, and for no other account.
func TestClearAccountLock(t *testing.T) {
	p := newPool(t)
	a, b, other := p.add(nil), p.add(nil), p.add(nil)
	p.share(b)
	p.mustSignIn(a)
	p.mustSignIn(b)
	p.lock(a, state.LockOptions{Access: "read"})
	p.lock(b, state.LockOptions{Full: true})
	p.prober.set(theToken, "480938")
	p.mustSignIn(other)
	p.lock(other, state.LockOptions{Full: true})

	if ok, err := p.st.ClearAccountLock(b); err != nil || !ok {
		t.Fatalf("%t, %v", ok, err)
	}
	m, err := p.st.Management()
	if err != nil || len(m.Locks) != 1 || !m.Locks[other].Full || p.accountLock() != nil {
		t.Fatalf("locks %+v, account %+v, %v", m.Locks, p.accountLock(), err)
	}
	if l, ok, err := p.st.AccountLockOf(other); err != nil || !ok || !l.Lock.Full {
		t.Fatalf("another account's lock: %+v, %t, %v", l, ok, err)
	}
	if ok, err := p.st.ClearAccountLock(b); err != nil || ok {
		t.Fatalf("again: %t, %v", ok, err)
	}
}

// The host gives a locked connection another account: the lock goes there and stays where it was.
func TestLockFollowsTheHostsPin(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	p.lock(a, state.LockOptions{Full: true})
	p.pin(a, theAccount)
	p.fullyLocked("pinned by the host")
	p.pin(a, "480938")
	p.fullyLocked("moved away")
	if l, ok, err := p.st.AccountLockOf(a); err != nil || !ok || !l.Lock.Full {
		t.Fatalf("the new account: %+v, %t, %v", l, ok, err)
	}
}

// A lock on somebody's own connection to an account nobody signed in to yet makes the account's first limit. It must not
// keep others out.
func TestLockBeforeAnyLimitLeavesTheOwnerOut(t *testing.T) {
	p := newPool(t)
	a, account := p.personal(usrA), theAccount
	if _, err := p.st.LocalEditConnection(context.Background(), a, state.LocalEdit{Account: &account}); err != nil {
		t.Fatal(err)
	}
	p.lock(a, state.LockOptions{Access: "read"})
	b := p.personal(usrB)
	p.mustSignIn(b)
	if got := p.people(b); len(got) != 1 || got[0] != usrB {
		t.Fatalf("for %v, want their own", got)
	}

	p = newPool(t) // the same with a changed ceiling
	a = p.personal(usrA)
	if _, err := p.st.LocalEditConnection(context.Background(), a, state.LocalEdit{Account: &account}); err != nil {
		t.Fatal(err)
	}
	rec, _, _ := p.st.StoredRecord(a)
	readOnly(&rec.Ceiling)
	if err := p.apply(a, rec.Ceiling); err != nil {
		t.Fatal(err)
	}
	p.mustSignIn(p.personal(usrB))
}

// notionPool is a pool whose connections have a slot that names no account.
func notionPool(t *testing.T) (p *poolEnv, add func() string, signIn func(con, slot string) (uint64, error)) {
	t.Helper()
	p = newPool(t)
	notion, err := manifests.Get("notion", 1)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: notion.JSON}})
	if err != nil {
		t.Fatal(err)
	}
	p.reopen(false, func(c *state.Config) { c.Manifests = ms })
	add = func() string {
		c := wide()
		rec, err := p.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "notion", Major: 1, Ceiling: &c})
		if err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	signIn = func(con, slot string) (uint64, error) {
		n, err := p.st.NewGeneration()
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.st.CommitCredential(context.Background(), state.Commit{Connection: con, Slot: slot, Kind: store.KindOAuth2,
			Secret: []byte(theToken), Source: state.SourceTunnel, Generation: n})
		return n, err
	}
	return p, add, signIn
}

// A slot that names no account, such as the MCP server's own, must not pass by what holds for the connection's account:
// its full lock, the connection that has it now, and the wait for the old credential's destruction.
func TestSlotWithoutAnAccountFollowsTheConnections(t *testing.T) {
	must := func(t *testing.T, n uint64, err error) uint64 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("another connection has the account", func(t *testing.T) {
		p, add, signIn := notionPool(t)
		a, b := add(), add()
		n, err := signIn(a, brokerlocal.SlotDefault)
		p.mustDestroy(a, must(t, n, err))
		n, err = signIn(b, brokerlocal.SlotDefault)
		must(t, n, err)
		if _, err := signIn(a, "mcp"); state.Code(err) != brokerlocal.CodeAccountPinnedElsewhere {
			t.Fatalf("two connections use one account: %v", err)
		}
		p.share(a)
		n, err = signIn(a, "mcp")
		must(t, n, err)
	})
	t.Run("the account is fully locked", func(t *testing.T) {
		p, add, signIn := notionPool(t)
		a, b := add(), add()
		p.share(a)
		n, err := signIn(a, brokerlocal.SlotDefault)
		p.mustDestroy(a, must(t, n, err))
		n, err = signIn(b, brokerlocal.SlotDefault)
		must(t, n, err)
		p.lock(b, state.LockOptions{Full: true})
		if _, err := signIn(a, "mcp"); state.Code(err) != brokerlocal.CodeCeilingLocked {
			t.Fatalf("a sign-in to a locked account: %v", err)
		}
	})
	t.Run("the old credential isn't destroyed yet", func(t *testing.T) {
		p, add, signIn := notionPool(t)
		a := add()
		n, err := signIn(a, brokerlocal.SlotDefault)
		n = must(t, n, err)
		p.keys.broken(true)
		if err := p.destroy(a, n); err == nil {
			t.Fatal("confirmed without a destroyed key")
		}
		if _, err := signIn(a, "mcp"); state.Code(err) != grant.RefusalStoreUnavailable {
			t.Fatalf("signed in before the old credential's keys are gone: %v", err)
		}
		p.keys.broken(false)
		n, err = signIn(a, "mcp")
		must(t, n, err)
	})
}

// The host moves a locked connection to another account, locks it there and ends that lock: the account it left stays
// locked. Otherwise the gateway could sign in to it again, though nobody ordered that.
func TestClearingAMovedConnectionEndsOneLock(t *testing.T) {
	setup := func(t *testing.T) (p *poolEnv, a string) {
		p = newPool(t)
		a = p.add(nil)
		n := p.mustSignIn(a)
		p.lock(a, state.LockOptions{Full: true})
		p.mustDestroy(a, n)
		p.left(a, 0)
		p.pin(a, "480938")
		p.lock(a, state.LockOptions{Access: "read"})
		return p, a
	}
	t.Run("the account it has now", func(t *testing.T) {
		p, a := setup(t)
		p.clearAccount(a, true)
		p.fullyLocked("the other account was unlocked")
		if _, ok, err := p.st.AccountLockOf(a); err != nil || ok {
			t.Fatalf("the connection's account is locked: %t, %v", ok, err)
		}
		p.clearAccount(a, false) // again: still not the one it left
		p.fullyLocked("after a second order")
		p.clearAccount(p.left(a, 1)[0], true)
		p.left(a, 0)
		p.mustSignIn(p.add(nil))
	})
	t.Run("the account it left", func(t *testing.T) {
		p, a := setup(t)
		p.clearAccount(p.left(a, 1)[0], true)
		if m, err := p.st.Management(); err != nil || !m.Locks[a].Full {
			t.Fatalf("the connection's own lock: %+v, %v", m.Locks, err)
		}
		if l, ok, err := p.st.AccountLockOf(a); err != nil || !ok || !l.Lock.Full || l.Lock.Max.Access != brokerlocal.AccessRead {
			t.Fatalf("the lock of the account it has now: %+v, %t, %v", l, ok, err)
		}
		p.mustSignIn(p.add(nil))
	})
	t.Run("deleted", func(t *testing.T) { // its id alone doesn't say which
		p, a := setup(t)
		p.deleteConnection(a)
		ids := p.left(a, 2)
		_, err := p.st.ClearAccountLock(a)
		if state.Code(err) != brokerlocal.CodeInvalidObject || !strings.Contains(err.Error(), ids[0]) || !strings.Contains(err.Error(), ids[1]) {
			t.Fatalf("which of the two: %v, want one that names %v", err, ids)
		}
		p.fullyLocked("after the refusal")
		p.clearAccount(ids[0], true)
		p.clearAccount(a, true) // only one is left
		p.left(a, 0)
	})
}

// An account that isn't there is a mistake of the caller, not an account without a lock.
func TestClearUnknownAccount(t *testing.T) {
	p := newPool(t)
	if _, err := p.st.ClearAccountLock("lim_00000000000000000000"); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("unknown account: %v", err)
	}
}

// One damaged limit must not hide the other accounts' locks or keep the host from ending them.
func TestDamagedLimitLeavesOthersToTheHost(t *testing.T) {
	p := newPool(t)
	a, b, c := p.add(nil), p.add(nil), p.add(nil)
	p.pin(a, theAccount)
	p.pin(b, "480938")
	p.pin(c, "480939")
	p.lock(b, state.LockOptions{Full: true})
	p.lock(c, state.LockOptions{Full: true})
	p.deleteConnection(c)
	p.damage()

	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 3 {
		t.Fatalf("listed: %+v, %v", locks, err)
	}
	for _, l := range locks {
		if (l.Err != nil) == l.Lock.Full || !state.IsAccountID(l.ID) {
			t.Fatalf("listed: %+v", l)
		}
		if l.Err != nil {
			if _, err := p.st.ClearAccountLock(l.ID); !errors.Is(err, store.ErrCorrupt) {
				t.Fatalf("clearing a limit that can't be read: %v, want that it is damaged", err)
			}
		}
	}
	if _, err := p.st.ClearAccountLock(a); err == nil {
		t.Fatal("an account whose limit can't be read counts as one without a lock")
	}
	p.clearAccount(b, true)
	p.clearAccount(c, true)
}

// Without its names nothing says which connections an account still has. The lock itself is known.
func TestAccountLocksWithoutTheKeyBackend(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	p.pin(a, theAccount)
	p.lock(a, state.LockOptions{Full: true})
	p.reopen(false)
	p.keys.withoutMAC(true)
	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 1 || locks[0].Err == nil || !locks[0].Lock.Full || !slices.Equal(locks[0].Unknown, []string{a}) {
		t.Fatalf("listed: %+v, %v", locks, err)
	}
}

// The number of locks an account can have is bounded; one that is there already can still get stricter.
func TestLocksOfAnAccountAreBounded(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.pin(a, theAccount)
	p.share(b)
	p.pin(b, theAccount)
	p.lock(a, state.LockOptions{Access: "read"})
	if err := p.store.Update(func(tx *store.Tx) error {
		lim, _, err := tx.Limit(p.names())
		if err != nil {
			return err
		}
		for i := len(lim.Locks); i < brokerlocal.MaxLocks; i++ {
			lim.Locks[fmt.Sprintf("con_%d", i)] = lim.Locks[a]
		}
		return tx.PutLimit(p.names(), lim)
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.st.SetLock(b, state.LockOptions{Full: true}); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("one lock too many: %v", err)
	}
	p.lock(a, state.LockOptions{Full: true})
	p.clearAccount(a, true)
	p.lock(b, state.LockOptions{Full: true})
}

// The OAuth app's secret is no sign-in to the account, so another connection that has the account doesn't keep the host
// from setting it.
func TestAppSecretIsNoSignIn(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.mustDestroy(a, p.mustSignIn(a))
	p.mustSignIn(b)
	if _, err := p.st.LocalSetCredential(context.Background(), state.Commit{Connection: a, Slot: brokerlocal.SlotApp,
		Kind: store.KindApp, ClientID: "client", Secret: []byte("app-secret-of-a-test")}); err != nil {
		t.Fatal(err)
	}
}

// A sign-in that names no account began before the host named one. Its limits weren't looked at, so it must start again.
func TestAccountNamedDuringASignIn(t *testing.T) {
	p, add, signIn := notionPool(t)
	a, locked := add(), add()
	p.pin(locked, theAccount)
	p.lock(locked, state.LockOptions{Full: true})
	p.share(a)
	p.keys.beforeWrap(func() { p.pin(a, theAccount) })
	if _, err := signIn(a, "mcp"); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("a sign-in that didn't see the account's lock: %v", err)
	}
}
