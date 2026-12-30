package state_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// limit returns the stored limit of theAccount.
func (p *poolEnv) limit() (lim store.AccountLimit) {
	p.t.Helper()
	if err := p.store.View(func(tx *store.Tx) (err error) {
		lim, _, err = tx.Limit(p.names())
		return err
	}); err != nil {
		p.t.Fatal(err)
	}
	return lim
}

// ownLock tells whether a connection has a lock of its own in the management.
func (p *poolEnv) ownLock(con string) bool {
	p.t.Helper()
	m, err := p.st.Management()
	if err != nil {
		p.t.Fatal(err)
	}
	_, ok := m.Lock(con)
	return ok
}

// Every sign-in to a locked account gets a copy of the lock. Left behind, they pile up until no sign-in fits any more.
func TestCopiesOfALockGoWithTheirConnection(t *testing.T) {
	ends := map[string]func(p *poolEnv, con string, n uint64){
		"destroyed by the gateway": func(p *poolEnv, con string, n uint64) { p.mustDestroy(con, n) },
		"credential deleted": func(p *poolEnv, con string, _ uint64) {
			if err := p.st.LocalDeleteCredential(context.Background(), con, brokerlocal.SlotDefault); err != nil {
				p.t.Fatal(err)
			}
		},
		"connection deleted": func(p *poolEnv, con string, _ uint64) { p.deleteConnection(con) },
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			p := newPool(t)
			a := p.add(nil)
			n := p.mustSignIn(a)
			p.lock(a, state.LockOptions{Access: "read"})
			p.mustDestroy(a, n)
			for range 3 {
				b := p.add(nil)
				n := p.mustSignIn(b)
				if l := p.limit(); len(l.Locks) != 2 || !slices.Equal(l.Copies, []string{b}) || !p.ownLock(b) {
					t.Fatalf("signed in: %+v", l)
				}
				end(p, b, n)
				if l := p.limit(); len(l.Locks) != 1 || len(l.Copies) != 0 || p.ownLock(b) {
					t.Fatalf("after the end: %+v, own lock %t", l, p.ownLock(b))
				}
			}
			p.mustSignIn(a) // the lock itself still holds
			p.want(a, brokerlocal.AccessRead, "signed in again")
		})
	}
}

// Only the host ends a lock. A copy without which the account would be locked less stays, and so does what the host set.
func TestCopyThatStillLocksStays(t *testing.T) {
	setup := func(t *testing.T) (p *poolEnv, a, b string, n uint64) {
		p = newPool(t)
		a, b = p.add(nil), p.add(nil)
		n = p.mustSignIn(a)
		p.lock(a, state.LockOptions{Access: "read"})
		p.mustDestroy(a, n)
		return p, a, b, p.mustSignIn(b)
	}
	t.Run("the only one left", func(t *testing.T) {
		p, a, b, n := setup(t)
		p.clear(a, true)
		p.mustDestroy(b, n)
		if l := p.accountLock(); l == nil || l.Max.Access != brokerlocal.AccessRead || !p.ownLock(b) {
			t.Fatalf("lock %+v, own %t: the gateway's order ended it", l, p.ownLock(b))
		}
	})
	t.Run("stricter than the rest", func(t *testing.T) {
		p, a, b, _ := setup(t)
		p.clear(a, true)
		c := p.add(nil)
		p.share(c)
		p.pin(c, theAccount)
		p.lock(c, state.LockOptions{})
		p.deleteConnection(b)
		if l := p.accountLock(); l == nil || l.Max.Access != brokerlocal.AccessRead {
			t.Fatalf("lock %+v, want reading only", l)
		}
	})
	t.Run("the only full one", func(t *testing.T) {
		p := newPool(t)
		a, b, c := p.add(nil), p.add(nil), p.add(nil)
		p.pin(a, theAccount)
		p.lock(a, state.LockOptions{Full: true})
		p.share(b)
		if _, err := p.st.LocalSetCredential(context.Background(), state.Commit{Connection: b, Slot: brokerlocal.SlotDefault,
			Kind: store.KindOAuth2, Secret: []byte(theToken)}); err != nil {
			t.Fatal(err)
		}
		p.share(c)
		p.pin(c, theAccount)
		p.lock(c, state.LockOptions{})
		p.clear(a, true)
		p.deleteConnection(b)
		p.fullyLocked("only the copy said so")
	})
	t.Run("the host locked it too", func(t *testing.T) {
		p, _, b, n := setup(t)
		p.lock(b, state.LockOptions{Access: "read"})
		p.mustDestroy(b, n)
		if l := p.limit(); len(l.Locks) != 2 || !p.ownLock(b) {
			t.Fatalf("a lock the host set went with the credential: %+v", l)
		}
	})
	t.Run("the host locked it before the sign-in", func(t *testing.T) {
		p := newPool(t)
		a, b := p.add(nil), p.add(nil)
		p.pin(a, theAccount)
		p.lock(a, state.LockOptions{Access: "read"})
		p.share(b)
		p.lock(b, state.LockOptions{Access: "read"})
		p.mustDestroy(b, p.mustSignIn(b))
		if l := p.limit(); len(l.Locks) != 2 || !p.ownLock(b) {
			t.Fatalf("a lock the host set went with the credential: %+v", l)
		}
	})
	t.Run("the host locked it without an account", func(t *testing.T) {
		p, _, b, n := setup(t)
		p.pin(b, "")
		p.lock(b, state.LockOptions{Access: "read"})
		p.mustDestroy(b, n)
		if !p.ownLock(b) {
			t.Fatal("a lock the host set went with the credential")
		}
	})
	t.Run("the host locked it with another limits file", func(t *testing.T) {
		p, _, b, n := setup(t)
		p.pin(b, "")
		file := filepath.Join(p.dir, "limits.db")
		if err := os.Link(file, file+".own"); err != nil {
			t.Fatal(err)
		}
		p.newLimitsFile()
		_, _, err := p.st.SetLock(b, state.LockOptions{Full: true})
		if !errors.Is(err, store.ErrOtherLimits) || !strings.Contains(err.Error(), "limit reset --all") ||
			!strings.Contains(err.Error(), "connection set "+b+" --status disabled") {
			t.Fatalf("a lock was set that can't be told from the copy: %v", err)
		}
		// The way the refusal names for an emergency works while the file is the wrong one.
		off := brokerlocal.StatusDisabled
		if _, err := p.st.LocalEditConnection(context.Background(), b, state.LocalEdit{Status: &off}); err != nil {
			t.Fatalf("the connection can't be stopped: %v", err)
		}
		if err := p.limits.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(file+".own", file); err != nil {
			t.Fatal(err)
		}
		p.limits = openPoolLimits(t, p.dir, p.keys, false)
		p.reopen(false)
		p.lock(b, state.LockOptions{Full: true})
		p.mustDestroy(b, n)
		if m, err := p.st.Management(); err != nil || !m.Locks[b].Full {
			t.Fatalf("a lock the host set went with the credential: %+v, %v", m.Locks, err)
		}
	})
	t.Run("the host gave it another account", func(t *testing.T) {
		p, _, b, n := setup(t)
		p.pin(b, "480938")
		p.mustDestroy(b, n)
		if l, ok, err := p.st.AccountLockOf(b); err != nil || !ok || l.Lock.Max.Access != brokerlocal.AccessRead || !p.ownLock(b) {
			t.Fatalf("the account the host chose lost its lock, or the connection its own: %+v, %t, %v", l, ok, err)
		}
	})
	t.Run("another slot has a credential", func(t *testing.T) {
		p, add, signIn := notionPool(t)
		a, b := add(), add()
		p.pin(a, theAccount)
		p.lock(a, state.LockOptions{Access: "read"})
		p.share(b)
		n, err := signIn(b, brokerlocal.SlotDefault)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signIn(b, "mcp"); err != nil {
			t.Fatal(err)
		}
		p.mustDestroy(b, n)
		if !p.ownLock(b) {
			t.Fatal("a connection in use lost its lock")
		}
	})
}

// A damaged limit locks its account. The host replaces it by what the account's connections still say, and nobody else's.
func TestResetAccountLimit(t *testing.T) {
	p := newPool(t)
	a, b, other := p.add(readOnly), p.add(nil), p.add(nil)
	p.share(b)
	p.mustSignIn(a)
	p.mustSignIn(b)
	p.lock(b, state.LockOptions{Full: true})
	p.pin(other, "480938")
	p.lock(other, state.LockOptions{Full: true})
	p.damage()
	if _, _, err := p.st.Record(a); err == nil {
		t.Fatal("usable without its limit")
	}
	var damaged, readable string
	locks, err := p.st.AccountLocks()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range locks {
		if l.Err != nil {
			damaged = l.ID
			if one, all := state.LimitDamaged(l.Err); !one || all {
				t.Fatalf("damaged %t, all %t", one, all)
			}
		} else {
			readable = l.ID
		}
	}
	for _, id := range []string{readable, "lim_00000000000000000000", a} {
		_, err := p.st.ResetAccountLimit(id)
		if state.Code(err) != brokerlocal.CodeInvalidObject || strings.Contains(err.Error(), "can be read") != (id == readable) {
			t.Fatalf("reset of %s: %v", id, err)
		}
	}
	before, err := p.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.st.ResetAccountLimit(damaged)
	if want := slices.Sorted(slices.Values([]string{a, b})); err != nil || r.Accounts != 1 || !slices.Equal(slices.Sorted(slices.Values(r.Connections)), want) {
		t.Fatalf("%+v, %v, want %v", r, err, want)
	}
	if after, err := p.st.ChangeLog(0); err != nil || len(after) != len(before)+1 {
		t.Fatalf("%d entries in the log after %d, %v", len(after), len(before), err)
	}
	if l := p.limit(); l.Ceiling.Access != brokerlocal.AccessRead || !l.Locks[b].Full || len(l.Locks) != 1+boolInt(p.ownLock(a)) {
		t.Fatalf("limit %+v, want the narrower ceiling and the lock", l)
	}
	p.want(b, brokerlocal.AccessRead, "the new limit")
	if l, ok, err := p.st.AccountLockOf(other); err != nil || !ok || !l.Lock.Full {
		t.Fatalf("another account: %+v, %t, %v", l, ok, err)
	}
	p.clearAccount(b, true)
}

// One damaged limit keeps the host from locking no connection of the store: its copies go with its reset.
func TestLockBesideADamagedLimit(t *testing.T) {
	p := newPool(t)
	a, other := p.add(nil), p.add(nil)
	p.mustSignIn(a)
	p.damage()
	p.pin(other, "480938")
	p.lock(other, state.LockOptions{Full: true})
	if l, ok, err := p.st.AccountLockOf(other); err != nil || !ok || !l.Lock.Full {
		t.Fatalf("lock %+v, %t, %v", l, ok, err)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Nobody has the account any more: its next sign-in makes the first limit.
func TestResetAccountLimitWithoutAConnection(t *testing.T) {
	p := newPool(t)
	a := p.add(readOnly)
	p.mustSignIn(a)
	p.deleteConnection(a)
	p.damage()
	if _, err := p.signIn(p.add(nil)); err == nil {
		t.Fatal("signed in to an account whose limit can't be read")
	}
	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 1 {
		t.Fatalf("%+v, %v", locks, err)
	}
	if r, err := p.st.ResetAccountLimit(locks[0].ID); err != nil || r.Accounts != 0 || len(r.Connections) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	p.mustSignIn(p.add(nil))
}

// newLimitsFile starts the pool again without its limits file, as after its loss.
func (p *poolEnv) newLimitsFile() {
	p.t.Helper()
	if err := p.limits.Close(); err != nil {
		p.t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(p.dir, "limits.db")); err != nil {
		p.t.Fatal(err)
	}
	p.limits = openPoolLimits(p.t.(*testing.T), p.dir, p.keys, false)
	p.reopen(false)
}

// With another limits file no name fits, so every connection would look gone and every lock free to end. The host must
// see that instead, and only an order for all accounts takes the new file.
func TestAnotherLimitsFile(t *testing.T) {
	p := newPool(t)
	a, gone := p.add(readOnly), p.add(nil)
	p.mustSignIn(a)
	p.lock(a, state.LockOptions{Full: true})
	p.pin(gone, "480938")
	p.lock(gone, state.LockOptions{Full: true})
	p.deleteConnection(gone)
	if _, err := p.st.ResetAllLimits(); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("all limits reset while the file fits: %v", err)
	}
	p.newLimitsFile()
	if _, _, err := p.st.Record(a); err == nil {
		t.Fatal("a connection is usable without its account's limits")
	}

	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 2 {
		t.Fatalf("listed: %+v, %v", locks, err)
	}
	for _, l := range locks {
		if _, all := state.LimitDamaged(l.Err); !all || l.Lock.Full || len(l.Gone) != 0 {
			t.Fatalf("listed: %+v, want that the file is another one", l)
		}
		if _, err := p.st.ClearAccountLock(l.ID); !errors.Is(err, store.ErrOtherLimits) {
			t.Fatalf("clear: %v", err)
		}
		if _, err := p.st.ResetAccountLimit(l.ID); err == nil || !strings.Contains(err.Error(), "--all") {
			t.Fatalf("reset of one: %v", err)
		}
	}
	if _, unread, err := p.st.LocksLeftBy(gone); err != nil || unread != 2 {
		t.Fatalf("unread %d, %v", unread, err)
	}
	r, err := p.st.ResetAllLimits()
	if err != nil || r.Accounts != 1 || !slices.Equal(r.Connections, []string{a}) || !slices.Equal(r.Lost, []string{gone}) {
		t.Fatalf("%+v, %v", r, err)
	}
	if l := p.accountLock(); l == nil || !l.Full {
		t.Fatalf("lock %+v after the reset, want a full one", l)
	}
	p.want(a, brokerlocal.AccessRead, "after the reset")
	if _, err := p.st.ResetAllLimits(); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("a second time: %v", err)
	}
	p.reopen(true) // the store is tied to the new file, also after a new key
	if l := p.accountLock(); l == nil || !l.Full {
		t.Fatalf("lock %+v after a new key, want a full one", l)
	}
}

// A limit keeps the name it got under an older key. The account is the same one.
func TestAccountLocksAfterANewKey(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.share(b)
	p.pin(b, "480938")
	p.pin(a, theAccount)
	p.lock(a, state.LockOptions{Full: true})
	p.lock(b, state.LockOptions{Full: true})
	p.reopen(true)
	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 2 || len(locks[0].Gone)+len(locks[1].Gone) != 0 {
		t.Fatalf("listed: %+v, %v", locks, err)
	}
	p.left(a, 0)
	p.clearAccount(a, true)
	if p.accountLock() != nil || p.ownLock(a) {
		t.Fatal("still locked")
	}
	for _, l := range locks {
		if slices.Equal(l.Connections, []string{b}) {
			p.clearAccount(l.ID, true)
		}
	}
	if p.ownLock(b) {
		t.Fatal("the connection's own lock stayed")
	}
}

// The change log is about connections: a name of an account in the store has no meaning there.
func TestClearingByAccountLogsAConnection(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	p.pin(a, theAccount)
	p.lock(a, state.LockOptions{Full: true})
	locks, err := p.st.AccountLocks()
	if err != nil || len(locks) != 1 {
		t.Fatalf("%+v, %v", locks, err)
	}
	before, err := p.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	p.clearAccount(locks[0].ID, true)
	log, err := p.st.ChangeLog(0)
	log = log[min(len(before), len(log)):]
	if err != nil || !slices.ContainsFunc(log, func(e brokerlocal.ChangeLogEntry) bool { return e.Kind == brokerlocal.KindConnection && e.ID == a }) ||
		slices.ContainsFunc(log, func(e brokerlocal.ChangeLogEntry) bool { return state.IsAccountID(e.ID) }) {
		t.Fatalf("logged: %+v, %v, want connection %s", log, err, a)
	}
}

// AccountLockOf says when it can't tell which connections have the account.
func TestAccountLockOfUnreadableConnections(t *testing.T) {
	p := newPool(t)
	a, b := p.add(nil), p.add(nil)
	p.share(b)
	p.pin(a, theAccount)
	p.pin(b, theAccount)
	p.lock(a, state.LockOptions{Full: true})
	p.lock(b, state.LockOptions{Full: true})
	p.pin(b, "480938")
	p.reopen(false)
	if _, _, err := p.st.AccountLockOf(a); err != nil { // its names are known from now on, those of b's account aren't
		t.Fatal(err)
	}
	p.reopen(false)
	_ = p.names()
	p.keys.withoutMAC(true)
	if _, _, err := p.st.AccountLockOf(a); err == nil {
		t.Fatal("which connections have the account can't be told, and nobody hears of it")
	}
}

func TestClearLockOfAnUnknownConnection(t *testing.T) {
	p := newPool(t)
	if _, err := p.st.ClearLock("con_neverusedneverusedneveruse"); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("clear: %v", err)
	}
}
