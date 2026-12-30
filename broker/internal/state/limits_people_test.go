package state_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// personal creates somebody's own connection on the host. It is bound to them like every personal one.
func (p *poolEnv) personal(owner string) string {
	p.t.Helper()
	c := wide()
	rec, err := p.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c,
		Scope: brokerlocal.ScopePersonal, Owner: owner})
	if err != nil {
		p.t.Fatal(err)
	}
	return rec.ID
}

func (p *poolEnv) people(con string) []string {
	p.t.Helper()
	rec, _, err := p.st.Record(con)
	if err != nil || rec.Status != brokerlocal.StatusActive {
		p.t.Fatalf("record: %s, %v", rec.Status, err)
	}
	return rec.Ceiling.RootPrincipals
}

func (p *poolEnv) accountLock() (l *brokerlocal.Lock) {
	p.t.Helper()
	if err := p.store.View(func(tx *store.Tx) error {
		lim, _, err := tx.Limit(p.names())
		for _, k := range lim.Locks {
			if l == nil {
				l = &k
				continue
			}
			l.Full = l.Full || k.Full
			if l.Max, err = brokerlocal.ClipCeiling(l.Max, k.Max); err != nil {
				return err
			}
		}
		return err
	}); err != nil {
		p.t.Fatal(err)
	}
	return l
}

// Somebody who once signed in to a shared mailbox must not keep everybody else out of it. What they narrowed stays.
func TestPersonalConnectionLeavesTheAccountToOthers(t *testing.T) {
	p := newPool(t)
	a := p.personal(usrA)
	n := p.mustSignIn(a)
	rec, _, _ := p.st.StoredRecord(a)
	readOnly(&rec.Ceiling)
	if out := p.narrow(rec); out.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("narrow: %v", out)
	}
	if _, _, err := p.st.SetLock(a, state.LockOptions{}); err != nil { // the lock's ceiling is bound to them as well
		t.Fatal(err)
	}
	p.mustDestroy(a, n)

	b := p.personal(usrB)
	n = p.mustSignIn(b)
	p.want(b, brokerlocal.AccessRead, "somebody else connected the account")
	if got := p.people(b); len(got) != 1 || got[0] != usrB {
		t.Fatalf("for %v, want their own", got)
	}
	p.mustDestroy(b, n)
	c := p.add(nil) // and one for everybody
	p.mustSignIn(c)
	if got := p.people(c); got != nil {
		t.Fatalf("for %v, want everybody", got)
	}
}

// People the host chose for the account are a limit, and no personal connection takes it away.
func TestHostChoosesTheAccountsPeople(t *testing.T) {
	p := newPool(t)
	team := p.add(only(usrA, usrB))
	p.mustDestroy(team, p.mustSignIn(team))
	a := p.personal(usrA)
	n := p.mustSignIn(a)
	if err := p.apply(a, func() brokerlocal.Ceiling { c := wide(); only(usrA)(&c); return c }()); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, n)
	c := p.personal(usrC)
	if _, err := p.signIn(c); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("somebody the host left out: %v", err)
	}
	p.mustSignIn(p.personal(usrB))
}

// The host locks two connections of one account in different ways. A lesser lock on one, or none, must not free the
// account from what the other's says.
func TestLocksOfASharedAccountAddUp(t *testing.T) {
	p := newPool(t)
	a, b := p.personal(usrA), p.add(nil)
	yes := true
	if _, err := p.st.LocalEditConnection(context.Background(), b, state.LocalEdit{AllowSharedAccount: &yes}); err != nil {
		t.Fatal(err)
	}
	na, nb := p.mustSignIn(a), p.mustSignIn(b)
	lock := func(con string, o state.LockOptions) {
		t.Helper()
		if _, _, err := p.st.SetLock(con, o); err != nil {
			t.Fatal(err)
		}
	}
	lock(a, state.LockOptions{Full: true})
	lock(b, state.LockOptions{Access: "read"})
	if l := p.accountLock(); l == nil || !l.Full || l.Max.Access != brokerlocal.AccessRead || l.Max.RootPrincipals != nil {
		t.Fatalf("lock %+v, want both", l)
	}
	if _, err := p.st.ClearLock(b); err != nil {
		t.Fatal(err)
	}
	if l := p.accountLock(); l == nil || !l.Full || l.Max.Access != brokerlocal.AccessReadWrite {
		t.Fatalf("lock %+v, want the first one's", l)
	}
	p.mustDestroy(a, na)
	p.mustDestroy(b, nb)
	if _, err := p.signIn(p.add(nil)); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("the locked account signed in over the tunnel: %v", err)
	}
}

// The next connection to a locked account is locked itself, with its own lock kept, so the gateway sees why.
func TestNewConnectionGetsTheLock(t *testing.T) {
	p := newPool(t)
	a, b, c := p.add(nil), p.add(nil), p.add(nil)
	if _, _, err := p.st.SetLock(a, state.LockOptions{Access: "read"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.st.SetLock(c, state.LockOptions{Raw: "deny", Full: true}); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, p.mustSignIn(a))
	lockOf := func(con string) brokerlocal.Lock {
		t.Helper()
		m, err := p.st.Management()
		if err != nil {
			t.Fatal(err)
		}
		l, ok := m.Lock(con)
		if !ok {
			t.Fatal("the new connection isn't locked")
		}
		return l
	}
	n := p.mustSignIn(b)
	if l := lockOf(b); l.Max.Access != brokerlocal.AccessRead || l.Full {
		t.Fatalf("lock %+v, want the account's", l)
	}
	p.mustDestroy(b, n)
	if _, err := p.st.LocalSetCredential(context.Background(), state.Commit{Connection: c, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(theToken)}); err != nil {
		t.Fatal(err)
	}
	if l := lockOf(c); l.Max.Access != brokerlocal.AccessRead || l.Max.Raw != brokerlocal.TierDeny || !l.Full {
		t.Fatalf("lock %+v, want both", l)
	}
}

// After a restart the names of the accounts have to be computed again. A connection doesn't work without its own.
func TestNoAccountNameNoCall(t *testing.T) {
	p := newPool(t)
	a := p.add(nil)
	p.mustSignIn(a)
	p.reopen(false)
	p.keys.withoutMAC(true)
	if _, _, err := p.st.Record(a); err == nil {
		t.Fatal("a connection is usable though its account's limits can't be found")
	}
	p.keys.withoutMAC(false)
	if _, _, err := p.st.Record(a); err != nil {
		t.Fatal(err)
	}
}

// The MCP server's own slot names no account, so its sign-in alone would work without the account's limits.
func TestSignInWithoutAnAccount(t *testing.T) {
	p := newPool(t)
	notion, err := manifests.Get("notion", 1)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: notion.JSON}})
	if err != nil {
		t.Fatal(err)
	}
	p.reopen(false, func(c *state.Config) { c.Manifests = ms })
	c := wide()
	rec, err := p.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "notion", Major: 1, Ceiling: &c})
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(slot string) error {
		n, err := p.st.NewGeneration()
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.st.CommitCredential(context.Background(), state.Commit{Connection: rec.ID, Slot: slot, Kind: store.KindOAuth2,
			Secret: []byte(theToken), Source: state.SourceTunnel, Generation: n})
		return err
	}
	if err := signIn("mcp"); state.Code(err) != grant.RefusalAccountProbeFailed {
		t.Fatalf("a sign-in that names no account: %v", err)
	}
	if err := signIn(brokerlocal.SlotDefault); err != nil {
		t.Fatal(err)
	}
	if err := signIn("mcp"); err != nil {
		t.Fatalf("with the connection's account known: %v", err)
	}
}

// The same for a lock from before the first sign-in, and for a ceiling that names one person who isn't the owner: that one
// is the host's choice.
func TestOnlyTheOwnersBindingIsLeftOut(t *testing.T) {
	p := newPool(t)
	a := p.personal(usrA)
	if _, _, err := p.st.SetLock(a, state.LockOptions{Access: "read"}); err != nil {
		t.Fatal(err)
	}
	n := p.mustSignIn(a)
	if l := p.accountLock(); l == nil || l.Max.Access != brokerlocal.AccessRead || l.Max.RootPrincipals != nil {
		t.Fatalf("lock %+v, want one for everybody", l)
	}
	if _, err := p.st.ClearLock(a); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(a, func() brokerlocal.Ceiling { c := wide(); only(usrC)(&c); return c }()); err != nil {
		t.Fatal(err)
	}
	p.mustDestroy(a, n)
	if _, err := p.signIn(p.personal(usrB)); state.Code(err) != brokerlocal.CodeCeilingLocked {
		t.Fatalf("somebody the host left out: %v", err)
	}
}
