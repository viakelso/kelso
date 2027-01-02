package state_test

import (
	"bytes"
	"context"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// appCap is the creation cap that a pool's host set for a managing app.
type appCap struct{ now brokerlocal.Ceiling }

func (a *appCap) in(c *state.Config) { c.AppCap = func() brokerlocal.Ceiling { return a.now } }

func capEnv(t *testing.T, a *appCap) *env {
	t.Helper()
	e, _ := newPoolEnv(t, "app_manager", a.in)
	return e
}

func (e *env) access(t *testing.T) string {
	t.Helper()
	st, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	return st.CreationCap.Access
}

func (e *env) tunnelSettings(t *testing.T, edit func(*brokerlocal.BrokerSettings)) *brokerv1.ChangeOutcome {
	t.Helper()
	st, err := e.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	edit(&st)
	return e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSettings, Object: marshal(t, st)})
}

// What the gateway narrows counts beside the app's cap. Otherwise a gateway that narrowed a trifle while writing was open would
// keep writing open in this store after the host closed it.
func TestAGatewaysNarrowingDoesntOutliveTheAppsCap(t *testing.T) {
	a := &appCap{now: wide()}
	e := capEnv(t, a)
	expectOutcome(t, e.tunnelSettings(t, func(st *brokerlocal.BrokerSettings) { st.CreationCap.Raw = brokerlocal.TierDeny }), brokerlocal.OutcomeApplied, "")
	if got := e.access(t); got != brokerlocal.AccessReadWrite {
		t.Fatalf("after a narrowing of something else: %s", got)
	}
	// The host changes something else there, which doesn't make the narrowed cap its own choice.
	if _, err := e.st.LocalEditSettings(context.Background(), func(st *brokerlocal.BrokerSettings) bool { st.MaxInflight = 7; return true }); err != nil {
		t.Fatal(err)
	}
	a.now = brokerlocal.DefaultCreationCap()
	if got := e.access(t); got != brokerlocal.AccessRead {
		t.Errorf("the host closed writing for the app, and the store still has %s", got)
	}
	expectOutcome(t, e.tunnelSettings(t, func(st *brokerlocal.BrokerSettings) { st.CreationCap.Access = brokerlocal.AccessReadWrite }),
		brokerlocal.OutcomeRefused, brokerlocal.CodeWideningRequiresLocal)
	a.now = wide()
	st, err := e.st.Settings()
	if err != nil || st.CreationCap.Access != brokerlocal.AccessReadWrite || st.CreationCap.Raw != brokerlocal.TierDeny {
		t.Errorf("open again: %+v, %v, want all but what the gateway narrowed", st.CreationCap, err)
	}
}

// A cap that the host sets for one store stays, wider or narrower, until the store is given the app's. A change of something else
// in the settings is no such choice.
func TestAStoresOwnCap(t *testing.T) {
	a := &appCap{now: brokerlocal.DefaultCreationCap()}
	e := capEnv(t, a)
	apply := func(edit func(*brokerlocal.BrokerSettings)) {
		t.Helper()
		if _, err := e.st.LocalEditSettings(context.Background(), func(st *brokerlocal.BrokerSettings) bool { edit(st); return true }); err != nil {
			t.Fatal(err)
		}
	}
	is := func(what, access string, own bool) {
		t.Helper()
		if got, err := e.st.OwnCap(); err != nil || got != own || e.access(t) != access {
			t.Errorf("%s: own %t (%v), %s, want %t, %s", what, got, err, e.access(t), own, access)
		}
	}
	apply(func(st *brokerlocal.BrokerSettings) { st.MaxInflight = 7 })
	a.now = wide()
	is("another setting changed", brokerlocal.AccessReadWrite, false)
	apply(func(st *brokerlocal.BrokerSettings) { st.CreationCap = brokerlocal.DefaultCreationCap() })
	is("read only for this store", brokerlocal.AccessRead, true)
	apply(func(st *brokerlocal.BrokerSettings) { st.CreationCap = wide() })
	is("given the app's", brokerlocal.AccessReadWrite, false)
	apply(func(st *brokerlocal.BrokerSettings) { st.CreationCap.Rate.RPS = 1 })
	a.now = brokerlocal.DefaultCreationCap()
	is("wider for this store", brokerlocal.AccessReadWrite, true)
}

// A store from before the app's cap has no mark that says whose its cap is. One that differs from a new store's was changed there.
func TestAStoreFromBeforeTheAppsCap(t *testing.T) {
	a := &appCap{now: brokerlocal.DefaultCreationCap()}
	e := capEnv(t, a)
	if err := e.store.Update(func(tx *store.Tx) error {
		c := wide()
		c.Rate.RPS = 1
		return tx.PutSettings(brokerlocal.BrokerSettings{V: brokerlocal.Version, CreationCap: c, MaxInflight: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if own, err := e.st.OwnCap(); err != nil || !own || e.access(t) != brokerlocal.AccessReadWrite {
		t.Errorf("own %t, %v, %s", own, err, e.access(t))
	}
}

// The change log has every change of the app's cap once, also one that came while the store was closed.
func TestAppCapIsWrittenDown(t *testing.T) {
	a := &appCap{now: wide()}
	e := capEnv(t, a)
	begun, err := e.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	prev := begun[len(begun)-1].NewDigest
	for i, now := range []brokerlocal.Ceiling{wide(), brokerlocal.DefaultCreationCap()} {
		a.now = now
		for range 2 {
			if err := e.st.NoteAppCap(); err != nil {
				t.Fatal(err)
			}
		}
		log, err := e.st.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		log = log[len(begun)+i:]
		if len(log) != 1 || log[0].Source != state.SourceLocal || log[0].ID != brokerlocal.SettingsID || !bytes.Equal(log[0].PrevDigest, prev) ||
			bytes.Equal(log[0].NewDigest, prev) {
			t.Fatalf("change %d: %+v", i, log)
		}
		prev = log[0].NewDigest
	}
}

// A sign-in that began before the host narrowed the app's cap ends with a connection within it. One to an account that the
// connection has already keeps its ceiling.
func TestASignInEndsWithinThePresentCap(t *testing.T) {
	a := &appCap{now: wide()}
	e := capEnv(t, a)
	for id, pinned := range map[string]bool{conA: false, conB: true} {
		expectOutcome(t, e.create(e.githubRecord(id, wide())), brokerlocal.OutcomeApplied, "")
		if pinned {
			account := "1"
			if _, err := e.st.LocalEditConnection(context.Background(), id, state.LocalEdit{Account: &account}); err != nil {
				t.Fatal(err)
			}
		}
	}
	a.now = brokerlocal.DefaultCreationCap()
	for id, want := range map[string]string{conA: brokerlocal.AccessRead, conB: brokerlocal.AccessReadWrite} {
		if err := e.store.Update(func(tx *store.Tx) error {
			rec, _, err := tx.Record(id)
			if err != nil {
				return err
			}
			if rec.Account == "" {
				rec.Account = "2" // as the staged credential names it
			}
			next, err := e.st.StagingPolicy(tx, rec, true)
			if err == nil && next.Ceiling.Access != want {
				t.Errorf("%s: %s, want %s", id, next.Ceiling.Access, want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}
