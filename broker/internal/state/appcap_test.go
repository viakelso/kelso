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

// capStore is a managing app's store, and what the host does in it.
type capStore struct {
	*env
	t *testing.T
}

func (e capStore) apply(edit func(*brokerlocal.BrokerSettings)) {
	e.t.Helper()
	if _, err := e.st.LocalEditSettings(context.Background(), func(st *brokerlocal.BrokerSettings) bool { edit(st); return true }); err != nil {
		e.t.Fatal(err)
	}
}

func (e capStore) is(what, access string, own bool) {
	e.t.Helper()
	if got, err := e.st.CapStand(); err != nil || got.Own != own || e.access(e.t) != access {
		e.t.Errorf("%s: %+v (%v), %s, want own %t, %s", what, got, err, e.access(e.t), own, access)
	}
}

func inflight(n uint) func(*brokerlocal.BrokerSettings) {
	return func(st *brokerlocal.BrokerSettings) { st.MaxInflight = n }
}

func capTo(c brokerlocal.Ceiling) func(*brokerlocal.BrokerSettings) {
	return func(st *brokerlocal.BrokerSettings) { st.CreationCap = c }
}

// A cap that the host sets for one store stays, wider or narrower, until the host says that the store goes by the app's again. A
// change of something else in the settings neither makes such a choice nor ends one.
func TestAStoresOwnCap(t *testing.T) {
	ctx := context.Background()
	a := &appCap{now: brokerlocal.DefaultCreationCap()}
	e := capStore{capEnv(t, a), t}
	e.apply(inflight(7))
	a.now = wide()
	e.is("another setting changed", brokerlocal.AccessReadWrite, false)
	e.apply(capTo(brokerlocal.DefaultCreationCap()))
	e.is("read only for this store", brokerlocal.AccessRead, true)
	a.now = brokerlocal.DefaultCreationCap()
	e.apply(inflight(8))
	a.now = wide()
	e.is("another setting changed while both caps were the same", brokerlocal.AccessRead, true)
	e.apply(capTo(wide()))
	a.now = brokerlocal.DefaultCreationCap()
	e.is("changed to what the app had", brokerlocal.AccessReadWrite, true)
	if err := e.st.LocalFollowApp(ctx); err != nil {
		t.Fatal(err)
	}
	e.is("back to the app's", brokerlocal.AccessRead, false)
	a.now = wide()
	e.is("back to the app's, which opened", brokerlocal.AccessReadWrite, false)
}

// A host that wants one store read only whatever comes can say so while the app is read only too.
func TestAStoreKeepsTheCapItHas(t *testing.T) {
	a := &appCap{now: brokerlocal.DefaultCreationCap()}
	e := capStore{capEnv(t, a), t}
	if err := e.st.LocalKeepCap(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.now = wide()
	e.is("kept", brokerlocal.AccessRead, true)
	if c, err := e.st.CapStand(); err != nil || !c.Less {
		t.Errorf("%+v, %v, want less than the app's", c, err)
	}
}

// What the gateway narrowed is the gateway's whole cap of then, so it can hold more back than was meant. The host sees it and ends it.
func TestFollowingTheAppEndsWhatTheGatewayNarrowed(t *testing.T) {
	a := &appCap{now: brokerlocal.DefaultCreationCap()}
	e := capStore{capEnv(t, a), t}
	expectOutcome(t, e.tunnelSettings(t, func(st *brokerlocal.BrokerSettings) { st.CreationCap.Rate.RPS = 1 }), brokerlocal.OutcomeApplied, "")
	a.now = wide()
	e.is("narrowed", brokerlocal.AccessRead, false)
	if c, err := e.st.CapStand(); err != nil || !c.Narrowed || !c.Less {
		t.Errorf("%+v, %v", c, err)
	}
	if err := e.st.LocalFollowApp(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.is("the app's alone", brokerlocal.AccessReadWrite, false)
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
	capStore{e, t}.is("from before", brokerlocal.AccessReadWrite, true)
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

// The service's answer moves a pin to the account's stable id, and the host's word about the account goes along.
func TestAnAccountTheHostNamedKeepsTheCeilingWhenItsIDMoves(t *testing.T) {
	p := newPool(t)
	con, account := p.add(nil), theAccount
	if _, err := p.st.LocalEditConnection(context.Background(), con, state.LocalEdit{Account: &account}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.st.LocalEditSettings(context.Background(), func(st *brokerlocal.BrokerSettings) bool {
		st.CreationCap = brokerlocal.DefaultCreationCap()
		return true
	}); err != nil {
		t.Fatal(err)
	}
	p.steady()
	p.mustSignIn(con)
	p.wantPin(con, steadyAccount)
	p.want(con, brokerlocal.AccessReadWrite, "named by the host")
}

// The report says what a new account may do, by the cap that counts at that moment. A store that no app manages
// says nothing.
func TestTheReportSaysWhatNewAccountsMay(t *testing.T) {
	a := &appCap{now: brokerlocal.DefaultCreationCap()}
	offers := func(c *state.Config) {
		c.SignIns = func() (*brokerv1.SignInOffers, error) { return &brokerv1.SignInOffers{}, nil }
	}
	inner, _ := newPoolEnv(t, "app_manager", a.in, offers)
	e := capStore{inner, t}
	says := func(when, want string) {
		t.Helper()
		if got := e.st.ConsentReport(t.Context()).GetSignIns().GetNewAccounts(); got != want {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	says("as installed", "read_only")
	a.now = wide()
	says("the host allows changes", "changes_allowed")
	e.apply(capTo(brokerlocal.DefaultCreationCap()))
	says("read only for this store", "read_only")

	ordinary, _ := newPoolEnv(t, "", offers)
	if got := ordinary.st.ConsentReport(t.Context()).GetSignIns(); got != nil {
		t.Errorf("an ordinary store says %v", got)
	}
}
