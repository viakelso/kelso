package state_test

import (
	"context"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/store/storetest"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// A change of the host's list is in the change log, and the same list again is none. A bad list changes nothing.
func TestHostListIsLogged(t *testing.T) {
	e := newEnv(t)
	list := brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "b", Apps: []string{"app_2", "app_1"}}, {ID: "a", ManagingApp: "app_3"}}}
	if changed, err := e.st.SetHostList(list); err != nil || !changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	log, err := e.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	last := log[len(log)-1]
	if last.Kind != brokerlocal.KindSettings || last.ID != brokerlocal.HostListID || last.Source != state.SourceLocal ||
		len(last.PrevDigest) != 32 || string(last.PrevDigest) == string(last.NewDigest) {
		t.Errorf("logged %+v", last)
	}
	list.Products[0], list.Products[1] = list.Products[1], list.Products[0]
	if changed, err := e.st.SetHostList(list); err != nil || changed {
		t.Errorf("the same list in another order: changed %v, %v", changed, err)
	}
	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "a", Apps: []string{"app_1", "app_1"}}}}); err == nil {
		t.Error("a list that names an app twice was taken")
	}
	if l, err := e.st.HostList(); err != nil || l.ProductOf("app_1") != "b" || l.ProductManagedBy("app_3") != "a" {
		t.Errorf("list %+v, %v", l, err)
	}
	if again, err := e.st.ChangeLog(0); err != nil || len(again) != len(log) {
		t.Errorf("%d entries after %d, %v", len(again), len(log), err)
	}
}

func TestOrdinaryBrokerDoesNotTakePoolServerAdmission(t *testing.T) {
	e := newEnv(t)
	if changed, err := e.st.SetHostList(brokerlocal.HostList{SignInServers: []brokerlocal.SignInServers{{Service: "mail", Mode: brokerlocal.SignInPublic}}}); err == nil || changed {
		t.Fatalf("ordinary broker took a pool-only setting: %v, %v", changed, err)
	}
	l, err := e.st.HostList()
	if err != nil || len(l.SignInServers) != 0 {
		t.Fatalf("refusal changed the list: %+v, %v", l, err)
	}
}

// Nobody who sets nothing is hosted, and the gateway learns it when the operator changes it. A list that can't be read counts as
// hosted: the broker may have been.
func TestInstallMode(t *testing.T) {
	e := newEnv(t)
	is := func(want appuse.Mode, readable bool) {
		t.Helper()
		if m, err := e.st.InstallMode(); m != want || (err == nil) != readable {
			t.Errorf("mode %q, %v, want %q", m, err, want)
		}
		if rep, err := e.st.Report(); err != nil || rep.GetInstallMode() != string(want) {
			t.Errorf("reported %q, %v, want %q", rep.GetInstallMode(), err, want)
		}
	}
	is(appuse.Standalone, true)
	for _, hosted := range []bool{true, false} {
		if changed, err := e.st.SetHostList(brokerlocal.HostList{Hosted: hosted}); err != nil || !changed {
			t.Fatalf("changed %v, %v", changed, err)
		}
		is(map[bool]appuse.Mode{true: appuse.Hosted, false: appuse.Standalone}[hosted], true)
	}
	if err := e.store.Update(func(tx *store.Tx) error { return tx.PutMeta("host_list", []byte{0xa1, 0x61, 0x76, 0x02}) }); err != nil {
		t.Fatal(err)
	}
	is(appuse.Hosted, false)
}

// newPoolEnv is newEnv with a broker pool's store, of an ordinary workspace when app is "".
func newPoolEnv(t *testing.T, app string, opts ...func(*state.Config)) (*env, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: group, Managed: true, Create: true, Enrolment: &store.Enrolment{ID: "enr_1", Pool: "brk_pool", Broker: broker,
			App: app, Ordinary: app == "", KeySpace: store.NewKeySpace()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CatchUp(ctx, store.Standing{}, false); err != nil {
		t.Fatal(err)
	}
	return newEnv(t, append(opts, func(c *state.Config) { c.Store, c.Limits = st, storetest.Limits(t, st, kr) })...), st
}

// In a managed workspace the enrolment names the product, whatever the gateway signs or an operator does. Without a line for
// its managing app nobody does.
func TestManagedConsumerIsTheEnrolments(t *testing.T) {
	ctx := context.Background()
	e, st := newPoolEnv(t, "app_manager")
	all := func(want store.Consumer) {
		t.Helper()
		for _, by := range [][2]string{{state.SourceLocal, ""}, {state.SourceTunnel, ""}, {state.SourceTunnel, grant.ConsumerKelso},
			{state.SourceTunnel, "app_other"}} {
			if got, err := e.st.SignInConsumer(by[0], by[1]); err != nil || got != want {
				t.Errorf("%q: %+v, %v, want %+v", by, got, err, want)
			}
		}
	}
	if m, err := e.st.InstallMode(); err != nil || m != appuse.Hosted {
		t.Errorf("a pool's store is %q, %v", m, err)
	}
	other := brokerlocal.Product{ID: "other", Apps: []string{"app_other"}}
	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{other}}); err != nil {
		t.Fatal(err)
	}
	all(store.Consumer{})
	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{other, {ID: "planner", ManagingApp: "app_manager"}}}); err != nil {
		t.Fatal(err)
	}
	planner := store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}
	all(planner)

	// Only the managing app counts here, and only another product's list entry locks its people out: without any, a sign-in
	// passes and records no consent.
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	n, err := st.NewGeneration()
	if err != nil {
		t.Fatal(err)
	}
	app := store.App{Client: "client"}
	if _, err := st.CommitRotated(ctx, store.Credential{Connection: conA, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte("x")), Generation: n, App: &app, Consents: []store.Consent{{Consumer: planner, App: app, Generation: n}}}, 0); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		next []brokerlocal.Product
		lost int
	}{{[]brokerlocal.Product{{ID: "planner2", ManagingApp: "app_manager"}}, 1}, {nil, 0}, {[]brokerlocal.Product{{ID: "planner", ManagingApp: "app_manager"}}, 0}} {
		if lost, _, err := e.st.LostApps(ctx, brokerlocal.HostList{Products: tc.next}); err != nil || len(lost) != tc.lost {
			t.Errorf("%+v: lost %+v, %v", tc.next, lost, err)
		}
	}
}

// In an ordinary workspace of a pool a product is found by its registrations, so losing one of them is what locks its people
// out there.
func TestLostAppsOfAnOrdinaryWorkspaceInAPool(t *testing.T) {
	ctx := context.Background()
	e, st := newPoolEnv(t, "")
	was := brokerlocal.Product{ID: "planner", ManagingApp: "app_manager", Apps: []string{"app_1"}}
	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{was}}); err != nil {
		t.Fatal(err)
	}
	whose, err := e.st.SignInConsumer(state.SourceTunnel, "app_1")
	if err != nil || whose.ID != "planner" {
		t.Fatalf("%+v, %v", whose, err)
	}
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	n, err := st.NewGeneration()
	if err != nil {
		t.Fatal(err)
	}
	app := store.App{Client: "client"}
	if _, err := st.CommitRotated(ctx, store.Credential{Connection: conA, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte("x")), Generation: n, App: &app, Consents: []store.Consent{{Consumer: whose, App: app, Generation: n}}}, 0); err != nil {
		t.Fatal(err)
	}
	was.Apps = nil
	if lost, _, err := e.st.LostApps(ctx, brokerlocal.HostList{Products: []brokerlocal.Product{was}}); err != nil || len(lost) != 1 || lost[0].SignIns != 1 {
		t.Errorf("lost %+v, %v", lost, err)
	}
}
