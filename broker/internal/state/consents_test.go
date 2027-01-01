package state_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

const tokenA, tokenB, tokenC = "token-a", "token-b", "token-c" // of one account

var plannerProduct = store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}

// consentEnv is one connection, the tokens of its account, and a list that names the product planner with app_1.
func consentEnv(t *testing.T, e *env, hosted bool) {
	t.Helper()
	for _, s := range []string{tokenA, tokenB, tokenC} {
		e.prober.set(s, "1001")
	}
	if _, err := e.st.SetHostList(brokerlocal.HostList{Hosted: hosted, Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_1"}}}}); err != nil {
		t.Fatal(err)
	}
	expectOutcome(t, e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
}

func consentStores(t *testing.T, f func(t *testing.T, e *env, st *store.Store)) {
	t.Run("ordinary", func(t *testing.T) {
		e := newEnv(t)
		consentEnv(t, e, true)
		f(t, e, e.store)
	})
	t.Run("pool", func(t *testing.T) {
		e, st := newPoolEnv(t, "")
		consentEnv(t, e, true)
		f(t, e, st)
	})
}

func (e *env) paste(secret string) {
	e.t.Helper()
	if _, err := e.st.LocalSetCredential(context.Background(), state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken,
		Secret: []byte(secret)}); err != nil {
		e.t.Fatal(err)
	}
}

// signedIn stores what a sign-in for these consumers leaves. Without any it is one from before there were consents.
func (e *env) signedIn(st *store.Store, scopes, agreed []string, whose ...store.Consumer) {
	e.t.Helper()
	n, err := st.NewConsent()
	if err != nil {
		e.t.Fatal(err)
	}
	app := store.App{Client: "client"}
	c := store.Credential{Connection: conA, Slot: "default", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte("x")), App: &app, Scopes: scopes}
	if st.Managed() {
		c.Generation = n
	}
	for _, w := range whose {
		c.Consents = append(c.Consents, store.Consent{Consumer: w, App: app, Generation: n, Scopes: agreed})
	}
	var have uint32
	if err := st.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(conA, "default")
		have = m.Version
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := st.CommitRotated(context.Background(), c, have); err != nil {
		e.t.Fatal(err)
	}
}

func withdrawAll(t *testing.T, st *store.Store, c store.Consumer) {
	t.Helper()
	n, err := st.NewConsent()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(conA, "default", c, n) }); err != nil {
		t.Fatal(err)
	}
}

func (e *env) mayUse(st *store.Store, when string, want map[string]bool, scopes ...string) {
	e.t.Helper()
	c, err := st.Credential(context.Background(), conA, "default")
	if err != nil {
		e.t.Fatal(err)
	}
	told, known := e.told()
	if known == e.noList {
		e.t.Errorf("%s: the gateway is told: %v, without a list: %v", when, known, e.noList)
	}
	for who, may := range want {
		if known && (told.Decide(who, appuse.UseFor(false, scopes)) == appuse.Permitted) != may {
			e.t.Errorf("%s: by the report %q may use it: %q, want %v", when, who, told.Decide(who, appuse.UseFor(false, scopes)), may)
		}
		got, err := e.st.MayUse(c, who, appuse.UseFor(false, scopes))
		if e.noList {
			if state.Code(err) == grant.RefusalStoreUnavailable != !may || may && got != appuse.Permitted {
				e.t.Errorf("%s: %q without a list: %q, %v, want %v", when, who, got, err, may)
			}
			continue
		}
		if err != nil || (got == appuse.Permitted) != may {
			e.t.Errorf("%s: %q may use it: %q, %v, want %v", when, who, got, err, may)
		}
	}
}

// told is what the gateway knows of the slot from the report, as it reads it (gateway/internal/routing); false when the report
// says nothing of any.
func (e *env) told() (appuse.Slot, bool) {
	r := e.st.ConsentReport(context.Background())
	if r == nil {
		return appuse.Slot{}, false
	}
	out := appuse.Slot{Mode: appuse.Hosted, Caller: appuse.CallerNamed} // nobody agreed or withdrew
	for _, s := range r.GetSlots() {
		if s.GetConnectionId() != conA || s.GetSlot() != "default" {
			continue
		}
		out = appuse.Slot{Mode: appuse.Hosted, Occupied: s.GetOccupied(), Pasted: s.GetPasted(), Caller: appuse.Caller(s.GetCaller()), Scopes: brokerlocal.ScopesOf(s.GetScopes(), s.GetNoScopes()),
			App: appuse.Whose(s.GetApp()), OwnHistories: s.GetOwnHistories()}
		if s.GetStandalone() {
			out.Mode = appuse.Standalone
		}
		for _, c := range s.GetConsents() {
			out.Entries = append(out.Entries, appuse.SlotEntry{Workspace: c.GetWorkspace(), Sole: c.GetSole(), Apps: c.GetApps(),
				Scopes: brokerlocal.ScopesOf(c.GetScopes(), c.GetNoScopes()), Withdrawn: c.GetWithdrawn(), Earlier: c.GetEarlier()})
		}
	}
	return out, true
}

// The gateway is told which slots hold a credential, also of one that nobody is refused: an MCP session goes no further than the
// first of them. An emptied one is told only for its withdrawals.
func TestTheReportSaysWhichSlotsAreOccupied(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		if got, _ := e.told(); got.Occupied {
			t.Error("an empty slot is told as occupied")
		}
		e.paste(tokenA)
		if got, _ := e.told(); !e.noList && (!got.Occupied || len(got.Entries) != 0) {
			t.Errorf("a pasted token: %+v", got)
		}
		withdrawAll(t, st, store.Workspace)
		if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
			t.Fatal(err)
		}
		if got, _ := e.told(); !e.noList && (got.Occupied || got.Kept(grant.ConsumerKelso) == appuse.Permitted) {
			t.Errorf("emptied after a withdrawal: %+v", got)
		}
	})
}

var everybody = map[string]bool{"": true, grant.ConsumerKelso: true, grant.ConsumerPrograms: true, "app_1": true, "app_unlisted": true}

// Whoever pastes a token agrees to all that it can do there: on a hosted broker too nobody is refused it, by a raw request or
// an operation, although nobody knows its app or its scopes. Neither is a sign-in from before there were consents.
func TestPastedTokenIsRefusedToNobody(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		e.paste(tokenA)
		e.mayUse(st, "raw", everybody)
		e.mayUse(st, "an operation", everybody, "repo")
		if _, err := e.st.LocalSetCredential(context.Background(), state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken,
			Secret: []byte(tokenA), Scopes: []string{"repo"}}); err != nil {
			t.Fatal(err)
		}
		e.mayUse(st, "with scopes", everybody, "read:org")
		e.signedIn(st, []string{"repo"}, nil)
		e.mayUse(st, "from before consents", everybody)
	})
}

// After the workspace withdrew, a person who pastes a token agrees again, also with the same token. Whatever is there without
// such an act stays refused, and a product's withdrawal isn't the workspace's to end.
func TestPastedTokenAfterAWithdrawal(t *testing.T) {
	refused := map[string]bool{"": false, grant.ConsumerKelso: false, grant.ConsumerPrograms: false, "app_unlisted": false}
	agreed := map[string]bool{"": false, grant.ConsumerKelso: true, grant.ConsumerPrograms: true, "app_1": false, "app_unlisted": true}
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		e.paste(tokenA)
		withdrawAll(t, st, plannerProduct)
		for _, next := range []string{tokenA, tokenB} {
			withdrawAll(t, st, store.Workspace)
			e.mayUse(st, "withdrawn", refused)
			e.paste(next)
			e.mayUse(st, "pasted again: "+next, agreed)
		}
		withdrawAll(t, st, store.Workspace)
		if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
			t.Fatal(err)
		}
		e.signedIn(st, nil, nil)
		e.mayUse(st, "a sign-in of nobody known", map[string]bool{grant.ConsumerKelso: false})
	})
}

// A withdrawal that comes while the pasted token's account is checked is the later act.
func TestWithdrawalDuringAPaste(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		e.paste(tokenA)
		withdrawAll(t, st, store.Workspace)
		e.prober.during = func() { withdrawAll(t, st, store.Workspace) }
		e.paste(tokenB)
		e.mayUse(st, "withdrawn during the check", map[string]bool{grant.ConsumerKelso: false})
		e.paste(tokenC)
		e.mayUse(st, "pasted after it", map[string]bool{grant.ConsumerKelso: true})
	})
}

// Only the workspace's people agree for it: a token that an app's request entered, or one of which the gateway doesn't say whose
// request it was, ends no withdrawal.
func TestWhoPastedDecides(t *testing.T) {
	for signed, ends := range map[string]bool{grant.ConsumerKelso: true, grant.ConsumerPrograms: true, "app_1": false, "app_unlisted": false, "": false} {
		e := newEnv(t)
		consentEnv(t, e, false)
		e.paste(tokenA)
		withdrawAll(t, e.store, store.Workspace)
		withdrawAll(t, e.store, plannerProduct) // a guest here, so no paste ends this
		if _, err := e.putSigned(conA, tokenB, signed); err != nil {
			t.Fatal(err)
		}
		e.mayUse(e.store, "pasted by "+signed, map[string]bool{grant.ConsumerKelso: ends, "app_1": false})
	}
}

// A sign-in for one product is that product's alone on a hosted broker, and one for the workspace everybody's whom it lets. Each
// keeps to the scopes the person agreed to.
func TestMayUseASignIn(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		theirs := map[string]bool{"": false, grant.ConsumerKelso: false, grant.ConsumerPrograms: false, "app_1": true, "app_unlisted": false}
		e.signedIn(st, []string{"repo"}, []string{"repo"}, plannerProduct)
		e.mayUse(st, "a product's", theirs)
		e.signedIn(st, []string{"repo", "read:org"}, []string{"repo"}, plannerProduct)
		e.mayUse(st, "within its scopes", theirs, "repo")
		e.mayUse(st, "outside its scopes", map[string]bool{"app_1": false}, "read:org")
		e.mayUse(st, "raw, with fewer scopes", map[string]bool{"app_1": false})
		withdrawAll(t, st, plannerProduct)
		e.mayUse(st, "withdrawn", map[string]bool{"app_1": false, grant.ConsumerKelso: false}, "repo")
		e.signedIn(st, []string{"repo"}, []string{"repo"}, store.Workspace)
		e.mayUse(st, "the workspace's after that", map[string]bool{"app_1": false, "app_unlisted": true, grant.ConsumerPrograms: true})
	})
}

// Who runs kelso for themself is refused only what somebody withdrew. A list that can't be read is no such install.
func TestMayUseStandalone(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	e.signedIn(e.store, []string{"repo", "read:org"}, []string{"repo"}, plannerProduct)
	e.mayUse(e.store, "a product's", everybody)
	withdrawAll(t, e.store, plannerProduct)
	e.mayUse(e.store, "withdrawn", map[string]bool{"": false, grant.ConsumerKelso: true, grant.ConsumerPrograms: true, "app_1": false, "app_unlisted": true})
	e.signedIn(e.store, nil, nil, store.Workspace)
	if err := e.store.Update(func(tx *store.Tx) error { return tx.PutMeta("host_list", []byte{0xa1, 0x61, 0x76, 0x02}) }); err != nil {
		t.Fatal(err)
	}
	e.noList = true
	e.mayUse(e.store, "without a list", map[string]bool{grant.ConsumerKelso: true, "app_1": false}) // it may be the one that withdrew
	c, err := e.store.Credential(context.Background(), conA, "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, whom := range [][]string{{"app_1", grant.ConsumerPrograms}, {grant.ConsumerPrograms, "app_1"}} {
		if err := e.st.Permit(c, whom, appuse.UseFor(false, nil)); err != nil {
			t.Errorf("one request for %q, without a list: %v", whom, err)
		}
	}
	if err := e.st.Permit(c, []string{"app_1", "app_2"}, appuse.UseFor(false, nil)); state.Code(err) != grant.RefusalStoreUnavailable {
		t.Errorf("one request for two that can't be told, without a list: %v", err)
	}
	e.signedIn(e.store, nil, nil, store.Consumer{Kind: store.ConsumerProduct, ID: "notes"})
	e.mayUse(e.store, "a product's, without a list", map[string]bool{grant.ConsumerKelso: false})
}

// In a managed workspace everybody is its product, whatever the gateway signs. If the list doesn't say which that is, nobody is
// known, and a withdrawal goes on counting.
func TestMayUseInAManagedWorkspace(t *testing.T) {
	e, st := newPoolEnv(t, "app_manager")
	consentEnv(t, e, true)
	named := brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", ManagingApp: "app_manager"}}}
	list := func(l brokerlocal.HostList) {
		t.Helper()
		if _, err := e.st.SetHostList(l); err != nil {
			t.Fatal(err)
		}
	}
	list(named)
	e.signedIn(st, nil, nil, plannerProduct)
	e.mayUse(st, "its product's", everybody)
	nobody := map[string]bool{"": false, grant.ConsumerKelso: false, grant.ConsumerPrograms: false, "app_1": false}
	withdrawAll(t, st, plannerProduct)
	e.mayUse(st, "withdrawn", nobody)

	// A paste is the consent of the product, the only consumer there is.
	e.paste(tokenA)
	e.mayUse(st, "a token pasted since", everybody)
	withdrawAll(t, st, plannerProduct)
	for when, change := range map[string]func(){
		"the list doesn't name the product": func() { list(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner"}}}) },
		"the list can't be read": func() {
			if err := st.Update(func(tx *store.Tx) error { return tx.PutMeta("host_list", []byte{0xa1, 0x61, 0x76, 0x02}) }); err != nil {
				t.Fatal(err)
			}
		},
	} {
		change()
		_, err := e.st.HostList()
		e.noList = err != nil
		e.mayUse(st, "withdrawn, "+when, nobody)
		e.paste(tokenB)
		e.mayUse(st, "pasted when "+when, nobody)
		if err := st.Update(func(tx *store.Tx) error { return tx.PutMeta("host_list", nil) }); err != nil {
			t.Fatal(err)
		}
		list(named)
		e.noList = false
		e.mayUse(st, "pasted when "+when+", which it does again", nobody)
	}
}

// A pool serves other people's workspaces, whether its list says hosted or not.
func TestAPoolIsHosted(t *testing.T) {
	e, st := newPoolEnv(t, "")
	consentEnv(t, e, false)
	e.signedIn(st, nil, nil, plannerProduct)
	e.mayUse(st, "a product's", map[string]bool{"app_1": true, "app_unlisted": false, grant.ConsumerPrograms: false})
}

// Whose sign-in may replace a credential of which no consent says for whom it is: the workspace's alone, or a product would take
// it from everybody who uses it. Once the workspace withdrew, it is in nobody's way.
func TestSignInOnACredentialWithoutConsents(t *testing.T) {
	ctx := context.Background()
	unlisted := store.Unlisted
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		may := func(when string, whose store.Consumer, want bool) {
			t.Helper()
			err := e.st.MaySignIn(ctx, conA, "default", whose)
			if (err == nil) != want || err != nil && (!errors.Is(err, state.ErrOtherConsumer) || state.ReasonOf(err) == "") {
				t.Errorf("%s: %+v: %v, want %v", when, whose, err, want)
			}
		}
		may("an empty slot", plannerProduct, true)
		for when, put := range map[string]func(){"pasted": func() { e.paste(tokenA) }, "from before consents": func() { e.signedIn(st, nil, nil) }} {
			put()
			may(when, store.Workspace, true)
			may(when, plannerProduct, false)
			may(when, unlisted, false)
			may(when, store.Consumer{}, true) // an older gateway, which doesn't say
		}
		withdrawAll(t, st, store.Workspace)
		may("the workspace withdrew", plannerProduct, true)
	})
	t.Run("managed", func(t *testing.T) {
		e, st := newPoolEnv(t, "app_manager")
		consentEnv(t, e, true)
		e.signedIn(st, nil, nil)
		if err := e.st.MaySignIn(ctx, conA, "default", plannerProduct); err != nil {
			t.Errorf("a managed workspace's only consumer: %v", err)
		}
	})
}
