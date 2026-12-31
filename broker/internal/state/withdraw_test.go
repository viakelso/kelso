package state_test

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func (e *env) withdraw(whose store.Consumer, upTo uint64) state.Withdrawal {
	e.t.Helper()
	w, err := e.st.WithdrawConsent(context.Background(), conA, "default", whose, upTo)
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

// The operator's withdrawal refuses that consumer alone, holds against a sign-in that was under way, ends with a later one,
// and is in the change log with its number.
func TestOperatorWithdraws(t *testing.T) {
	workspaceOnly := map[string]bool{"app_1": false, grant.ConsumerKelso: true, grant.ConsumerPrograms: true}
	both := map[string]bool{"app_1": true, grant.ConsumerKelso: true, grant.ConsumerPrograms: true}
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		e.signedIn(st, nil, nil, plannerProduct, store.Workspace)
		e.mayUse(st, "agreed", both)
		underWay, err := st.NewConsent()
		if err != nil {
			t.Fatal(err)
		}
		w := e.withdraw(plannerProduct, 0)
		if !w.Had || w.Newer || w.Unreadable || w.UpTo < underWay {
			t.Errorf("withdrew %+v, and consent %d was under way", w, underWay)
		}
		e.mayUse(st, "withdrawn", workspaceOnly)
		log, err := e.st.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		if l := log[len(log)-1]; l.Op != "withdraw" || l.ID != conA || l.Generation != w.UpTo || l.Source != state.SourceLocal ||
			l.Kind != brokerlocal.KindCredential || l.Outcome != brokerlocal.OutcomeAppliedLocally {
			t.Errorf("logged %+v", l)
		}
		if again := e.withdraw(plannerProduct, w.UpTo); again.UpTo != w.UpTo || again.Newer {
			t.Errorf("repeated: %+v", again)
		}

		e.signedIn(st, nil, nil, plannerProduct, store.Workspace)
		e.mayUse(st, "agreed again", both)
		if old := e.withdraw(plannerProduct, w.UpTo); !old.Newer {
			t.Errorf("the withdrawal before a newer consent says that it holds: %+v", old)
		}
		e.mayUse(st, "the old withdrawal repeated", both)
	})
}

// The answer is about the credential that is there once the withdrawal is stored, whatever came or went meanwhile. A withdrawal
// is stored in any case, and once.
func TestWithdrawalWhileTheCredentialChanges(t *testing.T) {
	ctx := context.Background()
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		signIn := func() { e.signedIn(st, nil, nil, plannerProduct) }
		remove := func() {
			if err := e.st.LocalDeleteCredential(ctx, conA, "default"); err != nil {
				t.Error(err)
			}
		}
		for _, tc := range []struct {
			name              string
			before, meanwhile func()
			all, had, newer   bool // all: everything given so far, else only what was given before
		}{
			{"a sign-in completes", signIn, signIn, false, true, true},
			{"a sign-in completes, everything meant", signIn, signIn, true, true, true},
			{"a sign-in just before", func() { signIn(); signIn() }, func() {}, true, true, false},
			{"a sign-in completes and is deleted", signIn, func() { signIn(); remove() }, false, false, false},
			{"deleted", signIn, remove, true, false, false},
			{"deleted, then a sign-in", signIn, func() { remove(); signIn() }, true, true, true},
			{"no credential at all", func() { signIn(); remove() }, func() {}, true, false, false},
		} {
			tc.before()
			var upTo uint64
			if !tc.all {
				if err := st.View(func(tx *store.Tx) error { upTo = tx.ConsentsGiven(); return nil }); err != nil {
					t.Fatal(err)
				}
			}
			logged, err := e.st.ChangeLog(0)
			if err != nil {
				t.Fatal(err)
			}
			e.st.SetWithdrawn(tc.meanwhile)
			w := e.withdraw(plannerProduct, upTo)
			e.st.SetWithdrawn(nil)
			if w.Had != tc.had || w.Newer != tc.newer || w.Unreadable {
				t.Errorf("%s: %+v, want had %v, newer %v", tc.name, w, tc.had, tc.newer)
			}
			if tc.had {
				e.mayUse(st, tc.name, map[string]bool{"app_1": tc.newer}) // the answer is what happens
			}
			log, err := e.st.ChangeLog(0)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, l := range log[len(logged):] {
				if l.Op == "withdraw" && l.Generation == w.UpTo {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: logged %d times", tc.name, n)
			}
		}
	})
}

// An old withdrawal that is repeated after a newer token was entered and deleted finds nothing that goes on.
func TestOldWithdrawalWithoutACredential(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, _ *store.Store) {
		e.paste(tokenA)
		old := e.withdraw(store.Workspace, 0)
		e.paste(tokenB)
		if w := e.withdraw(store.Workspace, old.UpTo); !w.Newer || !w.Had {
			t.Errorf("a newer token: %+v", w)
		}
		if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
			t.Fatal(err)
		}
		if w := e.withdraw(store.Workspace, old.UpTo); w.Newer || w.Had {
			t.Errorf("the newer token was deleted: %+v", w)
		}
	})
}

// Before anybody agreed to anything there is no number yet. The withdrawal holds all the same, until somebody agrees.
func TestWithdrawalBeforeAnyConsent(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		if w := e.withdraw(store.Workspace, 0); w.UpTo == 0 || w.Had || w.Newer {
			t.Errorf("withdrew %+v", w)
		}
		got, err := e.st.Consents(context.Background(), conA)
		if err != nil || len(got) != 1 || got[0].Kind != "" || len(got[0].Consents) != 1 || !got[0].Consents[0].Withdrawn {
			t.Errorf("a withdrawal without a credential isn't listed: %+v, %v", got, err)
		}
		e.paste(tokenA)
		e.mayUse(st, "pasted after it", everybody)
	})
}

// A refused withdrawal leaves no trace: a log that names one would say that it holds.
func TestWithdrawalRefused(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, _ *store.Store) {
		e.paste(tokenA)
		before, err := e.st.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		for name, tc := range map[string]struct {
			con, slot string
			whose     store.Consumer
			upTo      uint64
		}{
			"unknown connection": {conB, "default", store.Workspace, 0},
			"unknown slot":       {conA, "no-such-slot", store.Workspace, 0},
			"the app's slot":     {conA, brokerlocal.SlotApp, store.Workspace, 0},
			"nobody known":       {conA, "default", store.Consumer{}, 0},
			"an unlisted app":    {conA, "default", store.Unlisted, 0},
			"no such number":     {conA, "default", store.Workspace, store.MaxGeneration},
		} {
			if _, err := e.st.WithdrawConsent(context.Background(), tc.con, tc.slot, tc.whose, tc.upTo); state.Code(err) != brokerlocal.CodeInvalidObject {
				t.Errorf("%s: %v", name, err)
			}
		}
		if after, err := e.st.ChangeLog(0); err != nil || !reflect.DeepEqual(after, before) {
			t.Errorf("logged: %+v, %v", after[len(before):], err)
		}
		if got, err := e.st.Consents(context.Background(), ""); err != nil || len(got) != 1 || len(got[0].Consents) != 0 {
			t.Errorf("listed %+v, %v", got, err)
		}
	})
}

// The operator sees each consent with its state, and a withdrawal also after the credential was replaced or deleted.
func TestConsentsListed(t *testing.T) {
	ctx := context.Background()
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		states := func(when, kind string, want map[store.Consumer]bool) {
			t.Helper()
			for _, con := range []string{"", conA} {
				got, err := e.st.Consents(ctx, con)
				if err != nil || len(got) != 1 {
					t.Fatalf("%s: %+v, %v", when, got, err)
				}
				have := map[store.Consumer]bool{}
				for _, c := range got[0].Consents {
					have[c.Consumer] = c.Withdrawn
				}
				if got[0].Kind != kind || got[0].Connection != conA || got[0].Slot != "default" || !reflect.DeepEqual(have, want) {
					t.Errorf("%s: %+v, want %s %v", when, got[0], kind, want)
				}
			}
		}
		if got, err := e.st.Consents(ctx, conA); err != nil || len(got) != 0 {
			t.Errorf("a connection without a credential: %+v, %v", got, err)
		}
		e.signedIn(st, []string{"repo"}, []string{"repo"}, plannerProduct, store.Workspace)
		states("signed in", store.KindOAuth2, map[store.Consumer]bool{plannerProduct: false, store.Workspace: false})
		if got, _ := e.st.Consents(ctx, conA); got[0].App == nil || got[0].App.Client != "client" || !slices.Equal(got[0].Consents[0].Scopes, []string{"repo"}) {
			t.Errorf("app or scopes missing: %+v", got)
		}
		e.withdraw(plannerProduct, 0)
		states("withdrawn", store.KindOAuth2, map[store.Consumer]bool{plannerProduct: true, store.Workspace: false})
		e.paste(tokenA)
		states("a token instead", store.KindToken, map[store.Consumer]bool{plannerProduct: true})
		if err := e.st.LocalDeleteCredential(ctx, conA, "default"); err != nil {
			t.Fatal(err)
		}
		states("deleted", "", map[store.Consumer]bool{plannerProduct: true})
		if _, err := e.st.Consents(ctx, conB); state.Code(err) != brokerlocal.CodeInvalidObject {
			t.Errorf("an unknown connection: %v", err)
		}
	})
}

// A withdrawal names the product too, so an app that leaves the product is no longer refused by it. The operator hears of it
// also where a pasted token is, which names nobody.
func TestLostAppsCountWithdrawals(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		moved := brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner2", Apps: []string{"app_1"}}}}
		count := func(when string, signIns, withdrawn int) {
			t.Helper()
			lost, unread, err := e.st.LostApps(context.Background(), moved)
			if err != nil || unread != 0 || len(lost) != 1 || lost[0].SignIns != signIns || lost[0].Withdrawn != withdrawn {
				t.Errorf("%s: lost %+v, unread %d, %v", when, lost, unread, err)
			}
		}
		e.signedIn(st, nil, nil, plannerProduct)
		count("agreed", 1, 0)
		e.withdraw(plannerProduct, 0)
		count("withdrawn", 0, 1)
		e.paste(tokenA)
		count("a token instead", 0, 1)
	})
}

// A paste counts from its own number, also when the withdrawal before it had ended already: an old withdrawal that is repeated
// after two pastes doesn't refuse the newer.
func TestOldWithdrawalAfterANewerPaste(t *testing.T) {
	consentStores(t, func(t *testing.T, e *env, st *store.Store) {
		e.paste(tokenA)
		e.withdraw(store.Workspace, 0)
		e.paste(tokenA)
		var between uint64
		if err := st.View(func(tx *store.Tx) error { between = tx.ConsentsGiven(); return nil }); err != nil {
			t.Fatal(err)
		}
		e.paste(tokenB)
		if w := e.withdraw(store.Workspace, between); !w.Newer {
			t.Errorf("withdrew %+v, and a newer token was entered", w)
		}
		e.mayUse(st, "a newer token", everybody)
	})
}

// A managed workspace has one consumer. Naming another product in the host's list ends no withdrawal of a credential that
// doesn't say whose it is, and a new token ends all of them.
func TestWithdrawalInAManagedWorkspace(t *testing.T) {
	ctx := context.Background()
	nobody := map[string]bool{"": false, grant.ConsumerKelso: false, grant.ConsumerPrograms: false, "app_1": false}
	e, st := newPoolEnv(t, "app_manager")
	consentEnv(t, e, true)
	name := func(product string) brokerlocal.HostList {
		l := brokerlocal.HostList{Products: []brokerlocal.Product{{ID: product, ManagingApp: "app_manager"}}}
		if _, err := e.st.SetHostList(l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	for when, put := range map[string]func(){"a token": func() { e.paste(tokenA) }, "a sign-in without a consent": func() { e.signedIn(st, nil, nil) }} {
		notes := name("notes")
		name("planner")
		put()
		e.mayUse(st, when, everybody)
		e.withdraw(plannerProduct, 0)
		if lost, _, err := e.st.LostApps(ctx, notes); err != nil || len(lost) != 0 {
			t.Errorf("%s: a withdrawal that goes on is reported as lost: %+v, %v", when, lost, err)
		}
		name("notes")
		e.mayUse(st, when+", withdrawn before another product was named", nobody)
		e.withdraw(store.Consumer{Kind: store.ConsumerProduct, ID: "notes"}, 0)
		e.paste(tokenB)
		e.mayUse(st, when+", then a new token", everybody)
		name("planner")
		e.mayUse(st, when+", then a new token, and the first product again", everybody)
	}

	if _, err := e.st.WithdrawConsent(ctx, conA, "default", store.Workspace, 0); state.Code(err) != brokerlocal.CodeInvalidObject ||
		!strings.Contains(state.ReasonOf(err), "the product's consent") {
		t.Errorf("a withdrawal for the workspace: %v", err)
	}
	e.mayUse(st, "after a refused withdrawal", everybody)
}

// Whoever enters a token hears whether it is anybody's consent, and whether a withdrawal goes on.
func TestPasteReportsWhatItEnds(t *testing.T) {
	e, _ := newPoolEnv(t, "app_manager")
	consentEnv(t, e, true)
	paste := func(when string, noConsent, still bool) {
		t.Helper()
		c, err := e.st.LocalSetCredential(context.Background(), state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken, Secret: []byte(tokenA)})
		if err != nil || c.NoConsent != noConsent || c.StillWithdrawn != still {
			t.Errorf("%s: %+v, %v", when, c, err)
		}
	}
	paste("no product named", true, false)
	e.withdraw(plannerProduct, 0)
	paste("withdrawn, no product named", true, true)
	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", ManagingApp: "app_manager"}}}); err != nil {
		t.Fatal(err)
	}
	paste("named", false, false)
}
