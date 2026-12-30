package managed_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

type standings struct {
	world
	idn             *store.Identity
	st              *store.Store
	home, run, ordi core.WorkspaceID // the gateway's own, one an app runs, one nobody does
	app             core.AppID
}

func newStandings(t *testing.T) standings {
	t.Helper()
	w := standings{world: newWorld(t)}
	var err error
	if w.st, err = store.Open(t.Context(), w.db.AppDSN, store.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.st.Close)
	if w.idn, err = store.OpenIdentity(t.Context(), w.db.IdentityDSN, w.db.IdentitySchema, store.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.idn.Close)
	w.home = storetest.NewWorkspace(t, w.db, w.st, "home", nil).ID
	w.run = storetest.NewWorkspace(t, w.db, w.st, "run", nil).ID
	w.ordi = storetest.NewWorkspace(t, w.db, w.st, "ordinary", nil).ID
	w.app = w.add(map[managed.Set]tokens.ClientKeys{managed.SetAct: keySet(t, "act-1", "act-2")}).ID
	storetest.Manage(t, w.db, string(w.run), string(w.app))
	return w
}

func (w standings) open() (*managed.Standings, error) {
	return managed.NewStandings(w.Context(), w.st, w.idn, w.home, nil)
}

// A gateway doesn't start on a database of which one side was restored alone, and one that runs notices either side's
// restore.
func TestHistoriesMustAgree(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SameHistory(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, identity := range []bool{true, false} { // the second one makes both the same again, another than at the start
		storetest.SetHistory(t, w.db, identity, "hst_restored")
		if err := s.SameHistory(t.Context()); !errors.Is(err, managed.ErrHistory) {
			t.Fatalf("running, identity side %v: %v", identity, err)
		}
		if _, err := w.open(); errors.Is(err, managed.ErrHistory) != identity {
			t.Fatalf("starting, identity side %v: %v", identity, err)
		}
	}
	// A database that doesn't answer is no other history.
	w.idn.Close()
	if err := s.SameHistory(t.Context()); err == nil || errors.Is(err, managed.ErrHistory) {
		t.Fatalf("unreadable: %v", err)
	}
}

// Kelso's own work in a workspace stops with the app and the workspace, whatever keys are retired, and goes on after. The
// gateway's own workspace is never asked about: a database fault there stops nothing here.
func TestMayUse(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	may := func(when string, wsp core.WorkspaceID, want bool, code problem.Code) {
		t.Helper()
		ok, err := core.MayUse(s.MayUse).Allows(t.Context(), wsp)
		if ok != want || (err != nil) != (code != "") || err != nil && kelso.CodeOf(err) != code {
			t.Errorf("%s: %v %v", when, ok, err)
		}
	}
	may("active", w.run, true, "")
	may("ordinary", w.ordi, true, "")
	may("home", w.home, true, "")
	for _, kid := range []string{"act-1", "act-2"} {
		if _, err := w.reg.RetireKey(t.Context(), w.app, kid); err != nil {
			t.Fatal(err)
		}
	}
	may("every key retired", w.run, true, "")
	storetest.SetManaged(t, w.db, string(w.run), `suspended_by_operator = true`)
	may("suspended", w.run, false, "")
	storetest.SetManaged(t, w.db, string(w.run), `suspended_by_operator = false`)
	if _, err := w.reg.Stop(t.Context(), w.app); err != nil {
		t.Fatal(err)
	}
	may("stopped", w.run, false, "")
	may("another app's stop", w.ordi, true, "")
	if _, err := w.reg.Start(t.Context(), w.app); err != nil {
		t.Fatal(err)
	}
	may("started", w.run, true, "")
	for _, identity := range []bool{true, false} {
		undo := storetest.LoseManager(t, w.db, string(w.run), identity)
		may("one side lost it", w.run, false, problem.CheckUnavailable)
		undo()
	}
	w.idn.Close()
	may("unreadable", w.run, false, problem.CheckUnavailable)
	may("unreadable, home", w.home, true, "")
}

// The number is of the app's stops and the workspace's own together, and a request reads the identity side once.
func TestStandingCountsBothStops(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	at := func() int64 { return s.Standing(t.Context(), w.run).Epoch }
	if n := at(); n != 0 {
		t.Fatalf("at first: %d", n)
	}
	storetest.SetManaged(t, w.db, string(w.run), `stops = 2`)
	if _, err := w.reg.Stop(t.Context(), w.app); err != nil {
		t.Fatal(err)
	}
	if n := at(); n != 3 {
		t.Fatalf("two of the workspace and one of the app: %d", n)
	}
	if _, err := w.reg.Start(t.Context(), w.app); err != nil {
		t.Fatal(err)
	}
	if n := at(); n != 3 {
		t.Fatalf("after the start: %d", n)
	}
	if st := s.Standing(t.Context(), w.ordi); st.App != "" || st.Refusal != nil || st.Epoch != 0 {
		t.Fatalf("ordinary: %+v", st)
	}
	if st := s.Standing(context.Background(), core.WorkspaceID(ids.New(ids.PrefixWorkspace))); st.App != "" || st.Refusal != nil {
		t.Fatalf("a workspace that isn't there: %+v", st)
	}
}
