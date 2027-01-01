package managed_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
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

// An ordinary workspace has no state of its own. From the moment its deletion is recorded nothing may be used there, except to
// renew what must not act by itself, until that is final, and from then on to end it. Undone, everything goes on.
func TestAnOrdinaryWorkspaceBeingDeleted(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	check := func(when string, wsp core.WorkspaceID, use, keep, end bool) {
		t.Helper()
		if ok, err := s.MayUse(t.Context(), wsp); ok != use || err != nil {
			t.Errorf("%s: using %v %v", when, ok, err)
		}
		if ok, err := s.MayKeep(t.Context(), wsp); ok != keep || err != nil {
			t.Errorf("%s: renewing %v %v", when, ok, err)
		}
		if _, waits, err := s.MayEnd(t.Context(), wsp); (waits == nil) != end || err != nil {
			t.Errorf("%s: ending waits for %v, %v", when, waits, err)
		}
	}
	other := storetest.NewWorkspace(t, w.db, w.st, "another", nil).ID
	if err := w.idn.BeginRemoval(t.Context(), w.ordi, 1, time.Hour, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	check("recorded", w.ordi, false, true, false)
	check("another one", other, true, true, true)
	if r := s.Standing(t.Context(), w.ordi).Refusal; r == nil || r.Code != problem.WorkspaceDeleting || r.Detail != "" || r.Final {
		t.Errorf("refused with %#v", r)
	}
	if err := w.idn.UndoRemoval(t.Context(), w.ordi, 2, nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	check("undone", w.ordi, true, true, true)
	if err := w.idn.BeginRemoval(t.Context(), w.ordi, 3, time.Hour, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	storetest.SetFinal(t, w.db, string(w.ordi))
	check("for good", w.ordi, false, false, true)
	if r := s.Standing(t.Context(), w.ordi).Refusal; r == nil || !r.Final {
		t.Errorf("for good, refused with %#v", r)
	}
	// The workspace's own side names an app that the identity side has lost: nothing is known, so nothing is ended either.
	storetest.LoseManager(t, w.db, string(w.run), true)
	if err := w.idn.BeginRemoval(t.Context(), w.run, 1, time.Hour, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.MayEnd(t.Context(), w.run); kelso.CodeOf(err) != problem.CheckUnavailable {
		t.Errorf("a lost app: ending %v", err)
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
	keep := func(when string, wsp core.WorkspaceID, want bool, code problem.Code) {
		t.Helper()
		ok, err := core.MayUse(s.MayKeep).Allows(t.Context(), wsp)
		if ok != want || (err != nil) != (code != "") || err != nil && kelso.CodeOf(err) != code {
			t.Errorf("renewals, %s: %v %v", when, ok, err)
		}
	}
	end := func(when string, wsp core.WorkspaceID, want bool, code problem.Code) {
		t.Helper()
		_, waits, err := s.MayEnd(t.Context(), wsp)
		if ok := waits == nil && err == nil; ok != want || (err != nil) != (code != "") || err != nil && kelso.CodeOf(err) != code {
			t.Errorf("ending drafts, %s: %v %v", when, waits, err)
		}
	}
	may("active", w.run, true, "")
	end("active", w.run, true, "")
	end("ordinary", w.ordi, true, "")
	keep("active", w.run, true, "")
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
	keep("suspended", w.run, true, "")
	end("suspended", w.run, false, "")
	// Whether a deletion is final is what its record says, and no clock.
	for _, until := range []string{"2200-01-01", "2000-01-01"} {
		storetest.SetManaged(t, w.db, string(w.run), `state = 'deleting', deleted_by = 'by_app', restorable_until = '`+until+`'`)
		may("deleting", w.run, false, "")
		keep("deleting, restorable until "+until, w.run, true, "")
		end("suspended, then deleting, restorable until "+until, w.run, false, "")
		undo := storetest.SetFinal(t, w.db, string(w.run))
		may("deleting for good", w.run, false, "")
		keep("deleting for good, restorable until "+until, w.run, false, "")
		end("suspended, then deleting for good, restorable until "+until, w.run, true, "")
		undo()
	}
	storetest.SetManaged(t, w.db, string(w.run), `suspended_by_operator = false, state = 'creating', deleted_by = NULL, restorable_until = NULL`)
	keep("creating", w.run, false, "")
	storetest.SetManaged(t, w.db, string(w.run), `state = 'active'`)
	if _, err := w.reg.Stop(t.Context(), w.app); err != nil {
		t.Fatal(err)
	}
	may("stopped", w.run, false, "")
	keep("stopped", w.run, true, "")
	may("another app's stop", w.ordi, true, "")
	if _, err := w.reg.Start(t.Context(), w.app); err != nil {
		t.Fatal(err)
	}
	may("started", w.run, true, "")
	if n, ok, err := s.InUse(t.Context(), w.run); n.Stops != 1 || n.Narrowings != 0 || !ok || err != nil {
		t.Errorf("the number of stops with the answer: %+v %v %v", n, ok, err)
	}
	for _, identity := range []bool{true, false} {
		undo := storetest.LoseManager(t, w.db, string(w.run), identity)
		may("one side lost it", w.run, false, problem.CheckUnavailable)
		keep("one side lost it", w.run, false, problem.CheckUnavailable)
		end("one side lost it", w.run, false, problem.CheckUnavailable)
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

// The live check carries the app's ceiling as it is, each part in its place. A workspace no app runs has none, and one whose
// two sides disagree gets an error, never the answer that it has none.
func TestStandingCarriesTheCeiling(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	const ask, allow = core.OutcomeAsk, core.OutcomeAllow
	shut := managed.Ceiling{Automation: core.AutomationInteractive, MintTaintFloor: core.TaintNone, Steering: "ask", UsersPerHour: 1,
		DestructionsPerHour: 1, Scopes: []string{core.ScopeOpsRead}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"},
		Loosest: managed.Loosest{Read: ask, Write: ask, Outward: ask, HighRisk: ask}}
	base := core.AppCeiling{Scopes: shut.Scopes, Connectors: shut.Connectors, Operations: shut.Operations, Read: ask, Write: ask,
		Outward: ask, HighRisk: ask}
	for name, c := range map[string]struct {
		set  func(*managed.Ceiling)
		want func(*core.AppCeiling)
	}{
		"nothing open": {func(*managed.Ceiling) {}, func(*core.AppCeiling) {}},
		"raw requests": {func(c *managed.Ceiling) { c.RawHTTP = true }, func(c *core.AppCeiling) { c.RawHTTP = true }},
		"raw graphql":  {func(c *managed.Ceiling) { c.RawGraphQL = true }, func(c *core.AppCeiling) { c.RawGraphQL = true }},
		"mcp tools":    {func(c *managed.Ceiling) { c.MCPTools = true }, func(c *core.AppCeiling) { c.MCPTools = true }},
		"steering off": {func(c *managed.Ceiling) { c.Steering = "off" }, func(c *core.AppCeiling) { c.SteeringOff = true }},
		"read":         {func(c *managed.Ceiling) { c.Loosest.Read = allow }, func(c *core.AppCeiling) { c.Read = allow }},
		"write":        {func(c *managed.Ceiling) { c.Loosest.Write = allow }, func(c *core.AppCeiling) { c.Write = allow }},
		"outward":      {func(c *managed.Ceiling) { c.Loosest.Outward = allow }, func(c *core.AppCeiling) { c.Outward = allow }},
		"high risk":    {func(c *managed.Ceiling) { c.Loosest.HighRisk = allow }, func(c *core.AppCeiling) { c.HighRisk = allow }},
	} {
		a, err := w.reg.SetCeiling(t.Context(), w.app, func(to *managed.Ceiling) { *to = shut; c.set(to) })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := base
		c.want(&want)
		if got, err := s.Ceiling(t.Context(), w.run); err != nil || got == nil || !reflect.DeepEqual(*got, want) {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, want)
		}
		if n, may, err := s.InUse(t.Context(), w.run); n.Narrowings != a.Narrowings || !may || err != nil {
			t.Errorf("%s: own work begins under %+v %v %v, want %d", name, n, may, err, a.Narrowings)
		}
	}
	for name, wsp := range map[string]core.WorkspaceID{"ordinary": w.ordi, "home": w.home} {
		if got, err := s.Ceiling(t.Context(), wsp); got != nil || err != nil {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	for _, identity := range []bool{true, false} {
		undo := storetest.LoseManager(t, w.db, string(w.run), identity)
		if got, err := s.Ceiling(t.Context(), w.run); got != nil || kelso.CodeOf(err) != problem.CheckUnavailable {
			t.Errorf("one side lost it, identity side %v: %+v %v", identity, got, err)
		}
		undo()
	}
}

// The live check waits for a connection in its workspace's line, so one workspace's requests hold up neither another's nor a
// sign-in, which waits in the line of no workspace.
func TestStandingWaitsInItsWorkspacesLine(t *testing.T) {
	w := newStandings(t)
	idn, err := store.OpenIdentity(t.Context(), w.db.IdentityDSN, w.db.IdentitySchema, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	s, err := managed.NewStandings(t.Context(), w.st, idn, w.home, nil)
	if err != nil {
		t.Fatal(err)
	}
	held, release := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := idn.WithIdentity(t.Context(), func(*identitydb.Queries) error { close(held); <-release; return nil }); err != nil {
			t.Error(err)
		}
	})
	<-held
	const busy = 20
	var mu sync.Mutex
	var order []string
	wait := func(line, name string, f func()) {
		before := idn.Waiting()[line]
		wg.Go(func() {
			f()
			mu.Lock()
			defer mu.Unlock()
			order = append(order, name)
		})
		for end := time.Now().Add(4 * time.Second); idn.Waiting()[line] == before; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s doesn't wait in the line %q: %v", name, line, idn.Waiting())
			}
		}
	}
	for range busy {
		wait(string(w.run), "busy", func() { s.Standing(t.Context(), w.run) })
	}
	wait(string(w.ordi), "other", func() {
		if st := s.Standing(t.Context(), w.ordi); st.Refusal != nil {
			t.Error(st.Refusal)
		}
	})
	wait("", "sign-in", func() {
		if err := idn.WithIdentity(t.Context(), func(*identitydb.Queries) error { return nil }); err != nil {
			t.Error(err)
		}
	})
	free()
	wg.Wait()
	for _, name := range []string{"other", "sign-in"} {
		if at := slices.Index(order, name); at > busy/2 {
			t.Errorf("%s came after %d of the busy workspace: %v", name, at, order)
		}
	}
}

// The home workspace is never managed, and a fault of the identity side never touches it: it isn't asked.
func TestHomeAsksNothing(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	w.idn.Close()
	if st := s.Standing(t.Context(), w.home); st.Refusal != nil || st.App != "" {
		t.Errorf("home: %+v", st)
	}
	if st := s.Standing(t.Context(), w.run); st.Refusal == nil || st.Refusal.Code != problem.CheckUnavailable {
		t.Errorf("a managed workspace: %+v", st)
	}
}

// An app in a state this gateway doesn't know, such as one a newer gateway wrote, is as good as stopped.
func TestUnknownAppStatusIsAStop(t *testing.T) {
	w := newStandings(t)
	s, err := w.open()
	if err != nil {
		t.Fatal(err)
	}
	storetest.SetAppStatus(t, w.db, "resting")
	if st := s.Standing(t.Context(), w.run); st.Refusal == nil || st.Refusal.Code != problem.AppStopped {
		t.Errorf("%+v", st)
	}
}
