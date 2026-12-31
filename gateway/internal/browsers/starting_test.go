package browsers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// pretend is a provider in memory. What it does with a start is up to the test.
type pretend struct {
	mu      sync.Mutex
	longest time.Duration
	now     func() time.Time
	// start decides about each start: whether the browser runs, and what the answer is.
	start  func(Run) (runs bool, err error)
	list   error  // of Find
	beside bool   // the browser comes with the error of its start
	asks   func() // before Account answers
	begun  []Start
	asked  []Run
	runs   []Browser
	hangs  chan struct{} // while it is open, every start waits
	inside chan struct{} // gets one for each start that waits
}

func (f *pretend) Account(_ context.Context, _ core.WorkspaceID, _ core.ConnectionID, profile string) (string, error) {
	if f.asks != nil {
		f.asks()
	}
	if strings.HasPrefix(profile, "none") {
		return "", kelso.New(problem.NotFound, "the provider's profile")
	}
	return "project", nil
}

func (f *pretend) Start(ctx context.Context, r Run, s Start) (Browser, error) {
	if f.hangs != nil {
		f.inside <- struct{}{}
		select {
		case <-f.hangs:
		case <-ctx.Done():
			return Browser{}, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked, f.begun = append(f.asked, r), append(f.begun, s)
	runs, err := true, error(nil)
	if f.start != nil {
		runs, err = f.start(r)
	}
	b := Browser{ID: "browser-" + r.ID, Namespace: r.Namespace, Run: r.ID, Profile: s.Profile, Started: f.now()}
	if runs {
		f.runs = append(f.runs, b)
	}
	if err != nil && !f.beside {
		return Browser{}, err
	}
	return b, err
}

func (f *pretend) Find(_ context.Context, r Run) (out []Browser, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.runs), f.list
}

func (f *pretend) Longest() time.Duration { return f.longest }

func (f *pretend) sent() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

// errLost is a start whose answer never came.
var errLost = errors.New("no answer")

// provided is a world with a shared provider, and with the profile "shop" at it that everybody opens without asking.
func provided(t *testing.T) (w *world, f *pretend, con string) {
	t.Helper()
	w = testWorld(t)
	f = &pretend{longest: 6 * time.Hour, now: w.clock.Now}
	w.cfg.Providers = map[string]Provider{"acme": f}
	w.restart()
	w.rules(allowed, "shop")
	w.connect("acme", "")
	con, err := w.at("shop", "external")
	if err != nil {
		t.Fatal(err)
	}
	return w, f, con
}

// connect makes the provider's connection, a personal one for an owner.
func (w *world) connect(label, owner string) {
	w.Helper()
	scope, by := "shared", "NULL"
	if owner != "" {
		scope, by = "personal", "'"+owner+"'"
	}
	w.exec("INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%s', '%s', 'default') ON CONFLICT DO NOTHING", w.wsp, ids.New(ids.PrefixBrokerGroup))
	w.exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, status, origin, owner_user_id, broker_group_id)
	  SELECT workspace_id, '%s', '%s', 'acme', 1, '%s', 'active', 'tunnel', %s, id FROM broker_groups WHERE workspace_id = '%s' LIMIT 1`,
		ids.New(ids.PrefixConnection), label, scope, by, w.wsp)
}

func (w *world) at(label, external string) (string, error) {
	con, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: label, Provider: "acme", External: external})
	return string(con), err
}

// open asks for a session in the profile "shop", and waits until its start is over.
func (w *world) open(p core.Principal) string {
	w.Helper()
	o, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil || o.Approval != nil {
		w.Fatalf("%+v, %v", o, err)
	}
	w.s().starts.Wait()
	return o.Session
}

// round lets time pass and does what is due.
func (w *world) round(after time.Duration) {
	w.Helper()
	w.clock.Advance(after)
	if err := errors.Join(w.s().Sweep(w.ctx), w.s().Round(w.ctx)); err != nil {
		w.Fatal(err)
	}
	w.s().starts.Wait()
}

// runs are the stored runs of a profile as "state" or "state held", oldest first.
func (w *world) runs(con string) []string {
	w.Helper()
	return storetest.Column(w.T, w.db, `SELECT state || CASE WHEN holds THEN ' held' ELSE '' END FROM browser_runs WHERE connection_id = $1 ORDER BY number`, con)
}

func (w *world) has(con string, want ...string) {
	w.Helper()
	if got := w.runs(con); !slices.Equal(got, want) {
		w.Errorf("the runs are %q, want %q", got, want)
	}
}

func TestProviderStarts(t *testing.T) {
	w, f, con := provided(t)
	p := w.agent(w.owner.ID)
	id := w.open(p)
	w.isOver(id, stateReady, "")
	w.has(con, "running held")
	if f.sent() != 1 {
		t.Fatalf("%d starts", f.sent())
	}
	r, s := f.asked[0], f.begun[0]
	if r.Namespace != namespaceOf(w.wsp) || r.Session != id || r.Root != w.owner.ID || ids.Check(ids.PrefixBrowserRun, r.ID) != nil {
		t.Errorf("asked with %+v", r)
	}
	if s.Profile != "external" || s.Limit != time.Hour+MaxUnused {
		t.Errorf("started with %+v", s)
	}
	if end := w.wanted(con).LeaseEnd; end == nil || !end.Equal(w.clock.Now().Add(time.Hour+MaxUnused)) {
		t.Errorf("its time ends at %v", end)
	}
	next := w.open(w.agent(w.owner.ID))
	w.isOver(next, stateWaiting, "")

	// Its time is over, and its browser may still run: nobody else gets the profile.
	w.round(2 * time.Hour)
	w.isOver(id, stateEnding, "time_up")
	w.has(con, "ending held")
	w.isOver(next, stateEnded, "waited_too_long")
	w.open(w.agent(w.owner.ID))
	if f.sent() != 1 {
		t.Error("a second browser was started beside one that may still run")
	}
}

// Who has lost access while waiting gets no browser.
func TestProviderStartsNothingWithoutAccess(t *testing.T) {
	w, f, con := provided(t)
	first, second := w.agent(w.owner.ID), w.agent(w.owner.ID)
	f.start = func(Run) (bool, error) { return false, ErrNotSent }
	id, waits := w.open(first), w.open(second)
	w.revoke(first)
	f.start = nil
	w.round(2 * notSentPause)
	w.isOver(id, stateEnded, "access_ended")
	w.isOver(waits, stateReady, "")
	w.has(con, "refused", "running held")
	if f.asked[1].Session != waits {
		t.Errorf("started for %s", f.asked[1].Session)
	}
}

// Without an answer the start is never sent again, by no gateway. The profile stays taken, and the browser that turns up is
// the session's.
func TestStartWithoutAnAnswer(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, errLost }
	id := w.open(w.agent(w.owner.ID))
	w.isOver(id, stateWaiting, "")
	w.has(con, "unclear held")

	first := w.s()
	w.restart()
	for range 20 {
		w.clock.Advance(time.Minute)
		var both sync.WaitGroup
		for _, s := range []*Service{first, w.s()} {
			both.Go(func() {
				if err := s.Round(w.ctx); err != nil {
					t.Error(err)
				}
			})
		}
		both.Wait()
	}
	w.has(con, "unclear held")
	if f.sent() != 1 {
		t.Fatalf("sent %d times", f.sent())
	}

	// Others are listed too. Only the one with every mark right is this start's.
	r := f.asked[0]
	mine := Browser{ID: "late", Namespace: r.Namespace, Run: r.ID, Profile: "external", Started: w.clock.Now()}
	for name, change := range map[string]func(*Browser){
		"another kelso's":                  func(b *Browser) { b.Namespace = "kelso-other" },
		"another start's":                  func(b *Browser) { b.Run = ids.New(ids.PrefixBrowserRun) },
		"another profile's":                func(b *Browser) { b.Profile = "other" },
		"one without an id":                func(b *Browser) { b.ID = "" },
		"one whose id changes the address": func(b *Browser) { b.ID = "a/../b" },
	} {
		b := mine
		change(&b)
		f.runs = []Browser{b}
		w.round(longestPause)
		if got := w.runs(con); !slices.Equal(got, []string{"unclear held"}) {
			t.Fatalf("%s was taken for it: %q", name, got)
		}
	}
	f.runs = append(f.runs, mine)
	w.round(longestPause)
	w.isOver(id, stateReady, "")
	w.has(con, "running held")
}

// A browser that turns up for a session that is over isn't used, and holds the profile until it has ended.
func TestStartThatNobodyWaitsFor(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return true, errLost }
	p := w.agent(w.owner.ID)
	id := w.open(p)
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	w.isOver(id, stateEnding, "closed")
	next := w.open(w.agent(w.owner.ID))
	w.round(firstLook)
	w.has(con, "ending held")
	w.isOver(id, stateEnding, "closed")
	w.isOver(next, stateWaiting, "")
	if f.sent() != 1 {
		t.Errorf("%d starts", f.sent())
	}
}

// A gateway that stops between storing a start and its answer leaves one that nobody knows about. Another one looks for it
// and doesn't send it.
func TestGatewayStopsWhileItStarts(t *testing.T) {
	for _, arrived := range []bool{true, false} {
		t.Run(fmt.Sprintf("arrived %v", arrived), func(t *testing.T) {
			w, f, con := provided(t)
			f.hangs, f.inside = make(chan struct{}), make(chan struct{}, 1)
			o, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("shop"))
			if err != nil {
				t.Fatal(err)
			}
			<-f.inside
			stopped := w.s()
			w.restart()
			if arrived {
				f.runs = []Browser{{ID: "b", Namespace: namespaceOf(w.wsp), Run: w.one("SELECT id FROM browser_runs"), Profile: "external"}}
			}
			w.round(claimTime / 2)
			w.has(con, "sending held") // the other one may still be at it
			w.round(claimTime / 2)
			if arrived {
				w.has(con, "running held")
				w.isOver(o.Session, stateReady, "")
			} else {
				w.has(con, "unclear held")
			}
			if f.sent() != 0 {
				t.Error("sent again")
			}
			f.start = func(Run) (bool, error) { return false, ErrRefused } // its answer, much too late
			close(f.hangs)
			stopped.starts.Wait()
			if arrived {
				w.has(con, "running held") // what was found counts
				w.isOver(o.Session, stateReady, "")
			} else {
				w.has(con, "refused") // certainly not started, so the profile is free at once
				w.isOver(o.Session, stateEnded, "browser_failed")
			}
		})
	}
}

func (w *world) one(sql string) string {
	w.Helper()
	got := storetest.Column(w.T, w.db, sql)
	if len(got) != 1 {
		w.Fatalf("%d rows: %s", len(got), sql)
	}
	return got[0]
}

// What was certainly not started may be started again. A refusal ends the session, so that it isn't repeated for ever.
func TestStartThatWasRefused(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, ErrNotSent }
	id := w.open(w.agent(w.owner.ID))
	w.isOver(id, stateWaiting, "")
	w.round(notSentPause / 2)
	if f.sent() != 1 {
		t.Errorf("%d starts at once", f.sent())
	}
	f.start = func(Run) (bool, error) { return false, fmt.Errorf("%w: no credit", ErrRefused) }
	w.round(notSentPause)
	w.isOver(id, stateEnded, "browser_failed")
	w.has(con, "refused", "refused")
	f.start = nil
	w.isOver(w.open(w.agent(w.owner.ID)), stateReady, "")
}

// An unclear start frees its profile only after the time limit it asked for and an hour, and only by a complete search from
// after that. Where somebody chose to wait, or where the provider has no limit, only a person does.
func TestUnclearStartFreesTheProfile(t *testing.T) {
	const limit = time.Hour + MaxUnused
	for name, c := range map[string]struct {
		workspace, profile string // the choices, "" for none
		longest            time.Duration
		frees              bool
	}{
		"by itself":                    {longest: 6 * time.Hour, frees: true},
		"the workspace waits":          {workspace: "wait", longest: 6 * time.Hour},
		"the profile waits":            {profile: "wait", longest: 6 * time.Hour},
		"only the workspace waits":     {workspace: "wait", profile: "free", longest: 6 * time.Hour, frees: true},
		"the provider has no limit":    {},
		"no limit, and freed is asked": {workspace: "free", profile: "free"},
	} {
		t.Run(name, func(t *testing.T) {
			w, f, con := provided(t)
			f.longest = c.longest
			if c.workspace != "" {
				w.exec("UPDATE workspaces SET browser_unclear_start = '%s'", c.workspace)
			}
			if c.profile != "" {
				w.exec("UPDATE browser_profiles SET unclear_start = '%s'", c.profile)
			}
			f.start = func(Run) (bool, error) { return false, errLost }
			id := w.open(w.agent(w.owner.ID))
			w.round(limit + lateStart - time.Second)
			w.has(con, "unclear held")
			w.isOver(id, stateEnding, "waited_too_long")
			next := w.open(w.agent(w.owner.ID))

			f.list = errors.New("a page of the list is missing")
			w.round(2 * longestPause)
			w.has(con, "unclear held")

			f.list, f.start = nil, nil
			w.round(longestPause)
			if !c.frees {
				w.has(con, "unclear held")
				w.isOver(next, stateWaiting, "")
				if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
					t.Fatal(err)
				}
				w.s().starts.Wait()
			}
			w.has(con, "freed", "running held")
			w.isOver(id, stateEnded, "waited_too_long")
			w.isOver(next, stateReady, "")
			var by []any
			for _, e := range w.audit.Entries() {
				if e.Event == EventProfileFreed {
					by = append(by, e.Fields["actor"])
				}
			}
			if want := map[bool]any{true: nil, false: string(w.owner.ID)}[c.frees]; len(by) != 1 || by[0] != want {
				t.Errorf("the log says it was freed by %v", by)
			}
		})
	}
}

func TestFree(t *testing.T) {
	w, f, con := provided(t)
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Roles, bob.Chain = []string{store.RoleMember}, core.Chain{IDs: []core.PrincipalID{bob.ID}}
	w.refused(w.s().Free(w.ctx, w.owner, "shop"), problem.Conflict)

	f.start = func(Run) (bool, error) { return false, errLost }
	agent := w.agent(w.owner.ID)
	id := w.open(agent)
	w.refused(w.s().Free(w.ctx, bob, "shop"), problem.PolicyDenied)
	w.refused(w.s().Free(w.ctx, agent, "shop"), problem.PolicyDenied)
	w.refused(w.s().Free(w.ctx, w.owner, "none"), problem.NotFound)
	w.has(con, "unclear held")

	// The session that waits gets another start.
	f.start = nil
	if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
		t.Fatal(err)
	}
	w.round(notSentPause)
	w.has(con, "freed", "running held")
	w.isOver(id, stateReady, "")
	w.refused(w.s().Free(w.ctx, w.owner, "shop"), problem.Conflict) // that one certainly runs
}

// A provider that doesn't answer holds up neither the database nor another profile.
func TestProviderThatHangs(t *testing.T) {
	w, f, _ := provided(t)
	if _, err := w.at("other", "external-2"); err != nil {
		t.Fatal(err)
	}
	w.rules(`{version: 1, connections: {shop: {}, other: {}}, permissions: {shortcut: approve-writes, services: {
	  shop: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}},
	  other: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}}}}}`)
	f.hangs, f.inside = make(chan struct{}), make(chan struct{}, 2)
	p := w.agent(w.owner.ID)
	for _, profile := range []string{"shop", "other"} {
		o, err := w.s().Request(w.ctx, p, request(profile))
		if err != nil {
			t.Fatal(err)
		}
		<-f.inside
		if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.State != stateWaiting {
			t.Errorf("%+v, %v", got, err)
		}
	}
	close(f.hangs)
	w.s().starts.Wait()
}

func TestConnectAProvidersProfile(t *testing.T) {
	w, f, _ := provided(t)
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Roles, bob.Chain = []string{store.RoleMember}, core.Chain{IDs: []core.PrincipalID{bob.ID}}
	w.connect("mine", string(w.owner.ID))
	good := Profile{Label: "new", Provider: "acme", External: "external-2"}
	for name, c := range map[string]struct {
		p    core.Principal
		with func(*Profile)
		want problem.Code
	}{
		"an agent":                       {w.agent(w.owner.ID), func(*Profile) {}, problem.PolicyDenied},
		"a member":                       {bob, func(p *Profile) { p.Personal = true }, problem.PolicyDenied},
		"somebody else's provider":       {bob, func(p *Profile) { p.Provider, p.Personal = "mine", true }, problem.NotFound},
		"shared, at one's own provider":  {w.owner, func(p *Profile) { p.Provider = "mine" }, problem.InvalidInput},
		"no such provider":               {w.owner, func(p *Profile) { p.Provider = "none" }, problem.NotFound},
		"another profile as provider":    {w.owner, func(p *Profile) { p.Provider = "shop" }, problem.NotFound},
		"a host too":                     {w.owner, func(p *Profile) { p.Host = w.host }, problem.InvalidInput},
		"a list of sites":                {w.owner, func(p *Profile) { p.Hosts = []string{"a.example"} }, problem.InvalidInput},
		"not there":                      {w.owner, func(p *Profile) { p.External = "none" }, problem.NotFound},
		"an id that changes the address": {w.owner, func(p *Profile) { p.External = "../sessions" }, problem.InvalidInput},
		"connected already":              {w.owner, func(p *Profile) { p.External = "external" }, problem.Conflict},
	} {
		in := good
		c.with(&in)
		if _, err := w.s().CreateProfile(w.ctx, c.p, in); err == nil {
			t.Errorf("%s: made", name)
		} else if kelso.CodeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	if n := w.count("browser_profiles"); n != 1 {
		t.Errorf("%d profiles", n)
	}
	f.asks = func() { w.exec("UPDATE connections SET status = 'disabled' WHERE label = 'acme'") }
	if _, err := w.s().CreateProfile(w.ctx, w.owner, good); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("at a provider that was disabled meanwhile: %v", err)
	}
	f.asks = nil
	good.Provider, good.Personal = "mine", true
	if _, err := w.s().CreateProfile(w.ctx, w.owner, good); err != nil {
		t.Errorf("one's own at one's own: %v", err)
	}
}

// A profile that is given up while a browser may still write it could be connected again, and get a second browser.
func TestAProfileWithABrowserIsNotGivenUp(t *testing.T) {
	w, f, con := provided(t)
	release := func(want string) {
		t.Helper()
		if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			return q.BrowserProfileRelease(w.ctx, w.clock.Now(), string(w.wsp), con)
		}); err != nil {
			t.Fatal(err)
		}
		if n := w.one("SELECT count(released_at)::text FROM browser_profiles"); n != want {
			t.Errorf("%s given up, want %s", n, want)
		}
	}
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	release("0")
	if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
		t.Fatal(err)
	}
	release("1")
}

// An answer that names a browser says that there is one, whatever else it says.
func TestStartThatWasRefusedWithABrowser(t *testing.T) {
	w, f, con := provided(t)
	f.start, f.beside = func(Run) (bool, error) { return true, ErrRefused }, true
	w.isOver(w.open(w.agent(w.owner.ID)), stateReady, "")
	w.has(con, "running held")
}
