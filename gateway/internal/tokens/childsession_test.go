package tokens_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// childEnv is a workspace with work sessions and apps written straight to the store, and a minter over fake taints.
type childEnv struct {
	*env
	taints *fakes.Taints
	minter *tokens.ChildSessions
}

func newChildEnv(t *testing.T, withTaints bool) *childEnv {
	e := setup(t)
	c := &childEnv{env: e, taints: &fakes.Taints{Clock: e.clock}}
	cfg := tokens.ChildConfig{Audit: e.audit, Clock: e.clock}
	if withTaints {
		cfg.Taints = c.taints
	}
	c.minter = tokens.NewChildSessions(cfg)
	return c
}

// session stores a work session of the owner at taint.
func (c *childEnv) session(taint core.Taint) core.SessionID {
	c.t.Helper()
	id := ids.New(ids.PrefixSession)
	owner := string(c.owner)
	now := c.clock.Now()
	err := c.st.WithWorkspace(c.ctx, c.wsp, func(q *store.Queries) error {
		_, err := q.InsertWorkSession(c.ctx, store.InsertWorkSessionParams{WorkspaceID: string(c.wsp), ID: id,
			RootPrincipalID: owner, CreatorPrincipalID: &owner, Taint: string(taint), ConfMax: "public", CreatedAt: now,
			ExpiresAt: now.Add(24 * time.Hour)})
		return err
	})
	if err != nil {
		c.t.Fatal(err)
	}
	return core.SessionID(id)
}

// app stores an app registration with a floor.
func (c *childEnv) app(floor core.Taint, status string) core.AppID {
	c.t.Helper()
	id := ids.New(ids.PrefixApp)
	now := c.clock.Now()
	auto := string(core.AutomationInteractive)
	err := c.st.WithWorkspace(c.ctx, c.wsp, func(q *store.Queries) error {
		if err := q.AppInsert(c.ctx, store.AppInsertParams{WorkspaceID: string(c.wsp), ID: id, Name: "Board", ClientID: id,
			RedirectUris: []string{"https://board.test/cb"}, CreatedAt: now}); err != nil {
			return err
		}
		if err := q.AppInsertClient(c.ctx, store.AppInsertClientParams{WorkspaceID: string(c.wsp), AppID: id,
			Jwks: []byte(`{"keys":[]}`), Grants: []string{}, Scopes: []string{}, MaxLevel: "standard", Automation: &auto,
			MintTaintFloor: string(floor), ChangedBy: string(c.owner), CreatedAt: now}); err != nil {
			return err
		}
		if status != "active" {
			return q.AppUpdate(c.ctx, store.AppUpdateParams{WorkspaceID: string(c.wsp), ID: id, Name: "Board",
				RedirectUris: []string{"https://board.test/cb"}, Status: status})
		}
		return nil
	})
	if err != nil {
		c.t.Fatal(err)
	}
	return core.AppID(id)
}

func (c *childEnv) owners(app core.AppID) core.OwnerKey {
	return core.OwnerKey{Root: core.PrincipalID(c.owner), Client: string(app)}
}

func (c *childEnv) mint(parent core.SessionID, app core.AppID, refs ...core.Ref) (core.WorkSession, error) {
	var ws core.WorkSession
	err := c.st.WithWorkspace(c.ctx, c.wsp, func(q *store.Queries) error {
		var err error
		ws, err = c.minter.Mint(c.ctx, q, c.wsp, core.ChildRequest{Parent: parent, Owner: c.owners(app),
			Subject: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(c.owner)}}, App: app, TaintFrom: refs})
		return err
	})
	return ws, err
}

// record gives the owner of app a reference at taint t.
func (c *childEnv) record(app core.AppID, t core.Taint, refs ...core.Ref) {
	c.t.Helper()
	if err := c.taints.Record(c.ctx, nil, c.wsp, c.owners(app), refs, t); err != nil {
		c.t.Fatal(err)
	}
}

func evt() core.Ref { return core.Ref(ids.New(ids.PrefixEvent)) }

func TestChildSessionTaint(t *testing.T) {
	c := newChildEnv(t, true)
	app := c.app(core.TaintBase, "active")
	none := c.app(core.TaintNone, "active")
	injected, trusted, item := evt(), evt(), core.Ref(ids.New(ids.PrefixItem))
	c.record(app, core.TaintHigh, injected)
	c.record(app, core.TaintNone, trusted)
	c.record(app, core.TaintBase, item) // an item the app read through an op carries that read's taint
	c.record(none, core.TaintNone, trusted)

	for _, tc := range []struct {
		name   string
		parent core.Taint
		app    core.AppID
		refs   []core.Ref
		want   core.Taint
	}{
		{"injected event", core.TaintNone, app, []core.Ref{injected}, core.TaintHigh},
		{"trusted events only", core.TaintNone, none, []core.Ref{trusted}, core.TaintNone},
		{"trusted events keep the parent's", core.TaintBase, none, []core.Ref{trusted}, core.TaintBase},
		{"nothing named: the floor", core.TaintNone, app, nil, core.TaintBase},
		{"nothing named: the parent above the floor", core.TaintHigh, app, nil, core.TaintHigh},
		{"an item read through an op", core.TaintNone, none, nil, core.TaintNone},
		{"item reference", core.TaintNone, app, []core.Ref{item}, core.TaintBase},
		{"no app", core.TaintBase, "", nil, core.TaintBase},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws, err := c.mint(c.session(tc.parent), tc.app, tc.refs...)
			if err != nil || ws.Taint != tc.want {
				t.Fatalf("child %+v %v, want %s", ws, err, tc.want)
			}
		})
	}

	// The child is stored under its parent, with the parent's creator and no later expiry.
	parent := c.session(core.TaintNone)
	ws, err := c.mint(parent, app, injected)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.st.WithWorkspace(c.ctx, c.wsp, func(q *store.Queries) error {
		row, err := q.GetWorkSession(c.ctx, string(c.wsp), string(ws.ID))
		if err != nil || row.ParentSessionID == nil || *row.ParentSessionID != string(parent) || row.Taint != "high" ||
			row.CreatorPrincipalID == nil || *row.CreatorPrincipalID != string(c.owner) || row.ExpiresAt.After(c.clock.Now().Add(24*time.Hour)) {
			t.Fatalf("stored child %+v %v", row, err)
		}
		return nil
	})
	tainted := 0
	for _, a := range c.audit.Entries() {
		if a.Event == core.EventSessionTainted {
			tainted++
		}
	}
	if tainted == 0 {
		t.Fatal("no session.tainted entry")
	}

	// The tracker's view of the parent counts when it is higher than the stored one.
	p := c.session(core.TaintNone)
	if err := c.taints.RaiseTo(c.ctx, c.wsp, p, core.TaintHigh); err != nil {
		t.Fatal(err)
	}
	if ws, err := c.mint(p, none); err != nil || ws.Taint != core.TaintHigh {
		t.Fatalf("raised parent: %+v %v", ws, err)
	}
}

func TestChildSessionRefusals(t *testing.T) {
	c := newChildEnv(t, true)
	app := c.app(core.TaintNone, "active")
	other := c.app(core.TaintNone, "active")
	mine, foreign := evt(), evt()
	c.record(app, core.TaintNone, mine)
	c.record(other, core.TaintNone, foreign)
	parent := c.session(core.TaintNone)

	unknown := func(name string, refs ...core.Ref) {
		t.Helper()
		if _, err := c.mint(parent, app, refs...); code(err) != problem.TaintSourceUnknown {
			t.Errorf("%s: %v", name, err)
		}
	}
	unknown("unknown event", evt())
	unknown("another chain's event", foreign)
	unknown("one unknown among known", mine, evt())
	if _, err := c.mint(parent, app, mine); err != nil {
		t.Fatalf("known: %v", err)
	}
	c.clock.Advance(core.ReadTaintTTL + time.Minute)
	parent = c.session(core.TaintNone)
	unknown("expired", mine)

	invalid := func(name string, err error) {
		t.Helper()
		if code(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := c.mint(core.SessionID(ids.New(ids.PrefixSession)), app)
	invalid("unknown parent", err)
	_, err = c.mint(parent, c.app(core.TaintNone, "disabled"))
	invalid("disabled app", err)
	_, err = c.mint(parent, "app_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	invalid("unknown app", err)
	_, err = c.mint(parent, app, "itm_x")
	invalid("malformed ref", err)
	closed := c.session(core.TaintNone)
	_ = c.st.WithWorkspace(c.ctx, c.wsp, func(q *store.Queries) error {
		now := c.clock.Now()
		_, err := q.CloseWorkSession(c.ctx, &now, string(c.wsp), string(closed))
		return err
	})
	_, err = c.mint(closed, app)
	invalid("closed parent", err)
	err = c.st.WithWorkspace(c.ctx, c.wsp, func(q *store.Queries) error {
		_, err := c.minter.Mint(c.ctx, q, c.wsp, core.ChildRequest{Parent: parent,
			Owner: core.OwnerKey{Root: "usr_other", Client: string(app)}, Subject: core.Chain{IDs: []core.PrincipalID{"usr_other"}}})
		return err
	})
	invalid("another user's session", err)

	// Without a TaintTracker no reference can be checked: any reference refuses, none starts at the parent's.
	nt := newChildEnv(t, false)
	p := nt.session(core.TaintBase)
	if _, err := nt.mint(p, "", evt()); code(err) != problem.TaintSourceUnknown {
		t.Fatalf("no tracker, refs: %v", err)
	}
	if ws, err := nt.mint(p, ""); err != nil || ws.Taint != core.TaintBase {
		t.Fatalf("no tracker, no refs: %+v %v", ws, err)
	}
}

// TestChildSessionProperty: a child never starts below its parent, the app's floor or any named reference, and
// starts at exactly the highest of them.
func TestChildSessionProperty(t *testing.T) {
	c := newChildEnv(t, true)
	taints := []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh}
	rank := map[core.Taint]int{core.TaintNone: 0, core.TaintBase: 1, core.TaintHigh: 2}
	apps := map[core.Taint]core.AppID{}
	for _, f := range taints {
		apps[f] = c.app(f, "active")
	}
	// Every parent and floor, with no reference, one of each taint and every pair of taints.
	refSets := [][]core.Taint{nil}
	for _, a := range taints {
		refSets = append(refSets, []core.Taint{a})
		for _, b := range taints {
			refSets = append(refSets, []core.Taint{a, b})
		}
	}
	for _, pt := range taints {
		for _, floor := range taints {
			for _, rts := range refSets {
				checkChild(t, c, pt, floor, apps[floor], rts, rank)
			}
		}
	}
}

func checkChild(t *testing.T, c *childEnv, pt, floor core.Taint, app core.AppID, rts []core.Taint, rank map[core.Taint]int) {
	t.Helper()
	want := pt
	if rank[floor] > rank[want] {
		want = floor
	}
	var refs []core.Ref
	for _, rt := range rts {
		ref := evt()
		c.record(app, rt, ref)
		refs = append(refs, ref)
		if rank[rt] > rank[want] {
			want = rt
		}
	}
	ws, err := c.mint(c.session(pt), app, refs...)
	if err != nil || ws.Taint != want {
		t.Fatalf("parent %s floor %s refs %d: %+v %v, want %s", pt, floor, len(refs), ws, err, want)
	}
}
