package managed_test

import (
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

type world struct {
	*testing.T
	reg *managed.Registry
	fix *team.T
	db  *testkit.DB
}

func newWorld(t *testing.T) world {
	t.Helper()
	db := testkit.NewMigratedDB(t, migrations.FS)
	idn, err := store.OpenIdentity(t.Context(), db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	reg, err := managed.New(managed.Config{Identity: idn, Home: core.WorkspaceID(ids.New(ids.PrefixWorkspace)),
		Connectors: []string{"github", "slack"}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return world{t, reg, team.New(t, db), db}
}

func keySet(t *testing.T, kids ...string) tokens.ClientKeys {
	t.Helper()
	var keys []map[string]string
	for _, kid := range kids {
		j := tokenstest.NewES256().JWK()
		j["kid"] = kid
		keys = append(keys, j)
	}
	return parse(t, keys...)
}

func parse(t *testing.T, keys ...map[string]string) tokens.ClientKeys {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	k, err := tokens.ParseClientJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ceiling() managed.Ceiling {
	return managed.Ceiling{Automation: core.AutomationInteractive, MintTaintFloor: core.TaintNone, Steering: "off",
		Scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"},
		Loosest: managed.Loosest{Read: core.OutcomeAllow, Write: core.OutcomeAllow, Outward: core.OutcomeAllow, HighRisk: core.OutcomeAsk},
		RawHTTP: true, UsersPerHour: 100, DestructionsPerHour: managed.Unlimited}
}

func (w world) add(keys map[managed.Set]tokens.ClientKeys) managed.App {
	w.Helper()
	a, err := w.reg.Add(w.Context(), "Board", ceiling(), keys)
	if err != nil {
		w.Fatal(err)
	}
	return a
}

func want(t *testing.T, err error, code problem.Code) {
	t.Helper()
	if kelso.CodeOf(err) != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

// What the operator has to state isn't assumed, and a ceiling never names what doesn't exist.
func TestAddRefusesWhatIsNotStated(t *testing.T) {
	w := newWorld(t)
	for name, edit := range map[string]func(*managed.Ceiling){
		"automation":          func(c *managed.Ceiling) { c.Automation = "" },
		"mint_taint_floor":    func(c *managed.Ceiling) { c.MintTaintFloor = "" },
		"user limit":          func(c *managed.Ceiling) { c.UsersPerHour = 0 },
		"destruction limit":   func(c *managed.Ceiling) { c.DestructionsPerHour = 0 },
		"negative limit":      func(c *managed.Ceiling) { c.UsersPerHour = -2 },
		"loosest":             func(c *managed.Ceiling) { c.Loosest.Outward = "" },
		"steering":            func(c *managed.Ceiling) { c.Steering = "" },
		"admin scope":         func(c *managed.Ceiling) { c.Scopes = []string{core.ScopeAdminConnections} },
		"connector":           func(c *managed.Ceiling) { c.Connectors = []string{"github", "nowhere"} },
		"everything":          func(c *managed.Ceiling) { c.Operations = []string{"*"} },
		"connector's pattern": func(c *managed.Ceiling) { c.Operations = []string{"slack.*"} },
		"half a name":         func(c *managed.Ceiling) { c.Operations = []string{"github.iss*"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := ceiling()
			edit(&c)
			_, err := w.reg.Add(t.Context(), "Board", c, nil)
			want(t, err, problem.InvalidInput)
		})
	}
	_, err := w.reg.Add(t.Context(), "Bo\u202eard", ceiling(), nil)
	want(t, err, problem.InvalidInput)
	if apps, err := w.reg.List(t.Context()); err != nil || len(apps) != 0 {
		t.Fatalf("something was stored: %+v %v", apps, err)
	}
}

// The number of a stop only grows: a start leaves it, so what waited under an earlier number stays recognisable.
func TestStopNumberSurvivesTheStart(t *testing.T) {
	w := newWorld(t)
	id := w.add(nil).ID
	for i, step := range []struct {
		do      func() (managed.App, error)
		stopped bool
		stops   int64
	}{
		{func() (managed.App, error) { return w.reg.Start(t.Context(), id) }, false, 0},
		{func() (managed.App, error) { return w.reg.Stop(t.Context(), id) }, true, 1},
		{func() (managed.App, error) { return w.reg.Stop(t.Context(), id) }, true, 1},
		{func() (managed.App, error) { return w.reg.Start(t.Context(), id) }, false, 1},
		{func() (managed.App, error) { return w.reg.Stop(t.Context(), id) }, true, 2},
	} {
		if a, err := step.do(); err != nil || a.Stopped != step.stopped || a.Stops != step.stops {
			t.Fatalf("step %d: %+v %v", i, a, err)
		}
	}
	_, err := w.reg.Stop(t.Context(), core.AppID(ids.New(ids.PrefixApp)))
	want(t, err, problem.NotFound)
	events := w.fix.Scalar(`SELECT string_agg(entry->>'event', ' ' ORDER BY id) FROM ` + w.fix.Ident("audit_outbox")).(string)
	if events != "managing_app.added managing_app.stopped managing_app.started managing_app.stopped" {
		t.Fatalf("audited: %s", events) // a repeat is no change
	}
}

// A set holds two working keys, also when two hosts add one at the same time.
func TestTwoKeysPerSet(t *testing.T) {
	w := newWorld(t)
	_, err := w.reg.Add(t.Context(), "Board", ceiling(), map[managed.Set]tokens.ClientKeys{managed.SetAct: keySet(t, "1", "2", "3")})
	want(t, err, problem.Conflict)
	a := w.add(map[managed.Set]tokens.ClientKeys{managed.SetManage: keySet(t, "m1"), managed.SetAct: keySet(t, "a1")})
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		k := keySet(t, "new"+string(rune('0'+i)))
		wg.Go(func() { _, errs[i] = w.reg.AddKey(t.Context(), a.ID, managed.SetAct, k) })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
			continue
		}
		want(t, err, problem.Conflict)
	}
	if ok != 1 {
		t.Fatalf("%d of 4 keys were added beside the first", ok)
	}
	if _, err := w.reg.AddKey(t.Context(), a.ID, managed.SetManage, keySet(t, "m2")); err != nil { // the other set has its own room
		t.Fatal(err)
	}
}

// A retired key is gone for good: neither its kid nor the key itself comes back, in either set or in another app.
func TestRetiredKeyNeverComesBack(t *testing.T) {
	w := newWorld(t)
	j := tokenstest.NewES256().JWK()
	named := func(kid string) tokens.ClientKeys {
		k := map[string]string{"kid": kid}
		for n, v := range j {
			k[n] = v
		}
		return parse(t, k)
	}
	a := w.add(map[managed.Set]tokens.ClientKeys{managed.SetAct: named("k1")})
	other := w.add(nil)
	a, err := w.reg.RetireKey(t.Context(), a.ID, "k1")
	if err != nil || len(a.Keys) != 1 || a.Keys[0].Retired == nil {
		t.Fatalf("%+v %v", a, err)
	}
	when := *a.Keys[0].Retired
	if a, err = w.reg.RetireKey(t.Context(), a.ID, "k1"); err != nil || !a.Keys[0].Retired.Equal(when) {
		t.Fatalf("retired again: %+v %v", a, err)
	}
	for name, try := range map[string]func() (managed.App, error){
		"the key under a new kid": func() (managed.App, error) { return w.reg.AddKey(t.Context(), a.ID, managed.SetAct, named("k2")) },
		"in the other set":        func() (managed.App, error) { return w.reg.AddKey(t.Context(), a.ID, managed.SetManage, named("k3")) },
		"in another app":          func() (managed.App, error) { return w.reg.AddKey(t.Context(), other.ID, managed.SetAct, named("k1")) },
		"a new key, the old kid":  func() (managed.App, error) { return w.reg.AddKey(t.Context(), a.ID, managed.SetAct, keySet(t, "k1")) },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := try()
			want(t, err, problem.Conflict)
		})
	}
	_, err = w.reg.RetireKey(t.Context(), a.ID, "nothing")
	want(t, err, problem.NotFound)
}

// Only a change that takes something away raises the number a late clean-up goes by.
func TestNarrowingIsNumbered(t *testing.T) {
	w := newWorld(t)
	id := w.add(nil).ID
	for i, step := range []struct {
		edit func(*managed.Ceiling)
		less bool
	}{
		{func(c *managed.Ceiling) { slices.Reverse(c.Scopes) }, false},
		{func(c *managed.Ceiling) { c.Operations = []string{"github.*"} }, false},
		{func(c *managed.Ceiling) { c.Operations = []string{"github.issue.*"} }, true},
		{func(c *managed.Ceiling) { c.Operations = []string{"github.issue.get", "github.issue.*"} }, false},
		{func(c *managed.Ceiling) { c.Operations = []string{"github.issue.*"} }, false},
		{func(c *managed.Ceiling) { c.Connectors = append(c.Connectors, "slack") }, false},
		{func(c *managed.Ceiling) { c.Connectors = []string{"github"} }, true},
		{func(c *managed.Ceiling) { c.Scopes = []string{core.ScopeOpsRead} }, true},
		{func(c *managed.Ceiling) { c.RawHTTP = false }, true},
		{func(c *managed.Ceiling) { c.Loosest.Outward = core.OutcomeAsk }, true},
		{func(c *managed.Ceiling) { c.Loosest.Outward = core.OutcomeAllow }, false},
		{func(c *managed.Ceiling) { c.Steering = "ask" }, true},
		{func(c *managed.Ceiling) { c.MintTaintFloor = core.TaintBase }, true},
		{func(c *managed.Ceiling) { c.UsersPerHour = 1 }, false},
	} {
		before, err := w.reg.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		a, err := w.reg.SetCeiling(t.Context(), id, step.edit)
		if err != nil || (a.Narrowings > before.Narrowings) != step.less {
			t.Fatalf("step %d: %d to %d, %v", i, before.Narrowings, a.Narrowings, err)
		}
	}
	before, _ := w.reg.Get(t.Context(), id)
	_, err := w.reg.SetCeiling(t.Context(), id, func(c *managed.Ceiling) { c.Automation = "" })
	want(t, err, problem.InvalidInput)
	if a, err := w.reg.Get(t.Context(), id); err != nil || a.Changed != before.Changed {
		t.Fatalf("a refused change was stored: %+v %v", a, err)
	}
}

// The log names keys by kid and thumbprint, and the database itself keeps a key's row as it is.
func TestKeysInTheLogAndTheDatabase(t *testing.T) {
	w := newWorld(t)
	w.add(map[managed.Set]tokens.ClientKeys{managed.SetAct: keySet(t, "k1")})
	entry := w.fix.Scalar(`SELECT entry::text FROM ` + w.fix.Ident("audit_outbox")).(string)
	if !strings.Contains(entry, `"jkt"`) || !strings.Contains(entry, `"via": "host"`) || strings.Contains(entry, `"jwk"`) {
		t.Fatalf("entry: %s", entry)
	}
	table := w.fix.Ident("managing_app_keys")
	w.fix.Exec(`UPDATE ` + table + ` SET retired_at = now()`)
	for _, stmt := range []string{`DELETE FROM ` + table, `UPDATE ` + table + ` SET retired_at = NULL`,
		`UPDATE ` + table + ` SET key_set = 'manage'`} {
		if err := storetest.TryAdmin(t, w.db, stmt); err == nil || !strings.Contains(err.Error(), "only ever retired") {
			t.Errorf("%s: %v", stmt, err)
		}
	}
}
