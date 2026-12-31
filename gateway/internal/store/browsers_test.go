package store_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// browserWorld is a workspace with two people, a browser host, a shared provider and a personal one.
type browserWorld struct {
	t              *testing.T
	db             *testkit.DB
	wsp            string
	owner, other   string
	group, host    string
	shared, person string
}

func newBrowserWorld(t *testing.T) *browserWorld {
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(t.Context(), db.AppDSN, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(t.Context(), store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	w := &browserWorld{t: t, db: db, wsp: string(res.WorkspaceID), owner: string(res.OwnerID), other: ids.New(ids.PrefixUser)}
	w.must(`INSERT INTO users (workspace_id, id, handle) VALUES ($1, $2, 'other')`, w.wsp, w.other)
	w.group = ids.New(ids.PrefixBrokerGroup)
	w.must(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, 'default')`, w.wsp, w.group)
	w.host = storetest.SeedBrowserHost(t, db, ids.WorkspaceID(w.wsp), "host")
	w.shared, w.person = ids.New(ids.PrefixConnection), ids.New(ids.PrefixConnection)
	w.must(w.connection(w.shared, "acme", "shared", "", w.group, "", ""))
	w.must(w.connection(w.person, "acme", "personal", w.owner, w.group, "", ""))
	return w
}

func (w *browserWorld) exec(sql string, args ...any) error {
	_, err := w.db.Admin.Exec(w.t.Context(), sql, args...)
	return err
}

func (w *browserWorld) must(sql string, args ...any) {
	w.t.Helper()
	if err := w.exec(sql, args...); err != nil {
		w.t.Fatal(err)
	}
}

// connection is the statement that makes one, with "" for NULL.
func (w *browserWorld) connection(id, connector, scope, owner, group, host, provider string) string {
	null := func(s string) string {
		if s == "" {
			return "NULL"
		}
		return "'" + s + "'"
	}
	return `INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, status, origin, owner_user_id, broker_group_id,
		browser_host_id, browser_provider_id) VALUES ('` + strings.Join([]string{w.wsp, id, id, connector}, "','") + `', 1, '` + scope +
		`', 'active', 'tunnel', ` + strings.Join([]string{null(owner), null(group), null(host), null(provider)}, ", ") + `)`
}

// profile makes a shared profile at the shared provider.
func (w *browserWorld) profile(external string) (id string, err error) {
	id = ids.New(ids.PrefixConnection)
	w.must(w.connection(id, "browser", "shared", "", "", "", w.shared))
	return id, w.exec(`INSERT INTO browser_profiles (workspace_id, connection_id, hosts, every_site, max_file_bytes, provider, provider_account,
		provider_profile) VALUES ($1, $2, '{}', true, 0, 'acme', 'project', $3)`, w.wsp, id, external)
}

// refused fails unless err is a violation of the constraint, or, for "", of a trigger's rule.
func refused(t *testing.T, err error, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.ConstraintName != constraint || !slices.Contains([]string{"23514", "23505"}, pg.Code) {
		t.Errorf("want a violation of %q, got %v", constraint, err)
	}
}

// A browser profile has a host or a provider, never both, none or a broker, and only a browser profile has either.
func TestBrowserProfileHolder(t *testing.T) {
	w := newBrowserWorld(t)
	for name, c := range map[string]struct {
		connector, scope, owner, group, host, provider string
		constraint                                     string // "": a trigger refuses it
		ok                                             bool
	}{
		"on a host":                       {connector: "browser", host: w.host, ok: true},
		"at a provider":                   {connector: "browser", provider: w.shared, ok: true},
		"both":                            {connector: "browser", host: w.host, provider: w.shared, constraint: "connections_one_holder"},
		"none":                            {connector: "browser", constraint: "connections_one_holder"},
		"with a broker":                   {connector: "browser", group: w.group, constraint: "connections_profile"},
		"a broker and a provider":         {connector: "acme", group: w.group, provider: w.shared, constraint: "connections_one_holder"},
		"another connector at a provider": {connector: "acme", provider: w.shared, constraint: "connections_profile"},
		"personal, at a shared provider":  {connector: "browser", scope: "personal", owner: w.other, provider: w.shared, ok: true},
		"personal, at the owner's":        {connector: "browser", scope: "personal", owner: w.owner, provider: w.person, ok: true},
		"personal, at somebody else's":    {connector: "browser", scope: "personal", owner: w.other, provider: w.person},
		"shared, at a personal one":       {connector: "browser", provider: w.person},
	} {
		t.Run(name, func(t *testing.T) {
			if c.scope == "" {
				c.scope = "shared"
			}
			err := w.exec(w.connection(ids.New(ids.PrefixConnection), c.connector, c.scope, c.owner, c.group, c.host, c.provider))
			if c.ok {
				if err != nil {
					t.Error(err)
				}
				return
			}
			refused(t, err, c.constraint)
		})
	}
	t.Run("at another profile", func(t *testing.T) {
		at, err := w.profile("p")
		if err != nil {
			t.Fatal(err)
		}
		refused(t, w.exec(w.connection(ids.New(ids.PrefixConnection), "browser", "shared", "", "", "", at)), "")
	})
	t.Run("at a provider that isn't adopted yet", func(t *testing.T) { // it could still become somebody's own
		id := ids.New(ids.PrefixConnection)
		w.must(strings.Replace(w.connection(id, "acme", "shared", "", w.group, "", ""), "'active'", "'pending'", 1))
		refused(t, w.exec(w.connection(ids.New(ids.PrefixConnection), "browser", "shared", "", "", "", id)), "")
	})
	t.Run("made shared later", func(t *testing.T) {
		id := ids.New(ids.PrefixConnection)
		w.must(w.connection(id, "browser", "personal", w.owner, "", "", w.person))
		refused(t, w.exec(`UPDATE connections SET scope = 'shared' WHERE id = $1`, id), "")
	})
}

// One external profile has one connection, also after that was removed, until no browser can write the profile any more.
func TestBrowserProfileConnectedOnce(t *testing.T) {
	w := newBrowserWorld(t)
	first, err := w.profile("p")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.profile("q"); err != nil {
		t.Errorf("another profile: %v", err)
	}
	w.must(`UPDATE connections SET status = 'removed' WHERE id = $1`, first)
	_, err = w.profile("p")
	refused(t, err, "browser_profiles_external")
	w.must(`UPDATE browser_profiles SET released_at = now() WHERE connection_id = $1`, first)
	if _, err := w.profile("p"); err != nil {
		t.Errorf("after the release: %v", err)
	}
	refused(t, w.exec(`UPDATE browser_profiles SET provider_profile = NULL WHERE connection_id = $1`, first), "browser_profiles_provider")
	refused(t, w.exec(`UPDATE browser_profiles SET hosts = '{example.com}' WHERE connection_id = $1`, first), "browser_profiles_every_site")
}

const insertRun = `INSERT INTO browser_runs (workspace_id, id, provider_id, connection_id, root, external_id, state, holds, sent_at)
	VALUES ($1, $2, $3, $4, 'usr_x', $5, $6, $7, now())`

// While a browser runs in a profile, or may, no second one gets it. A late one can't take it back.
func TestOneBrowserHoldsAProfile(t *testing.T) {
	w := newBrowserWorld(t)
	con, err := w.profile("p")
	if err != nil {
		t.Fatal(err)
	}
	run := func(external any, state string, holds bool) (string, error) {
		id := ids.New(ids.PrefixBrowserRun)
		return id, w.exec(insertRun, w.wsp, id, w.shared, con, external, state, holds)
	}
	a, err := run(nil, "sending", true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = run(nil, "sending", true)
	refused(t, err, "browser_runs_one")

	w.must(`UPDATE browser_runs SET state = 'unclear' WHERE id = $1`, a)
	refused(t, w.exec(`UPDATE browser_runs SET state = 'freed' WHERE id = $1`, a), "browser_runs_holds")
	w.must(`UPDATE browser_runs SET state = 'freed', holds = false WHERE id = $1`, a)
	if _, err := run("b", "running", true); err != nil {
		t.Fatalf("after it was freed: %v", err)
	}
	refused(t, w.exec(`UPDATE browser_runs SET state = 'ending', external_id = 'a', holds = true WHERE id = $1`, a), "")
	w.must(`UPDATE browser_runs SET state = 'ending', external_id = 'a' WHERE id = $1`, a)

	_, err = run("a", "ending", false)
	refused(t, err, "browser_runs_workspace_id_provider_id_external_id_key")
	_, err = run(nil, "running", false)
	refused(t, err, "browser_runs_known")
}

// A profile is let go only when nothing was started, when it is saved, or when it was given back. Until then a mistake in the
// code can't give it to a second browser.
func TestBrowserRunLetsGo(t *testing.T) {
	w := newBrowserWorld(t)
	for state, next := range map[string]string{"sending": "refused", "unclear": "freed", "running": "", "ending": "", "ended": "saved"} {
		con, err := w.profile(state)
		if err != nil {
			t.Fatal(err)
		}
		id := ids.New(ids.PrefixBrowserRun)
		w.must(insertRun, w.wsp, id, w.shared, con, id, state, true)
		refused(t, w.exec(`UPDATE browser_runs SET holds = false WHERE id = $1`, id), "")
		refused(t, w.exec(`UPDATE browser_runs SET connection_id = NULL WHERE id = $1`, id), "")
		if next != "" {
			w.must(`UPDATE browser_runs SET state = $2, holds = false WHERE id = $1`, id, next)
		}
	}
}

// A person can free a profile whose browser is known, but only one that was asked to end already.
func TestPersonFreesAKnownBrowser(t *testing.T) {
	w := newBrowserWorld(t)
	for state, ok := range map[string]bool{"sending": false, "running": false, "ending": true, "ended": true} {
		con, err := w.profile(state)
		if err != nil {
			t.Fatal(err)
		}
		id := ids.New(ids.PrefixBrowserRun)
		w.must(insertRun, w.wsp, id, w.shared, con, id, state, true)
		free := func() error {
			return w.exec(`UPDATE browser_runs SET holds = false, freed_by = 'usr_x' WHERE id = $1`, id)
		}
		if !ok {
			refused(t, free(), "")
		} else if err := free(); err != nil {
			t.Errorf("%s: %v", state, err)
		}
	}
}

// A run only goes forward: a start never looks unsent again, and what is over never runs again.
func TestBrowserRunGoesForward(t *testing.T) {
	w := newBrowserWorld(t)
	states := []string{"sending", "unclear", "refused", "running", "ending", "ended", "saved", "freed"}
	next := map[string][]string{
		"sending": {"unclear", "refused", "running", "ending"},
		"unclear": {"refused", "running", "ending", "freed"},
		"running": {"ending", "ended"},
		"ending":  {"ended"},
		"ended":   {"saved", "ending"},
		"saved":   {"ending"},
		"freed":   {"ending"},
	}
	for _, from := range states {
		for _, to := range states {
			id := ids.New(ids.PrefixBrowserRun)
			w.must(insertRun, w.wsp, id, w.shared, nil, id, from, false)
			err := w.exec(`UPDATE browser_runs SET state = $2 WHERE id = $1`, id, to)
			if from == to || slices.Contains(next[from], to) {
				if err != nil {
					t.Errorf("%s to %s: %v", from, to, err)
				}
				continue
			}
			if err == nil {
				t.Errorf("%s to %s passes", from, to)
			}
		}
	}
	id := ids.New(ids.PrefixBrowserRun)
	w.must(insertRun, w.wsp, id, w.shared, nil, "x", "running", false)
	refused(t, w.exec(`UPDATE browser_runs SET external_id = 'y' WHERE id = $1`, id), "")
	refused(t, w.exec(`UPDATE browser_runs SET sent_at = sent_at + interval '1 hour' WHERE id = $1`, id), "")
	refused(t, w.exec(`UPDATE browser_runs SET over_at = now() WHERE id = $1`, id), "")
}

// A provider can come in an earlier batch of the removal than its profile, and a run refers to both.
func TestBrowsersGoWithTheirWorkspace(t *testing.T) {
	w := newBrowserWorld(t)
	profile, err := w.profile("p")
	if err != nil {
		t.Fatal(err)
	}
	// Somebody said that it is gone, or the seal would wait for it.
	w.must(`INSERT INTO browser_runs (workspace_id, id, provider_id, connection_id, root, state, holds, sent_at, gone_by)
		VALUES ($1, 'brr_1', $2, $3, $4, 'sending', true, now(), $4)`, w.wsp, w.shared, profile, w.owner)
	st, err := store.Open(t.Context(), w.db.AppDSN, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	wsp := ids.WorkspaceID(w.wsp)
	settle(t, w.db, wsp)
	sealed(t, st, wsp, 1)
	removeAll(t, st, wsp, 1, store.RemovalOrder[:slices.Index(store.RemovalOrder, "connections")+1])
	var left int
	if err := w.db.Admin.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM connections) + (SELECT count(*) FROM browser_runs)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d connections and runs stayed", left)
	}
}

// What keeps a workspace from being sealed: every browser that runs or may still run, unless somebody has said that it is gone.
func TestSealWaitsForBrowsers(t *testing.T) {
	w := newBrowserWorld(t)
	profile, err := w.profile("p")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		state, external, freedBy, gone string
		over                           int // hours from now, 0 where the provider guarantees nothing
		waits                          bool
	}{
		"being sent":                      {state: "sending", over: -1, waits: true},
		"unclear":                         {state: "unclear", over: -1, waits: true},
		"running":                         {state: "running", external: "x", over: -1, waits: true},
		"ending":                          {state: "ending", external: "x", over: -1, waits: true},
		"refused":                         {state: "refused"},
		"ended":                           {state: "ended", external: "x"},
		"saved":                           {state: "saved", external: "x"},
		"freed by itself":                 {state: "freed", over: -1},
		"freed by a person, it may come":  {state: "freed", freedBy: "p", over: 1, waits: true},
		"freed by a person, it is over":   {state: "freed", freedBy: "p", over: -1},
		"freed by a person, no guarantee": {state: "freed", freedBy: "p", waits: true}, // until somebody says it is gone
		"somebody said it is gone":        {state: "ending", external: "x", gone: "operator"},
	} {
		t.Run(name, func(t *testing.T) {
			w.must(`DELETE FROM browser_runs`)
			w.must(`DELETE FROM workspace_fences`)
			w.must(`INSERT INTO browser_runs (workspace_id, id, provider_id, connection_id, root, state, holds, sent_at, over_at, external_id, freed_by, gone_by)
				VALUES ($1, 'brr_1', $2, $3, $4, $5, false, now() - interval '3000 hours', now() + nullif($6::int, 0) * interval '1 hour', nullif($7, ''), nullif($8, ''), nullif($9, ''))`,
				w.wsp, w.shared, profile, w.owner, c.state, c.over, c.external, c.freedBy, c.gone)
			w.must(`INSERT INTO workspace_fences (workspace_id, generation, state, closed_at, rows_after, log_after)
				VALUES ($1, 1, 'closed', now(), now(), now())`, w.wsp)
			err := w.exec(`UPDATE workspace_fences SET state = 'sealed', sealed_at = now()`)
			if c.waits != (err != nil && strings.Contains(err.Error(), "the browser brr_1 runs or may still run")) || !c.waits && err != nil {
				t.Errorf("waits %v: %v", c.waits, err)
			}
		})
	}
}
