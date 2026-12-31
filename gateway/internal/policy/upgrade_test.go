package policy

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A document in the canonical form of the release before documents held ids, and the source it came from.
var (
	//go:embed testdata/stored_by_name.json
	storedByNameJSON string
	//go:embed testdata/stored_by_name.yaml
	storedByNameYAML string
)

type upgradeEnv struct {
	db    *testkit.DB
	f     *team.T
	st    *store.Store
	audit *fakes.AuditLog
	wsp   core.WorkspaceID
	bob   string
}

// newUpgradeEnv is a database as the release before 0048 left it: a workspace with document active, and B's personal
// connection mine with entry.
func newUpgradeEnv(t *testing.T, document, source, entry string) *upgradeEnv {
	t.Helper()
	ctx := t.Context()
	e := &upgradeEnv{db: testkit.NewMigratedDB(t, fstest.MapFS{}), audit: &fakes.AuditLog{}}
	before := fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if n >= "0048" {
			continue
		}
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		before[n] = &fstest.MapFile{Data: b}
	}
	if _, err := store.MigrateDSN(ctx, e.db.OwnerDSN, store.Options{}, before); err != nil {
		t.Fatal(err)
	}
	if e.st, err = store.Open(ctx, e.db.AppDSN, store.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.st.Close)
	e.f = team.New(t, e.db)
	e.wsp = core.WorkspaceID(e.f.Workspace("t")) // not Bootstrap: that writes the schema of today
	w := string(e.wsp)
	e.f.Exec(`INSERT INTO `+e.db.IdentitySchema+`.workspace_directory (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING`, w)
	seedConnections(t, e.db, w, "work", "billing", "slack")
	e.bob = e.f.ManagedUser(w, "bob", "member")
	e.f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		SELECT workspace_id, $2, 'mine', 'github', 1, id, 'active', 'local', 'personal', $3 FROM broker_groups WHERE workspace_id = $1 LIMIT 1`, w, string(conID("mine")), e.bob)
	h := sha256.Sum256([]byte(document))
	ver := ids.New(ids.PrefixPolicyVersion)
	e.f.Exec(`INSERT INTO policy_versions (workspace_id, id, version, hash, document, source, author_id, format)
		VALUES ($1, $2, 1, $3, $4, $5, 'usr_a', 2)`, w, ver, h[:], document, source)
	e.f.Exec(`INSERT INTO policy_active (workspace_id, version_id, updated_by) VALUES ($1, $2, 'usr_a')`, w, ver)
	e.f.Exec(`WITH who AS (SELECT set_config('kelso.actor', $3, true) AS a)
		INSERT INTO connection_policies (workspace_id, connection_id, document, updated_by) SELECT $1, $2, $4::jsonb, a FROM who`,
		w, string(conID("mine")), e.bob, entry)
	return e
}

func (e *upgradeEnv) migrate(ctx context.Context) error {
	_, err := store.MigrateDSN(ctx, e.db.OwnerDSN, store.Options{}, migrations.FS, store.Conversion{After: UpgradeMigration,
		Run: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
			return Upgrade(ctx, q, core.WorkspaceID(wsp), e.audit, time.Now().UTC())
		}})
	return err
}

func (e *upgradeEnv) check(ctx context.Context) error {
	return store.EachWorkspace(ctx, e.db.OwnerDSN, store.Options{}, func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		return CheckUpgrade(ctx, q, core.WorkspaceID(wsp))
	})
}

const entryByName = `{"rules": [{"id": "r", "when": "connection.label == \"mine\"", "match": {"op": {"kind": ["write"]}}, "outcome": "deny"}]}`

// The update gives every right to the connection that had the name, once: afterwards a rename or a new connection with an
// old name changes nothing. The version before stays readable and can't be activated.
func TestUpgradeStoresIDs(t *testing.T) {
	ctx := t.Context()
	e := newUpgradeEnv(t, storedByNameJSON, storedByNameYAML, entryByName)
	if err := e.check(ctx); err != nil {
		t.Fatalf("the check before the update: %v", err)
	}
	if err := e.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s := NewStore(StoreConfig{WithWorkspace: e.st.WithWorkspace, Clock: testkit.NewClock(time.Time{}), Audit: e.audit})
	v, err := s.Active(ctx, e.wsp)
	if err != nil || v.Version != 2 {
		t.Fatalf("version %d: %v\n%s", v.Version, err, v.Source)
	}
	// What the old document says, with each name replaced: written here by hand from its source.
	doc, _, err := parse([]byte(v.Document))
	if err != nil {
		t.Fatal(err)
	}
	work, slack, billing := string(conID("work")), string(conID("slack")), string(conID("billing"))
	if doc.Connections[work].Rules[0].When != `connection.id == "`+work+`"` || doc.Rules[1].When != `connection.id in ["`+slack+`", "`+work+`"] && op.risk < 3` ||
		doc.Permissions.Services[slack].Outward != "allow" || doc.Modes.Connections[work].Mode != ModeEnforce || len(doc.Trust.Connections[billing].Domains) != 1 ||
		doc.Masking.Rules[0].Match.Connection != work || strings.Contains(string(v.Document), "label") {
		t.Fatalf("%s", v.Document)
	}
	entry := storetest.Column(t, e.db, `SELECT version || ' ' || document::text FROM connection_policies WHERE connection_id = $1`, string(conID("mine")))
	if len(entry) != 1 || !strings.HasPrefix(entry[0], "2 ") || !strings.Contains(entry[0], string(conID("mine"))) || strings.Contains(entry[0], "label") {
		t.Errorf("the owner's entry with its version: %q", entry)
	}
	var logged int
	for _, a := range e.audit.Entries() {
		if a.Event == "policy.converted" && a.Workspace == e.wsp && a.Fields["actor"] == "gateway" {
			logged++
		}
	}
	if logged != 1 {
		t.Errorf("%d audit entries of the conversion", logged)
	}
	old, err := s.Get(ctx, e.wsp, 1)
	if err != nil || len(old.Warnings) != 1 || !strings.Contains(old.Warnings[0], "save its source as a new version") {
		t.Errorf("the version before: %v %v", old.Warnings, err)
	}
	if page, err := s.List(ctx, e.wsp, 10, ""); err != nil || len(page.Items) != 2 {
		t.Errorf("the list: %d versions, %v", len(page.Items), err)
	}
	if _, err := s.Activate(ctx, e.wsp, 1, owner, "", true); code(err) != problem.InvalidInput {
		t.Errorf("the version before was activated: %v", err)
	}
	// A second run has nothing to do.
	if err := e.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Active(ctx, e.wsp); err != nil || v.Version != 2 {
		t.Errorf("after a second run: version %d, %v", v.Version, err)
	}
}

// The source keeps its comments and form where only names had to be replaced.
func TestUpgradeKeepsTheSource(t *testing.T) {
	const src = "# why\nversion: 1\nconnections: { gone: {} } # one\n"
	doc := canonicalByName(t, `{"version":1,"connections":{"gone":{}}}`)
	h := sha256.Sum256([]byte(doc))
	v, errs := upgradeVersion(store.PolicyUpgradeActiveRow{Hash: h[:], Document: []byte(doc), Source: src}, []ConnectionName{{ID: conSlack, Label: "gone"}})
	if len(errs) > 0 || v.source != strings.Replace(src, "gone", conSlack, 1) {
		t.Fatalf("%v %+v", errs, v)
	}
}

// What can't be converted stops the update before it changes anything, all of it named at once, also by the check that runs
// before it. So does a document that no longer has its hash.
func TestUpgradeStops(t *testing.T) {
	const unclear = `{"version":1,"rules":[{"id":"a","match":{},"when":"connection.label.startsWith(\"w\")","outcome":"ask"}],"connections":{"gone":{}}}`
	for name, c := range map[string]struct {
		tamper bool
		wants  []string
	}{
		"unclear":  {wants: []string{"rules[0].when: rule a:", "connection.id", "connections.gone", "rules for connection mine"}},
		"tampered": {tamper: true, wants: []string{"doesn't match its stored hash"}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			doc, entry := storedByNameJSON, entryByName
			if !c.tamper {
				doc, entry = canonicalByName(t, unclear), strings.Replace(entryByName, `== \"mine\"`, `!= op.id`, 1)
			}
			e := newUpgradeEnv(t, doc, "", entry)
			if c.tamper {
				e.f.Exec(`UPDATE policy_versions SET document = jsonb_set(document, '{rules,1,outcome}', '"allow"') WHERE workspace_id = $1`, string(e.wsp))
			}
			for what, err := range map[string]error{"the check": e.check(ctx), "the update": e.migrate(ctx)} {
				var u *store.Unconvertible
				if !errors.As(err, &u) {
					t.Fatalf("%s: %v", what, err)
				}
				for _, w := range c.wants {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("%s doesn't name %q: %v", what, w, err)
					}
				}
			}
			versions := storetest.Rows(t, e.db, "policy_versions")
			applied := storetest.Column(t, e.db, `SELECT version::text FROM kelso_migrations WHERE version >= 48`)
			if versions != 1 || len(applied) != 0 || len(e.audit.Entries()) != 0 {
				t.Errorf("the update that stopped left %d versions, migrations %v, %d audit entries", versions, applied, len(e.audit.Entries()))
			}
		})
	}
}

// canonicalByName is src, a document with names, as the release before stored it.
func canonicalByName(t *testing.T, src string) string {
	t.Helper()
	at := map[string]string{}
	for i, l := range []string{"gone", "work"} {
		at["con_"+strings.Repeat("a", 25)+string(rune('a'+i))] = l
	}
	in, _, errs := rewriteNames([]byte(src), "label", "id", func(n string) (string, string) {
		for id, l := range at {
			if l == n {
				return id, ""
			}
		}
		return n, ""
	})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	_, c, err := readConverted(in)
	if err != nil {
		t.Fatal(err)
	}
	out, _, errs := rewriteNames(c, "id", "label", func(id string) (string, string) { return at[id], "" })
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return string(out)
}

// Full access reaches further in this release than when an older one stored it. The update converts the values that were
// stored, not the word in the source, so nothing is let through that wasn't before.
func TestUpgradeKeepsTheReachOfFullAccess(t *testing.T) {
	doc := mustDoc(t, "connections: { work: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow }\n")
	held, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	before := []byte(strings.ReplaceAll(string(held), string(conID("work")), "work"))
	hash := sha256.Sum256(before)
	v, errs := upgradeVersion(store.PolicyUpgradeActiveRow{Version: 1, Document: before, Hash: hash[:],
		Source: "version: 1\nconnections: { work: {} }\npermissions: { shortcut: full-access }\n"}, []ConnectionName{{ID: conID("work"), Label: "work", Connector: "github"}})
	if len(errs) > 0 || v == nil {
		t.Fatalf("%v, %v", v, errs)
	}
	for what, src := range map[string]string{"document": string(v.canonical), "source": v.source} {
		doc, err := ParseDocument([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if got := doc.Permissions.reach(string(conID("work"))); got != shortcutReach("") {
			t.Errorf("the %s reaches %+v", what, got)
		}
	}
}
