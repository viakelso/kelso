package removal_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
	"viakelso.com/kelso/pkg/keywrap/signer"
	"viakelso.com/kelso/pkg/keywrap/signer/signertest"
	"viakelso.com/kelso/pkg/tlog"
)

const week = 7 * 24 * time.Hour

type world struct {
	mu    sync.Mutex
	t     *testing.T
	db    *testkit.DB
	fix   *team.T
	st    *store.Store
	idn   *store.Identity
	km    *keys.Manager
	pins  string
	cfg   removal.Config
	home  core.WorkspaceID
	pools *brokerpools.Records
	// pool answers the order to remove a workspace's store: whether that is gone.
	pool func(core.WorkspaceID) (gone bool, err error)
	// host answers the order to delete a workspace's profiles in place of a browser host.
	host func(id string) error
	// kept is how many drafts can't be ended, withdrawn whose approvals were cancelled, tries how often drafts were to be ended,
	// last how often what was left had to be given up, and woken how often the job was.
	kept, tries, last int
	woken             atomic.Int64
	withdrawn         []core.WorkspaceID
}

func newWorld(t *testing.T, opts ...keys.Option) *world {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	w := &world{t: t, db: db, fix: team.New(t, db), pins: t.TempDir(), pool: func(core.WorkspaceID) (bool, error) { return true, nil }}
	var err error
	w.st, err = store.Open(t.Context(), db.AppDSN, store.Options{MaxConns: 8})
	w.must(err)
	t.Cleanup(w.st.Close)
	w.idn, err = store.OpenIdentity(t.Context(), db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 4})
	w.must(err)
	t.Cleanup(w.idn.Close)
	ring := filepath.Join(t.TempDir(), "keyring.json")
	w.must(localfile.Create(ring))
	kr, err := localfile.New(ring)
	w.must(err)
	_, err = rootkey.FromKeyring(kr).Rotate(t.Context())
	w.must(err)
	kw := keys.Envelope(kr, w.st)
	w.km = keys.New(w.st, kw, opts...)
	pins, err := audit.NewFilePins(w.pins, w.km)
	w.must(err)
	alog, err := audit.New(w.st, w.km, audit.Config{Host: "kelso.test", Pins: pins})
	w.must(err)
	w.home = storetest.NewWorkspace(t, db, w.st, "home", w.provision).ID
	w.cfg = removal.Config{Home: w.home, Store: w.st, Identity: w.idn, Audit: alog, Pins: pins, Keys: w.km,
		EndStore: w.endStore, DeleteProfiles: w.deleteProfiles, Wake: func() { w.woken.Add(1) },
		Withdraw: func(_ context.Context, wsp core.WorkspaceID, _ []string) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.withdrawn = append(w.withdrawn, wsp)
			return nil
		},
		Drafts: func(_ context.Context, _ core.WorkspaceID, last bool) (int, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.tries++
			if last && w.kept > 0 {
				w.kept, w.last = 0, w.last+1
			}
			return w.kept, nil
		}}
	w.fix.Exec(`INSERT INTO ` + w.fix.Ident("managing_apps") + ` SELECT (jsonb_populate_record(NULL::` + w.fix.Ident("managing_apps") + `, '{"id": "app_one",
		"name": "One", "status": "active", "automation": "interactive", "mint_taint_floor": "none", "steering": "ask", "scopes": [], "connectors": [],
		"operations": [], "raw_http": false, "raw_graphql": false, "mcp_tools": false, "loosest_read": "allow", "loosest_write": "ask", "loosest_outward": "ask",
		"loosest_high_risk": "ask", "users_per_hour": -1, "destructions_per_hour": -1, "without_grace": true, "stops": 0, "narrowings": 0,
		"created_at": "2026-01-01T00:00:00Z", "changed_at": "2026-01-01T00:00:00Z"}')).*`)
	w.pools = brokerpools.New(w.idn)
	w.fix.Exec(`INSERT INTO `+w.fix.Ident("broker_pools")+` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status,
		id, identity_pub, sealing_pub, sas, epoch, created_at) VALUES ('join_a', $1, '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', 1, now())`, string(w.home))
	w.fix.Exec(`INSERT INTO ` + w.fix.Ident("managing_app_keys") + ` (app_id, kid, key_set, jwk, thumbprint, added_at)
		VALUES ('app_one', 'k1', 'manage', '{}', 'k1', now()), ('app_one', 'a1', 'act', '{}', 'a1', now())`)
	return w
}

// deleteProfiles does what browsers.Service does: the host's confirmation is recorded before it returns.
func (w *world) deleteProfiles(_ context.Context, wsp core.WorkspaceID, id string, deletion int64) (int, error) {
	if w.host == nil {
		return 0, errors.New("no host was expected to be asked")
	}
	if err := w.host(id); err != nil {
		return 0, err
	}
	w.fix.Exec(`UPDATE browser_hosts h SET profiles_deleted_at = now() FROM workspace_fences f
		WHERE h.workspace_id = $1 AND h.id = $2 AND f.workspace_id = h.workspace_id AND f.generation = $3`, string(wsp), id, deletion)
	return 1, nil
}

// endStore does what the gateway does, with the real records and w.pool in place of the pool, whose present connection is the one
// that the record names.
func (w *world) endStore(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	if _, err := w.pools.Remove(ctx, wsp, time.Now(), nil); err != nil {
		return false, err
	}
	if gone, err := w.pool(wsp); err != nil {
		return false, err
	} else if gone {
		epoch := int64(w.fix.Count(`SELECT p.epoch::int FROM `+w.fix.Ident("broker_pools")+` p JOIN `+w.fix.Ident("pool_stores")+` s ON s.pool_id = p.id WHERE s.workspace_id = $1`, string(wsp)))
		if _, err := w.pools.Gone(ctx, wsp, epoch, time.Now(), func(brokerpools.Store) bool { return true }, nil); err != nil {
			return false, err
		}
	}
	// The gateway delivers the entry about the order to the workspace's log by itself, and the seal waits for it.
	w.fix.Exec(`DELETE FROM `+w.fix.Ident("audit_outbox")+` WHERE workspace_id = $1`, string(wsp))
	at, err := w.pools.EndedAll(ctx, wsp)
	return at != nil, err
}

// byAppOne is an order of the managing app that runs the workspaces here.
var byAppOne = &store.AppOrder{App: "app_one", Kid: "k1"}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) provision(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
	if err := w.km.Backend(ctx, wsp); err != nil {
		return err
	}
	return w.km.Provision(ctx, q, wsp)
}

// workspace makes a workspace that a managing app runs, with something in every table of the identity side, and a log.
func (w *world) workspace(handle string) core.WorkspaceID {
	w.t.Helper()
	ws := storetest.NewWorkspace(w.t, w.db, w.st, handle, w.provision)
	wsp, in := string(ws.ID), func(table string) string { return w.fix.Ident(table) }
	storetest.Manage(w.t, w.db, wsp, "app_one")
	w.fix.Exec(`INSERT INTO `+in("pool_stores")+` (workspace_id, pool_id, app_id, state, enrolment_id, broker_id, sealing_pub, created_at, changed_at)
		VALUES ($1, 'brk_pool', 'app_one', 'active', 'enr_' || $1, 'brk_' || $1, '\x00', now(), now())`, wsp)
	invite, _ := w.fix.Invite(wsp, store.RoleMember, string(ws.Owner), time.Hour)
	pk, sess := "pk_"+handle, "wss_"+handle
	w.fix.Exec(`INSERT INTO `+in("account_passkeys")+` (id, account_id, credential_id, public_key, alg, provenance, idp_workspace)
		VALUES ($1, $2, $3, '\x00', -8, 'idp', $4)`, pk, ws.Account, []byte(pk), wsp)
	w.fix.Exec(`INSERT INTO `+in("account_passkeys")+` (id, account_id, credential_id, public_key, alg, provenance)
		VALUES ($1, $2, $3, '\x00', -8, 'account')`, pk+"own", ws.Account, []byte(pk+"own"))
	w.fix.Exec(`INSERT INTO `+in("account_sessions")+` (id, id_hash, account_id, passkey_id, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, now() + interval '1 h', now() + interval '1 h')`, sess, []byte(sess), ws.Account, pk)
	w.fix.Exec(`INSERT INTO `+in("session_grants")+` (session_id, workspace_id, method, expires_at) VALUES ($1, $2, 'passkey', now() + interval '1 h')`, sess, wsp)
	w.fix.Exec(`INSERT INTO `+in("account_emails")+` (account_id, address, verified_at, verified_by) VALUES ($1, $2, now(), 'idp:' || $3)`,
		ws.Account, handle+"@example.test", wsp)
	w.fix.Exec(`INSERT INTO `+in("webauthn_ceremonies")+` (id, kind, challenge, expires_at, invite_id, new_account_id, new_account_name)
		VALUES ($1, 'register', '\x00', now() + interval '1 h', $2, 'acc_new', 'A person')`, "wch_"+handle, invite)
	for i := range 3 {
		w.append(ws.ID, i)
	}
	return ws.ID
}

func (w *world) append(wsp core.WorkspaceID, i int) {
	w.t.Helper()
	w.must(w.st.WithWorkspace(w.t.Context(), wsp, func(q *store.Queries) error {
		return w.cfg.Audit.Append(w.t.Context(), q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: "test.entry", Time: time.Now(),
			Fields: map[string]any{"n": i}})
	}))
}

// begin begins the deletion of the workspace with any grace period, and with nothing done yet that Remover.Begin does.
func (w *world) begin(wsp core.WorkspaceID, grace time.Duration) {
	w.t.Helper()
	storetest.SetManaged(w.t, w.db, string(wsp), `state = 'deleting', deleted_by = 'by_app'`)
	w.must(w.idn.BeginRemoval(w.t.Context(), wsp, 1, grace, 0, "app_one", nil, store.HomeEntry{}))
	w.must(w.st.CloseWorkspace(w.t.Context(), wsp, 1, grace, 0))
}

// due makes the time after come that the deletion waits for: "rows" or "log".
func (w *world) due(wsp core.WorkspaceID, what string) {
	w.t.Helper()
	for _, table := range []string{"workspace_fences", w.fix.Ident("workspace_removals")} {
		w.fix.Exec(`UPDATE `+table+` SET `+what+`_after = now() WHERE workspace_id = $1`, string(wsp))
	}
}

func (w *world) remover() *removal.Remover {
	w.t.Helper()
	r, err := removal.New(w.cfg)
	w.must(err)
	return r
}

func (w *world) round(least, most time.Duration) {
	w.t.Helper()
	next, err := w.remover().Round(w.t.Context())
	w.must(err)
	if next < least || next > most {
		w.t.Fatalf("goes on in %v, want %v to %v", next, least, most)
	}
}

// rows says of each table of both sides that has rows of the workspace what they are.
func (w *world) rows(wsp core.WorkspaceID) map[string]string {
	w.t.Helper()
	all, _ := w.fix.Scalar(`SELECT coalesce(string_agg(t.name || '=' || md5(t.rows), ' '), '') FROM (
		SELECT c.relname AS name, query_to_xml(format('SELECT x.* FROM %I.%I x WHERE workspace_id = %L ORDER BY x::text', n.nspname, c.relname, $1::text), true, false, '')::text AS rows
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id'
		WHERE n.nspname IN ($2, $3) AND c.relkind = 'r') t WHERE t.rows LIKE '%<row>%'`, string(wsp), w.db.Schema, w.db.IdentitySchema).(string)
	out := map[string]string{}
	for _, f := range strings.Fields(all) {
		name, sum, _ := strings.Cut(f, "=")
		out[name] = sum
	}
	return out
}

// events are the home workspace's entries about the workspace that wait to be put into its log.
func (w *world) events(wsp core.WorkspaceID) string {
	w.t.Helper()
	s, _ := w.fix.Scalar(`SELECT coalesce(string_agg(entry ->> 'event', ' ' ORDER BY id), '') FROM `+w.fix.Ident("audit_outbox")+`
		WHERE workspace_id = $1 AND entry -> 'fields' ->> 'workspace' = $2`, string(w.home), string(wsp)).(string)
	return s
}

const allEvents = removal.EventCredentials + " " + removal.EventSealed + " " + removal.EventRemoved + " " + removal.EventLogRemoved

// gone checks that nothing is left of the workspace but what says that it was deleted.
func (w *world) gone(wsp core.WorkspaceID) {
	w.t.Helper()
	left := w.rows(wsp)
	for _, stays := range []string{"workspace_fences", "workspace_removals", "managed_workspaces", "pool_stores"} {
		if left[stays] == "" {
			w.t.Errorf("%s has no row any more", stays)
		}
		delete(left, stays)
	}
	if len(left) > 0 {
		w.t.Errorf("left of the workspace: %v", left)
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("account_passkeys")+` WHERE idp_workspace = $1`, string(wsp)); n != 0 {
		w.t.Errorf("%d passkeys that only the workspace's provider vouched for", n)
	}
	if _, err := os.Stat(filepath.Join(w.pins, string(wsp)+".pin")); !errors.Is(err, os.ErrNotExist) {
		w.t.Errorf("the pin of its log: %v", err)
	}
	if got := w.events(wsp); got != allEvents {
		w.t.Errorf("told the home workspace's log %q, want %q", got, allEvents)
	}
}

// A deletion goes from the end of the grace period to the last row, with the gateway's own key backend and with signing keys
// in one of their own. It never takes a step before its time, and changes nothing of another workspace.
func TestDeletion(t *testing.T) {
	for name, opts := range map[string][]keys.Option{"one key backend": nil,
		"signing keys apart": {keys.WithSigner(signer.NewRemote(signertest.NewHSM()))}} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, opts...)
			ctx := t.Context()
			a, b := w.workspace("alice"), w.workspace("bob")
			w.must(w.cfg.Audit.Finish(ctx, b))
			before, other := w.rows(a), w.rows(b)
			w.begin(a, time.Hour)

			w.round(50*time.Minute, time.Hour)
			if now := w.rows(a); now["users"] != before["users"] || now["memberships"] != before["memberships"] {
				t.Error("rows changed while the workspace could still be restored")
			}

			w.due(a, "rows")
			w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
			w.round(-1, -1)
			if err := w.idn.UndoRemoval(ctx, a, 2, nil, store.HomeEntry{}); err == nil {
				t.Fatal("restored although what is outside is being removed")
			}
			if w.rows(a)["users"] == "" {
				t.Fatal("rows went before the brokers confirmed")
			}
			if n := w.fix.Count(`SELECT count(*) FROM workspace_fences WHERE state = 'sealed'`); n != 0 {
				t.Fatal("sealed while its connections can still be used")
			}
			w.pool = func(core.WorkspaceID) (bool, error) { return true, nil }
			w.round(week-time.Hour, week)

			// Only the log is left, and no secret key is needed to verify it.
			left := w.rows(a)
			for table := range left {
				if !strings.HasPrefix(table, "audit_") && !slices.Contains([]string{"workspaces", "workspace_fences", "workspace_removals",
					"managed_workspaces", "workspace_directory", "pool_stores"}, table) {
					t.Errorf("%s still has rows", table)
				}
			}
			if n := w.fix.Count(`SELECT count(*) FROM workspaces WHERE workspace_id = $1 AND name = 'deleted'`, string(a)); n != 1 {
				t.Error("the workspace's own row still has its name")
			}
			if _, _, err := w.km.Sign(ctx, a, keywrap.PurposeLogSign, []byte("x")); err == nil {
				t.Error("the workspace's log key still signs")
			}
			w.verifiable(a)
			w.named(a)

			w.due(a, "log")
			w.round(0, 0)
			w.gone(a)
			w.round(0, 0) // nothing is left to do, and nothing is said twice
			w.gone(a)
			if now := w.rows(b); fmt.Sprint(now) != fmt.Sprint(other) {
				t.Errorf("the deletion changed another workspace:\n%v\n%v", now, other)
			}
			if n := w.fix.Count(`SELECT count(*) FROM ` + w.fix.Ident("account_emails") + ` WHERE verified_at IS NULL`); n != 1 {
				t.Errorf("%d addresses count as unverified, want the one that only the workspace's provider vouched for", n)
			}
			if n := w.fix.Count(`SELECT count(*) FROM ` + w.fix.Ident("account_sessions") + ` WHERE revoked_at IS NOT NULL AND passkey_id IS NULL`); n != 1 {
				t.Errorf("%d sign-ins ended, want the one made with the passkey that went", n)
			}
			if n := w.fix.Count(`SELECT count(*) FROM ` + w.fix.Ident("webauthn_ceremonies")); n != 1 {
				t.Errorf("%d passkey ceremonies, want the other workspace's", n)
			}
			if _, _, err := w.km.Sign(ctx, b, keywrap.PurposeLogSign, []byte("x")); err != nil {
				t.Errorf("another workspace's key: %v", err)
			}
		})
	}
}

// verifiable checks that the record alone, without a key or a pin, is enough to verify the log that stays.
func (w *world) verifiable(wsp core.WorkspaceID) {
	w.t.Helper()
	ctx := w.t.Context()
	rec := w.fix.Scalar(`SELECT jsonb_build_object('checkpoint', log_checkpoint, 'keys', log_keys)::text FROM `+w.fix.Ident("workspace_removals")+`
		WHERE workspace_id = $1`, string(wsp)).(string)
	var pin audit.Pin
	w.must(json.Unmarshal([]byte(rec), &pin))
	mem := audit.NewMemoryPins()
	w.must(mem.Save(ctx, wsp, pin))
	l, err := audit.New(w.st, w.km, audit.Config{Host: "kelso.test", Pins: mem})
	w.must(err)
	rep, _, err := l.VerifyLog(ctx, wsp, audit.VerifyOptions{})
	if err != nil || !rep.OK() || rep.Entries != 5 || rep.Covered != 5 { // three, and the deletion's own two
		w.t.Errorf("the log that stays: %+v, %v", rep, err)
	}
	pin.Keys = []tlog.KeyPin{}
	w.must(mem.Save(ctx, wsp, pin))
	if rep, _, err := l.VerifyLog(ctx, wsp, audit.VerifyOptions{}); err == nil && rep.OK() {
		w.t.Error("the log verifies without the record's keys: this test shows nothing")
	}
}

// named checks that nothing is kept of the managing app's name for the workspace, which may stand for a person.
func (w *world) named(wsp core.WorkspaceID) {
	w.t.Helper()
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("managed_workspaces")+` WHERE workspace_id = $1 AND state = 'deleted' AND external_id IS NULL`,
		string(wsp)); n != 1 {
		w.t.Error("the managed workspace isn't shown as deleted, or still with its external_id")
	}
	if tables := storetest.TablesContaining(w.t, w.db, "customer-"+string(wsp)); len(tables) > 0 {
		w.t.Errorf("its external_id is still in %v", tables)
	}
}

// calls records two calls that have begun and don't end.
func (w *world) calls(wsp core.WorkspaceID) {
	w.t.Helper()
	for i, call := range []string{"call_new", "call_old"} {
		w.fix.Exec(`INSERT INTO call_starts (workspace_id, id, executor, kind, call_id, connection_id, connector, broker_id, chain, op, tier,
			outcome, rules, grants, started_at) VALUES ($1, 'aud_' || $2, 'gw_hangs', 'call', $2, 'con_a', 'demo', 'brk_a', '{usr_a}',
			'demo.item.create@1', 'write', 'allow', '{}', '{x}', now() - $3 * interval '1 h')`, string(wsp), call, i+1)
	}
}

// over makes the grace period one that ended that long ago.
func (w *world) over(wsp core.WorkspaceID, ago time.Duration) {
	w.t.Helper()
	for _, table := range []string{"workspace_fences", w.fix.Ident("workspace_removals")} {
		w.fix.Exec(`UPDATE `+table+` SET rows_after = now() - $2::interval WHERE workspace_id = $1`, string(wsp), ago)
	}
}

// A call that doesn't end holds the seal back. Who runs the gateway is told which one, for only they can end it.
func TestTheCallThatHoldsTheSealBackIsNamed(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.calls(a)
	w.begin(a, 0)
	w.over(a, 10*time.Minute) // until then it is waited for before the connections are stopped
	_, err := w.remover().Round(t.Context())
	for _, want := range []string{string(a), "haven't ended: 2", "call_old", "demo.item.create@1", "con_a", "gw_hangs"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the round doesn't name %s: %v", want, err)
		}
	}
	w.fix.Exec(`DELETE FROM call_starts`)
	w.round(week-time.Hour, week)
}

// A gateway can end at any moment. Whatever a step had done and not yet written down is done again, and the deletion ends the
// same.
func TestDeletionGoesOnAfterACrash(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	w.due(a, "log")
	record := w.fix.Ident("workspace_removals")
	refuse := w.fix.Ident("refuse")
	w.fix.Exec(`CREATE FUNCTION ` + refuse + `() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''the gateway ended here''; END'`)
	noted := func(column string) (string, string) {
		return `CREATE TRIGGER refuse BEFORE UPDATE ON ` + record + ` FOR EACH ROW WHEN (NEW.` + column + ` IS NOT NULL AND OLD.` + column + ` IS NULL) EXECUTE FUNCTION ` + refuse + `()`,
			`DROP TRIGGER refuse ON ` + record
	}
	called := func(function string) (string, string) {
		return `REVOKE EXECUTE ON FUNCTION ` + function + ` FROM kelso_app`, `GRANT EXECUTE ON FUNCTION ` + function + ` TO kelso_app`
	}
	for _, at := range []struct {
		what string
		how  func(string) (string, string)
	}{
		{"kelso_close", called}, {"stopped_in", noted}, {"final_at", noted}, {"settled_in", noted}, {"drafts_in", noted}, {"kelso_outside_done", called}, {"outside_at", noted}, {"sealed_at", noted}, {"kelso_seal", called},
		{"log_kept_at", noted}, {"kelso_end_keys", called}, {"keys_destroyed_at", noted}, {"kelso_remove_rows", called},
		{"kelso_clear_workspace", called}, {"rows_removed_at", noted}, {"log_removed_at", noted},
	} {
		stop, goOn := at.how(at.what)
		w.fix.Exec(stop)
		if _, err := w.remover().Round(t.Context()); err == nil {
			t.Fatalf("%s: the round went past it", at.what)
		}
		if at.what == "sealed_at" {
			w.append(a, 9) // of a call that was still running
		}
		w.fix.Exec(goOn)
	}
	w.round(0, 0)
	w.gone(a)
}

// The gateway's pins came back from an older backup, and the log has got no entry since. The deletion doesn't hang on it: the
// stored checkpoint, which a pinned key signed, takes the pin's place.
func TestDeletionWithAnOlderPin(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.must(w.cfg.Audit.Finish(t.Context(), a))
	older, _, err := w.cfg.Pins.Load(t.Context(), a)
	w.must(err)
	w.append(a, 9)
	w.must(w.cfg.Audit.Finish(t.Context(), a))
	w.must(w.cfg.Pins.Save(t.Context(), a, older))
	w.begin(a, 0)
	w.due(a, "log")
	w.round(0, 0)
	w.gone(a)
}

// The gateway's pins are lost. Whether its log can be signed to the end is found out while the workspace can still be restored,
// and again before the deletion is final.
func TestDeletionWithoutThePin(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.must(w.cfg.Audit.Finish(t.Context(), a))
	w.must(os.Remove(filepath.Join(w.pins, string(a)+".pin")))
	w.begin(a, time.Hour)
	w.pool = func(core.WorkspaceID) (bool, error) {
		t.Error("the pool was asked")
		return false, nil
	}
	stops := func() {
		t.Helper()
		if _, err := w.remover().Round(t.Context()); !errors.Is(err, audit.ErrNotAdopted) || !strings.Contains(err.Error(), string(a)) {
			t.Fatalf("the round said %v", err)
		}
	}
	stops()
	w.must(w.idn.UndoRemoval(t.Context(), a, 2, nil, store.HomeEntry{}))
	w.must(w.st.ReopenWorkspace(t.Context(), a, 2))
	w.append(a, 9)

	w.must(w.idn.BeginRemoval(t.Context(), a, 3, 0, 0, "app_one", nil, store.HomeEntry{}))
	w.must(w.st.CloseWorkspace(t.Context(), a, 3, 0, 0))
	stops()
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND final_at IS NULL`, string(a)); n != 1 {
		t.Error("the deletion is final")
	}
}

// An operator decides that a deletion goes on although its log can't be signed to its end. Only for a log for which that is so,
// only for a workspace that is being deleted, and only for this deletion: a restore voids it. The record has their name and no
// checkpoint, so nobody takes the log for a signed one.
func TestDeletionGoesOnWithoutItsLog(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.must(w.cfg.Audit.Finish(t.Context(), a))
	decide := func(want error) {
		t.Helper()
		problem, err := removal.GoOnWithoutLog(t.Context(), w.home, w.idn, w.cfg.Audit, a, "Olive Operator")
		if !errors.Is(err, want) || want == nil && !errors.Is(problem, audit.ErrNotAdopted) {
			t.Fatalf("decided: %v, %v, want %v", problem, err, want)
		}
	}
	decide(removal.ErrNoDeletion)
	w.begin(a, time.Hour)
	decide(audit.ErrNoProblem)
	w.must(os.Remove(filepath.Join(w.pins, string(a)+".pin")))
	w.append(a, 9)
	decide(nil)
	decide(removal.ErrDecided)
	w.must(w.idn.UndoRemoval(t.Context(), a, 2, nil, store.HomeEntry{}))
	w.must(w.st.ReopenWorkspace(t.Context(), a, 2))
	decide(removal.ErrNoDeletion)

	w.must(w.idn.BeginRemoval(t.Context(), a, 3, 0, 0, "app_one", nil, store.HomeEntry{}))
	w.must(w.st.CloseWorkspace(t.Context(), a, 3, 0, 0))
	if _, err := w.remover().Round(t.Context()); !errors.Is(err, audit.ErrNotAdopted) || !strings.Contains(err.Error(), "admin audit-pin --workspace "+string(a)) {
		t.Fatalf("the word for the deletion before counts for this one: %v", err)
	}
	decide(nil)
	w.due(a, "log")
	w.round(0, 0)
	if left := w.rows(a); left["audit_entries"] != "" || left["users"] != "" {
		t.Errorf("left of the workspace: %v", left)
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND unsigned_in = 3
		AND unsigned_by = 'Olive Operator' AND unsigned_why = 'pin_lost' AND unsigned_from = 1 AND unsigned_at IS NOT NULL AND log_checkpoint = '' AND log_keys = '[]' AND log_removed_at IS NOT NULL`, string(a)); n != 1 {
		t.Error("the record doesn't say that the log was given up")
	}
	for event, want := range map[string]int{
		`{"event": "workspace.log_given_up", "fields": {"by": "Olive Operator", "problem": "pin_lost", "unsigned_from": 1}}`: 2,
		`{"event": "workspace.sealed", "fields": {"log_unsigned": true}}`:                                                    1,
	} {
		if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("audit_outbox")+` WHERE entry @> $1::jsonb`, event); n != want {
			t.Errorf("%d entries %s, want %d", n, event, want)
		}
	}
}

// The log turns out to be another one of the same size when the deletion already waits at the seal. The checkpoint that the pin
// still has isn't the end of this log, so the record doesn't name it as that.
func TestAnotherLogsEndIsntKept(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	w.due(a, "log")
	w.pool = func(core.WorkspaceID) (bool, error) { // the last step before the seal
		w.must(w.cfg.Audit.Finish(t.Context(), a))
		w.fix.Exec(`ALTER TABLE audit_tree_hashes DISABLE TRIGGER USER`)
		w.fix.Exec(`UPDATE audit_tree_hashes SET hash = sha256(hash) WHERE workspace_id = $1`, string(a))
		w.fix.Exec(`ALTER TABLE audit_tree_hashes ENABLE TRIGGER USER`)
		return true, nil
	}
	if _, err := w.remover().Round(t.Context()); !errors.Is(err, audit.ErrFork) || !strings.Contains(err.Error(), "admin audit-pin") {
		t.Fatalf("the round said %v", err)
	}
	if problem, err := removal.GoOnWithoutLog(t.Context(), w.home, w.idn, w.cfg.Audit, a, "Olive Operator"); err != nil || !errors.Is(problem, audit.ErrFork) {
		t.Fatalf("decided: %v, %v", problem, err)
	}
	w.round(0, 0)
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND unsigned_why = 'fork'
		AND log_checkpoint = '' AND log_keys = '[]' AND log_removed_at IS NOT NULL`, string(a)); n != 1 {
		t.Error("the record names the end of another log")
	}
	if n := w.fix.Count(`SELECT count(*) FROM ` + w.fix.Ident("audit_outbox") + ` WHERE entry ->> 'event' = 'workspace.sealed'
		AND entry @> '{"fields": {"log_unsigned": true}}' AND NOT entry -> 'fields' ?| ARRAY['log_size', 'log_root']`); n != 1 {
		t.Error("the entry for the seal names the end of another log")
	}
}

// Two gateways share a database and both do the deletions.
func TestTwoGatewaysDeleteOneWorkspace(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	w.due(a, "log")
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { _, _ = w.remover().Round(t.Context()) }) // one may meet what the other has just removed
	}
	wg.Wait()
	w.round(0, 0)
	w.gone(a)
}

// An account whose membership the identity side's index lacks waits for its removal although it is a member. When the workspace
// goes, nobody can say any more when the membership ended, so the deletion settles that first.
func TestTheTimeAsAMemberIsSettledBeforeTheRowsGo(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	member, left, other := w.fix.Account("m"), w.fix.Account("l"), w.fix.Account("o")
	w.fix.Disable(string(a), w.fix.WorkspaceOnly(string(a), member, "m", store.RoleMember))
	gone := w.fix.WorkspaceOnly(string(a), left, "l", store.RoleMember)
	if _, err := w.idn.CountUnreachable(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	w.fix.Exec(`UPDATE ` + w.fix.Ident("unreachable_accounts") + ` SET since = since - interval '29 days', waited = '29 days'`)
	w.fix.Exec(`UPDATE users SET status = 'left', left_at = now() - interval '2 days' WHERE id = $1`, gone)
	w.begin(a, 0)
	w.due(a, "log")
	w.round(0, 0)
	w.gone(a)
	days := func(acc string) int {
		return w.fix.Count(`SELECT coalesce(max(round(extract(epoch FROM waited) / 86400)), 0)::int FROM `+w.fix.Ident("unreachable_accounts")+` WHERE account_id = $1`, acc)
	}
	if m, l, o := days(member), days(left), days(other); m != 0 || l != 2 || o != 29 {
		t.Fatalf("waited: the member %d days, who left two days ago %d, who never was one %d; want 0, 2, 29", m, l, o)
	}
}

// A deletion that can't go on is said, and doesn't hold up another one.
func TestOneDeletionFails(t *testing.T) {
	w := newWorld(t)
	a, b := w.workspace("alice"), w.workspace("bob")
	for _, wsp := range []core.WorkspaceID{a, b} {
		w.begin(wsp, 0)
		w.due(wsp, "log")
	}
	asked, broken := 0, true
	w.pool = func(wsp core.WorkspaceID) (bool, error) {
		if wsp == a {
			if asked++; broken {
				return false, errors.New("no answer")
			}
		}
		return true, nil
	}
	r := w.remover()
	for range 2 { // the second round is for others: the failed one waits, and is still told of
		_, err := r.Round(t.Context())
		if err == nil || !strings.Contains(err.Error(), string(a)) || strings.Contains(err.Error(), string(b)) {
			t.Fatalf("the round said %v", err)
		}
		var p *jobs.Partly
		if !errors.As(err, &p) || p.Next <= 0 || p.Next > time.Second {
			t.Errorf("the others go on in %+v", p)
		}
	}
	w.gone(b)
	if asked != 1 || w.rows(a)["users"] == "" {
		t.Errorf("the failing one was tried %d times, its rows: %v", asked, w.rows(a))
	}
	broken = false
	time.Sleep(time.Second)
	if next, err := r.Round(t.Context()); next != 0 || err != nil {
		t.Errorf("after its pause: %v %v", next, err)
	}
	w.gone(a)
}

// The cleanup of the oldest deletion hangs until it is told to stop. The other one ends all the same: in the same round, and
// also when the first uses up the whole round, because it goes behind the next time. The error says which one hangs and where.
func TestOneDeletionHangs(t *testing.T) {
	for name, round := range map[string]time.Duration{"within the round": time.Hour, "for the whole round": time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.workspace("alice"), w.workspace("bob")
			for _, wsp := range []core.WorkspaceID{a, b} {
				w.begin(wsp, 0)
				w.due(wsp, "log")
			}
			asked := 0
			w.cfg.EndStore = func(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
				if wsp == a {
					asked++
					<-ctx.Done()
					return false, ctx.Err()
				}
				return w.endStore(ctx, wsp)
			}
			r := w.remover()
			r.SetTimes(round, 3*time.Second)
			_, err := r.Round(t.Context())
			if err == nil || !strings.Contains(err.Error(), string(a)+": its turn of 3s ran out: its store in a broker pool") {
				t.Fatalf("the round said %v", err)
			}
			if round < time.Second { // the first turn used the round up
				if w.rows(b)["users"] == "" {
					t.Fatal("the second had a turn after the round's time")
				}
				r.Pause(a, time.Hour) // longer than the other's turn can take, or the round could end before it names this one
				if _, err := r.Round(t.Context()); err == nil || !strings.Contains(err.Error(), string(a)) || strings.Contains(err.Error(), string(b)) {
					t.Fatalf("the round after: %v", err)
				}
			}
			w.gone(b)
			if asked != 1 || w.rows(a)["users"] == "" {
				t.Errorf("the hanging one was asked %d times, its rows: %v", asked, w.rows(a))
			}
		})
	}
}

// Deletions that wait, each for less than its turn, don't keep the others from theirs when the round is too short for all.
func TestEveryDeletionGetsATurn(t *testing.T) {
	w := newWorld(t)
	var all, asked []core.WorkspaceID
	for _, name := range []string{"alice", "bob", "carol"} {
		all = append(all, w.workspace(name))
		w.begin(all[len(all)-1], 0)
	}
	w.cfg.EndStore = func(_ context.Context, wsp core.WorkspaceID) (bool, error) {
		asked = append(asked, wsp)
		return false, nil
	}
	r := w.remover()
	r.SetTimes(time.Nanosecond, time.Minute)
	for range all {
		_, err := r.Round(t.Context())
		w.must(err)
	}
	slices.Sort(all)
	slices.Sort(asked)
	if !slices.Equal(asked, all) {
		t.Errorf("in three rounds with one turn each: %v, of %v", asked, all)
	}
}

// Deletions that come between the rounds, as many as a round has turns for, don't keep an older one from its next turn.
func TestNewDeletionsDontStarveAnOlderOne(t *testing.T) {
	w := newWorld(t)
	old := w.workspace("alice")
	w.begin(old, 0)
	var asked []core.WorkspaceID
	w.cfg.EndStore = func(_ context.Context, wsp core.WorkspaceID) (bool, error) {
		asked = append(asked, wsp)
		return false, nil
	}
	r := w.remover()
	r.SetTimes(time.Nanosecond, time.Minute)
	round := func() {
		t.Helper()
		_, err := r.Round(t.Context())
		w.must(err)
	}
	round()
	for _, name := range []string{"bob", "carol", "dave"} {
		w.begin(w.workspace(name), 0)
		round()
	}
	again := 0
	for _, wsp := range asked[1:] {
		if wsp == old {
			again++
		}
	}
	if len(asked) != 4 || asked[0] != old || again == 0 || again == 3 {
		t.Errorf("in four rounds with one turn each, and a new deletion before each but the first: %v, the older one is %s", asked, old)
	}
}

// The workspace's own side was closed later than the record says, and keeps its log for the shortest time from then on. That is
// waited for, and no failure.
func TestTheLogWaitsForTheLaterSide(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	w.due(a, "log")
	w.fix.Exec(`UPDATE workspace_fences SET log_after = now() + interval '1 hour' WHERE workspace_id = $1`, string(a))
	w.round(59*time.Minute, time.Hour)
	w.due(a, "log")
	w.round(0, 0)
	w.gone(a)
}

// A command in another process orders a deletion, or takes it back. The gateway's job is told of each once.
func TestAnOrderOfAnotherProcessIsFound(t *testing.T) {
	w := newWorld(t)
	a, r := w.workspace("alice"), w.remover()
	found := func(what string, want int) {
		t.Helper()
		if got, err := r.Waiting(t.Context(), nil); err != nil || len(got) != want || want == 1 && got[0] != w.home {
			t.Errorf("%s: %v %v", what, got, err)
		}
	}
	round := func() {
		t.Helper()
		_, err := r.Round(t.Context())
		w.must(err)
	}
	found("nothing", 0)
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	found("a deletion", 1)
	round()
	found("known", 0)
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1", NoGrace: true})
	found("without the rest of its grace period", 1)
	round()
	b := w.workspace("bob")
	w.order(removal.Order{Workspace: b, By: "app_one", Kid: "k1"})
	round()
	w.must(w.idn.UndoRemoval(t.Context(), b, 2, byAppOne, store.HomeEntry{}))
	found("a restore", 1)
	round()
	found("restored", 0)
}

// A pool that never answers is no failure, so nothing else would name the deletion that waits for it. It is said once.
func TestAnUnconfirmedDeletionIsNamed(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
	var log bytes.Buffer
	w.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	r := w.remover()
	for range 2 {
		if _, err := r.Round(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(log.String(), "waits until its broker pool says"); n != 1 || !strings.Contains(log.String(), string(a)) {
		t.Errorf("said %d times: %s", n, log.String())
	}
}
