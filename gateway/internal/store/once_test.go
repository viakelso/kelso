package store_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// Once is a transaction like any other: it sees its workspace only, a failure at the commit is an error and leaves nothing,
// and the connection keeps no workspace for its next user. A second statement would be a transaction of its own, so it is refused.
func TestOnce(t *testing.T) {
	ctx, db := t.Context(), testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	wsp, other := core.WorkspaceID(res.WorkspaceID), core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	now := testkit.NewClock(testkit.Epoch).Now()
	reserve := func(as core.WorkspaceID, key string, twice bool) (n int64, err error) {
		err = st.Once(ctx, as, func(q *store.Queries) (err error) {
			p := store.IdempotencyReserveParams{WorkspaceID: string(wsp), PrincipalID: "s", Key: key, RequestHash: []byte{1}, Now: now}
			if n, err = q.IdempotencyReserve(ctx, p); err == nil && twice {
				_, err = q.IdempotencyReserve(ctx, p)
			}
			return err
		})
		return n, err
	}
	rows := func() (n int) {
		if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM idempotency_keys`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n, err := reserve(wsp, "a", false); err != nil || n != 1 || rows() != 1 {
		t.Fatalf("%d rows changed (%v), %d there", n, err, rows())
	}
	if _, err := reserve(other, "b", false); err == nil || rows() != 1 {
		t.Errorf("a row of another workspace: %v, %d there", err, rows())
	}
	if _, err := reserve(wsp, "c", true); err == nil {
		t.Error("two statements pass as one transaction")
	}
	if err := st.Once(ctx, wsp, func(q *store.Queries) error {
		_, err := q.IdempotencyGet(ctx, string(wsp), "s", "a")
		return err
	}); err == nil || store.IsNotFound(err) {
		t.Errorf("a statement with rows: %v", err)
	}
	// The caller's time is the statement's in the database too, or it could still commit long after.
	for _, sql := range []string{`CREATE FUNCTION limited() RETURNS trigger LANGUAGE plpgsql AS
		'BEGIN IF current_setting(''statement_timeout'') = ''0'' THEN RAISE EXCEPTION ''no limit''; END IF; RETURN NEW; END'`,
		`CREATE TRIGGER limited BEFORE INSERT ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION limited()`} {
		if _, err := db.Admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	unlimited := ctx
	short, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ctx = short
	if _, err := reserve(wsp, "e", false); err != nil {
		t.Errorf("a statement whose caller has a limit: %v", err)
	}
	ctx = unlimited
	if _, err := reserve(wsp, "f", false); err == nil {
		t.Error("the limit stayed on the connection")
	}
	if _, err := db.Admin.Exec(ctx, `DROP TRIGGER limited ON idempotency_keys`); err != nil {
		t.Fatal(err)
	}
	before := rows()
	for _, sql := range []string{`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''no''; END'`,
		`CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON idempotency_keys DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`} {
		if _, err := db.Admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reserve(wsp, "d", false); err == nil || rows() != before {
		t.Errorf("a commit that fails: %v, %d there", err, rows())
	}
}

// The database ends a transaction nobody continues, on both sides, or its rows would stay held for as long as a lost machine
// goes unnoticed. The operator's own limit wins.
func TestIdleTransactionsAreBounded(t *testing.T) {
	ctx, db := t.Context(), testkit.NewDB(t, migrations.FS)
	for param, want := range map[string]string{"": "1min", "&idle_in_transaction_session_timeout=5s": "5s"} {
		st, err := store.Open(ctx, db.AppDSN+param, store.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		idn, err := store.OpenIdentity(ctx, db.IdentityDSN+param, db.IdentitySchema, store.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer idn.Close()
		for side, read := range map[string]func(context.Context) (string, error){"workspaces": st.IdleLimit, "identity": idn.IdleLimit} {
			if got, err := read(ctx); err != nil || got != want {
				t.Errorf("%s with %q: %q (%v), want %q", side, param, got, err, want)
			}
		}
	}
}
