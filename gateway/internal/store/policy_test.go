package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Policy versions are immutable for the gateway role, the active pointer can be moved but not deleted,
// and moving it notifies kelso_policy with the workspace id.
func TestPolicyVersionsImmutableAndNotify(t *testing.T) {
	db, s := open(t, 4)
	ctx := context.Background()
	wsp := bootstrap(t, s, "pol")
	vid := ids.New(ids.PrefixPolicyVersion)
	err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		_, err := q.PolicyInsertVersion(ctx, store.PolicyInsertVersionParams{
			WorkspaceID: string(wsp), ID: vid, Version: 1, Hash: make([]byte, 32), Document: []byte(`{"version":1}`),
			AuthorID: "usr_x", CreatedAt: time.Now(), Format: 2,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, stmt := range []string{
		`UPDATE policy_versions SET source = 'x'`,
		`DELETE FROM policy_versions`,
		`DELETE FROM policy_active`,
	} {
		tx, err := db.App.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, stmt)
		_ = tx.Rollback(ctx)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("%s as kelso_app: %v", stmt, err)
		}
	}

	conn, err := db.Admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN kelso_policy"); err != nil {
		t.Fatal(err)
	}
	err = s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		return q.PolicySetActive(ctx, string(wsp), vid, "usr_x", time.Now())
	})
	if err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The channel is database-wide: tests in other schemas running at the same time notify on it too.
	for {
		n, err := conn.Conn().WaitForNotification(wctx)
		if err != nil {
			t.Fatalf("notification: %v", err)
		}
		if n.Payload == string(wsp) {
			break
		}
	}
}

// A policy version is format 2 unless the insert says otherwise, and no other format than 1 and 2 is stored.
func TestPolicyFormatColumn(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	wsp := bootstrap(t, s, "fmt")
	id := ids.New(ids.PrefixPolicyVersion)
	var got int16
	if err := db.Admin.QueryRow(ctx, `INSERT INTO policy_versions (workspace_id, id, version, hash, document, author_id)
		VALUES ($1, $2, 1, '\x01', '{"version":1}', 'usr_x') RETURNING format`, string(wsp), id).Scan(&got); err != nil || got != 2 {
		t.Fatalf("format %d, %v; want 2", got, err)
	}
	if _, err := db.Admin.Exec(ctx, `UPDATE policy_versions SET format = 3 WHERE id = $1`, id); err == nil {
		t.Fatal("format 3 accepted")
	}
}
