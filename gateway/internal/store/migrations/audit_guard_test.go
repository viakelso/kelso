package migrations_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// An audit entry changes only by sequencing once and by dropping its whole body once, with erased_at or
// pruned_at; checkpoints and tree hashes never change. Checked as kelso_app and as the owner.
func TestAuditEntryTransitions(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	ctx := context.Background()
	const wsp = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := db.Admin.Exec(ctx, `INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, $1, replace($1, '_', '-'))`, wsp); err != nil {
		t.Fatal(err)
	}
	insert := func(id string) {
		t.Helper()
		if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_entries (workspace_id, id, kind, body, entry, salt, commit_hash, leaf_hash,
				content, content_salt) VALUES ($1, $2, 'call', '\x7b7d', '{}', '\x00', '\x01', '\x02', '\x7b7d', '\x03')`, wsp, id); err != nil {
			t.Fatal(err)
		}
	}
	// exec runs a statement as kelso_app with the workspace set, in its own transaction.
	exec := func(q string, args ...any) error {
		return pgx.BeginFunc(ctx, db.App, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('kelso.workspace', $1, true)", wsp); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, q, args...)
			return err
		})
	}
	insert("aud_1")
	insert("aud_2")
	ok := []string{
		"UPDATE audit_entries SET seq = 1, prev_hash = '\\x03', sequenced_at = now() WHERE id = 'aud_1'",
		"UPDATE audit_entries SET body = NULL, entry = NULL, salt = NULL, erased_at = now(), erased_by = 'usr_x', erase_reason = 'r' WHERE id = 'aud_1'",
	}
	for _, q := range ok {
		if err := exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// contents is 1 when the entry id has a content or its salt.
	contents := func(id string) (n int) {
		t.Helper()
		if err := db.Admin.QueryRow(ctx, "SELECT count(*) FROM audit_entries WHERE id = $1 AND (content IS NOT NULL OR content_salt IS NOT NULL)", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if contents("aud_1") != 0 || contents("aud_2") != 1 {
		t.Fatal("the content must go with the body, and only with it")
	}
	bad := []string{
		// Sequencing twice, or partly.
		"UPDATE audit_entries SET seq = 2 WHERE id = 'aud_1'",
		"UPDATE audit_entries SET prev_hash = '\\x04' WHERE id = 'aud_1'",
		"UPDATE audit_entries SET seq = 5 WHERE id = 'aud_2'",
		// Erasure is final.
		"UPDATE audit_entries SET erased_at = NULL WHERE id = 'aud_1'",
		"UPDATE audit_entries SET erase_reason = 'other' WHERE id = 'aud_1'",
		// Bodies are never replaced, dropped partly, dropped without erased_at or pruned_at, or dropped unsequenced.
		"UPDATE audit_entries SET body = '\\x7b7d7d' WHERE id = 'aud_2'",
		"UPDATE audit_entries SET salt = NULL, body = NULL, entry = NULL, erased_at = now() WHERE id = 'aud_2'",
		"UPDATE audit_entries SET body = NULL WHERE id = 'aud_2'",
		"UPDATE audit_entries SET erased_at = now() WHERE id = 'aud_2'",
	}
	// Nobody changes a content, or drops it alone: nothing would say that there was one.
	for _, set := range []string{"content = '\\x7b7d7d'", "content_salt = '\\x04'", "content = NULL, content_salt = NULL"} {
		if _, err := db.Admin.Exec(ctx, "UPDATE audit_entries SET "+set+" WHERE id = 'aud_2'"); err == nil || !strings.Contains(err.Error(), "content is immutable") {
			t.Errorf("owner: %s: %v", set, err)
		}
		if err := exec("UPDATE audit_entries SET " + set + " WHERE id = 'aud_2'"); err == nil {
			t.Errorf("kelso_app: %s accepted", set)
		}
	}
	refused := func(qs []string) {
		t.Helper()
		for _, q := range qs {
			if err := exec(q); err == nil {
				t.Errorf("kelso_app: %s accepted", q)
			}
			// The owner is held to the same transitions (short of disabling the trigger).
			if _, err := db.Admin.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "audit entry") {
				t.Errorf("owner: %s: %v", q, err)
			}
		}
	}
	refused(bad)
	// Once aud_2 is sequenced: a body still can't be dropped partly or without erased_at or pruned_at.
	if err := exec("UPDATE audit_entries SET seq = 2, prev_hash = '\\x05', sequenced_at = now() WHERE id = 'aud_2'"); err != nil {
		t.Fatal(err)
	}
	refused([]string{
		"UPDATE audit_entries SET body = NULL, salt = NULL, pruned_at = now() WHERE id = 'aud_2'",
		"UPDATE audit_entries SET body = NULL, entry = NULL, salt = NULL WHERE id = 'aud_2'",
		"UPDATE audit_entries SET pruned_at = now() WHERE id = 'aud_2'",
	})
	if err := exec("UPDATE audit_entries SET body = NULL, entry = NULL, salt = NULL, pruned_at = now() WHERE id = 'aud_2'"); err != nil {
		t.Fatalf("pruning: %v", err)
	}
	if contents("aud_2") != 0 {
		t.Error("the content outlived the body")
	}
	refused([]string{"UPDATE audit_entries SET pruned_at = NULL WHERE id = 'aud_2'"})
	// The owner can't rewrite commitments either.
	if _, err := db.Admin.Exec(ctx, "UPDATE audit_entries SET commit_hash = '\\x09' WHERE id = 'aud_2'"); err == nil {
		t.Error("commitment rewritten")
	}
	// Checkpoints: kelso_app has no UPDATE, nobody may change or delete one, and sizes are non-negative.
	if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_checkpoints (workspace_id, id, tree_size, root_hash, signed_note) VALUES ($1, 'ckp_1', 2, '\x00', 'n')`, wsp); err != nil {
		t.Fatal(err)
	}
	if err := exec("UPDATE audit_checkpoints SET tree_size = -1"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("kelso_app updated a checkpoint: %v", err)
	}
	for _, q := range []string{"UPDATE audit_checkpoints SET tree_size = 3", "DELETE FROM audit_checkpoints"} {
		if _, err := db.Admin.Exec(ctx, q); err == nil {
			t.Errorf("owner: %s accepted", q)
		}
	}
	if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_checkpoints (workspace_id, id, tree_size, root_hash, signed_note) VALUES ($1, 'ckp_2', -1, '\x00', 'n')`, wsp); err == nil {
		t.Error("negative tree size")
	}
	if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_tree_hashes (workspace_id, idx, hash) VALUES ($1, 0, '\x00')`, wsp); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"UPDATE audit_tree_hashes SET hash = '\\x01'", "DELETE FROM audit_tree_hashes"} {
		if _, err := db.Admin.Exec(ctx, q); err == nil {
			t.Errorf("owner: %s accepted", q)
		}
	}
}
