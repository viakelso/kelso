// Package audittamper plays a compromised gateway against a test database: it drops audit entries before they are
// sequenced, so the log stays valid and verifiable without them. It lives under testkit, the one surface outside
// the store allowed to touch SQL, so end-to-end tests can stage the attack without SQL of their own.
package audittamper

import (
	"context"
	"fmt"
	"strings"

	"viakelso.com/kelso/conformance/testkit"
)

// HideNextCall installs a trigger that drops the next call entry on broker brk whose op starts with op.
func HideNextCall(ctx context.Context, db *testkit.DB, brk, op string) error {
	s := db.QuotedSchema()
	stmts := []string{
		fmt.Sprintf(`CREATE TABLE %s.e2e_hide (broker text, op text)`, s),
		fmt.Sprintf(`INSERT INTO %s.e2e_hide VALUES ($1, $2)`, s),
		fmt.Sprintf(`CREATE FUNCTION %[1]s.e2e_hide_call() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = %[1]s AS $$
BEGIN
  IF NEW.kind = 'call' AND EXISTS (SELECT 1 FROM e2e_hide h WHERE NEW.entry->>'broker' = h.broker
      AND NEW.entry->>'op' LIKE h.op || '%%') THEN
    DELETE FROM e2e_hide;
    RETURN NULL;
  END IF;
  RETURN NEW;
END $$`, s),
		fmt.Sprintf(`CREATE TRIGGER e2e_hide_call BEFORE INSERT ON %[1]s.audit_entries FOR EACH ROW EXECUTE FUNCTION %[1]s.e2e_hide_call()`, s),
	}
	for i, q := range stmts {
		var err error
		if i == 1 {
			_, err = db.Admin.Exec(ctx, q, brk, op)
		} else {
			_, err = db.Admin.Exec(ctx, q)
		}
		if err != nil {
			return fmt.Errorf("install the hiding trigger: %w", err)
		}
	}
	return nil
}

// Hidden reports whether the trigger has dropped its entry.
func Hidden(ctx context.Context, db *testkit.DB) (bool, error) {
	var n int
	q := fmt.Sprintf(`SELECT count(*) FROM %s.e2e_hide`, db.QuotedSchema())
	if err := db.Admin.QueryRow(ctx, q).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// Unhide removes the trigger.
func Unhide(ctx context.Context, db *testkit.DB) error {
	_, err := db.Admin.Exec(ctx, fmt.Sprintf(`DROP TRIGGER e2e_hide_call ON %[1]s.audit_entries;
DROP FUNCTION %[1]s.e2e_hide_call(); DROP TABLE %[1]s.e2e_hide`, db.QuotedSchema()))
	return err
}

// HideNextWatchBatch installs a trigger that drops the next watch.batch entry of broker brk for connection con: a
// compromised gateway that commits a batch and never accounts for the poll that sent it (23 Audit, 12
// Reconciliation). Only the broker's poll receipt still shows the poll.
func HideNextWatchBatch(ctx context.Context, db *testkit.DB, brk, con string) error {
	s := db.QuotedSchema()
	stmts := []string{
		fmt.Sprintf(`CREATE TABLE %s.e2e_hide_batch (broker text, connection text)`, s),
		fmt.Sprintf(`INSERT INTO %s.e2e_hide_batch VALUES ($1, $2)`, s),
		fmt.Sprintf(`CREATE FUNCTION %[1]s.e2e_hide_batch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = %[1]s AS $$
BEGIN
  IF NEW.entry->>'event' = 'watch.batch' AND EXISTS (SELECT 1 FROM e2e_hide_batch h
      WHERE NEW.entry->>'broker' = h.broker AND NEW.entry->>'connection' = h.connection) THEN
    DELETE FROM e2e_hide_batch;
    RETURN NULL;
  END IF;
  RETURN NEW;
END $$`, s),
		fmt.Sprintf(`CREATE TRIGGER e2e_hide_batch BEFORE INSERT ON %[1]s.audit_entries FOR EACH ROW EXECUTE FUNCTION %[1]s.e2e_hide_batch()`, s),
	}
	for i, q := range stmts {
		var err error
		if i == 1 {
			_, err = db.Admin.Exec(ctx, q, brk, con)
		} else {
			_, err = db.Admin.Exec(ctx, q)
		}
		if err != nil {
			return fmt.Errorf("install the batch-hiding trigger: %w", err)
		}
	}
	return nil
}

// HiddenWatchBatch reports whether HideNextWatchBatch's trigger has dropped its entry.
func HiddenWatchBatch(ctx context.Context, db *testkit.DB) (bool, error) {
	var n int
	q := fmt.Sprintf(`SELECT count(*) FROM %s.e2e_hide_batch`, db.QuotedSchema())
	if err := db.Admin.QueryRow(ctx, q).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// UnhideWatchBatch removes HideNextWatchBatch's trigger.
func UnhideWatchBatch(ctx context.Context, db *testkit.DB) error {
	_, err := db.Admin.Exec(ctx, fmt.Sprintf(`DROP TRIGGER e2e_hide_batch ON %[1]s.audit_entries;
DROP FUNCTION %[1]s.e2e_hide_batch(); DROP TABLE %[1]s.e2e_hide_batch`, db.QuotedSchema()))
	return err
}

// Content is the second part of an audit entry.
type Content struct {
	Event   string
	Content []byte
}

// Contents returns the content of every entry that has one.
func Contents(ctx context.Context, db *testkit.DB) (out []Content, err error) {
	rows, err := db.Admin.Query(ctx, fmt.Sprintf(`SELECT entry->>'event', content FROM %s.audit_entries WHERE content IS NOT NULL`, db.QuotedSchema()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c Content
		if err := rows.Scan(&c.Event, &c.Content); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// EntriesContaining returns the audit entries whose JSON contains s in either part, one per line, for a failure message.
func EntriesContaining(ctx context.Context, db *testkit.DB, s string) string {
	rows, err := db.Admin.Query(ctx, fmt.Sprintf(`SELECT e FROM (SELECT concat(entry::text, ' ', convert_from(content, 'UTF8')) AS e
FROM %s.audit_entries) x WHERE strpos(e, $1) > 0`, db.QuotedSchema()), s)
	if err != nil {
		return err.Error()
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var e string
		_ = rows.Scan(&e)
		b.WriteString("\n  " + e)
	}
	return b.String()
}
