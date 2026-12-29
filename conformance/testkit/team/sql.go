package team

import (
	"context"
	"time"
)

// Scalar runs sql on the admin pool and returns its one value.
func (f *T) Scalar(sql string, args ...any) any {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var v any
	if err := f.db.Admin.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
		f.t.Fatalf("team: %v\n%s", err, sql)
	}
	return v
}

// AsApp runs sql as the gateway's app role inside workspace wsp ($1 is the workspace id), as the gateway's own
// writes run, and returns the rows it touched; tests use it to show what the database itself refuses.
func (f *T) AsApp(wsp, sql string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := f.db.App.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, wsp); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, sql, wsp)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}
