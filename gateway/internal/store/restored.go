package store

import (
	"context"
	"fmt"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Restored is the result of the offline owner command. It affects managed workspaces only.
type Restored struct {
	History                   string
	At                        time.Time
	Families, Approvals, Apps int64
}

// RestoreManagedDSN resets managed authority and both histories in one owner transaction. A failed or killed command
// commits nothing and can be run again. All gateway processes must be stopped before restoring the backup or calling it.
func RestoreManagedDSN(ctx context.Context, dsn string, opts Options, home ids.WorkspaceID, at time.Time) (Restored, error) {
	pool, err := ownerPool(ctx, dsn, opts, nil)
	if err != nil {
		return Restored{}, err
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return Restored{}, fmt.Errorf("store: begin managed restore: %w", redact(err))
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	out := Restored{History: ids.New("hst_"), At: at.UTC().Truncate(time.Microsecond)}
	err = tx.QueryRow(ctx, `SELECT families, approvals, apps FROM kelso_restore_managed($1,$2,$3)`, string(home), out.History, out.At).
		Scan(&out.Families, &out.Approvals, &out.Apps)
	if err != nil {
		return Restored{}, fmt.Errorf("store: reset managed authority after restore: %w", redact(err))
	}
	if err := tx.Commit(ctx); err != nil {
		return Restored{}, fmt.Errorf("store: commit managed restore: %w", redact(err))
	}
	return out, nil
}
