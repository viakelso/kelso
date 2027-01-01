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
func RestoreManagedDSN(ctx context.Context, dsn string, opts Options, home ids.WorkspaceID, now func() time.Time, earlierTimeWasWrong bool) (Restored, error) {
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
	// Sample the command host's clock only after concurrent resets have finished.
	if _, err := tx.Exec(ctx, `SELECT kelso_restore_lock()`); err != nil {
		return Restored{}, fmt.Errorf("store: lock managed restore: %w", redact(err))
	}
	out := Restored{History: ids.New("hst_"), At: now().UTC().Truncate(time.Microsecond)}
	var recorded time.Time
	var applied bool
	err = tx.QueryRow(ctx, `SELECT families, approvals, apps, recorded_at, applied FROM kelso_restore_managed($1,$2,$3,$4)`, string(home), out.History, out.At, earlierTimeWasWrong).
		Scan(&out.Families, &out.Approvals, &out.Apps, &recorded, &applied)
	if err != nil {
		return Restored{}, fmt.Errorf("store: reset managed authority after restore: %w", redact(err))
	}
	if !applied {
		return Restored{}, fmt.Errorf("store: managed restore time %s is before the recorded cutoff %s; correct this host's clock or wait until %s; use --earlier-time-was-wrong only if the recorded time was wrong", out.At.Format(time.RFC3339Nano), recorded.Format(time.RFC3339Nano), recorded.Format(time.RFC3339Nano))
	}
	if err := tx.Commit(ctx); err != nil {
		return Restored{}, fmt.Errorf("store: commit managed restore: %w", redact(err))
	}
	return out, nil
}
