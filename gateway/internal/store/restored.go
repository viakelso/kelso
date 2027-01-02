package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Restored is the result of the offline owner command. It affects managed workspaces only.
type Restored struct {
	History                   string
	At                        time.Time
	Families, Approvals, Apps int64
}

// RestoreManagedDSN resets managed authority and both histories in one owner transaction. A failed or killed command
// publishes no reset and can be run again. endSessions commits its cleanup first and must be safe to repeat.
// All gateway processes must be stopped before restoring the backup or calling it.
func RestoreManagedDSN(ctx context.Context, dsn string, opts Options, home ids.WorkspaceID, now func() time.Time, earlierTimeWasWrong bool, endSessions func(context.Context, []ids.WorkspaceID) error) (Restored, error) {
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
	if !out.At.After(time.Unix(0, 0)) {
		return Restored{}, fmt.Errorf("store: managed restore time %s must be after 1970-01-01; correct this host's clock", out.At.Format(time.RFC3339Nano))
	}
	// Refuse an invalid clock before committing any session endings. The same lock covers this check and the reset.
	recorded, workspaces, err := restoreInventory(ctx, tx, home)
	if err != nil {
		return Restored{}, err
	}
	if out.At.Before(recorded) && !earlierTimeWasWrong {
		return Restored{}, restoreClockError(out.At, recorded)
	}
	if endSessions != nil {
		if err := endSessions(ctx, workspaces); err != nil {
			return Restored{}, err
		}
	}
	err = tx.QueryRow(ctx, `SELECT families, approvals, apps, recorded_at, applied FROM kelso_restore_managed($1,$2,$3,$4)`, string(home), out.History, out.At, earlierTimeWasWrong).
		Scan(&out.Families, &out.Approvals, &out.Apps, &recorded, &applied)
	if err != nil {
		return Restored{}, fmt.Errorf("store: reset managed authority after restore: %w", redact(err))
	}
	if !applied {
		return Restored{}, restoreClockError(out.At, recorded)
	}
	if err := restoreWork(ctx, tx, workspaces, out.At); err != nil {
		return Restored{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Restored{}, fmt.Errorf("store: commit managed restore: %w", redact(err))
	}
	return out, nil
}

// restoreWork makes every work key answer "new" again (37 After a restore): what was read under it since the backup is lost, so its
// app has to name a starting taint. The taint of the backup stays, and so does each key: when it was last used is lost as
// well, so its time begins anew, and that of unknown keys that begin at high.
func restoreWork(ctx context.Context, tx pgx.Tx, workspaces []ids.WorkspaceID, at time.Time) error {
	for _, wsp := range workspaces {
		if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp)); err != nil {
			return fmt.Errorf("store: set restore workspace: %w", redact(err))
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_work SET agents_begun = false, last_used_at = greatest(last_used_at, $2) WHERE workspace_id = $1`, string(wsp), at); err != nil {
			return fmt.Errorf("store: reset work keys after restore: %w", redact(err))
		}
		if _, err := tx.Exec(ctx, `UPDATE managed_work_users SET unknown_until = greatest(unknown_until, $2::timestamptz + interval '90 days')
			WHERE workspace_id = $1 AND unknown_until IS NOT NULL`, string(wsp), at); err != nil {
			return fmt.Errorf("store: reset work keys after restore: %w", redact(err))
		}
	}
	return nil
}

// Roll back the inventory savepoint before runtime cleanup: FORCE RLS and every table lock must be restored,
// while the outer transaction keeps the restore lock through cleanup and the authority reset.
func restoreInventory(ctx context.Context, parent pgx.Tx, home ids.WorkspaceID) (time.Time, []ids.WorkspaceID, error) {
	tx, err := parent.Begin(ctx)
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("store: begin restore inventory: %w", redact(err))
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(home)); err != nil {
		return time.Time{}, nil, fmt.Errorf("store: set restore workspace: %w", redact(err))
	}
	var schema string
	var recorded, identityAt time.Time
	var homeExists bool
	if err := tx.QueryRow(ctx, `SELECT current_schema(), kelso_restored_at(), EXISTS (SELECT 1 FROM workspaces WHERE workspace_id=$1)`, string(home)).Scan(&schema, &recorded, &homeExists); err != nil {
		return time.Time{}, nil, fmt.Errorf("store: check managed restore: %w", redact(err))
	}
	if !homeExists {
		return time.Time{}, nil, fmt.Errorf("store: the home workspace is not in this installation")
	}
	if err := tx.QueryRow(ctx, `SELECT `+pgx.Identifier{schema + "_identity", "kelso_restored_at"}.Sanitize()+`()`).Scan(&identityAt); err != nil {
		return time.Time{}, nil, fmt.Errorf("store: check identity restore time: %w", redact(err))
	}
	if identityAt.After(recorded) {
		recorded = identityAt
	}
	managers := pgx.Identifier{schema, "workspace_manager"}.Sanitize()
	if _, err := tx.Exec(ctx, `ALTER TABLE `+managers+` NO FORCE ROW LEVEL SECURITY`); err != nil {
		return time.Time{}, nil, fmt.Errorf("store: read restore inventory: %w", redact(err))
	}
	rows, err := tx.Query(ctx, `SELECT workspace_id FROM (`+
		`SELECT workspace_id FROM `+managers+` UNION SELECT workspace_id FROM `+
		pgx.Identifier{schema + "_identity", "managed_workspaces"}.Sanitize()+
		`) AS managed WHERE workspace_id <> $1 ORDER BY workspace_id`, string(home))
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("store: read restore workspaces: %w", redact(err))
	}
	workspaces, err := pgx.CollectRows(rows, pgx.RowTo[ids.WorkspaceID])
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("store: collect restore workspaces: %w", redact(err))
	}
	if err := tx.Rollback(ctx); err != nil {
		return time.Time{}, nil, fmt.Errorf("store: release restore inventory: %w", redact(err))
	}
	return recorded, workspaces, nil
}

func restoreClockError(at, recorded time.Time) error {
	return fmt.Errorf("store: managed restore time %s is before the recorded cutoff %s; correct this host's clock or wait until %s; use --earlier-time-was-wrong only if the recorded time was wrong", at.Format(time.RFC3339Nano), recorded.Format(time.RFC3339Nano), recorded.Format(time.RFC3339Nano))
}
