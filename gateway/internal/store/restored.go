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
func RestoreManagedDSN(ctx context.Context, dsn string, opts Options, home ids.WorkspaceID, now func() time.Time, earlierTimeWasWrong bool, endSessions func(context.Context) error) (Restored, error) {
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
	// Refuse a backwards clock before committing any session endings. The same lock covers this check and the reset.
	var schema string
	var homeExists bool
	if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(home)); err != nil {
		return Restored{}, fmt.Errorf("store: set restore workspace: %w", redact(err))
	}
	if err := tx.QueryRow(ctx, `SELECT current_schema(), kelso_restored_at(), EXISTS (SELECT 1 FROM workspaces WHERE workspace_id=$1)`, string(home)).Scan(&schema, &recorded, &homeExists); err != nil {
		return Restored{}, fmt.Errorf("store: check managed restore: %w", redact(err))
	}
	if !homeExists {
		return Restored{}, fmt.Errorf("store: the home workspace is not in this installation")
	}
	var identityAt time.Time
	if err := tx.QueryRow(ctx, `SELECT `+pgx.Identifier{schema + "_identity", "kelso_restored_at"}.Sanitize()+`()`).Scan(&identityAt); err != nil {
		return Restored{}, fmt.Errorf("store: check identity restore time: %w", redact(err))
	}
	if identityAt.After(recorded) {
		recorded = identityAt
	}
	if out.At.Before(recorded) && !earlierTimeWasWrong {
		return Restored{}, restoreClockError(out.At, recorded)
	}
	if endSessions != nil {
		if err := endSessions(ctx); err != nil {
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
	if err := tx.Commit(ctx); err != nil {
		return Restored{}, fmt.Errorf("store: commit managed restore: %w", redact(err))
	}
	return out, nil
}

func restoreClockError(at, recorded time.Time) error {
	return fmt.Errorf("store: managed restore time %s is before the recorded cutoff %s; correct this host's clock or wait until %s; use --earlier-time-was-wrong only if the recorded time was wrong", at.Format(time.RFC3339Nano), recorded.Format(time.RFC3339Nano), recorded.Format(time.RFC3339Nano))
}
