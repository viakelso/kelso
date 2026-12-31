package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Conversion changes what a workspace has stored where a migration needs more than SQL. Migrate runs it once for each
// workspace, when the migration After is among those it applied, in their transaction and after them all: the schema is then
// the one this release's queries are written for.
type Conversion struct {
	After int64
	// Run works with kelso.workspace set to wsp, as the schema's owner. *Unconvertible says what a person has to change
	// first; Migrate then still runs the others, so that everything is named at once, and changes nothing.
	Run func(ctx context.Context, q *Queries, wsp ids.WorkspaceID) error
}

// Unconvertible is what a workspace has stored that can't be converted by itself: each entry says where, why and what to
// write instead.
type Unconvertible struct {
	Workspace ids.WorkspaceID
	Problems  []string
}

func (e *Unconvertible) Error() string {
	return "workspace " + string(e.Workspace) + ":\n  " + strings.Join(e.Problems, "\n  ")
}

// EachWorkspace runs fn for every workspace of the database at dsn, the owner's, in one transaction that can't write, and
// joins what it finds as Migrate does. It needs no lock and no migration, so it can run before an update, while the older
// release serves.
func EachWorkspace(ctx context.Context, dsn string, opts Options, fn func(ctx context.Context, q *Queries, wsp ids.WorkspaceID) error) error {
	pool, err := ownerPool(ctx, dsn, opts, nil)
	if err != nil {
		return err
	}
	defer pool.Close()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return fmt.Errorf("store: begin: %w", redact(err))
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	return eachWorkspace(ctx, tx, fn)
}

func eachWorkspace(ctx context.Context, tx pgx.Tx, fn func(context.Context, *Queries, ids.WorkspaceID) error) error {
	var schema string
	var directory, fences bool
	if err := tx.QueryRow(ctx, `SELECT current_schema(), to_regclass(quote_ident(current_schema() || '_identity') || '.workspace_directory') IS NOT NULL,
		to_regclass(quote_ident(current_schema()) || '.workspace_fences') IS NOT NULL`).Scan(&schema, &directory, &fences); err != nil {
		return fmt.Errorf("store: workspaces: %w", err)
	}
	if !directory {
		return errors.New("store: the database has no list of its workspaces: it is empty, or of a release this one can't update")
	}
	rows, err := tx.Query(ctx, `SELECT workspace_id FROM `+pgx.Identifier{schema + "_identity", "workspace_directory"}.Sanitize()+` ORDER BY workspace_id`)
	if err != nil {
		return fmt.Errorf("store: workspaces: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("store: workspaces: %w", err)
	}
	set := func(wsp string) error {
		_, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, wsp)
		return err
	}
	var found []error
	for _, wsp := range all {
		if err := set(wsp); err != nil {
			return fmt.Errorf("store: set workspace: %w", err)
		}
		if fences {
			// The rows of a sealed workspace go, and some are gone already.
			var sealed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_fences WHERE workspace_id = $1 AND state = 'sealed')`, wsp).Scan(&sealed); err != nil {
				return fmt.Errorf("store: workspaces: %w", err)
			}
			if sealed {
				continue
			}
		}
		err := fn(ctx, New(tx), ids.WorkspaceID(wsp))
		var u *Unconvertible
		if err != nil && !errors.As(err, &u) {
			return err
		}
		if err != nil {
			found = append(found, err)
		}
	}
	if err := set(""); err != nil {
		return fmt.Errorf("store: set workspace: %w", err)
	}
	return errors.Join(found...)
}

func ownerPool(ctx context.Context, dsn string, opts Options, onNotice pgconn.NoticeHandler) (*pgxpool.Pool, error) {
	cfg, err := parseDSN(dsn, opts)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.OnNotice = onNotice
	if opts.SearchPath != "" {
		cfg.ConnConfig.RuntimeParams["search_path"] = opts.SearchPath
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: connect: %w", redact(err))
	}
	return pool, nil
}
