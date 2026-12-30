package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// AddWorkspace lists wsp in the workspace directory (29 The identity schema), once however often it is called. It comes
// before the workspace is made: a workspace without its row would get no background work, and a row without its
// workspace is harmless.
func (i *Identity) AddWorkspace(ctx context.Context, wsp ids.WorkspaceID) error {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return ErrBadWorkspace
	}
	return i.WithIdentity(ctx, func(q *identitydb.Queries) error { return q.AddDirectoryWorkspace(ctx, string(wsp)) })
}

// Workspaces returns every listed workspace. One of them may not exist (WorkspaceExists).
func (i *Identity) Workspaces(ctx context.Context) (out []ids.WorkspaceID, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.ListDirectoryWorkspaces(ctx)
		if err != nil {
			return err
		}
		out = make([]ids.WorkspaceID, len(rows))
		for n, w := range rows {
			out[n] = ids.WorkspaceID(w)
		}
		return nil
	})
	return out, err
}

// DropWorkspace takes wsp off the directory if its row is older than age, and reports whether it did. The caller has seen
// that the workspace doesn't exist; age keeps the row of one that is being made at that moment.
func (i *Identity) DropWorkspace(ctx context.Context, wsp ids.WorkspaceID, age time.Duration) (dropped bool, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		n, err := q.DropDirectoryWorkspace(ctx, string(wsp), age.Seconds())
		dropped = n > 0
		return err
	})
	return dropped, err
}

// WorkspaceExists reports whether wsp was made.
func (s *Store) WorkspaceExists(ctx context.Context, wsp ids.WorkspaceID) (bool, error) {
	err := s.WithWorkspace(ctx, wsp, func(q *Queries) error {
		_, err := q.GetWorkspace(ctx, string(wsp))
		return err
	})
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// AuditWork returns those of wsps whose audit log has entries without a number, or that no checkpoint covers although the
// last one is from signedBefore or earlier (12 Write path), in one transaction that belongs to no workspace:
// kelso_audit_work looks into each under row-level security.
func (s *Store) AuditWork(ctx context.Context, wsps []ids.WorkspaceID, signedBefore time.Time) (out []ids.WorkspaceID, err error) {
	if len(wsps) == 0 {
		return nil, nil
	}
	arg := make([]string, len(wsps))
	for n, w := range wsps {
		arg[n] = string(w)
	}
	tx, done, err := s.pool.begin(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("store: audit work: %w", err)
	}
	defer done()
	err = finish(ctx, tx, "audit work", func() error {
		rows, err := tx.Query(ctx, `SELECT kelso_audit_work($1, $2)`, arg, signedBefore)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[ids.WorkspaceID])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: audit work: %w", redact(err))
	}
	return out, nil
}
