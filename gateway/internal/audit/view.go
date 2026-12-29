package audit

import (
	"context"
	"fmt"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// View is the read-only access verification needs to one workspace's stored log. The gateway's is the store
// (storeView); tests substitute a view that edits, drops or reorders what it returns, which is how they play an
// attacker with database access without touching SQL outside the store (sqlguard).
type View interface {
	// Head returns the head row; ok is false before the first sequencing.
	Head(ctx context.Context) (head store.AuditHead, ok bool, err error)
	// Pending counts unsequenced entries.
	Pending(ctx context.Context) (int64, error)
	// Entries returns sequenced entries with from <= seq <= to, in sequence order, at most pageSize.
	Entries(ctx context.Context, from, to uint64) ([]store.AuditEntry, error)
	// Entry returns one sequenced entry; ok is false when there is none.
	Entry(ctx context.Context, seq uint64) (e store.AuditEntry, ok bool, err error)
	// Checkpoints returns checkpoints with from <= tree_size <= to, by size, at most pageSize.
	Checkpoints(ctx context.Context, from, to uint64) ([]store.AuditCheckpoint, error)
	// Latest returns the latest checkpoint; ok is false when there is none.
	Latest(ctx context.Context) (c store.AuditCheckpoint, ok bool, err error)
	// Hashes reads stored tree hashes.
	Hashes(ctx context.Context) tlog.HashReader
}

// storeView reads through the store, one short transaction per call.
type storeView struct {
	st  *store.Store
	wsp core.WorkspaceID
}

func (v storeView) with(ctx context.Context, fn func(q *store.Queries) error) error {
	return v.st.WithWorkspace(ctx, v.wsp, fn)
}

func (v storeView) Head(ctx context.Context) (h store.AuditHead, ok bool, err error) {
	err = v.with(ctx, func(q *store.Queries) error {
		var err error
		h, err = q.GetAuditHead(ctx, string(v.wsp))
		if store.IsNotFound(err) {
			return nil
		}
		ok = err == nil
		return err
	})
	if err != nil {
		return h, false, fmt.Errorf("audit: head: %w", err)
	}
	return h, ok, nil
}

func (v storeView) Pending(ctx context.Context) (n int64, err error) {
	err = v.with(ctx, func(q *store.Queries) error {
		var err error
		n, err = q.CountUnsequencedAuditEntries(ctx, string(v.wsp))
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("audit: pending: %w", err)
	}
	return n, nil
}

func (v storeView) Entries(ctx context.Context, from, to uint64) (rows []store.AuditEntry, err error) {
	err = v.with(ctx, func(q *store.Queries) error {
		var err error
		rows, err = q.ListAuditEntryRange(ctx, string(v.wsp), i64p(from), i64p(to), pageSize)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("audit: entries: %w", err)
	}
	return rows, nil
}

func (v storeView) Entry(ctx context.Context, seq uint64) (e store.AuditEntry, ok bool, err error) {
	err = v.with(ctx, func(q *store.Queries) error {
		var err error
		e, err = q.GetAuditEntryBySeq(ctx, string(v.wsp), i64p(seq))
		if store.IsNotFound(err) {
			return nil
		}
		ok = err == nil
		return err
	})
	if err != nil {
		return e, false, fmt.Errorf("audit: entry: %w", err)
	}
	return e, ok, nil
}

func (v storeView) Checkpoints(ctx context.Context, from, to uint64) (cps []store.AuditCheckpoint, err error) {
	err = v.with(ctx, func(q *store.Queries) error {
		var err error
		cps, err = q.ListAuditCheckpoints(ctx, string(v.wsp), *i64p(from), *i64p(to), pageSize)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("audit: checkpoints: %w", err)
	}
	return cps, nil
}

func (v storeView) Latest(ctx context.Context) (c store.AuditCheckpoint, ok bool, err error) {
	err = v.with(ctx, func(q *store.Queries) error {
		var err error
		c, err = q.GetLatestAuditCheckpoint(ctx, string(v.wsp))
		if store.IsNotFound(err) {
			return nil
		}
		ok = err == nil
		return err
	})
	if err != nil {
		return c, false, fmt.Errorf("audit: latest checkpoint: %w", err)
	}
	return c, ok, nil
}

func (v storeView) Hashes(ctx context.Context) tlog.HashReader {
	return tlog.HashReaderFunc(func(idx []int64) (out []tlog.Hash, err error) {
		err = v.with(ctx, func(q *store.Queries) error {
			var err error
			out, err = newHashReader(ctx, q, v.wsp).ReadHashes(idx)
			return err
		})
		return out, err
	})
}

// View returns the store's view of a workspace's log (what VerifyLog reads).
func (l *Log) View(wsp core.WorkspaceID) View { return storeView{st: l.st, wsp: wsp} }
