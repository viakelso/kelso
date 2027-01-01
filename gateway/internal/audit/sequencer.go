package audit

import (
	"bytes"
	"context"
	"fmt"
	"math"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// hashReader reads stored tree hashes inside a transaction, with an overlay of hashes computed but not written
// yet (the current sequencer batch) and a cache of what it read.
type hashReader struct {
	ctx     context.Context
	q       *store.Queries
	wsp     string
	overlay map[int64]tlog.Hash
}

func newHashReader(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) *hashReader {
	return &hashReader{ctx: ctx, q: q, wsp: string(wsp), overlay: map[int64]tlog.Hash{}}
}

// ReadHashes implements tlog.HashReader.
func (r *hashReader) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	var missing []int64
	for _, i := range idx {
		if _, ok := r.overlay[i]; !ok {
			missing = append(missing, i)
		}
	}
	if len(missing) > 0 {
		rows, err := r.q.GetAuditTreeHashes(r.ctx, r.wsp, missing)
		if err != nil {
			return nil, fmt.Errorf("audit: read tree hashes: %w", err)
		}
		for _, row := range rows {
			h, err := tlog.HashFrom(row.Hash)
			if err != nil {
				return nil, ErrCorruptHead
			}
			r.overlay[row.Idx] = h
		}
	}
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		h, ok := r.overlay[x]
		if !ok {
			return nil, fmt.Errorf("%w: tree hash %d is missing", ErrCorruptHead, x)
		}
		out[i] = h
	}
	return out, nil
}

// Sequence assigns sequence numbers to up to BatchSize unsequenced entries of a workspace, in insertion order, in one
// transaction: seq, the chain value, the Merkle tree hashes and the head row. It returns how many it sequenced.
func (l *Log) Sequence(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	n := 0
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		n = 0
		if err := q.EnsureAuditHead(ctx, string(wsp), tlog.Genesis[:]); err != nil {
			return fmt.Errorf("audit: head: %w", err)
		}
		head, err := q.LockAuditHead(ctx, string(wsp))
		if err != nil {
			return fmt.Errorf("audit: lock head: %w", err)
		}
		rows, err := q.ListUnsequencedAuditEntries(ctx, string(wsp), int32(min(l.cfg.BatchSize, math.MaxInt32))) // #nosec G115 -- bounded
		if err != nil {
			return fmt.Errorf("audit: list unsequenced: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		chain, err := tlog.HashFrom(head.PrevHash)
		if err != nil || head.Seq < 0 || head.TreeSize != head.Seq {
			return ErrCorruptHead
		}
		seq := u64(head.Seq)
		hr := newHashReader(ctx, q, wsp)
		var (
			idsOut  = make([]string, 0, len(rows))
			seqs    = make([]int64, 0, len(rows))
			chains  = make([][]byte, 0, len(rows))
			treeIdx []int64
			treeH   [][]byte
		)
		for _, row := range rows {
			commit, err := tlog.HashFrom(row.CommitHash)
			if err != nil {
				return ErrCorruptHead
			}
			seq++
			chain = tlog.Chain(chain, commit)
			first, hs, err := tlog.StoredHashes(seq, tlog.Leaf(commit), hr)
			if err != nil {
				return fmt.Errorf("audit: tree: %w", err)
			}
			for i, h := range hs {
				hr.overlay[first+int64(i)] = h
				treeIdx = append(treeIdx, first+int64(i))
				treeH = append(treeH, bytes.Clone(h[:]))
			}
			idsOut = append(idsOut, row.ID)
			seqs = append(seqs, int64(seq))                // #nosec G115 -- bounded by tlog.MaxTreeSize
			chains = append(chains, bytes.Clone(chain[:])) // chain is reused: copy
		}
		now := l.now()
		got, err := q.SequenceAuditEntries(ctx, store.SequenceAuditEntriesParams{
			SequencedAt: &now, WorkspaceID: string(wsp), Ids: idsOut, Seqs: seqs, PrevHashes: chains,
		})
		if err != nil {
			return fmt.Errorf("audit: sequence: %w", err)
		}
		if got != int64(len(rows)) {
			return fmt.Errorf("audit: sequenced %d of %d entries", got, len(rows))
		}
		if err := q.InsertAuditTreeHashes(ctx, treeIdx, treeH, string(wsp)); err != nil {
			return fmt.Errorf("audit: store tree hashes: %w", err)
		}
		if err := q.UpdateAuditHead(ctx, store.UpdateAuditHeadParams{
			Seq: int64(seq), PrevHash: chain[:], TreeSize: int64(seq), UpdatedAt: now, WorkspaceID: string(wsp), // #nosec G115 -- bounded
		}); err != nil {
			return fmt.Errorf("audit: update head: %w", err)
		}
		n = len(rows)
		return nil
	})
	return n, err
}
