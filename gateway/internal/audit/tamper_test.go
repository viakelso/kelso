package audit_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// tamperView plays an attacker with write access to the database: it shows the stored log with edits applied.
// (Tests outside the store may not run SQL; see sqlguard.)
type tamperView struct {
	audit.View
	entries func([]store.AuditEntry) []store.AuditEntry
	head    func(store.AuditHead) store.AuditHead
	cps     func([]store.AuditCheckpoint) []store.AuditCheckpoint
	hashes  map[int64]tlog.Hash // replaces stored tree hashes
	zero    bool                // every stored tree hash reads as zero
}

func (v *tamperView) all(ctx context.Context) ([]store.AuditEntry, error) {
	// The store view returns at most one page per call.
	var rows []store.AuditEntry
	for next := uint64(1); ; {
		page, err := v.View.Entries(ctx, next, tlog.MaxTreeSize)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		rows = append(rows, page...)
		next = uint64(*page[len(page)-1].Seq) + 1
	}
	if v.entries == nil {
		return rows, nil
	}
	rows = v.entries(rows)
	slices.SortStableFunc(rows, func(a, b store.AuditEntry) int { return int(*a.Seq - *b.Seq) })
	return rows, nil
}

func (v *tamperView) Entries(ctx context.Context, from, to uint64) ([]store.AuditEntry, error) {
	rows, err := v.all(ctx)
	if err != nil {
		return nil, err
	}
	var out []store.AuditEntry
	for _, r := range rows {
		if s := uint64(*r.Seq); s >= from && s <= to {
			out = append(out, r)
		}
	}
	return out, nil
}

func (v *tamperView) Entry(ctx context.Context, seq uint64) (store.AuditEntry, bool, error) {
	rows, err := v.Entries(ctx, seq, seq)
	if err != nil || len(rows) == 0 {
		return store.AuditEntry{}, false, err
	}
	return rows[0], true, nil
}

func (v *tamperView) Head(ctx context.Context) (store.AuditHead, bool, error) {
	h, ok, err := v.View.Head(ctx)
	if err != nil || !ok || v.head == nil {
		return h, ok, err
	}
	return v.head(h), true, nil
}

func (v *tamperView) Checkpoints(ctx context.Context, from, to uint64) ([]store.AuditCheckpoint, error) {
	cps, err := v.View.Checkpoints(ctx, 0, tlog.MaxTreeSize)
	if err != nil {
		return nil, err
	}
	if v.cps != nil {
		cps = v.cps(cps)
	}
	var out []store.AuditCheckpoint
	for _, c := range cps {
		if s := uint64(c.TreeSize); s >= from && s <= to {
			out = append(out, c)
		}
	}
	return out, nil
}

func (v *tamperView) Latest(ctx context.Context) (store.AuditCheckpoint, bool, error) {
	cps, err := v.Checkpoints(ctx, 0, tlog.MaxTreeSize)
	if err != nil || len(cps) == 0 {
		return store.AuditCheckpoint{}, false, err
	}
	return cps[len(cps)-1], true, nil
}

func (v *tamperView) Hashes(ctx context.Context) tlog.HashReader {
	inner := v.View.Hashes(ctx)
	return tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(idx))
		var missing []int64
		for _, x := range idx {
			if _, ok := v.hashes[x]; !ok && !v.zero {
				missing = append(missing, x)
			}
		}
		got := map[int64]tlog.Hash{}
		if len(missing) > 0 {
			hs, err := inner.ReadHashes(missing)
			if err != nil {
				return nil, err
			}
			for i, x := range missing {
				got[x] = hs[i]
			}
		}
		for i, x := range idx {
			if h, ok := v.hashes[x]; ok {
				out[i] = h
			} else if !v.zero {
				out[i] = got[x]
			}
		}
		return out, nil
	})
}

func (e *env) tampered(t *testing.T, v *tamperView, trusted ...string) tlog.Report {
	t.Helper()
	if v.View == nil {
		v.View = e.log.View(e.wsp)
	}
	rep, _, err := e.log.VerifyView(context.Background(), e.wsp, v, audit.VerifyOptions{Trusted: trusted})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// edit applies fn to the entry with sequence number seq (a copy).
func edit(seq int64, fn func(*store.AuditEntry)) func([]store.AuditEntry) []store.AuditEntry {
	return func(rows []store.AuditEntry) []store.AuditEntry {
		for i := range rows {
			if *rows[i].Seq == seq {
				r := rows[i]
				r.Body, r.Entry, r.Salt = bytes.Clone(r.Body), bytes.Clone(r.Entry), bytes.Clone(r.Salt)
				r.Content, r.ContentSalt = bytes.Clone(r.Content), bytes.Clone(r.ContentSalt)
				fn(&r)
				rows[i] = r
			}
		}
		return rows
	}
}

// drop removes the entries keep rejects.
func drop(keep func(seq int64) bool) func([]store.AuditEntry) []store.AuditEntry {
	return func(rows []store.AuditEntry) []store.AuditEntry {
		return slices.DeleteFunc(rows, func(r store.AuditEntry) bool { return !keep(*r.Seq) })
	}
}

// rechainView rewrites entry seq the way an attacker with database access but no log key could: a new body, and
// the commitment, leaf, chain and tree recomputed from there, and the head moved along.
func rechainView(t *testing.T, e *env, seq int64) *tamperView {
	t.Helper()
	ctx := context.Background()
	base := e.log.View(e.wsp)
	rows, err := base.Entries(ctx, 1, tlog.MaxTreeSize)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[int64]tlog.Hash{}
	reader := tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(idx))
		for i, x := range idx {
			out[i] = stored[x]
		}
		return out, nil
	})
	chain := tlog.Genesis
	rewritten := make([]store.AuditEntry, len(rows))
	for i, r := range rows {
		canon, err := tlog.Canonical(r.Entry)
		if err != nil {
			t.Fatal(err)
		}
		if *r.Seq == seq {
			canon = bytes.Replace(canon, []byte("con_one"), []byte("con_two"), 1)
		}
		commit, err := tlog.Commit(r.Salt, canon)
		if err != nil {
			t.Fatal(err)
		}
		leaf := tlog.Leaf(commit)
		chain = tlog.Chain(chain, commit)
		first, hs, err := tlog.StoredHashes(uint64(*r.Seq), leaf, reader)
		if err != nil {
			t.Fatal(err)
		}
		for j, h := range hs {
			stored[first+int64(j)] = h
		}
		r.Entry, r.CommitHash, r.LeafHash, r.PrevHash = canon, bytes.Clone(commit[:]), bytes.Clone(leaf[:]), bytes.Clone(chain[:])
		rewritten[i] = r
	}
	last := bytes.Clone(chain[:])
	return &tamperView{
		View:    base,
		entries: func([]store.AuditEntry) []store.AuditEntry { return slices.Clone(rewritten) },
		head:    func(h store.AuditHead) store.AuditHead { h.PrevHash = last; return h },
		hashes:  stored,
	}
}
