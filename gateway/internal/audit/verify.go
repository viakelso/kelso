package audit

import (
	"context"
	"fmt"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// pageSize is how many entries or checkpoints one verification or export query reads.
const pageSize = 1000

// VerifyOptions configure VerifyLog.
type VerifyOptions struct {
	// From and To bound the entries checked (0 = the first; 0 = the head). A range that starts after the first
	// entry trusts the stored chain value and tree frontier before From until the next checkpoint, whose root
	// checks them; a range with no frontier reports frontier_missing.
	From, To uint64
	// Trusted are signed checkpoints the caller holds from outside the database (a witness's, the last one a
	// verifier saw), on top of the gateway's pinned checkpoint, which is always trusted. The log must agree with
	// each: one inside the range is compared with the recomputed root, one before it through a consistency proof
	// from the stored tree, and one beyond the head is checkpoint_beyond_log (a rollback).
	Trusted []string
	// ContentDeleted says which entries lost their content with a record: SealedContentDeleted for a sealed workspace's log.
	ContentDeleted func(seq uint64) bool
	// anyTail accepts entries that no checkpoint covers, however old and many. Only AdoptPin sets it: a log that can't be signed
	// gets no checkpoints on time.
	anyTail bool
}

// Verify implements core.AuditLog: commitments, the chain, every checkpoint's signature (pinned keys) and root,
// erasure and prune records, the pinned checkpoint, the stored head and tree, and the checkpoint schedule,
// between two sequence numbers (0, 0 = everything).
func (l *Log) Verify(ctx context.Context, wsp core.WorkspaceID, fromSeq, toSeq uint64) (core.VerifyReport, error) {
	rep, pending, err := l.VerifyLog(ctx, wsp, VerifyOptions{From: fromSeq, To: toSeq})
	if err != nil {
		return core.VerifyReport{}, err
	}
	out := core.VerifyReport{From: rep.From, To: rep.To, OK: rep.OK(), Pruned: rep.Pruned, Erased: rep.Erased, Pending: pending,
		Checkpoints: rep.Checkpoints, Covered: rep.Covered}
	for _, p := range rep.Problems {
		out.Problems = append(out.Problems, p.String())
	}
	if rep.Truncated {
		out.Problems = append(out.Problems, fmt.Sprintf("more than %d problems; the list is truncated", tlog.MaxProblems))
	}
	return out, nil
}

// VerifyLog verifies a workspace's log with pkg/tlog's verifier and the gateway's own checks, and returns the
// report and the number of unsequenced entries. Each page is read in its own short transaction.
func (l *Log) VerifyLog(ctx context.Context, wsp core.WorkspaceID, opts VerifyOptions) (tlog.Report, uint64, error) {
	return l.VerifyView(ctx, wsp, storeView{st: l.st, wsp: wsp}, opts)
}

// VerifyView is VerifyLog over any view of the stored log (tests use views that tamper with it). The keys and
// the pinned checkpoint come from the pin store, never from the view.
func (l *Log) VerifyView(ctx context.Context, wsp core.WorkspaceID, view View, opts VerifyOptions) (tlog.Report, uint64, error) {
	ks, anchor, pin, _, err := l.keyPins(ctx, wsp)
	if err != nil {
		return tlog.Report{}, 0, err
	}
	if ks == nil {
		if ks, err = tlog.NewKeyPins(l.Origin(wsp), nil); err != nil {
			return tlog.Report{}, 0, err
		}
	}
	var trusted []string
	if anchor != nil {
		trusted = append(trusted, pin.Checkpoint)
	}
	return l.verifyWith(ctx, wsp, view, opts, ks, append(trusted, opts.Trusted...))
}

func (l *Log) verifyWith(ctx context.Context, wsp core.WorkspaceID, view View, opts VerifyOptions, ks *tlog.KeyPins, trusted []string) (tlog.Report, uint64, error) {
	vopts := tlog.VerifierOptions{Origin: l.Origin(wsp), Keys: ks, Workspace: string(wsp), Start: max(opts.From, 1),
		ContentDeleted: opts.ContentDeleted}
	head, hasHead, err := view.Head(ctx)
	if err != nil {
		return tlog.Report{}, 0, err
	}
	pending, err := view.Pending(ctx)
	if err != nil {
		return tlog.Report{}, 0, err
	}
	headSeq := uint64(0)
	if hasHead {
		headSeq = u64(head.Seq)
	}
	to := opts.To
	if to == 0 || to > headSeq {
		to = headSeq
	}
	vopts.Complete = to == headSeq
	if vopts.Start > 1 {
		prev, ok, err := view.Entry(ctx, vopts.Start-1)
		if err != nil {
			return tlog.Report{}, 0, err
		}
		if !ok {
			return tlog.Report{}, 0, fmt.Errorf("audit: no entry %d before the range", vopts.Start-1)
		}
		if vopts.Chain, err = tlog.HashFrom(prev.PrevHash); err != nil {
			return tlog.Report{}, 0, ErrCorruptHead
		}
		if r, err := tlog.RangeAt(vopts.Start-1, view.Hashes(ctx)); err == nil {
			vopts.Frontier = r.Frontier()
		}
	}
	// Trusted checkpoints before the range are checked through a consistency proof to Start-1.
	for _, t := range trusted {
		tc := tlog.TrustedCheckpoint{SignedNote: t}
		if o, err := tlog.Open(t, vopts.Origin, ks); err == nil && o.Size < vopts.Start-1 && o.Size > 0 {
			if p, err := tlog.ProveConsistency(o.Size, vopts.Start-1, view.Hashes(ctx)); err == nil {
				tc.Proof = p
			}
		}
		vopts.Trusted = append(vopts.Trusted, tc)
	}
	v, err := tlog.NewVerifier(vopts)
	if err != nil {
		return tlog.Report{}, 0, err
	}
	// Checkpoints are added before the entries reach their size; entries are fed in pages.
	cpNext := vopts.Start - 1
	addCheckpoints := func(upTo uint64) error {
		for cpNext <= upTo {
			cps, err := view.Checkpoints(ctx, cpNext, upTo)
			if err != nil {
				return err
			}
			for _, c := range cps {
				l.addCheckpoint(v, c)
			}
			if len(cps) < pageSize {
				cpNext = upTo + 1
				return nil
			}
			cpNext = u64(cps[len(cps)-1].TreeSize) + 1
		}
		return nil
	}
	var late catchUp
	for next := vopts.Start; next <= to || vopts.Complete && v.Unresolved(); {
		if next > to {
			if err := late.next(); err != nil {
				return tlog.Report{}, 0, err
			}
			// Entries were pruned or erased while this ran: their record was written with it, so it is after the head
			// read at the start. The log is verified up to it.
			if _, err := l.Sequence(ctx, wsp); err != nil {
				return tlog.Report{}, 0, err
			}
			if head, hasHead, err = view.Head(ctx); err != nil {
				return tlog.Report{}, 0, err
			}
			if !hasHead || u64(head.Seq) <= to {
				break // there is no record
			}
			headSeq = u64(head.Seq)
			to = headSeq
		}
		end := min(to, next+pageSize-1)
		if err := addCheckpoints(end); err != nil {
			return tlog.Report{}, 0, err
		}
		rows, err := view.Entries(ctx, next, end)
		if err != nil {
			return tlog.Report{}, 0, err
		}
		for _, r := range rows {
			v.Entry(tlogRecord(toRecord(r)))
		}
		next = end + 1
	}
	// A range that ends before the head reads ahead for the erasure and prune records of its entries.
	for next := to + 1; to < headSeq && v.Unresolved() && next <= headSeq; {
		rows, err := view.Entries(ctx, next, headSeq)
		if err != nil {
			return tlog.Report{}, 0, err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			v.Lookahead(tlogRecord(toRecord(r)))
		}
		next = u64(*rows[len(rows)-1].Seq) + 1
	}
	// Checks that need the whole log up to the head.
	if to == headSeq && hasHead {
		// Checkpoints past the last entry: the log lost entries a signed checkpoint covers.
		if err := addCheckpoints(tlog.MaxTreeSize); err != nil {
			return tlog.Report{}, 0, err
		}
		if err := l.checkHead(ctx, wsp, view, head, v, ks, trusted, opts.anyTail); err != nil {
			return tlog.Report{}, 0, err
		}
	}
	rep := v.Finish()
	return rep, u64(pending), nil
}

// addCheckpoint feeds a stored checkpoint to the verifier and checks that its columns match its note.
func (l *Log) addCheckpoint(v *tlog.Verifier, c store.AuditCheckpoint) {
	v.Checkpoint(c.SignedNote)
	body, _, ok := cutNote(c.SignedNote)
	cp, err := tlog.ParseCheckpoint(body)
	root, rerr := tlog.HashFrom(c.RootHash)
	if !ok || err != nil || rerr != nil || int64(cp.Size) != c.TreeSize || !tlog.Equal(cp.Root, root) { // #nosec G115 -- bounded by ParseCheckpoint
		v.Report().Add(tlog.Problem{Code: tlog.ProblemCheckpointInvalid, Size: u64(c.TreeSize), Detail: "stored size or root differs from the signed note"})
	}
}

// checkHead compares the head row and the stored tree with what the verifier recomputed, and checks the
// checkpoint schedule unless anyTail.
func (l *Log) checkHead(ctx context.Context, wsp core.WorkspaceID, view View, head store.AuditHead, v *tlog.Verifier, ks *tlog.KeyPins, trusted []string, anyTail bool) error {
	rep := v.Report()
	chain, err := tlog.HashFrom(head.PrevHash)
	if err != nil || head.TreeSize != head.Seq || !tlog.Equal(chain, v.Chain()) || (head.Seq > 0 && u64(head.Seq) != rep.To) {
		rep.Add(tlog.Problem{Code: tlog.ProblemHeadMismatch, Detail: "the head row disagrees with the last entry"})
	}
	if root, ok := v.Root(); ok && head.TreeSize > 0 {
		stored, err := tlog.TreeRoot(u64(head.TreeSize), view.Hashes(ctx))
		if err != nil || !tlog.Equal(stored, root) {
			rep.Add(tlog.Problem{Code: tlog.ProblemTreeMismatch, Detail: "the stored tree hashes don't match the entries"})
		}
	}
	// Trusted checkpoints (the pinned one first) must be stored: deleting checkpoint rows is how a rewrite would
	// hide.
	for _, t := range trusted {
		o, err := tlog.Open(t, l.Origin(wsp), ks)
		if err != nil || o.Size == 0 || o.Size > u64(head.Seq) {
			continue // reported by the verifier
		}
		cps, err := view.Checkpoints(ctx, o.Size, o.Size)
		if err != nil {
			return err
		}
		if len(cps) == 0 {
			rep.Add(tlog.Problem{Code: tlog.ProblemCheckpointMissing, Size: o.Size, Detail: "a trusted checkpoint (the gateway's pinned one) isn't stored"})
		}
	}
	// The schedule (12 Structure: every CheckpointEvery entries or CheckpointInterval). A checkpoint that should
	// exist and doesn't is a finding. Coverage is what the verifier checked, not what the database claims; the
	// pinned checkpoint bounds how much signed history a rollback could hide (none: it is trusted above).
	if head.Seq <= 0 || anyTail {
		return nil
	}
	covered := rep.Covered
	headSeq := u64(head.Seq)
	if covered >= headSeq {
		return nil
	}
	if headSeq-covered >= 2*l.cfg.CheckpointEvery {
		rep.Add(tlog.Problem{Code: tlog.ProblemCheckpointMissing, Size: covered, Detail: fmt.Sprintf("%d entries after the last checkpoint", headSeq-covered)})
		return nil
	}
	first, ok, err := view.Entry(ctx, covered+1)
	if err != nil || !ok {
		return err // a missing entry is reported as entry_missing
	}
	grace := 2*l.cfg.CheckpointInterval + l.cfg.SequenceInterval
	if first.SequencedAt != nil && l.now().Sub(*first.SequencedAt) > grace {
		rep.Add(tlog.Problem{Code: tlog.ProblemCheckpointMissing, Seq: covered + 1,
			Detail: fmt.Sprintf("sequenced %s ago and not covered by a checkpoint", l.now().Sub(*first.SequencedAt).Round(time.Second))})
	}
	return nil
}

func i64p(u uint64) *int64 {
	v := int64(min(u, tlog.MaxTreeSize)) // #nosec G115 -- bounded
	return &v
}
