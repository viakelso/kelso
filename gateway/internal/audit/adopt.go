package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/tlog"
)

// EventPinAdopted (AuditAdmin) is an operator's decision to take a log as it is: workspace, by, problem (ProblemWord), log_size,
// signed_size and signed_root of the checkpoint the old pin had, if it could be read, and unsigned_from, the first entry that no
// stored checkpoint covers, if there is one. It is written before the pin is
// replaced, so an adoption that failed after it has an entry too.
const EventPinAdopted = "audit.pin_adopted"

// ErrNoProblem is that an operator has nothing to decide about a log.
var ErrNoProblem = errors.New("audit: the log can be signed to its end, so there is nothing to decide")

// problems are the reasons for which a log can't be signed that don't pass by themselves, with their words in an entry.
var problems = []struct {
	err   error
	word  string
	adopt bool // a new pin ends it, if the log verifies by itself
}{
	{ErrNotAdopted, "pin_lost", true},
	{ErrBadPin, "pin_unreadable", true},
	{ErrRollback, "rollback", true},
	{ErrFork, "fork", true},
	{ErrUnpinnedKey, "unpinned_key", true},
	{ErrCorruptHead, "broken_log", false},
	{keys.ErrNotProvisioned, "no_log_key", false},
}

// ProblemWord is the word for what Problem found.
func ProblemWord(problem error) string {
	for _, p := range problems {
		if errors.Is(problem, p.err) {
			return p.word
		}
	}
	return ""
}

// Problem says why the log can't be signed to its end, nil if nothing stands against it. err is that it couldn't find out. It
// signs nothing and moves no pin, so it is safe beside a running gateway, whose locks on the pins another process doesn't see.
func (l *Log) Problem(ctx context.Context, wsp core.WorkspaceID) (problem, err error) {
	if err := l.examine(ctx, wsp); ProblemWord(err) != "" {
		return err, nil
	} else if err != nil {
		return nil, err
	}
	return nil, nil
}

func (l *Log) examine(ctx context.Context, wsp core.WorkspaceID) error {
	ks, anchor, pin, pinned, err := l.keyPins(ctx, wsp)
	if err != nil {
		return err
	}
	var size uint64
	if err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		size = 0
		head, err := q.GetAuditHead(ctx, string(wsp))
		if err != nil && !store.IsNotFound(err) {
			return fmt.Errorf("audit: head: %w", err)
		}
		size = u64(head.TreeSize)
		if err := nothingAfter(ctx, q, wsp, head.TreeSize); err != nil {
			return err
		}
		last, err := q.GetLatestAuditCheckpoint(ctx, string(wsp))
		if err != nil && !store.IsNotFound(err) {
			return fmt.Errorf("audit: latest checkpoint: %w", err)
		}
		stored, signed := u64(last.TreeSize), uint64(0)
		if anchor != nil {
			signed = anchor.Size
		}
		switch {
		case stored > 0 && !pinned:
			return ErrNotAdopted
		case max(stored, signed) > size:
			return fmt.Errorf("%w (signed %d, stored %d)", ErrRollback, max(stored, signed), size)
		case size == 0:
			return nil
		}
		hr := newHashReader(ctx, q, wsp)
		root, err := tlog.TreeRoot(size, hr)
		if err != nil {
			return fmt.Errorf("audit: tree root: %w", err)
		}
		if anchor != nil {
			proof, err := tlog.ProveConsistency(signed, size, hr)
			if err != nil {
				return fmt.Errorf("audit: consistency proof: %w", err)
			}
			if tlog.VerifyConsistency(signed, size, anchor.Root, root, proof) != nil {
				return fmt.Errorf("%w (signed %d, stored %d)", ErrFork, signed, size)
			}
		}
		// A stored checkpoint at the end of the log takes the place of an older pin (settlePin).
		if stored == size && stored > signed {
			o, err := tlog.OpenPinned(last.SignedNote, ks)
			if err != nil {
				return fmt.Errorf("%w: the stored checkpoint: %w", ErrUnpinnedKey, err)
			}
			if o.Size != size || o.Root != root {
				return ErrFork
			}
		}
		return nil
	}); err != nil || size == 0 {
		return err
	}
	_, _, vkeys, _, err := l.signers(ctx, wsp)
	if err != nil {
		return err
	}
	_, err = advancePin(pin, vkeys, size, anchor)
	return err
}

// nothingAfter is an error if the log has a numbered entry after its stored end.
func nothingAfter(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, size int64) error {
	next := size + 1
	if _, err := q.GetAuditEntryBySeq(ctx, string(wsp), &next); err == nil {
		return fmt.Errorf("%w: there are entries after its end", ErrCorruptHead)
	} else if !store.IsNotFound(err) {
		return fmt.Errorf("audit: entry: %w", err)
	}
	return nil
}

// UnsignedFrom is the number of the first entry that the gateway can't vouch for: the one after its pinned checkpoint, if the log
// still extends that, and the first of all if the pin is lost or the log is another one. A checkpoint that only the database has
// counts for nothing.
func (l *Log) UnsignedFrom(ctx context.Context, wsp core.WorkspaceID) (from uint64, err error) {
	_, anchor, _, _, err := l.keyPins(ctx, wsp)
	if errors.Is(err, ErrBadPin) || err == nil && anchor == nil {
		return 1, nil
	}
	if err != nil {
		return 0, err
	}
	err = l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		from = 1
		head, err := q.GetAuditHead(ctx, string(wsp))
		if store.IsNotFound(err) || err == nil && u64(head.TreeSize) < anchor.Size {
			return nil
		}
		if err != nil {
			return fmt.Errorf("audit: head: %w", err)
		}
		root, err := tlog.TreeRoot(anchor.Size, newHashReader(ctx, q, wsp))
		if errors.Is(err, ErrCorruptHead) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("audit: tree root: %w", err)
		}
		if root == anchor.Root {
			from = anchor.Size + 1
		}
		return nil
	})
	return from, err
}

// Adoption is what an operator takes for the truth when they adopt a log.
type Adoption struct {
	Problem error
	// Size is how many entries the log has. Signed and Root are the size and the root of the last checkpoint that the old pin
	// had, 0 if there is no such pin or it can't be read.
	Size, Signed uint64
	Root         tlog.Hash
	// UnsignedFrom is the first entry that no checkpoint in the database covers, 0 if one covers them all. Nothing signed ever
	// vouched for the entries from there on.
	UnsignedFrom uint64
}

// Fields are those of an EventPinAdopted.
func (a Adoption) Fields(wsp core.WorkspaceID, by string) map[string]any {
	f := map[string]any{"workspace": string(wsp), "by": by, "problem": ProblemWord(a.Problem), "log_size": a.Size}
	if a.Signed > 0 {
		f["signed_size"], f["signed_root"] = a.Signed, hex.EncodeToString(a.Root[:])
	}
	if a.UnsignedFrom > 0 {
		f["unsigned_from"] = a.UnsignedFrom
	}
	return f
}

// AdoptPin gives a log a new pin, made from what the database has: every log key in workspace_keys, open-ended for those still
// active or staged and closed at the latest checkpoint for the others, and that checkpoint. It is trust on first use, so it is
// an operator's decision, never automatic, and only for a log that can't be signed for want of a pin that fits it. The log is
// verified in full against those keys before, except that its checkpoints needn't have come on time: for want of the pin there
// were none, and the record says from which entry on. What the old pin could still tell, that the log was longer or another, is lost
// with it; record is called with that before the pin is replaced, and its error keeps the old one.
//
// Another process, the running gateway, can't move the pin meanwhile: it signs nothing for the same reason.
func (l *Log) AdoptPin(ctx context.Context, wsp core.WorkspaceID, record func(Adoption) error) (Pin, error) {
	defer l.cfg.Pins.Lock(wsp)()
	problem, err := l.Problem(ctx, wsp)
	if err != nil {
		return Pin{}, err
	}
	if problem == nil {
		return Pin{}, ErrNoProblem
	}
	for _, p := range problems {
		if errors.Is(problem, p.err) && !p.adopt {
			return Pin{}, fmt.Errorf("a new pin doesn't help this log: %w", problem)
		}
	}
	a := Adoption{Problem: problem}
	if _, anchor, _, _, err := l.keyPins(ctx, wsp); err == nil && anchor != nil {
		a.Signed, a.Root = anchor.Size, anchor.Root
	}
	view := l.View(wsp)
	latest, _, err := view.Latest(ctx) // none when a backup is from before the first
	if err != nil {
		return Pin{}, err
	}
	pin, err := l.pinFromStore(ctx, wsp, u64(latest.TreeSize), latest.SignedNote)
	if err != nil {
		return Pin{}, err
	}
	ks, err := tlog.NewKeyPins(l.Origin(wsp), pin.Keys)
	if err != nil {
		return Pin{}, err
	}
	rep, _, err := l.verifyWith(ctx, wsp, view, VerifyOptions{anyTail: true}, ks, nil)
	if err != nil {
		return Pin{}, err
	}
	if !rep.OK() {
		return Pin{}, fmt.Errorf("audit: the log doesn't verify by itself either, so it isn't adopted (%d problems, the first is %s)", len(rep.Problems), rep.Problems[0].Code)
	}
	a.Size = rep.To
	if rep.Covered < rep.To {
		a.UnsignedFrom = rep.Covered + 1
	}
	if record != nil {
		if err := record(a); err != nil {
			return Pin{}, err
		}
	}
	if err := l.cfg.Pins.Save(ctx, wsp, pin); err != nil {
		return Pin{}, err
	}
	return pin, nil
}

// pinFromStore is the pin that takes the database's word for the log keys and for the checkpoint signedNote of size.
func (l *Log) pinFromStore(ctx context.Context, wsp core.WorkspaceID, size uint64, signedNote string) (Pin, error) {
	all, err := l.km.Keys(ctx, wsp, keywrap.PurposeLogSign)
	if err != nil {
		return Pin{}, fmt.Errorf("audit: log keys: %w", err)
	}
	pin := Pin{Checkpoint: signedNote}
	for _, k := range all {
		pub, ok := k.PublicKey.(ed25519.PublicKey)
		if !ok {
			continue
		}
		vk, err := tlog.VerifierKey(l.Origin(wsp), pub)
		if err != nil {
			return Pin{}, err
		}
		kp := tlog.KeyPin{VKey: vk, From: 1}
		if k.Status != keys.StatusActive && k.Status != keys.StatusNext {
			kp.Until = max(size, 1)
		}
		pin.Keys = append(pin.Keys, kp)
	}
	return pin, nil
}
