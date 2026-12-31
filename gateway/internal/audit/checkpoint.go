package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"golang.org/x/mod/sumdb/note"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/tlog"
)

// MaybeCheckpoint signs a checkpoint of the sequenced log when one is due: the log grew since the last checkpoint
// and either CheckpointEvery entries were added or CheckpointInterval passed (the first checkpoint is due as soon
// as there is an entry). It reports whether it wrote one.
func (l *Log) MaybeCheckpoint(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	wrote, _, err := l.checkpoint(ctx, wsp, false)
	return wrote, err
}

// CheckpointNow signs a checkpoint of the sequenced log if it grew since the last one, due or not (shutdown,
// export, tests).
func (l *Log) CheckpointNow(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	wrote, _, err := l.checkpoint(ctx, wsp, true)
	return wrote, err
}

// Finish numbers every entry of a workspace whose deletion has come to its end and signs a checkpoint of the whole log. Nothing
// is appended after it but by a write that began before; the seal refuses to go on then, and Finish is called again.
func (l *Log) Finish(ctx context.Context, wsp core.WorkspaceID) error {
	for {
		n, err := l.Sequence(ctx, wsp)
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	if _, err := l.CheckpointNow(ctx, wsp); err != nil {
		return err
	}
	return l.settlePin(ctx, wsp)
}

// settlePin makes the pin and the last stored checkpoint the same when the log has no newer entry. The next checkpoint does
// that by itself, but here none comes any more. A gateway that ended between moving its pin and storing the checkpoint left one
// that only the pin has. One whose pins came back from an older backup has a pin behind the stored checkpoint: it moves to it
// if a pinned key signed it and the log extends what was pinned.
func (l *Log) settlePin(ctx context.Context, wsp core.WorkspaceID) error {
	defer l.cfg.Pins.Lock(wsp)()
	ks, anchor, pin, pinned, err := l.keyPins(ctx, wsp)
	if err != nil || !pinned {
		return err
	}
	ahead := "" // the stored checkpoint, if it is ahead of the pin
	err = l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		ahead = ""
		last, err := q.GetLatestAuditCheckpoint(ctx, string(wsp))
		if err != nil && !store.IsNotFound(err) {
			return fmt.Errorf("audit: latest checkpoint: %w", err)
		}
		stored, hr := u64(last.TreeSize), newHashReader(ctx, q, wsp) // 0 without a stored one
		if anchor != nil {
			root, err := tlog.TreeRoot(anchor.Size, hr)
			if err != nil {
				return fmt.Errorf("audit: tree root: %w", err)
			}
			if root != anchor.Root {
				return ErrFork
			}
			if stored < anchor.Size {
				_, err = q.InsertAuditCheckpoint(ctx, store.InsertAuditCheckpointParams{
					WorkspaceID: string(wsp), ID: ids.New(ids.PrefixCheckpoint), TreeSize: int64(anchor.Size), // #nosec G115 -- bounded
					RootHash: anchor.Root[:], SignedNote: pin.Checkpoint, CreatedAt: l.now(),
				})
				return err
			}
		}
		if stored == 0 || anchor != nil && stored == anchor.Size {
			return nil
		}
		o, err := tlog.OpenPinned(last.SignedNote, ks)
		if err != nil {
			return fmt.Errorf("%w: the stored checkpoint: %w", ErrUnpinnedKey, err)
		}
		root, err := tlog.TreeRoot(o.Size, hr)
		if err != nil {
			return fmt.Errorf("audit: tree root: %w", err)
		}
		if o.Size != stored || root != o.Root {
			return ErrFork
		}
		if anchor != nil {
			proof, err := tlog.ProveConsistency(anchor.Size, o.Size, hr)
			if err != nil {
				return fmt.Errorf("audit: consistency proof: %w", err)
			}
			if err := tlog.VerifyConsistency(anchor.Size, o.Size, anchor.Root, o.Root, proof); err != nil {
				return ErrFork
			}
		}
		ahead = last.SignedNote
		return nil
	})
	if err != nil {
		l.alarm(err)
		return err
	}
	if ahead == "" {
		return nil
	}
	pin.Checkpoint = ahead
	if err := l.cfg.Pins.Save(ctx, wsp, pin); err != nil {
		return fmt.Errorf("audit: save pin: %w", err)
	}
	return nil
}

// End is the last checkpoint of a log that nothing is added to any more, and the keys it is checked with.
type End struct {
	Pin
	Size uint64 // 0 for a log without entries, which has no checkpoint
	Root tlog.Hash
}

// End returns the end of the log of a sealed workspace, from the pin. It is an error if that isn't where the stored log ends.
func (l *Log) End(ctx context.Context, wsp core.WorkspaceID) (End, error) {
	_, anchor, pin, _, err := l.keyPins(ctx, wsp)
	if err != nil {
		return End{}, err
	}
	end := End{Pin: pin}
	if anchor != nil {
		end.Size, end.Root = anchor.Size, anchor.Root
	}
	var size uint64
	if err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		head, err := q.GetAuditHead(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		size = u64(head.TreeSize)
		return err
	}); err != nil {
		return End{}, fmt.Errorf("audit: head: %w", err)
	}
	if size != end.Size {
		err := fmt.Errorf("%w (signed %d, stored %d)", ErrRollback, end.Size, size)
		if size > end.Size {
			err = fmt.Errorf("%w (signed %d, stored %d)", ErrNotAdopted, end.Size, size)
		}
		l.alarm(err)
		return End{}, err
	}
	return end, nil
}

// checkpoint signs one if it is due, or with force if the log grew. When the log grew and none is due yet, wait is how long
// until one is.
func (l *Log) checkpoint(ctx context.Context, wsp core.WorkspaceID, force bool) (wrote bool, wait time.Duration, err error) {
	defer l.cfg.Pins.Lock(wsp)()
	_, anchor, pin, pinned, err := l.keyPins(ctx, wsp)
	if err != nil {
		return false, 0, err
	}
	var (
		size  uint64
		root  tlog.Hash
		proof []tlog.Hash
		due   bool
	)
	now := l.now()
	err = l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		wait = 0
		head, err := q.GetAuditHead(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("audit: head: %w", err)
		}
		if head.TreeSize <= 0 {
			return nil
		}
		size = u64(head.TreeSize)
		signed := uint64(0) // the largest size already signed: the pinned checkpoint, or a stored one
		if anchor != nil {
			if anchor.Size > size {
				return fmt.Errorf("%w (signed %d, stored %d)", ErrRollback, anchor.Size, size)
			}
			signed = anchor.Size
		}
		last, err := q.GetLatestAuditCheckpoint(ctx, string(wsp))
		switch {
		case store.IsNotFound(err):
			// The first checkpoint, or stored ones were removed: the pin still anchors.
			due = size > signed
		case err != nil:
			return fmt.Errorf("audit: latest checkpoint: %w", err)
		case !pinned:
			return ErrNotAdopted
		default:
			from := max(signed, u64(last.TreeSize))
			left := l.cfg.CheckpointInterval - now.Sub(last.CreatedAt)
			due = size > from && (force || size-from >= l.cfg.CheckpointEvery || left <= 0)
			if size > from && !due {
				wait = left
			}
		}
		if !due {
			return nil
		}
		hr := newHashReader(ctx, q, wsp)
		root, err = tlog.TreeRoot(size, hr)
		if err != nil {
			return fmt.Errorf("audit: tree root: %w", err)
		}
		if anchor != nil && anchor.Size < size {
			if proof, err = tlog.ProveConsistency(anchor.Size, size, hr); err != nil {
				return fmt.Errorf("audit: consistency proof: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		l.alarm(err)
		return false, 0, err
	}
	if !due {
		return false, wait, nil
	}
	if anchor != nil {
		if err := tlog.VerifyConsistency(anchor.Size, size, anchor.Root, root, proof); err != nil {
			err := fmt.Errorf("%w (signed %d, stored %d)", ErrFork, anchor.Size, size)
			l.alarm(err)
			return false, 0, err
		}
	}
	signers, verifiers, vkeys, staged, err := l.signers(ctx, wsp)
	if err != nil {
		return false, 0, err
	}
	next, err := advancePin(pin, vkeys, size, anchor)
	if err != nil {
		l.alarm(err)
		return false, 0, err
	}
	c := tlog.Checkpoint{Origin: l.Origin(wsp), Size: size, Root: root}
	signed, err := tlog.Sign(c, signers...)
	if err != nil {
		return false, 0, fmt.Errorf("audit: sign checkpoint: %w", err)
	}
	// Check what the backend signed before publishing it, against the keys the new pin trusts.
	ks, err := tlog.NewKeyPins(c.Origin, next.Keys)
	if err != nil {
		return false, 0, err
	}
	if o, err := tlog.Open(signed, c.Origin, verifiers); err != nil || len(o.Signers) != len(signers) || ks.Allows(o) != nil {
		return false, 0, fmt.Errorf("audit: the log key backend returned a signature that does not verify: %w", keys.ErrBackend)
	}
	// The pin moves first: a checkpoint is never published that the anchor doesn't cover.
	next.Checkpoint = signed
	if err := l.cfg.Pins.Save(ctx, wsp, next); err != nil {
		return false, 0, fmt.Errorf("audit: save pin: %w", err)
	}
	err = l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		n, err := q.InsertAuditCheckpoint(ctx, store.InsertAuditCheckpointParams{
			WorkspaceID: string(wsp), ID: ids.New(ids.PrefixCheckpoint), TreeSize: int64(size), // #nosec G115 -- bounded
			RootHash: root[:], SignedNote: signed, CreatedAt: now,
		})
		wrote = n == 1
		return err
	})
	if err != nil {
		return false, 0, fmt.Errorf("audit: store checkpoint: %w", err)
	}
	// A staged log key just signed with the active one (keys rotate-signing --purpose log-sign): the pin now trusts
	// it, so it becomes the active key and the previous one's window closes at this checkpoint (ADR-0047).
	if staged && wrote {
		if _, err := l.km.ActivateStaged(ctx, wsp, keywrap.PurposeLogSign); err != nil {
			return wrote, 0, fmt.Errorf("audit: activate the new log key: %w", err)
		}
	}
	return wrote, 0, nil
}

// alarm reports an anchor violation to Config.OnError (it is also returned).
func (l *Log) alarm(err error) {
	if errors.Is(err, ErrRollback) || errors.Is(err, ErrFork) || errors.Is(err, ErrUnpinnedKey) || errors.Is(err, ErrNotAdopted) || errors.Is(err, ErrBadPin) {
		l.cfg.OnError(err)
	}
}

// advancePin returns the pin after a checkpoint of size signed by the keys vkeys (11 Rotation). With no pinned
// key yet (the first checkpoint), every signer is pinned from size. Otherwise a pinned key still open must sign:
// new signers join from size (the dual-signed rotation checkpoint), and open pinned keys that no longer sign get
// the end of their window, the last checkpoint they could have signed.
func advancePin(pin Pin, vkeys []string, size uint64, anchor *tlog.Opened) (Pin, error) {
	next := Pin{Keys: append([]tlog.KeyPin(nil), pin.Keys...), Checkpoint: pin.Checkpoint}
	signing := map[string]bool{}
	for _, vk := range vkeys {
		signing[vk] = true
	}
	open := map[string]bool{}
	for _, k := range next.Keys {
		if k.Until == 0 {
			open[k.VKey] = true
		}
	}
	if len(next.Keys) > 0 {
		vouched := false
		for vk := range signing {
			vouched = vouched || open[vk]
		}
		if !vouched {
			return pin, ErrUnpinnedKey
		}
	}
	last := uint64(0)
	if anchor != nil {
		last = anchor.Size
	}
	for i, k := range next.Keys {
		if k.Until == 0 && !signing[k.VKey] {
			next.Keys[i].Until = max(last, k.From)
		}
	}
	for _, vk := range vkeys {
		if !open[vk] {
			next.Keys = append(next.Keys, tlog.KeyPin{VKey: vk, From: size})
		}
	}
	return next, nil
}

// signers returns note signers for the active log key and, while a rotation is staged, the staged key too
// (11 Rotation: the announcing checkpoint is signed by both keys), with verifiers and verifier keys for exactly
// those keys, and whether a staged key is among them. Which of them may sign is the pin's decision (advancePin),
// not the database's.
func (l *Log) signers(ctx context.Context, wsp core.WorkspaceID) (_ []note.Signer, _ note.Verifiers, _ []string, staged bool, _ error) {
	vs, err := l.km.Verifiers(ctx, wsp, keywrap.PurposeLogSign)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("audit: log keys: %w", err)
	}
	origin := l.Origin(wsp)
	var (
		out   []note.Signer
		pubs  []ed25519.PublicKey
		vkeys []string
	)
	for _, k := range vs {
		if k.Status != keys.StatusActive && k.Status != keys.StatusNext {
			continue
		}
		pub, ok := k.PublicKey.(ed25519.PublicKey)
		if !ok {
			return nil, nil, nil, false, fmt.Errorf("audit: log key v%d is not Ed25519: %w", k.Version, keys.ErrBadPurpose)
		}
		staged = staged || k.Status == keys.StatusNext
		version := k.Version
		s, err := tlog.NewSigner(origin, pub, func(m []byte) ([]byte, error) {
			sig, _, err := l.km.SignWith(ctx, wsp, keywrap.PurposeLogSign, version, m)
			return sig, err
		})
		if err != nil {
			return nil, nil, nil, false, err
		}
		vk, err := tlog.VerifierKey(origin, pub)
		if err != nil {
			return nil, nil, nil, false, err
		}
		out = append(out, s)
		pubs = append(pubs, pub)
		vkeys = append(vkeys, vk)
	}
	if len(out) == 0 {
		return nil, nil, nil, false, fmt.Errorf("audit: %w", keys.ErrNotProvisioned)
	}
	v, err := tlog.KeyVerifiers(origin, pubs...)
	if err != nil {
		return nil, nil, nil, false, err
	}
	return out, v, vkeys, staged, nil
}

// LogKeys returns the workspace's pinned log keys with their windows: what checkpoints verify against (never the
// public keys stored in workspace_keys). Empty before the first checkpoint.
func (l *Log) LogKeys(ctx context.Context, wsp core.WorkspaceID) (*tlog.KeyPins, error) {
	ks, _, _, ok, err := l.keyPins(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if !ok {
		return tlog.NewKeyPins(l.Origin(wsp), nil)
	}
	return ks, nil
}

// AdoptPin pins a log that has checkpoints but no pin yet (a gateway upgraded from a version without pins, or a pin
// directory restored empty): every log key version in workspace_keys, open-ended for those still active or staged and
// closed at the latest checkpoint for the others, and the latest stored checkpoint, after a full verification
// against those keys passes. It is trust on first use, so it is an operator action, never automatic. It fails if a
// pin exists.
func (l *Log) AdoptPin(ctx context.Context, wsp core.WorkspaceID) (Pin, error) {
	defer l.cfg.Pins.Lock(wsp)()
	if _, ok, err := l.cfg.Pins.Load(ctx, wsp); err != nil || ok {
		if err == nil {
			err = errors.New("audit: the workspace already has a pin")
		}
		return Pin{}, err
	}
	view := l.View(wsp)
	latest, ok, err := view.Latest(ctx)
	if err != nil || !ok {
		if err == nil {
			err = errors.New("audit: no checkpoint to adopt")
		}
		return Pin{}, err
	}
	all, err := l.km.Keys(ctx, wsp, keywrap.PurposeLogSign)
	if err != nil {
		return Pin{}, fmt.Errorf("audit: log keys: %w", err)
	}
	var pin Pin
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
			kp.Until = max(u64(latest.TreeSize), 1)
		}
		pin.Keys = append(pin.Keys, kp)
	}
	pin.Checkpoint = latest.SignedNote
	ks, err := tlog.NewKeyPins(l.Origin(wsp), pin.Keys)
	if err != nil {
		return Pin{}, err
	}
	rep, _, err := l.verifyWith(ctx, wsp, view, VerifyOptions{}, ks, nil)
	if err != nil {
		return Pin{}, err
	}
	if !rep.OK() {
		return Pin{}, fmt.Errorf("audit: the log doesn't verify; not adopting it (%d problems)", len(rep.Problems))
	}
	if err := l.cfg.Pins.Save(ctx, wsp, pin); err != nil {
		return Pin{}, err
	}
	return pin, nil
}

// Checkpoint implements core.AuditLog: the latest signed checkpoint and its cosignatures. NotFound before the
// first checkpoint.
func (l *Log) Checkpoint(ctx context.Context, wsp core.WorkspaceID) (core.Checkpoint, error) {
	var out core.Checkpoint
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		c, err := q.GetLatestAuditCheckpoint(ctx, string(wsp))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "no checkpoint yet")
		}
		if err != nil {
			return fmt.Errorf("audit: latest checkpoint: %w", err)
		}
		out, err = toCheckpoint(ctx, q, l.Origin(wsp), c)
		return err
	})
	return out, err
}

// LatestCheckpoint implements core.AuditReader.
func (l *Log) LatestCheckpoint(ctx context.Context, wsp core.WorkspaceID) (core.Checkpoint, error) {
	return l.Checkpoint(ctx, wsp)
}

func toCheckpoint(ctx context.Context, q *store.Queries, origin string, c store.AuditCheckpoint) (core.Checkpoint, error) {
	root, err := tlog.HashFrom(c.RootHash)
	if err != nil || c.TreeSize < 0 {
		return core.Checkpoint{}, ErrCorruptHead
	}
	cos, err := q.ListAuditCosignatures(ctx, c.WorkspaceID, c.ID)
	if err != nil {
		return core.Checkpoint{}, fmt.Errorf("audit: cosignatures: %w", err)
	}
	out := core.Checkpoint{
		Origin: origin, TreeSize: u64(c.TreeSize), RootHash: root, SignedNote: c.SignedNote,
		Cosignatures: make([]string, 0, len(cos)), CreatedAt: c.CreatedAt,
	}
	for _, cs := range cos {
		out.Cosignatures = append(out.Cosignatures, cs.Cosignature)
	}
	return out, nil
}
