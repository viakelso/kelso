package audit

import (
	"context"
	"fmt"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/tlog"
)

// Advanced is the outcome of Advance.
type Advanced struct {
	// Checkpoint is the fetched checkpoint, opened under the pinned keys.
	Checkpoint tlog.Opened
	// Previous is the size of the checkpoint verified before; HadPrevious is false on the first fetch.
	Previous    uint64
	HadPrevious bool
	// Proven: a consistency proof from Previous to the new size was checked (false when the sizes are equal, the
	// previous tree was empty, or on the first fetch).
	Proven bool
}

// Advance checks a fetched checkpoint (signed note) against the pinned keys and the last checkpoint verified,
// st.Checkpoint, and moves st to it. On the first fetch for the log the checkpoint is taken as it is (it opened
// under the pinned keys). After that, the new checkpoint must be at least as large as the stored one: for the
// same size its root must be the same (else ErrFork); for a larger size the gateway's consistency proof from the
// stored size must verify (else ErrFork); a smaller size is ErrRollback. On error st is unchanged.
func Advance(ctx context.Context, src Source, log Log, st *config.AuditState, signed string) (Advanced, error) {
	var a Advanced
	o, err := tlog.OpenPinned(signed, log.Keys)
	if err != nil {
		return a, fmt.Errorf("%w: %w", ErrCheckpoint, err)
	}
	a.Checkpoint = o
	if st.Origin != log.Origin {
		// A state for another log (another gateway or workspace) says nothing about this one.
		*st = config.AuditState{Origin: log.Origin}
	}
	if st.Checkpoint == "" {
		st.Checkpoint = signed
		return a, nil
	}
	prev, err := tlog.OpenPinned(st.Checkpoint, log.Keys)
	if err != nil {
		return a, fmt.Errorf("%w: %w", ErrState, err)
	}
	a.Previous, a.HadPrevious = prev.Size, true
	switch {
	case o.Size < prev.Size:
		return a, fmt.Errorf("%w: size %d, verified before %d", ErrRollback, o.Size, prev.Size)
	case o.Size == prev.Size:
		if !tlog.Equal(o.Root, prev.Root) {
			return a, fmt.Errorf("%w: two signed roots for size %d", ErrFork, o.Size)
		}
		return a, nil // keep the stored note: the same tree
	case prev.Size > 0:
		proof, err := src.AuditConsistencyProof(ctx, prev.Size, o.Size)
		if err != nil {
			return a, fmt.Errorf("audit: consistency proof %d→%d: %w", prev.Size, o.Size, err)
		}
		if err := tlog.VerifyConsistency(prev.Size, o.Size, prev.Root, o.Root, proof); err != nil {
			return a, fmt.Errorf("%w: the consistency proof %d→%d doesn't verify", ErrFork, prev.Size, o.Size)
		}
		a.Proven = true
	}
	st.Checkpoint = signed
	return a, nil
}

// compareStored checks a checkpoint against the stored one without the gateway (offline): the same size must have
// the same root. held says a stored checkpoint for the log opens under log's keys; compared that it was compared.
// A stored checkpoint that doesn't open under these keys (another --vkey set) is not compared, not an error.
func compareStored(log Log, st *config.AuditState, o tlog.Opened) (compared, held bool, err error) {
	if st == nil || st.Origin != log.Origin || st.Checkpoint == "" {
		return false, false, nil
	}
	prev, err := tlog.OpenPinned(st.Checkpoint, log.Keys)
	if err != nil {
		return false, true, nil
	}
	if prev.Size != o.Size {
		return false, true, nil
	}
	if !tlog.Equal(prev.Root, o.Root) {
		return true, true, fmt.Errorf("%w: two signed roots for size %d", ErrFork, o.Size)
	}
	return true, true, nil
}
