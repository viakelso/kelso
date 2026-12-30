package state

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Change log format (api/cddl/broker-local.cddl, change-log-entry). Entries are chained like the receipt log (12
// Broker receipt log), and the log is a store.Chain: size-bounded with one signed checkpoint per rotated segment, a
// head checkpoint re-signed every CheckpointEvery entries, and signed exports.
const (
	// ChangeLogTag is the domain-separation prefix of change log entry hashes.
	ChangeLogTag = "kelso-broker-changelog-v1"
	// ChangeLogCheckpointType is the COSE content type of change log checkpoints.
	ChangeLogCheckpointType = "application/kelso-changelog-checkpoint+cbor"
	// DefaultChangeLogSegmentBytes and DefaultChangeLogKeepSegments bound the change log (16 MiB × 4).
	DefaultChangeLogSegmentBytes = 16 << 20
	DefaultChangeLogKeepSegments = 4
)

// Refused tunnel changes are logged at most RefusalLogRate a second (burst RefusalLogBurst), and a repeat of the
// same refusal (source, kind, id, code) within RefusalRepeatWindow is not logged again, so a gateway can't grow the
// change log by resending refused proposals. Every refusal still reaches the gateway as a ChangeOutcome; the
// suppressed ones are counted (SuppressedRefusals).
const (
	RefusalLogRate      = 1
	RefusalLogBurst     = 64
	RefusalRepeatWindow = 10 * time.Minute
	maxRefusalKeys      = 4096
)

// ErrChainBroken is returned by the change log verifiers when an entry was edited, removed, reordered or inserted.
var ErrChainBroken = store.ErrChainBroken

// ChangeLogOptions bound the change log.
type ChangeLogOptions struct {
	SegmentBytes    int64  // default DefaultChangeLogSegmentBytes
	KeepSegments    int    // default DefaultChangeLogKeepSegments
	CheckpointEvery uint64 // default store.DefaultCheckpointEvery
}

// ChangeLogSpec is the change log's chain description.
func ChangeLogSpec(o ChangeLogOptions) store.ChainSpec {
	if o.SegmentBytes <= 0 {
		o.SegmentBytes = DefaultChangeLogSegmentBytes
	}
	if o.KeepSegments <= 0 {
		o.KeepSegments = DefaultChangeLogKeepSegments
	}
	return store.ChainSpec{Log: store.ChangeLog, Tag: ChangeLogTag, CheckpointType: ChangeLogCheckpointType,
		SegmentBytes: o.SegmentBytes, KeepSegments: o.KeepSegments, CheckpointEvery: o.CheckpointEvery,
		Link: func(b []byte, _ ed25519.PublicKey) (uint64, []byte, error) {
			var e brokerlocal.ChangeLogEntry
			if err := dcbor.Unmarshal(b, &e); err != nil {
				return 0, nil, errors.New("state: change log entry does not decode")
			}
			return e.Seq, e.Prev, nil
		}}
}

// EntryHash is the hash of one encoded change log entry, which the next entry carries in prev:
//
//	SHA-256("kelso-broker-changelog-v1" ‖ dCBOR(entry))
//
// The entry includes its own prev, so the hash covers the whole chain before it.
func EntryHash(encoded []byte) [32]byte { return store.HashEntry(ChangeLogTag, encoded) }

var zero32 = make([]byte, 32)

// logChange appends e to the change log, filling seq, at and prev. Missing digests are recorded as all zero (an
// object that doesn't exist before or after the change).
func (s *State) logChange(tx *store.Tx, e brokerlocal.ChangeLogEntry) error {
	if len(e.PrevDigest) != 32 {
		e.PrevDigest = zero32
	}
	if len(e.NewDigest) != 32 {
		e.NewDigest = zero32
	}
	e.At = uint64(max(s.now().UnixMilli(), 0))
	_, err := s.chain.Append(tx, func(seq uint64, prev []byte) ([]byte, error) {
		e.Seq, e.Prev = seq, prev
		return brokerlocal.Marshal(e)
	})
	return err
}

// update runs fn in a write transaction, then the change log's rotation and checkpointing.
func (s *State) update(fn func(*store.Tx) error) error {
	err := s.st.Update(fn)
	if err == nil {
		s.maintain()
	}
	return err
}

// updateRecord is update for a change of a connection record. It returns the revision of that write
// (ChangeOutcome.record_revision), read in the transaction: another change may follow before the outcome is queued.
func (s *State) updateRecord(fn func(*store.Tx) error) (int64, error) {
	var revision int64
	err := s.update(func(tx *store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		revision = tx.RecordRevision()
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *State) maintain() { _ = s.chain.Maintain(context.Background()) } // retried after the next change

// logRefused appends a refused change unless it repeats a recent refusal or the refusal budget is spent.
func (s *State) logRefused(e brokerlocal.ChangeLogEntry, digest func(*store.Tx) []byte) {
	if e.Source == SourceTunnel && !s.allowRefusal(e) {
		return
	}
	_ = s.update(func(tx *store.Tx) error {
		d := digest(tx)
		e.PrevDigest, e.NewDigest = d, d
		return s.logChange(tx, e)
	})
}

func (s *State) allowRefusal(e brokerlocal.ChangeLogEntry) bool {
	now := s.now()
	key := e.Source + "\x00" + e.Kind + "\x00" + e.ID + "\x00" + e.Code
	s.refMu.Lock()
	defer s.refMu.Unlock()
	if last, ok := s.refSeen[key]; ok && now.Sub(last) < RefusalRepeatWindow {
		s.suppressed++
		return false
	}
	if !s.refBucket.take(now) {
		s.suppressed++
		return false
	}
	if len(s.refSeen) >= maxRefusalKeys {
		clear(s.refSeen)
	}
	s.refSeen[key] = now
	return true
}

// SuppressedRefusals returns how many refused tunnel changes were not written to the change log (repeats and
// refusals over the budget) since the broker started.
func (s *State) SuppressedRefusals() uint64 {
	s.refMu.Lock()
	defer s.refMu.Unlock()
	return s.suppressed
}

// ChangeLog returns the retained change log entries with seq ≥ from (`kelso-broker state log`).
func (s *State) ChangeLog(from uint64) ([]brokerlocal.ChangeLogEntry, error) {
	var out []brokerlocal.ChangeLogEntry
	err := s.st.View(func(tx *store.Tx) error {
		return tx.Entries(store.ChangeLog, from, func(_ uint64, v []byte) error {
			var e brokerlocal.ChangeLogEntry
			if err := dcbor.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("%w: change log entry", store.ErrCorrupt)
			}
			out = append(out, e)
			return nil
		})
	})
	return out, err
}

// ChangeLogCheckpoint signs the change log's current head with the identity key (and stores it as the head
// checkpoint).
func (s *State) ChangeLogCheckpoint(ctx context.Context) ([]byte, error) {
	return s.chain.Checkpoint(ctx)
}

// ExportChangeLog returns the rotation anchors and the entries with seq ≥ from, with a head checkpoint signed now
// (`kelso-broker state log --export`).
func (s *State) ExportChangeLog(ctx context.Context, from uint64) (store.ChainExport, error) {
	return s.chain.Export(ctx, from)
}

// VerifyChangeLogExport checks a change log export offline against the broker identity key.
func VerifyChangeLogExport(ex store.ChainExport, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	return store.VerifyExport(ChangeLogSpec(ChangeLogOptions{}), ex, pub)
}

// VerifyChangeLog verifies the retained change log against the broker identity key: every entry decodes
// canonically, sequence numbers are consecutive, each prev is the hash of the entry before it (the newest rotation
// anchor's head, or all zero, for the first), the anchors are signed, and the stored head checkpoint matches the
// entry it names. It returns the last entry's sequence number and hash.
func (s *State) VerifyChangeLog(pub ed25519.PublicKey) (uint64, [32]byte, error) {
	return s.chain.Verify(pub)
}
