// Package brokerlog verifies the broker's signed, hash-chained logs offline (12 Broker receipt log): the receipt log
// and the change log, as `kelso-broker receipts export` and `kelso-broker state log --export` write them. It is the
// verifier the broker itself uses (broker/internal/store) and the one `kelso audit reconcile` runs, so a log
// export is checked the same way wherever it is read.
//
// Formats are in api/cddl/receipt.cddl (log-checkpoint, log-export, receipt-log-entry, refusal-tally) and
// api/cddl/broker-local.cddl (change-log-entry). An entry's hash is SHA-256(tag ‖ entry), each entry carries the
// hash of the one before it, and checkpoints are COSE_Sign1 documents signed by the broker identity key whose
// payload names the broker id (derived from the key), a sequence number and that entry's hash.
//
// Nothing here panics on untrusted input, and errors never quote entry bytes.
package brokerlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// CheckpointVersion is the v of a log checkpoint.
const CheckpointVersion = 1

// ErrChainBroken is returned when a log, an export or a checkpoint does not verify.
var ErrChainBroken = errors.New("brokerlog: log chain does not verify")

// Checkpoint is a signed statement of a log head: the hash of entry Seq, signed by the broker identity key as a
// COSE_Sign1 with the log's checkpoint content type.
type Checkpoint struct {
	V    uint   `cbor:"v"`
	Brk  string `cbor:"brk"`
	Seq  uint64 `cbor:"seq"`  // the last entry covered
	Head []byte `cbor:"head"` // its entry hash
	At   uint64 `cbor:"at"`   // ms
}

// Export is a log export (log-export): the rotation anchors, the encoded entries with seq ≥ From, and a
// checkpoint signed at export time over the last exported entry (nil when no entries were exported). From 0 is a
// complete export: its first entry must chain to the newest anchor (or to all zero). A partial export proves its
// entries are a contiguous chain ending at a signed head. Pub is the broker identity key the export was signed
// with, so a reader can verify it without asking anyone; it binds to the broker id (grant.BrokerID), which the
// reader compares with the one it knows.
type Export struct {
	From    uint64   `cbor:"from"`
	Anchors [][]byte `cbor:"anchors"`
	Entries [][]byte `cbor:"entries"`
	Head    []byte   `cbor:"head,omitempty"`
	Pub     []byte   `cbor:"pub,omitempty"`
}

// Spec names one log: its entry-hash tag, its checkpoint content type, and Link, which decodes an encoded entry
// and returns the sequence number and previous-entry hash it carries. Link also checks whatever else the entry must
// satisfy, such as signatures by the broker identity key pub; it is called with untrusted bytes.
type Spec struct {
	Tag            string
	CheckpointType string
	Link           func(encoded []byte, pub ed25519.PublicKey) (seq uint64, prev []byte, err error)
}

// HashEntry returns SHA-256(tag ‖ encoded).
func HashEntry(tag string, encoded []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(tag))
	h.Write(encoded)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

var zeroHash = make([]byte, 32)

func broken(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrChainBroken}, a...)...)
}

// ParseCheckpoint decodes a checkpoint of the log with the given content type without verifying its signature.
func ParseCheckpoint(b []byte, contentType string) (Checkpoint, error) {
	msg, err := cose.Parse(b, contentType)
	if err != nil {
		return Checkpoint{}, broken("checkpoint")
	}
	var cp Checkpoint
	if err := dcbor.Unmarshal(msg.Payload, &cp); err != nil || cp.V != CheckpointVersion || len(cp.Head) != 32 {
		return Checkpoint{}, broken("checkpoint")
	}
	return cp, nil
}

// VerifyCheckpoint verifies a checkpoint of the log with the given content type, signed by the broker identity
// key pub, and returns it. The checkpoint's brk and the COSE kid must both be the broker id of pub.
func VerifyCheckpoint(contentType string, b []byte, pub ed25519.PublicKey) (Checkpoint, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Checkpoint{}, broken("broker key")
	}
	msg, err := cose.Parse(b, contentType)
	if err != nil {
		return Checkpoint{}, broken("checkpoint")
	}
	if err := msg.Verify(pub); err != nil {
		return Checkpoint{}, broken("checkpoint signature")
	}
	cp, err := ParseCheckpoint(b, contentType)
	if err != nil {
		return Checkpoint{}, err
	}
	if cp.Brk != grant.BrokerID(pub) || msg.Header.Kid != cp.Brk {
		return Checkpoint{}, broken("checkpoint signer")
	}
	return cp, nil
}

// VerifyExport checks an export offline against the broker identity key pub: every anchor is a checkpoint of
// this log signed by pub, in increasing order; the entries are consecutive and each carries the hash of the one
// before it (the newest anchor's head, or all zero, for the first entry of a complete export); and the export's
// head checkpoint, signed by pub, names exactly the last entry. It returns that entry's sequence number and hash.
// The export's own Pub is not consulted: the caller decides which key it trusts.
func VerifyExport(spec Spec, ex Export, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	if spec.Link == nil || spec.Tag == "" || spec.CheckpointType == "" {
		return 0, [32]byte{}, fmt.Errorf("%w: chain spec", ErrChainBroken)
	}
	return VerifyChain(spec, ex.Anchors, ex.Entries, ex.Head, ex.From > 0, true, pub)
}

// VerifyChain is the shared verifier. With partial, the first entry's prev is taken as given (an export from a
// later seq). With tip, head must name the last entry; otherwise it may name any entry up to the last (a stored
// head checkpoint lags the log).
func VerifyChain(spec Spec, anchors, entries [][]byte, head []byte, partial, tip bool, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	var lastAnchor *Checkpoint
	anchorAt := map[uint64][]byte{}
	for i, b := range anchors {
		cp, err := VerifyCheckpoint(spec.CheckpointType, b, pub)
		if err != nil {
			return 0, [32]byte{}, broken("anchor %d", i)
		}
		if lastAnchor != nil && cp.Seq <= lastAnchor.Seq {
			return 0, [32]byte{}, broken("anchor %d out of order", i)
		}
		lastAnchor = &cp
		anchorAt[cp.Seq] = cp.Head
	}
	var seq uint64
	var hash [32]byte
	hashAt := map[uint64][32]byte{}
	for i, b := range entries {
		s, prev, err := spec.Link(b, pub)
		if err != nil || len(prev) != 32 {
			return 0, [32]byte{}, broken("entry %d does not decode", i)
		}
		switch {
		case i > 0:
			if s != seq+1 || subtle.ConstantTimeCompare(prev, hash[:]) != 1 {
				return 0, [32]byte{}, broken("at entry %d", s)
			}
		case lastAnchor == nil && s == 1:
			if subtle.ConstantTimeCompare(prev, zeroHash) != 1 {
				return 0, [32]byte{}, broken("at entry %d", s)
			}
		case lastAnchor != nil && s == lastAnchor.Seq+1:
			if subtle.ConstantTimeCompare(prev, lastAnchor.Head) != 1 {
				return 0, [32]byte{}, broken("at entry %d", s)
			}
		case lastAnchor != nil && s <= lastAnchor.Seq, s == 0:
			return 0, [32]byte{}, broken("at entry %d", s)
		case partial:
			// A partial export (seq ≥ from): the first entry's prev is taken as given.
		default:
			return 0, [32]byte{}, broken("entries before %d are missing", s)
		}
		seq, hash = s, HashEntry(spec.Tag, b)
		hashAt[s] = hash
	}
	if head == nil {
		if tip && len(entries) > 0 {
			return 0, [32]byte{}, broken("export has no head checkpoint")
		}
		return seq, hash, nil
	}
	cp, err := VerifyCheckpoint(spec.CheckpointType, head, pub)
	if err != nil {
		return 0, [32]byte{}, broken("head checkpoint")
	}
	if tip && cp.Seq != seq {
		return 0, [32]byte{}, broken("head checkpoint names entry %d, export ends at %d", cp.Seq, seq)
	}
	want, ok := hashAt[cp.Seq]
	switch {
	case ok:
		if subtle.ConstantTimeCompare(cp.Head, want[:]) != 1 {
			return 0, [32]byte{}, broken("head checkpoint does not match entry %d", cp.Seq)
		}
	case anchorAt[cp.Seq] != nil:
		if subtle.ConstantTimeCompare(cp.Head, anchorAt[cp.Seq]) != 1 {
			return 0, [32]byte{}, broken("head checkpoint does not match anchor %d", cp.Seq)
		}
	case cp.Seq > seq:
		return 0, [32]byte{}, broken("log ends at %d before its head checkpoint %d", seq, cp.Seq)
	}
	return seq, hash, nil
}
