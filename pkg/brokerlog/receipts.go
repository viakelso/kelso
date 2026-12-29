package brokerlog

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// The receipt log (api/cddl/receipt.cddl, receipt-log-entry).
const (
	ReceiptLogTag                = "kelso-receipt-log-v1"
	ReceiptCheckpointContentType = "application/kelso-receipt-checkpoint+cbor"
	// TallyTag is the domain-separation prefix of a tally's running grant-id hash.
	TallyTag = "kelso-receipt-tally-v1"
)

// ReceiptEntry is one receipt log entry: exactly one of Receipt and Tally is set.
type ReceiptEntry struct {
	Seq     uint64 `cbor:"seq"`
	At      uint64 `cbor:"at"`              // ms
	Receipt []byte `cbor:"rcpt,omitempty"`  // COSE_Sign1 receipt
	Tally   *Tally `cbor:"tally,omitempty"` // refusals without their own receipt
	Prev    []byte `cbor:"prev"`            // hash of the previous entry, 32 bytes
}

// Tally counts refusals that got no receipt of their own.
type Tally struct {
	T0     uint64            `cbor:"t0"` // first refusal counted, ms
	T1     uint64            `cbor:"t1"` // last refusal counted, ms
	Counts map[string]uint64 `cbor:"n"`  // refusal code → count
	// GD is the running hash over the counted refusals, in order: gd₀ = 32 zero bytes,
	// gdᵢ = SHA-256("kelso-receipt-tally-v1" ‖ gdᵢ₋₁ ‖ code ‖ 0x00 ‖ gid).
	GD []byte `cbor:"gd"`
}

// ReceiptSpec is the receipt log. Its Link checks that each entry is canonical dCBOR, holds exactly one of a
// receipt and a tally, and that a receipt is signed by the broker key it is given.
var ReceiptSpec = Spec{Tag: ReceiptLogTag, CheckpointType: ReceiptCheckpointContentType, Link: receiptLink}

func receiptLink(b []byte, pub ed25519.PublicKey) (uint64, []byte, error) {
	e, err := DecodeReceiptEntry(b)
	if err != nil {
		return 0, nil, err
	}
	switch {
	case e.Receipt != nil && e.Tally == nil:
		if _, err := grant.VerifyReceipt(e.Receipt, pub); err != nil {
			return 0, nil, errors.New("brokerlog: receipt does not verify")
		}
	case e.Receipt == nil && e.Tally != nil:
		if len(e.Tally.GD) != 32 || len(e.Tally.Counts) == 0 || e.Tally.T1 < e.Tally.T0 {
			return 0, nil, errors.New("brokerlog: malformed tally")
		}
	default:
		return 0, nil, errors.New("brokerlog: entry is neither a receipt nor a tally")
	}
	return e.Seq, e.Prev, nil
}

// DecodeReceiptEntry decodes one encoded receipt log entry (strict dCBOR). It checks nothing else.
func DecodeReceiptEntry(b []byte) (ReceiptEntry, error) {
	var e ReceiptEntry
	if err := dcbor.Unmarshal(b, &e); err != nil {
		return ReceiptEntry{}, fmt.Errorf("%w: entry does not decode", ErrChainBroken)
	}
	return e, nil
}

// Receipt is one verified receipt of an export: the log entry, its signed bytes and the decoded receipt.
type Receipt struct {
	Seq    uint64
	At     uint64 // ms, when the broker appended it
	Signed []byte // the COSE_Sign1 receipt; its SHA-256 is what the gateway's audit entry records
	grant.Receipt
}

// Receipts is a verified receipt log export.
type Receipts struct {
	Broker   string    // the broker id of the key that verified it
	Complete bool      // the export holds every receipt the broker logged: from its first entry, nothing rotated out
	First    uint64    // the first entry's time (ms), 0 for an empty export
	Last     uint64    // the last entry's time (ms)
	Receipts []Receipt // in log order
	Tallied  uint64    // refusals counted in tallies (no receipt of their own)
}

// VerifyReceipts verifies a receipt log export against the broker identity key pub (VerifyExport) and returns its
// receipts. Every receipt names the broker of pub.
func VerifyReceipts(ex Export, pub ed25519.PublicKey) (Receipts, error) {
	if _, _, err := VerifyExport(ReceiptSpec, ex, pub); err != nil {
		return Receipts{}, err
	}
	out := Receipts{Broker: grant.BrokerID(pub), Complete: ex.From == 0 && len(ex.Anchors) == 0}
	for i, b := range ex.Entries {
		e, err := DecodeReceiptEntry(b)
		if err != nil {
			return Receipts{}, err
		}
		if i == 0 {
			out.First = e.At
		}
		out.Last = e.At
		if e.Tally != nil {
			for _, n := range e.Tally.Counts {
				out.Tallied += n
			}
			continue
		}
		r, err := grant.VerifyReceipt(e.Receipt, pub)
		if err != nil {
			return Receipts{}, fmt.Errorf("%w: receipt at entry %d", ErrChainBroken, e.Seq)
		}
		out.Receipts = append(out.Receipts, Receipt{Seq: e.Seq, At: e.At, Signed: e.Receipt, Receipt: r})
	}
	return out, nil
}

// MaxExportBytes bounds an export file a reader accepts: the log's own bound (8 segments of 64 MiB) and slack.
const MaxExportBytes = 600 << 20

// ErrExportFormat: the file is not an export kelso can read (cut short, another file, or larger than
// MaxExportBytes). It says nothing about the broker's log; ErrChainBroken does.
var ErrExportFormat = errors.New("brokerlog: not a log export kelso can read")

// DecodeExport decodes an export file (strict dCBOR log-export, as long as the log's bound allows) and returns it
// with its broker key, which must be present, be an Ed25519 key and belong to broker (its broker id; "" accepts
// any).
func DecodeExport(b []byte, broker string) (Export, ed25519.PublicKey, error) {
	var ex Export
	if len(b) > MaxExportBytes {
		return Export{}, nil, fmt.Errorf("%w: it is larger than %d MiB", ErrExportFormat, MaxExportBytes>>20)
	}
	if err := dcbor.UnmarshalLong(b, &ex, MaxExportBytes); err != nil {
		return Export{}, nil, fmt.Errorf("%w: the file does not decode as one", ErrExportFormat)
	}
	if len(ex.Pub) != ed25519.PublicKeySize {
		return Export{}, nil, fmt.Errorf("%w: it carries no broker key", ErrExportFormat)
	}
	pub := ed25519.PublicKey(ex.Pub)
	if broker != "" && grant.BrokerID(pub) != broker {
		return Export{}, nil, ErrOtherBroker
	}
	return ex, pub, nil
}

// ErrOtherBroker: the export is signed by another broker's key than the one named.
var ErrOtherBroker = errors.New("brokerlog: the export is signed by another broker's key")
