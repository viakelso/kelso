// Package watchwire holds the hashes the broker and the gateway compute over watch frames (tunnel.proto WatchBatch
// and PollSummary; docs/design/23-events-and-watches.md, Batches over the tunnel), so both ends and reconcile agree
// byte for byte:
//
//	batch_hash    = SHA-256("kelso-batch-v1"    ‖ lp(cursor_after) ‖ u32(len(pages)) ‖ lp(page_1) ‖ … ‖ gap)
//	receipts_hash = SHA-256("kelso-receipts-v1" ‖ u32(len(receipts)) ‖ lp(receipt_1) ‖ …)
//
// lp(x) is x's length as a 4-byte big-endian unsigned integer followed by x; u32 is a 4-byte big-endian count; gap
// is one byte, 0x01 for true and 0x00 for false; receipts are the COSE_Sign1 receipts in receipt-log order. Vectors:
// api/testvectors/watch-hashes.json.
//
// This package is a public contract (docs/design/36-contracts.md). Standard library only: the
// broker imports it.
package watchwire

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
)

// Domain tags.
const (
	BatchTag    = "kelso-batch-v1"
	ReceiptsTag = "kelso-receipts-v1"
)

// Bounds a batch must respect; the broker never sends more, and the gateway refuses more before hashing.
const (
	MaxPages        = 64       // pages per batch (a poll spec's pages.max is at most this)
	MaxPageBytes    = 4 << 20  // one response body after the broker's size caps
	MaxBatchBytes   = 16 << 20 // all pages of one batch
	MaxCursorBytes  = 4 << 10  // cursor_after
	MaxUnacked      = 4        // unacked batches per source; the source waits beyond it (BatchEmitter)
	MaxSummaryPolls = 100      // empty polls per PollSummary at most
)

// ErrTooLarge is returned for a batch beyond the bounds above.
var ErrTooLarge = errors.New("watchwire: batch beyond its size bounds")

// CheckBatch reports whether a batch's parts are within the bounds.
func CheckBatch(cursorAfter []byte, pages [][]byte) error {
	if len(cursorAfter) > MaxCursorBytes || len(pages) > MaxPages {
		return ErrTooLarge
	}
	total := 0
	for _, p := range pages {
		if len(p) > MaxPageBytes {
			return ErrTooLarge
		}
		total += len(p)
		if total > MaxBatchBytes {
			return ErrTooLarge
		}
	}
	return nil
}

// BatchHash returns batch_hash over a batch's cursor_after, pages and gap. It refuses parts beyond the bounds.
func BatchHash(cursorAfter []byte, pages [][]byte, gap bool) ([32]byte, error) {
	if err := CheckBatch(cursorAfter, pages); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(BatchTag))
	writeLP(h, cursorAfter)
	writeU32(h, len(pages))
	for _, p := range pages {
		writeLP(h, p)
	}
	if gap {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// ReceiptsHash returns receipts_hash over the COSE_Sign1 receipts of a PollSummary's range, in log order.
func ReceiptsHash(receipts [][]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(ReceiptsTag))
	writeU32(h, len(receipts))
	for _, r := range receipts {
		writeLP(h, r)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Equal compares two hashes in constant time; a hash of the wrong length never matches.
func Equal(a []byte, b [32]byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b[:]) == 1
}

type writer interface{ Write([]byte) (int, error) }

func writeU32(w writer, n int) {
	if n < 0 || n > math.MaxUint32 {
		n = math.MaxUint32 // unreachable within the bounds; keeps the encoding total
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	_, _ = w.Write(b[:])
}

func writeLP(w writer, p []byte) {
	writeU32(w, len(p))
	_, _ = w.Write(p)
}
