package tlog

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"

	"golang.org/x/mod/sumdb/tlog"
)

// MaxTreeSize bounds every size and sequence number this package accepts, far above any real log and well inside
// int64, so the conversions to the stored-hash arithmetic can't overflow.
const MaxTreeSize = uint64(1) << 52

// EmptyRoot is the RFC 6962 root of the empty tree, SHA-256("").
var EmptyRoot = Hash(sha256.Sum256(nil))

// Proof errors.
var (
	ErrBadSize  = errors.New("tlog: tree size or sequence number out of range")
	ErrBadProof = errors.New("tlog: proof does not verify")
)

// NodeHash is the RFC 6962 interior node hash SHA-256(0x01 ‖ left ‖ right).
func NodeHash(left, right Hash) Hash { return tlog.NodeHash(left, right) }

// Range is a compact Merkle range [0, size): the roots of the perfect subtrees the tree of that size decomposes
// into, largest first. It appends leaves and yields the root at any size with O(log n) memory, which is what a
// linear verifier over millions of entries needs. The zero value is the empty tree.
type Range struct {
	size  uint64
	nodes []Hash // one per set bit of size, from the highest bit down
}

// NewRange restores a range from its size and frontier (Frontier of a range of that size). An inconsistent
// frontier is not detected here; it shows as a root mismatch at the next signed checkpoint.
func NewRange(size uint64, frontier []Hash) (*Range, error) {
	if size > MaxTreeSize || len(frontier) != bits.OnesCount64(size) {
		return nil, ErrBadSize
	}
	return &Range{size: size, nodes: append([]Hash(nil), frontier...)}, nil
}

// Size is the number of leaves appended.
func (r *Range) Size() uint64 { return r.size }

// Frontier returns a copy of the subtree roots, largest first.
func (r *Range) Frontier() []Hash { return append([]Hash(nil), r.nodes...) }

// Append adds a leaf hash.
func (r *Range) Append(leaf Hash) {
	r.nodes = append(r.nodes, leaf)
	// Each trailing one bit of the old size completes a subtree: merge it with its left sibling.
	for s := r.size; s&1 == 1; s >>= 1 {
		n := len(r.nodes)
		r.nodes[n-2] = tlog.NodeHash(r.nodes[n-2], r.nodes[n-1])
		r.nodes = r.nodes[:n-1]
	}
	r.size++
}

// Root returns the RFC 6962 root of the leaves appended so far.
func (r *Range) Root() Hash {
	if len(r.nodes) == 0 {
		return EmptyRoot
	}
	h := r.nodes[len(r.nodes)-1]
	for i := len(r.nodes) - 2; i >= 0; i-- {
		h = tlog.NodeHash(r.nodes[i], h)
	}
	return h
}

// HashReader reads stored tree hashes by their stored-hash index (the Crosby–Wallach layout of
// golang.org/x/mod/sumdb/tlog, from which C2SP tlog-tiles derive). The gateway keeps them in Postgres. It must
// return one hash per index, in order, or an error.
type HashReader interface {
	ReadHashes(indexes []int64) ([]Hash, error)
}

// HashReaderFunc adapts a function to HashReader.
type HashReaderFunc func(indexes []int64) ([]Hash, error)

// ReadHashes implements HashReader.
func (f HashReaderFunc) ReadHashes(indexes []int64) ([]Hash, error) { return f(indexes) }

// xr adapts a HashReader to x/mod's.
func xr(r HashReader) tlog.HashReader {
	return tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
		hs, err := r.ReadHashes(idx)
		if err != nil {
			return nil, err
		}
		if len(hs) != len(idx) {
			return nil, fmt.Errorf("tlog: read %d hashes for %d indexes", len(hs), len(idx))
		}
		return tlogHashes(hs), nil
	})
}

// StoredHashes returns the hashes to store when leaf number seq (1-based) is appended, to be written starting at
// the stored-hash index StoredHashIndex(seq). It reads at most log₂(seq) earlier hashes from r.
func StoredHashes(seq uint64, leaf Hash, r HashReader) (first int64, hashes []Hash, err error) {
	n, err := leafIndex(seq)
	if err != nil {
		return 0, nil, err
	}
	hs, err := tlog.StoredHashesForRecordHash(n, leaf, xr(r))
	if err != nil {
		return 0, nil, err
	}
	out := make([]Hash, len(hs))
	for i, h := range hs {
		out[i] = h
	}
	return tlog.StoredHashIndex(0, n), out, nil
}

// RangeAt restores the compact range of the tree of the given size from stored hashes (one read of at most
// log₂(size) hashes). The hashes aren't checked here: a wrong one shows as a root mismatch at the next signed
// checkpoint.
func RangeAt(size uint64, r HashReader) (*Range, error) {
	if size > MaxTreeSize {
		return nil, ErrBadSize
	}
	var idx []int64
	start := uint64(0)
	for l := 63; l >= 0; l-- {
		if size&(1<<uint(l)) == 0 {
			continue
		}
		idx = append(idx, tlog.StoredHashIndex(l, int64(start>>uint(l)))) // #nosec G115 -- bounded by MaxTreeSize
		start += 1 << uint(l)
	}
	if len(idx) == 0 {
		return &Range{}, nil
	}
	hs, err := r.ReadHashes(idx)
	if err != nil {
		return nil, err
	}
	return NewRange(size, hs)
}

// StoredHashCount is the number of stored hashes a tree of size leaves has.
func StoredHashCount(size uint64) (int64, error) {
	if size > MaxTreeSize {
		return 0, ErrBadSize
	}
	return tlog.StoredHashCount(int64(size)), nil // #nosec G115 -- bounded by MaxTreeSize
}

// TreeRoot returns the root of the tree of the given size from stored hashes.
func TreeRoot(size uint64, r HashReader) (Hash, error) {
	if size > MaxTreeSize {
		return Hash{}, ErrBadSize
	}
	if size == 0 {
		return EmptyRoot, nil
	}
	return tlog.TreeHash(int64(size), xr(r)) // #nosec G115 -- bounded by MaxTreeSize
}

// ProveInclusion returns the RFC 6962 audit path of entry seq (1-based) in the tree of the given size, leaf to
// root, from stored hashes.
func ProveInclusion(seq, size uint64, r HashReader) ([]Hash, error) {
	n, err := leafIndex(seq)
	if err != nil {
		return nil, err
	}
	if size > MaxTreeSize || seq > size {
		return nil, ErrBadSize
	}
	p, err := tlog.ProveRecord(int64(size), n, xr(r)) // #nosec G115 -- bounded by MaxTreeSize
	if err != nil {
		return nil, err
	}
	return hashes(p), nil
}

// ProveConsistency returns the RFC 6962 consistency proof from the tree of size from to the tree of size to.
func ProveConsistency(from, to uint64, r HashReader) ([]Hash, error) {
	if from == 0 || from > to || to > MaxTreeSize {
		return nil, ErrBadSize
	}
	p, err := tlog.ProveTree(int64(to), int64(from), xr(r)) // #nosec G115 -- bounded by MaxTreeSize
	if err != nil {
		return nil, err
	}
	return hashes(p), nil
}

// VerifyInclusion checks that leaf is entry seq (1-based) of the tree of the given size and root.
func VerifyInclusion(seq, size uint64, leaf Hash, proof []Hash, root Hash) error {
	n, err := leafIndex(seq)
	if err != nil {
		return err
	}
	if size > MaxTreeSize || seq > size || len(proof) > 64 {
		return ErrBadSize
	}
	if tlog.CheckRecord(tlogHashes(proof), int64(size), root, n, leaf) != nil { // #nosec G115 -- bounded by MaxTreeSize
		return ErrBadProof
	}
	return nil
}

// VerifyConsistency checks that the tree of size to and root toRoot extends the tree of size from and root
// fromRoot. Equal sizes need equal roots and an empty proof.
func VerifyConsistency(from, to uint64, fromRoot, toRoot Hash, proof []Hash) error {
	if from == 0 || from > to || to > MaxTreeSize || len(proof) > 128 {
		return ErrBadSize
	}
	if from == to {
		if len(proof) != 0 || !Equal(fromRoot, toRoot) {
			return ErrBadProof
		}
		return nil
	}
	if tlog.CheckTree(tlogHashes(proof), int64(to), toRoot, int64(from), fromRoot) != nil { // #nosec G115 -- bounded by MaxTreeSize
		return ErrBadProof
	}
	return nil
}

func leafIndex(seq uint64) (int64, error) {
	if seq == 0 || seq > MaxTreeSize {
		return 0, fmt.Errorf("%w: sequence numbers start at 1", ErrBadSize)
	}
	return int64(seq - 1), nil // #nosec G115 -- bounded by MaxTreeSize
}

func hashes(p []tlog.Hash) []Hash {
	out := make([]Hash, len(p))
	for i, h := range p {
		out[i] = h
	}
	return out
}

func tlogHashes(p []Hash) []tlog.Hash {
	out := make([]tlog.Hash, len(p))
	for i, h := range p {
		out[i] = h
	}
	return out
}
