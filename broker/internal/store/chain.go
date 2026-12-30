package store

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Signed log defaults (12 Broker receipt log).
const (
	// CheckpointVersion is the v of a log checkpoint.
	CheckpointVersion = 1
	// DefaultCheckpointEvery is how many entries a chain appends between stored head checkpoints.
	DefaultCheckpointEvery = 1024
	// MaxAnchors bounds the rotation anchors a chain keeps (one per rotated segment); the oldest go first.
	MaxAnchors = 4096
)

// ErrChainBroken is returned when a log, an export or a checkpoint does not verify.
var ErrChainBroken = brokerlog.ErrChainBroken

// ChainSpec describes a signed hash-chained log.
type ChainSpec struct {
	Log             Log
	Tag             string // domain-separation prefix of entry hashes
	CheckpointType  string // COSE content type of the log's checkpoints
	SegmentBytes    int64  // rotation unit; the log keeps at most SegmentBytes × KeepSegments
	KeepSegments    int
	CheckpointEvery uint64 // entries between stored head checkpoints (default DefaultCheckpointEvery)
	// Link decodes an encoded entry and returns the sequence number and previous-entry hash it carries. It also
	// checks whatever else the entry must satisfy, such as signatures by the broker identity key pub (a verifier
	// calls it with untrusted bytes).
	Link func(encoded []byte, pub ed25519.PublicKey) (seq uint64, prev []byte, err error)
}

// Checkpoint is a signed statement of a log head: the hash of entry Seq, signed by the broker identity key as
// a COSE_Sign1 with the log's checkpoint content type.
type Checkpoint = brokerlog.Checkpoint

// Chain is a signed, hash-chained, size-bounded log in the store (12 Broker receipt log). Each entry carries the
// hash of the entry before it,
//
//	hash(entry) = SHA-256(Tag ‖ encoded entry)
//
// so an entry commits to the whole chain before it. The chain keeps:
//
//   - rotation anchors: when the log grows past SegmentBytes × KeepSegments, the oldest SegmentBytes of entries
//     are removed and a checkpoint over the last removed entry is kept. One anchor is kept per rotated segment, so
//     the retained entries chain back to a signed head and every removed segment's end stays attested.
//   - a head checkpoint, re-signed every CheckpointEvery entries, so cutting the log's tail below it shows.
//
// Appends run inside the caller's write transaction (so a change and its log entry commit together); signing
// and rotation run in Maintain, after the commit. It is safe for concurrent use.
type Chain struct {
	st     *Store
	spec   ChainSpec
	signer cose.Signer
	now    func() time.Time

	mu    sync.Mutex // serialises Maintain
	size  atomic.Int64
	since atomic.Uint64 // entries appended since the stored head checkpoint
}

// NewChain returns the chain described by spec in st, signing checkpoints with the broker identity key.
func NewChain(st *Store, spec ChainSpec, signer cose.Signer, now func() time.Time) (*Chain, error) {
	if st == nil || signer == nil || signer.KeyID() == "" || spec.Log == "" || spec.Tag == "" ||
		spec.CheckpointType == "" || spec.Link == nil || spec.SegmentBytes <= 0 || spec.KeepSegments <= 0 {
		return nil, fmt.Errorf("%w: chain spec and identity signer are required", ErrInvalid)
	}
	if spec.CheckpointEvery == 0 {
		spec.CheckpointEvery = DefaultCheckpointEvery
	}
	if now == nil {
		now = time.Now
	}
	c := &Chain{st: st, spec: spec, signer: signer, now: now}
	known := false
	err := st.View(func(tx *Tx) error {
		var size int64
		size, known = tx.StoredLogSize(spec.Log)
		c.size.Store(size)
		last, _, ok := tx.Last(spec.Log)
		if !ok {
			return nil
		}
		var covered uint64
		if b := tx.Meta(c.headKey()); b != nil {
			if cp, err := parseCheckpoint(b, spec.CheckpointType); err == nil {
				covered = cp.Seq
			}
		}
		if last > covered {
			c.since.Store(last - covered)
		}
		return nil
	})
	if err == nil && !known {
		err = st.Update(func(tx *Tx) error {
			size, err := tx.CountLogSize(spec.Log)
			c.size.Store(size)
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// BrokerID returns the identity key id checkpoints are signed with.
func (c *Chain) BrokerID() string { return c.signer.KeyID() }

func (c *Chain) anchorsKey() string { return string(c.spec.Log) + "/anchors" }
func (c *Chain) headKey() string    { return string(c.spec.Log) + "/head" }

func (c *Chain) nowMs() uint64 { return uint64(max(c.now().UnixMilli(), 0)) }

// HashEntry returns SHA-256(tag ‖ encoded).
func HashEntry(tag string, encoded []byte) [32]byte { return brokerlog.HashEntry(tag, encoded) }

var zeroHash = make([]byte, 32)

// prev returns the hash the next entry carries: the newest entry's hash, else the newest anchor's head, else all
// zero.
func (c *Chain) prev(tx *Tx) ([]byte, error) {
	if _, last, ok := tx.Last(c.spec.Log); ok {
		h := HashEntry(c.spec.Tag, last)
		return h[:], nil
	}
	anchors, err := c.anchors(tx)
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return zeroHash, nil
	}
	cp, err := parseCheckpoint(anchors[len(anchors)-1], c.spec.CheckpointType)
	if err != nil {
		return nil, err
	}
	return cp.Head, nil
}

// Append adds one entry in tx. encode receives the entry's sequence number and the previous entry's hash, which
// the entry must carry. Call Maintain after the transaction commits.
func (c *Chain) Append(tx *Tx, encode func(seq uint64, prev []byte) ([]byte, error)) (uint64, error) {
	prev, err := c.prev(tx)
	if err != nil {
		return 0, err
	}
	n := 0
	seq, err := tx.Append(c.spec.Log, func(seq uint64) ([]byte, error) {
		b, err := encode(seq, prev)
		n = len(b)
		return b, err
	})
	if err != nil {
		return 0, err
	}
	tx.OnCommit(func() {
		c.size.Add(int64(n))
		c.since.Add(1)
	})
	return seq, nil
}

// Maintain rotates the log while it is over its bound and re-signs the head checkpoint when CheckpointEvery
// entries were appended since the last one. A failure leaves the log as it was; the next call retries.
func (c *Chain) Maintain(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.size.Load() > c.spec.SegmentBytes*int64(c.spec.KeepSegments) {
		removed, err := c.rotate(ctx)
		if err != nil {
			return err
		}
		if removed == 0 {
			break
		}
	}
	if c.since.Load() >= c.spec.CheckpointEvery {
		if _, err := c.checkpoint(ctx); err != nil {
			return err
		}
	}
	return nil
}

var errStop = errors.New("stop")

// rotate removes the oldest segment and keeps a signed checkpoint over its last entry. Callers hold c.mu.
func (c *Chain) rotate(ctx context.Context) (int64, error) {
	var cut uint64
	var head [32]byte
	var removed int64
	err := c.st.View(func(tx *Tx) error {
		return tx.Entries(c.spec.Log, 0, func(seq uint64, v []byte) error {
			if removed >= c.spec.SegmentBytes {
				return errStop
			}
			removed += int64(len(v))
			cut, head = seq, HashEntry(c.spec.Tag, v)
			return nil
		})
	})
	if err != nil && !errors.Is(err, errStop) {
		return 0, err
	}
	if cut == 0 {
		return 0, nil
	}
	cp, err := c.sign(ctx, Checkpoint{V: CheckpointVersion, Brk: c.signer.KeyID(), Seq: cut, Head: head[:], At: c.nowMs()})
	if err != nil {
		return 0, err
	}
	err = c.st.Update(func(tx *Tx) error {
		anchors, err := c.anchors(tx)
		if err != nil {
			return err
		}
		anchors = append(anchors, cp)
		if len(anchors) > MaxAnchors {
			anchors = anchors[len(anchors)-MaxAnchors:]
		}
		b, err := dcbor.Marshal(anchors)
		if err != nil {
			return err
		}
		if err := tx.PutMeta(c.anchorsKey(), b); err != nil {
			return err
		}
		_, err = tx.Truncate(c.spec.Log, cut+1)
		return err
	})
	if err != nil {
		return 0, err
	}
	c.size.Add(-removed)
	return removed, nil
}

func (c *Chain) anchors(tx *Tx) ([][]byte, error) {
	b := tx.Meta(c.anchorsKey())
	if b == nil {
		return nil, nil
	}
	var out [][]byte
	if err := dcbor.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%w: rotation anchors", ErrCorrupt)
	}
	return out, nil
}

func (c *Chain) sign(ctx context.Context, cp Checkpoint) ([]byte, error) {
	payload, err := dcbor.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return cose.Sign(ctx, c.signer, c.spec.CheckpointType, payload)
}

// Checkpoint signs the current head of the log, stores it as the head checkpoint and returns it. An empty log
// has no checkpoint.
func (c *Chain) Checkpoint(ctx context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkpoint(ctx)
}

func (c *Chain) checkpoint(ctx context.Context) ([]byte, error) {
	var seq uint64
	var last []byte
	var ok bool
	if err := c.st.View(func(tx *Tx) error { seq, last, ok = tx.Last(c.spec.Log); return nil }); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: empty log", ErrNotFound)
	}
	h := HashEntry(c.spec.Tag, last)
	cp, err := c.sign(ctx, Checkpoint{V: CheckpointVersion, Brk: c.signer.KeyID(), Seq: seq, Head: h[:], At: c.nowMs()})
	if err != nil {
		return nil, err
	}
	err = c.st.Update(func(tx *Tx) error {
		if old := tx.Meta(c.headKey()); old != nil {
			if prev, err := parseCheckpoint(old, c.spec.CheckpointType); err == nil && prev.Seq >= seq {
				return nil
			}
		}
		return tx.PutMeta(c.headKey(), cp)
	})
	if err != nil {
		return nil, err
	}
	if n := c.since.Load(); n > 0 {
		c.since.Store(0)
	}
	return cp, nil
}

// ChainExport is a log export (`kelso-broker receipts export`, `kelso-broker state log --export`): the rotation
// anchors, the encoded entries with seq ≥ From, and a checkpoint signed at export time over the last exported
// entry (nil when no entries were exported). From 0 is a complete export: its first entry must chain to the newest
// anchor (or to all zero). A partial export proves its entries are a contiguous chain ending at a signed head.
type ChainExport = brokerlog.Export

// Export returns the anchors and the entries with seq ≥ from, with a freshly signed head checkpoint. The head's time is
// from just before the log was read, so an entry the export lacks was never appended before it: reconciliation takes it
// as the end of the period the export covers, and reading a long log takes seconds.
func (c *Chain) Export(ctx context.Context, from uint64) (ChainExport, error) {
	ex := ChainExport{From: from}
	var last []byte
	var seq uint64
	at := c.nowMs() // before the view: an entry committed after the view opens is then never older
	err := c.st.View(func(tx *Tx) error {
		var err error
		if ex.Anchors, err = c.anchors(tx); err != nil {
			return err
		}
		return tx.Entries(c.spec.Log, from, func(s uint64, v []byte) error {
			ex.Entries = append(ex.Entries, v)
			last, seq = v, s
			return nil
		})
	})
	if err != nil || last == nil {
		return ex, err
	}
	h := HashEntry(c.spec.Tag, last)
	ex.Head, err = c.sign(ctx, Checkpoint{V: CheckpointVersion, Brk: c.signer.KeyID(), Seq: seq, Head: h[:], At: at})
	return ex, err
}

// Verify checks the whole retained log in the store against the identity key: the anchors, the chain of entries
// and the stored head checkpoint, which must match the entry it names (so a cut tail below it shows). It returns
// the newest entry's sequence number and hash.
func (c *Chain) Verify(pub ed25519.PublicKey) (uint64, [32]byte, error) {
	var anchors, entries [][]byte
	var head []byte
	err := c.st.View(func(tx *Tx) error {
		var err error
		if anchors, err = c.anchors(tx); err != nil {
			return err
		}
		head = tx.Meta(c.headKey())
		return tx.Entries(c.spec.Log, 0, func(_ uint64, v []byte) error {
			entries = append(entries, v)
			return nil
		})
	})
	if err != nil {
		return 0, [32]byte{}, err
	}
	return verifyChain(c.spec, anchors, entries, head, false, false, pub)
}

// VerifyExport checks an export offline against the broker identity key pub (brokerlog.VerifyExport).
func VerifyExport(spec ChainSpec, ex ChainExport, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	return brokerlog.VerifyExport(spec.verifier(), ex, pub)
}

func (spec ChainSpec) verifier() brokerlog.Spec {
	return brokerlog.Spec{Tag: spec.Tag, CheckpointType: spec.CheckpointType, Link: spec.Link}
}

func verifyChain(spec ChainSpec, anchors, entries [][]byte, head []byte, partial, tip bool, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	return brokerlog.VerifyChain(spec.verifier(), anchors, entries, head, partial, tip, pub)
}

func parseCheckpoint(b []byte, contentType string) (Checkpoint, error) {
	return brokerlog.ParseCheckpoint(b, contentType)
}

// VerifyCheckpoint verifies a checkpoint of the log with the given content type, signed by the broker identity
// key pub, and returns it (brokerlog.VerifyCheckpoint).
func VerifyCheckpoint(contentType string, b []byte, pub ed25519.PublicKey) (Checkpoint, error) {
	return brokerlog.VerifyCheckpoint(contentType, b, pub)
}
