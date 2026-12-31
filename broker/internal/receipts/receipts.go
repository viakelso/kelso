// Package receipts signs execution receipts with the broker identity key and keeps them in the broker's own
// hash-chained receipt log (06 Receipts, 12 Broker receipt log). The gateway stores each receipt's hash in its audit
// entry; reconciliation compares the two logs by grant id.
//
// Log format (api/cddl/receipt.cddl, receipt-log-entry). Each entry is the dCBOR map {seq, at, rcpt / tally, prev}:
// its sequence number, the time it was appended (ms), either one COSE_Sign1 receipt or a refusal tally, and the
// hash of the previous entry (all zero for the first). An entry's hash is
//
//	SHA-256("kelso-receipt-log-v1" ‖ dCBOR(entry))
//
// so each entry commits to the whole chain before it. Checkpoints are COSE_Sign1 documents (content type
// application/kelso-receipt-checkpoint+cbor) signed by the identity key over {v: 1, brk, seq, head, at}: the hash
// of entry seq.
//
// Tallies. Refusals that executed nothing and that anyone holding an old grant can repeat (an expired or replayed
// grant, steps 3 and 4, and refusals over the broker's refusal-receipt budget) get no receipt of their own: they
// are counted per code into a tally, which is appended at most once per TallyWindow, and before the next receipt,
// so the counts sit in chain order between the receipts around them. A tally carries a running hash over the
// refused grant ids, so the evidence is kept without one log write per refusal (a replay flood can't grow the log
// faster than one entry a window).
//
// Rotation. The log is bounded by size (SegmentBytes × KeepSegments). The oldest segment is removed and one signed
// checkpoint per removed segment is kept as an anchor, so the retained chain verifies from a signed starting point
// and the end of every removed segment stays attested (store.Chain).
package receipts

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Format constants.
const (
	LogTag                = brokerlog.ReceiptLogTag
	CheckpointContentType = brokerlog.ReceiptCheckpointContentType
	CheckpointVersion     = store.CheckpointVersion
)

// Defaults (12 Broker receipt log: 64 MiB, keeping 8 segments).
const (
	DefaultSegmentBytes = 64 << 20
	DefaultKeepSegments = 8
	// DefaultTallyWindow is the longest a tally collects refusals before it is appended.
	DefaultTallyWindow = time.Minute
	// maxTallyCodes bounds the codes one tally counts; further codes count under "other".
	maxTallyCodes = 16
)

// ErrChainBroken is returned when the receipt log or a checkpoint doesn't verify.
var ErrChainBroken = store.ErrChainBroken

// Entry is one receipt log entry: exactly one of Receipt and Tally is set.
type Entry = brokerlog.ReceiptEntry

// Tally counts refusals that got no receipt of their own.
type Tally = brokerlog.Tally

// TallyTag is the domain-separation prefix of the tally's running grant-id hash.
const TallyTag = brokerlog.TallyTag

// Checkpoint is a signed statement of the log head.
type Checkpoint = store.Checkpoint

// Export is a receipt log export (`kelso-broker receipts export`).
type Export = store.ChainExport

// EntryHash returns the hash of an encoded entry.
func EntryHash(encoded []byte) [32]byte { return store.HashEntry(LogTag, encoded) }

// Options configure New.
type Options struct {
	SegmentBytes    int64         // default DefaultSegmentBytes
	KeepSegments    int           // default DefaultKeepSegments
	CheckpointEvery uint64        // default store.DefaultCheckpointEvery
	TallyWindow     time.Duration // default DefaultTallyWindow
	Now             func() time.Time
}

// Spec is the receipt log's chain description. Its Link checks that each entry is canonical and that its receipt
// is signed by the broker key it is given.
func Spec(o Options) store.ChainSpec {
	if o.SegmentBytes <= 0 {
		o.SegmentBytes = DefaultSegmentBytes
	}
	if o.KeepSegments <= 0 {
		o.KeepSegments = DefaultKeepSegments
	}
	return store.ChainSpec{Log: store.ReceiptLog, Tag: LogTag, CheckpointType: CheckpointContentType,
		SegmentBytes: o.SegmentBytes, KeepSegments: o.KeepSegments, CheckpointEvery: o.CheckpointEvery, Link: link}
}

func link(b []byte, pub ed25519.PublicKey) (uint64, []byte, error) {
	return brokerlog.ReceiptSpec.Link(b, pub)
}

// Log is the broker's receipt log. It is safe for concurrent use; appends are serialised in chain order.
type Log struct {
	st     *store.Store
	chain  *store.Chain
	signer grant.Signer
	brk    string
	now    func() time.Time
	window time.Duration

	mu      sync.Mutex // serialises appends and guards pending
	pending *Tally
	failed  atomic.Bool // the last append failed

	gatewayReads atomic.Uint32 // the newest receipt version the gateway reads (SetGatewayReads)
}

// New returns the receipt log in st, signing with the broker identity key (whose key id is the broker id).
func New(st *store.Store, signer grant.Signer, o Options) (*Log, error) {
	if st == nil || signer == nil || signer.KeyID() == "" {
		return nil, errors.New("receipts: store and identity signer are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.TallyWindow <= 0 {
		o.TallyWindow = DefaultTallyWindow
	}
	chain, err := store.NewChain(st, Spec(o), signer, o.Now)
	if err != nil {
		return nil, err
	}
	return &Log{st: st, chain: chain, signer: signer, brk: signer.KeyID(), now: o.Now, window: o.TallyWindow}, nil
}

// BrokerID returns the broker id receipts are signed for.
func (l *Log) BrokerID() string { return l.brk }

func (l *Log) nowMs() uint64 { return uint64(max(l.now().UnixMilli(), 0)) }

// Healthy reports whether the log can be written: the store is available and the last append did not fail. The
// executor refuses to run actions while the log is unhealthy (no action without its receipt); the refusal
// receipts it still tries to write clear the state once an append succeeds.
func (l *Log) Healthy() bool { return l.st.Available() && !l.failed.Load() }

// SetGatewayReads records the Welcome.receipt_version of the present session: from 4 on, receipts are written without open
// hashes. Until a gateway says so, and for one that doesn't, they stay versions 2 and 3.
func (l *Log) SetGatewayReads(v uint32) { l.gatewayReads.Store(v) }

// Append signs a receipt, appends it to the log (after any pending tally) and returns the signed receipt
// (ExecResult.receipt) and its sequence number. Nothing is returned unless the entry is committed. A receipt
// without a version is v2 when it names its op and connection (ForGrant, a poll's receipt), v1 otherwise.
func (l *Log) Append(ctx context.Context, r grant.Receipt) ([]byte, uint64, error) {
	signed, _, seq, err := l.append(ctx, r)
	return signed, seq, err
}

// AppendOpened is Append for a grant's receipt: with version 4 it also returns the opening, which the log doesn't keep.
func (l *Log) AppendOpened(ctx context.Context, r grant.Receipt) ([]byte, *grant.ReceiptOpening, error) {
	signed, o, _, err := l.append(ctx, r)
	return signed, o, err
}

func (l *Log) append(ctx context.Context, r grant.Receipt) ([]byte, *grant.ReceiptOpening, uint64, error) {
	if r.V == 0 {
		r.V = grant.ReceiptV1
		if r.Op != "" && r.Con != "" {
			r.V = grant.ReceiptV2
		}
	}
	var opening *grant.ReceiptOpening
	if l.gatewayReads.Load() >= grant.ReceiptV4 && r.V != grant.ReceiptV1 {
		salt := make([]byte, grant.ReceiptSaltSize)
		_, _ = rand.Read(salt)
		var err error
		if r, opening, err = r.Seal(salt); err != nil {
			return nil, nil, 0, fmt.Errorf("receipts: seal: %w", err)
		}
	} else {
		r.Consumer, r.Empty = "", false // earlier versions have no place for them
	}
	r.Brk = l.brk
	signed, err := grant.SignReceipt(ctx, l.signer, r)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("receipts: sign: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var seq uint64
	err = l.st.Update(func(tx *store.Tx) error {
		if err := l.appendTally(tx); err != nil {
			return err
		}
		var err error
		seq, err = l.chain.Append(tx, func(seq uint64, prev []byte) ([]byte, error) {
			return dcbor.Marshal(Entry{Seq: seq, At: l.nowMs(), Receipt: signed, Prev: prev})
		})
		return err
	})
	l.failed.Store(err != nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("receipts: append: %w", err)
	}
	l.pending = nil
	_ = l.chain.Maintain(context.WithoutCancel(ctx)) // the receipt is committed; maintenance is retried on the next append
	return signed, opening, seq, nil
}

// appendTally appends the pending tally in tx. Callers hold l.mu and clear pending once tx commits.
func (l *Log) appendTally(tx *store.Tx) error {
	if l.pending == nil {
		return nil
	}
	t := l.pending
	_, err := l.chain.Append(tx, func(seq uint64, prev []byte) ([]byte, error) {
		return dcbor.Marshal(Entry{Seq: seq, At: l.nowMs(), Tally: t, Prev: prev})
	})
	return err
}

// Refused counts a refusal that gets no receipt of its own (code is a refusal code, gid the grant id). The tally
// is appended once the window since its first refusal has passed, or before the next receipt. It returns an error
// only if an append that was due failed; the refusal stays counted.
func (l *Log) Refused(ctx context.Context, code string, gid []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowMs()
	if l.pending == nil {
		l.pending = &Tally{T0: now, Counts: map[string]uint64{}, GD: make([]byte, 32)}
	}
	t := l.pending
	if _, ok := t.Counts[code]; !ok && len(t.Counts) >= maxTallyCodes {
		code = "other"
	}
	t.Counts[code]++
	t.T1 = max(now, t.T0)
	h := sha256.New()
	h.Write([]byte(TallyTag))
	h.Write(t.GD)
	h.Write([]byte(code))
	h.Write([]byte{0})
	h.Write(gid)
	t.GD = h.Sum(nil)
	if now-t.T0 < uint64(max(l.window.Milliseconds(), 0)) {
		return nil
	}
	return l.flush(ctx)
}

// Flush appends the pending tally now (at shutdown, or before an export).
func (l *Log) Flush(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flush(ctx)
}

func (l *Log) flush(ctx context.Context) error {
	if l.pending == nil {
		return nil
	}
	err := l.st.Update(l.appendTally)
	l.failed.Store(err != nil)
	if err != nil {
		return fmt.Errorf("receipts: append tally: %w", err)
	}
	l.pending = nil
	_ = l.chain.Maintain(context.WithoutCancel(ctx))
	return nil
}

// Checkpoint signs the current head of the log. An empty log has no checkpoint.
func (l *Log) Checkpoint(ctx context.Context) ([]byte, error) { return l.chain.Checkpoint(ctx) }

// VerifyCheckpoint verifies a receipt log checkpoint signed by the broker identity key pub and returns it.
func VerifyCheckpoint(b []byte, pub ed25519.PublicKey) (Checkpoint, error) {
	return store.VerifyCheckpoint(CheckpointContentType, b, pub)
}

// Export flushes the pending tally and returns the anchors, the entries with seq ≥ from and a head checkpoint with the
// time the log was read (store.Chain.Export).
func (l *Log) Export(ctx context.Context, from uint64) (Export, error) {
	if err := l.Flush(ctx); err != nil {
		return Export{}, err
	}
	return l.chain.Export(ctx, from)
}

// Verify checks an export offline against the broker identity key (store.VerifyExport): the anchors, the chain,
// every receipt's signature and the head checkpoint. It returns the last entry's sequence number and hash.
func Verify(ex Export, pub ed25519.PublicKey) (uint64, [32]byte, error) {
	return store.VerifyExport(Spec(Options{}), ex, pub)
}

// Verify verifies the retained log in the store, including the stored head checkpoint.
func (l *Log) Verify(pub ed25519.PublicKey) (uint64, [32]byte, error) { return l.chain.Verify(pub) }

// Decode decodes one exported entry.
func Decode(b []byte) (Entry, error) { return brokerlog.DecodeReceiptEntry(b) }
