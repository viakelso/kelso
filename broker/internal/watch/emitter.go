package watch

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/watchwire"
)

// AckTimeout is how long the emitter waits for a batch's ack before it sends the batch again, byte for byte
// (23 Batches over the tunnel).
const AckTimeout = 60 * time.Second

// ErrEmitterClosed is returned by Emit after the emitter's source was removed while the call waited.
var ErrEmitterClosed = errors.New("watch: source removed")

// CommitFunc persists a source's committed cursor after batch seq; rejected says the gateway refused the batch (its
// changes are lost: the next batch must report a gap, after a restart too). The emitter calls it, one call at a
// time, before it reports the batch committed.
type CommitFunc func(sourceID string, seq uint64, cursorAfter []byte, rejected bool) error

// Emitter is the BatchEmitter of the poll scheduler and the stream host (23 Near real time: "the scheduler and the
// stream host share one batch emitter"). It numbers batches per source within the broker's epoch, keeps at most
// watchwire.MaxUnacked unacked batches per source (Emit waits beyond that), sends each batch on the current
// session and again, byte for byte, after AckTimeout or on the next session, and commits a source's cursor only on
// an ack of the current epoch, in seq order: the cursor of batch n is committed once batches 1..n are acked, so a
// restart never skips a batch that was sent but not acked.
type Emitter struct {
	epoch  uint64
	clk    clock.Clock
	commit CommitFunc
	log    *slog.Logger

	sendMu   sync.Mutex // orders sends: a batch's frames and its re-sends never interleave with another's
	commitMu sync.Mutex // one commit at a time, so a late commit never overwrites a later batch's cursor

	mu       sync.Mutex
	sender   Sender
	srcs     map[string]*emitSource
	gone     map[string]bool // removed sources: no batch of theirs goes out again
	onCommit func(sourceID string, seq uint64)
	kick     chan struct{} // receives when a re-send may be due earlier than the last computed time
	kicked   atomic.Bool   // a kick the scheduler hasn't taken yet (its tests' idle check)
}

type emitSource struct {
	next    uint64 // the next seq
	unacked []*pendingBatch
	gapNext bool          // a rejected ack: the next batch is marked gap
	space   chan struct{} // closed and replaced when a batch leaves the window
	removed bool
}

type pendingBatch struct {
	frame    *brokerv1.WatchBatch
	cursor   []byte
	ticket   *ticket
	sentAt   time.Time // zero: not sent on the current session
	acked    bool
	rejected bool
	held     bool // Batch.Queued hasn't returned: not sent yet
}

type ticket struct {
	epoch, seq uint64
	done       chan struct{}
	once       sync.Once
}

func (t *ticket) Epoch() uint64              { return t.epoch }
func (t *ticket) Seq() uint64                { return t.seq }
func (t *ticket) Committed() <-chan struct{} { return t.done }
func (t *ticket) close()                     { t.once.Do(func() { close(t.done) }) }

// NewEmitter returns an emitter for one broker run. epoch must come from state's SourceStore.NextEpoch, taken
// before the first poll of the run.
func NewEmitter(epoch uint64, clk clock.Clock, commit CommitFunc, log *slog.Logger) *Emitter {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Emitter{epoch: epoch, clk: clk, commit: commit, log: log, srcs: map[string]*emitSource{},
		gone: map[string]bool{}, kick: make(chan struct{}, 1)}
}

var _ BatchEmitter = (*Emitter)(nil)

// Epoch returns the run's epoch.
func (e *Emitter) Epoch() uint64 { return e.epoch }

// OnCommit sets the function told when a batch is committed (after the cursor is stored).
func (e *Emitter) OnCommit(fn func(sourceID string, seq uint64)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCommit = fn
}

func (e *Emitter) source(id string) *emitSource {
	s := e.srcs[id]
	if s == nil {
		s = &emitSource{next: 1, space: make(chan struct{})}
		e.srcs[id] = s
	}
	return s
}

// Emit implements BatchEmitter. It refuses a batch beyond the watchwire bounds, and waits while the source has
// watchwire.MaxUnacked batches unacked.
func (e *Emitter) Emit(ctx context.Context, sourceID string, b Batch) (Ticket, error) {
	hash, err := watchwire.BatchHash(b.CursorAfter, b.Pages, b.Gap)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.gone[sourceID] {
		e.mu.Unlock()
		return nil, ErrEmitterClosed
	}
	s := e.source(sourceID)
	for len(s.unacked) >= watchwire.MaxUnacked && !s.removed {
		space := s.space
		e.mu.Unlock()
		select {
		case <-space:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		e.mu.Lock()
	}
	if s.removed {
		e.mu.Unlock()
		return nil, ErrEmitterClosed
	}
	gap := b.Gap || s.gapNext
	if gap != b.Gap {
		if hash, err = watchwire.BatchHash(b.CursorAfter, b.Pages, gap); err != nil {
			e.mu.Unlock()
			return nil, err
		}
	}
	s.gapNext = false
	t := &ticket{epoch: e.epoch, seq: s.next, done: make(chan struct{})}
	s.next++
	p := &pendingBatch{ticket: t, cursor: b.CursorAfter, held: b.Queued != nil, frame: &brokerv1.WatchBatch{SourceId: sourceID, Seq: t.seq,
		CursorAfter: b.CursorAfter, Pages: b.Pages, Gap: gap, Receipt: b.Receipt, Epoch: e.epoch, BatchHash: hash[:]}}
	if b.Streamed {
		for i := range b.Pages {
			p.frame.StreamedPages = append(p.frame.StreamedPages, uint32(i))
		}
	}
	s.unacked = append(s.unacked, p)
	if p.held {
		e.mu.Unlock() // the caller's lock may be held around calls into the emitter
		b.Queued(t.seq)
		e.mu.Lock()
		p.held = false
	}
	snd := e.sender
	e.mu.Unlock()
	if snd != nil {
		e.send(snd, p)
	}
	return t, nil
}

// send sends a pending batch on snd and records when, unless it was acked meanwhile.
func (e *Emitter) send(snd Sender, p *pendingBatch) {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	e.mu.Lock()
	if p.acked || e.sender != snd {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	err := snd.SendWatchBatch(p.frame)
	e.mu.Lock()
	if err == nil && !p.acked {
		p.sentAt = e.clk.Now()
	}
	e.mu.Unlock()
	if err != nil && !errors.Is(err, ErrNoSession) {
		e.log.Warn("watch: batch not sent", "source", p.frame.GetSourceId(), "seq", p.frame.GetSeq(), "err", err)
	}
	e.kicked.Store(true)
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// Connected gives the emitter the session's sender and sends every unacked batch on it, oldest first per source.
func (e *Emitter) Connected(snd Sender) {
	e.mu.Lock()
	e.sender = snd
	var all []*pendingBatch
	for _, id := range sortedKeys(e.srcs) {
		for _, p := range e.srcs[id].unacked {
			if !p.acked && !p.held {
				p.sentAt = time.Time{}
				all = append(all, p)
			}
		}
	}
	e.mu.Unlock()
	for _, p := range all {
		e.send(snd, p)
	}
}

// Disconnected drops the sender; unacked batches wait for the next session.
func (e *Emitter) Disconnected() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sender = nil
	for _, s := range e.srcs {
		for _, p := range s.unacked {
			p.sentAt = time.Time{}
		}
	}
}

// Resend sends again every batch whose ack is AckTimeout overdue, and returns when the next one falls due (zero
// when none is waiting for an ack).
func (e *Emitter) Resend() time.Time {
	now := e.clk.Now()
	e.mu.Lock()
	snd := e.sender
	var due []*pendingBatch
	var next time.Time
	for _, id := range sortedKeys(e.srcs) {
		for _, p := range e.srcs[id].unacked {
			if p.acked || p.sentAt.IsZero() {
				continue
			}
			at := p.sentAt.Add(AckTimeout)
			if !at.After(now) {
				due = append(due, p)
				at = now.Add(AckTimeout)
			}
			if next.IsZero() || at.Before(next) {
				next = at
			}
		}
	}
	e.mu.Unlock()
	if snd != nil {
		for _, p := range due {
			e.send(snd, p)
		}
	}
	return next
}

// Kick receives when a batch was sent, so a waiting loop can recompute its re-send time.
func (e *Emitter) Kick() <-chan struct{} { return e.kick }

// Ack takes a WatchAck. An ack of another epoch, or of a seq that isn't waiting, moves nothing. A rejected ack
// counts as an ack and marks the source's next batch gap. Acked batches are committed in seq order.
func (e *Emitter) Ack(a *brokerv1.WatchAck) {
	if a == nil || a.GetEpoch() != e.epoch {
		return
	}
	e.mu.Lock()
	s := e.srcs[a.GetSourceId()]
	if s == nil {
		e.mu.Unlock()
		return
	}
	i := slices.IndexFunc(s.unacked, func(p *pendingBatch) bool { return p.frame.GetSeq() == a.GetSeq() && !p.held })
	if i < 0 {
		e.mu.Unlock()
		return
	}
	p := s.unacked[i]
	first := !p.acked // a batch sent twice is acked twice: the first ack counts, and may be being committed
	if first {
		p.acked, p.rejected = true, a.GetRejected()
	}
	if first && p.rejected {
		s.gapNext = true
		e.log.Warn("watch: batch rejected by the gateway", "source", a.GetSourceId(), "seq", a.GetSeq(),
			"reason", truncate(a.GetReason(), 32))
	}
	e.mu.Unlock()
	e.commitPrefix(a.GetSourceId())
}

// commitPrefix commits the acked batches at the head of a source's window, in order.
func (e *Emitter) commitPrefix(id string) {
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	for {
		e.mu.Lock()
		s := e.srcs[id]
		if s == nil || len(s.unacked) == 0 || !s.unacked[0].acked {
			e.mu.Unlock()
			return
		}
		p := s.unacked[0]
		e.mu.Unlock()
		if err := e.commit(id, p.ticket.seq, p.cursor, p.rejected); err != nil {
			// The batch stays acked at the head; the next ack of this source, or Retry, commits it.
			e.log.Error("watch: cursor not committed", "source", id, "err", err)
			return
		}
		e.mu.Lock()
		if !s.removed && len(s.unacked) > 0 && s.unacked[0] == p {
			s.unacked = s.unacked[1:]
			close(s.space)
			s.space = make(chan struct{})
		}
		fn := e.onCommit
		e.mu.Unlock()
		p.ticket.close()
		if fn != nil {
			fn(id, p.ticket.seq)
		}
	}
}

// Retry commits acked batches whose commit failed before.
func (e *Emitter) Retry() {
	e.mu.Lock()
	ids := sortedKeys(e.srcs)
	e.mu.Unlock()
	for _, id := range ids {
		e.commitPrefix(id)
	}
}

// Unacked returns the number of a source's batches not yet committed.
func (e *Emitter) Unacked(id string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.srcs[id]; s != nil {
		return len(s.unacked)
	}
	return 0
}

// Remove forgets a source: its unacked batches are dropped (a removed source's cursor no longer matters) and an
// Emit for it, waiting or later, returns ErrEmitterClosed (source ids are never reused).
func (e *Emitter) Remove(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gone[id] = true
	if s := e.srcs[id]; s != nil {
		s.removed = true
		close(s.space)
		delete(e.srcs, id)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
