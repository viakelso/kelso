// Package watchfake has in-memory fakes of the broker's watch ports, for tests of the tunnel client and of the
// blocks that implement the ports.
package watchfake

import (
	"context"
	"sync"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/watchwire"
)

// Scheduler records what the tunnel client hands it. It does not poll.
type Scheduler struct {
	mu        sync.Mutex
	sender    watch.Sender
	connects  int
	acks      []*brokerv1.WatchAck
	renews    []*brokerv1.SourceRenew
	sources   []brokerlocal.SourceRecord
	streams   map[string]bool
	connected chan struct{}
}

// NewScheduler returns a Scheduler.
func NewScheduler() *Scheduler {
	return &Scheduler{streams: map[string]bool{}, connected: make(chan struct{}, 16)}
}

var _ watch.Scheduler = (*Scheduler)(nil)

// Run waits for ctx to end.
func (s *Scheduler) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

// Connected keeps the sender and signals ConnectedC.
func (s *Scheduler) Connected(snd watch.Sender) {
	s.mu.Lock()
	s.sender = snd
	s.connects++
	s.mu.Unlock()
	select {
	case s.connected <- struct{}{}:
	default:
	}
}

// ConnectedC receives once per Connected call (up to a small buffer).
func (s *Scheduler) ConnectedC() <-chan struct{} { return s.connected }

// Disconnected drops the sender.
func (s *Scheduler) Disconnected() {
	s.mu.Lock()
	s.sender = nil
	s.mu.Unlock()
}

// Sender returns the current session's sender, nil between sessions.
func (s *Scheduler) Sender() watch.Sender {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sender
}

// Ack records an ack.
func (s *Scheduler) Ack(a *brokerv1.WatchAck) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acks = append(s.acks, a)
}

// Renew records a renewal.
func (s *Scheduler) Renew(r *brokerv1.SourceRenew) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renews = append(s.renews, r)
}

// Sources records changed sources.
func (s *Scheduler) Sources(changed []brokerlocal.SourceRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sources = append(s.sources, changed...)
}

// StreamState records a stream's state.
func (s *Scheduler) StreamState(id string, up bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streams[id] = up
}

// StreamCovers implements watch.Scheduler; it records nothing.
func (s *Scheduler) StreamCovers(string, bool) {}

// Recorded returns copies of what was recorded.
func (s *Scheduler) Recorded() (acks []*brokerv1.WatchAck, renews []*brokerv1.SourceRenew, connects int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*brokerv1.WatchAck(nil), s.acks...), append([]*brokerv1.SourceRenew(nil), s.renews...), s.connects
}

// Sender records sent frames; Fail makes sends return watch.ErrNoSession.
type Sender struct {
	mu        sync.Mutex
	Fail      bool
	Batches   []*brokerv1.WatchBatch
	Summaries []*brokerv1.PollSummary
}

var _ watch.Sender = (*Sender)(nil)

// SendWatchBatch records b.
func (s *Sender) SendWatchBatch(b *brokerv1.WatchBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Fail {
		return watch.ErrNoSession
	}
	s.Batches = append(s.Batches, b)
	return nil
}

// SendPollSummary records p.
func (s *Sender) SendPollSummary(p *brokerv1.PollSummary) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Fail {
		return watch.ErrNoSession
	}
	s.Summaries = append(s.Summaries, p)
	return nil
}

// Sources is an in-memory state.SourceStore. It checks nothing beyond what state already did, except Refuse.
type Sources struct {
	mu    sync.Mutex
	recs  map[string]brokerlocal.SourceRecord
	epoch uint64
	// Refuse, when set, is returned by ApplySource (a *state.ChangeError in tests of refusals).
	Refuse error
}

// NewSources returns an empty Sources.
func NewSources() *Sources { return &Sources{recs: map[string]brokerlocal.SourceRecord{}} }

// ApplySource stores or removes rec, clamping exp.
func (s *Sources) ApplySource(_ *store.Tx, rec brokerlocal.SourceRecord, now uint64) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Refuse != nil {
		return nil, false, s.Refuse
	}
	if rec.Removal() {
		delete(s.recs, rec.ID)
		return nil, false, nil
	}
	exp := brokerlocal.ClampSourceExp(rec.Exp, now)
	clipped := exp != rec.Exp
	rec.Exp = exp
	s.recs[rec.ID] = rec
	if !clipped {
		return nil, false, nil
	}
	b, err := brokerlocal.Marshal(rec)
	return b, true, err
}

// Digests returns the digests of the stored records.
func (s *Sources) Digests(*store.Tx) ([]brokerlocal.ObjectDigest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []brokerlocal.ObjectDigest
	for _, r := range s.recs {
		d, err := brokerlocal.SourceDigest(r)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// RenewSource stores a renewed exp, clamped; exp ≤ now ends the source.
func (s *Sources) RenewSource(_ *store.Tx, id string, exp, now uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[id]
	if !ok || r.Exp <= now {
		return false, nil
	}
	if exp <= now {
		delete(s.recs, id)
		return true, nil
	}
	r.Exp = brokerlocal.ClampSourceExp(exp, now)
	s.recs[id] = r
	return true, nil
}

// NextEpoch increments the in-memory epoch.
func (s *Sources) NextEpoch(*store.Tx) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	return s.epoch, nil
}

// Get returns a stored record.
func (s *Sources) Get(id string) (brokerlocal.SourceRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[id]
	return r, ok
}

// Emitter is a watch.BatchEmitter that numbers batches per source and sends them through a Sender, without the
// unacked window; Commit closes a ticket's channel.
type Emitter struct {
	mu      sync.Mutex
	Epoch   uint64
	Out     watch.Sender
	seq     map[string]uint64
	tickets map[[2]uint64]*ticket
	srcIdx  map[string]uint64
}

var _ watch.BatchEmitter = (*Emitter)(nil)

type ticket struct {
	epoch, seq uint64
	done       chan struct{}
	once       sync.Once
}

func (t *ticket) Epoch() uint64              { return t.epoch }
func (t *ticket) Seq() uint64                { return t.seq }
func (t *ticket) Committed() <-chan struct{} { return t.done }
func (t *ticket) commit()                    { t.once.Do(func() { close(t.done) }) }

// Emit checks b against the watchwire limits, numbers it and sends it.
func (e *Emitter) Emit(ctx context.Context, sourceID string, b watch.Batch) (watch.Ticket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := watchwire.CheckBatch(b.CursorAfter, b.Pages); err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.seq == nil {
		e.seq, e.tickets, e.srcIdx = map[string]uint64{}, map[[2]uint64]*ticket{}, map[string]uint64{}
	}
	if _, ok := e.srcIdx[sourceID]; !ok {
		e.srcIdx[sourceID] = uint64(len(e.srcIdx)) + 1
	}
	e.seq[sourceID]++
	t := &ticket{epoch: e.Epoch, seq: e.seq[sourceID], done: make(chan struct{})}
	e.tickets[[2]uint64{e.srcIdx[sourceID], t.seq}] = t
	out := e.Out
	e.mu.Unlock()
	h, err := watchwire.BatchHash(b.CursorAfter, b.Pages, b.Gap)
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := out.SendWatchBatch(&brokerv1.WatchBatch{SourceId: sourceID, Epoch: t.epoch, Seq: t.seq, Pages: b.Pages,
			Gap: b.Gap, Receipt: b.Receipt, CursorAfter: b.CursorAfter, BatchHash: h[:]}); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// Commit closes the ticket of a source's batch seq; false if there is none.
func (e *Emitter) Commit(sourceID string, seq uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.tickets[[2]uint64{e.srcIdx[sourceID], seq}]
	if ok {
		t.commit()
	}
	return ok
}

// Summaries counts polls and drops per source.
type Summaries struct {
	mu      sync.Mutex
	polls   map[string][]uint64
	dropped map[string]int
}

var _ watch.Summaries = (*Summaries)(nil)

// Count records an empty poll.
func (s *Summaries) Count(id string, receipt uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.polls == nil {
		s.polls = map[string][]uint64{}
	}
	s.polls[id] = append(s.polls[id], receipt)
}

// Dropped records dropped stream messages.
func (s *Summaries) Dropped(id string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropped == nil {
		s.dropped = map[string]int{}
	}
	s.dropped[id] += n
}

// Of returns a source's counts.
func (s *Summaries) Of(id string) (polls []uint64, dropped int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint64(nil), s.polls[id]...), s.dropped[id]
}
