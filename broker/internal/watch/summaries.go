package watch

import (
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/watchwire"
)

// SummaryEvery is the longest a source's empty polls wait for their PollSummary (23 Batches over the tunnel:
// "every 15 minutes or 100 empty polls, whichever comes first").
const SummaryEvery = 15 * time.Minute

// MaxQueuedSummaries bounds the summaries waiting for a session; beyond it the oldest is dropped and logged
// (reconcile then reports its polls as unlogged, which is the truth).
const MaxQueuedSummaries = 4096

// ReceiptsReader returns the signed receipts at the given receipt log positions, in the order given.
type ReceiptsReader func(seqs []uint64) ([][]byte, error)

// StoreReceipts reads receipts from the broker store's receipt log.
func StoreReceipts(st *store.Store) ReceiptsReader {
	return func(seqs []uint64) ([][]byte, error) {
		out := make([][]byte, 0, len(seqs))
		err := st.View(func(tx *store.Tx) error {
			for _, seq := range seqs {
				var found []byte
				stop := errors.New("found")
				err := tx.Entries(store.ReceiptLog, seq, func(at uint64, val []byte) error {
					if at == seq {
						e, err := brokerlog.DecodeReceiptEntry(val)
						if err != nil {
							return err
						}
						found = e.Receipt
					}
					return stop
				})
				if err != nil && !errors.Is(err, stop) {
					return err
				}
				if found == nil {
					return errors.New("watch: receipt not in the log")
				}
				out = append(out, found)
			}
			return nil
		})
		return out, err
	}
}

// SummaryStore keeps the poll summaries' state across restarts (Sources implements it over the broker's store): a
// source's open summary and the summaries not yet sent, so every poll receipt without a batch ends up in a sent
// summary even when the broker stops in between.
type SummaryStore interface {
	LoadSummaries(st *store.Store) (map[string][]byte, error)
	SaveSummaries(st *store.Store, id string, b []byte) error
}

// PollSummaries implements Summaries: it counts each source's polls that produced no batch (empty polls, and failed
// or refused ones, with their receipts' log positions) and the stream messages the target filter dropped, and
// sends a PollSummary per source every SummaryEvery or watchwire.MaxSummaryPolls polls, whichever comes first.
// With a SummaryStore, every change is stored before Count returns.
type PollSummaries struct {
	clk     clock.Clock
	read    ReceiptsReader
	log     *slog.Logger
	persist func(id string, b []byte) error
	sendMu  sync.Mutex
	mu      sync.Mutex
	sender  Sender
	open    map[string]*openSummary
	pending []*brokerv1.PollSummary
}

type openSummary struct {
	since   time.Time
	seqs    []uint64
	dropped uint64
}

// savedSummaries is a source's stored summary state.
type savedSummaries struct {
	Since   int64    `json:"since,omitempty"` // unix ms of the open summary's start
	Seqs    []uint64 `json:"seqs,omitempty"`
	Dropped uint64   `json:"dropped,omitempty"`
	Pending [][]byte `json:"pending,omitempty"` // PollSummary messages not yet sent, oldest first
}

// NewSummaries returns a PollSummaries reading receipts with read. With a store (st and ss both set) it restores the
// saved state first and stores every change.
func NewSummaries(clk clock.Clock, read ReceiptsReader, log *slog.Logger, st *store.Store, ss SummaryStore) (*PollSummaries, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &PollSummaries{clk: clk, read: read, log: log, open: map[string]*openSummary{}}
	if st == nil || ss == nil {
		return s, nil
	}
	s.persist = func(id string, b []byte) error { return ss.SaveSummaries(st, id, b) }
	saved, err := ss.LoadSummaries(st)
	if err != nil {
		return nil, err
	}
	for _, id := range sortedKeys(saved) {
		var v savedSummaries
		if err := json.Unmarshal(saved[id], &v); err != nil {
			log.Error("watch: stored poll summaries unreadable", "source", truncate(id, 40))
			continue
		}
		if len(v.Seqs) > 0 || v.Dropped > 0 {
			s.open[id] = &openSummary{since: time.UnixMilli(v.Since), seqs: v.Seqs, dropped: v.Dropped}
		}
		for _, b := range v.Pending {
			ps := &brokerv1.PollSummary{}
			if err := proto.Unmarshal(b, ps); err == nil && ps.GetSourceId() == id {
				s.pending = append(s.pending, ps)
			}
		}
	}
	return s, nil
}

var _ Summaries = (*PollSummaries)(nil)

func (s *PollSummaries) get(id string) *openSummary {
	o := s.open[id]
	if o == nil {
		o = &openSummary{since: s.clk.Now()}
		s.open[id] = o
	}
	return o
}

// save stores a source's state. Callers hold s.mu.
func (s *PollSummaries) save(id string) {
	if s.persist == nil {
		return
	}
	var v savedSummaries
	if o := s.open[id]; o != nil {
		v.Since, v.Seqs, v.Dropped = o.since.UnixMilli(), o.seqs, o.dropped
	}
	for _, ps := range s.pending {
		if ps.GetSourceId() == id {
			if b, err := proto.Marshal(ps); err == nil {
				v.Pending = append(v.Pending, b)
			}
		}
	}
	var b []byte
	if len(v.Seqs) > 0 || v.Dropped > 0 || len(v.Pending) > 0 {
		var err error
		if b, err = json.Marshal(v); err != nil {
			return
		}
	}
	if err := s.persist(id, b); err != nil {
		s.log.Error("watch: poll summaries not stored", "source", truncate(id, 40), "err", err)
	}
}

// Count records a poll without a batch and the log position of its receipt.
func (s *PollSummaries) Count(id string, receipt uint64) {
	s.mu.Lock()
	o := s.get(id)
	o.seqs = append(o.seqs, receipt)
	full := len(o.seqs) >= watchwire.MaxSummaryPolls
	if !full {
		s.save(id)
	}
	s.mu.Unlock()
	if full {
		s.flush(id)
	}
}

// Dropped records stream messages the target filter dropped. The count is stored with the source's next change
// (a count, not a receipt: a crash may lose it).
func (s *PollSummaries) Dropped(id string, n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.get(id)
	o.dropped = min(o.dropped+uint64(n), 1<<32-1)
	s.save(id)
}

// Tick sends the summaries that are SummaryEvery old and returns when the next one falls due (zero if none is
// open).
func (s *PollSummaries) Tick() time.Time {
	now := s.clk.Now()
	s.mu.Lock()
	var due []string
	var next time.Time
	for _, id := range sortedKeys(s.open) {
		at := s.open[id].since.Add(SummaryEvery)
		if !at.After(now) {
			due = append(due, id)
			continue
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	s.mu.Unlock()
	for _, id := range due {
		s.flush(id)
	}
	return next
}

// Flush sends a source's open summary now (a removed source).
func (s *PollSummaries) Flush(id string) { s.flush(id) }

// FlushAll sends every open summary now (shutdown).
func (s *PollSummaries) FlushAll() {
	s.mu.Lock()
	ids := sortedKeys(s.open)
	s.mu.Unlock()
	for _, id := range ids {
		s.flush(id)
	}
}

func (s *PollSummaries) flush(id string) {
	s.mu.Lock()
	o := s.open[id]
	delete(s.open, id)
	s.mu.Unlock()
	if o == nil || (len(o.seqs) == 0 && o.dropped == 0) {
		return
	}
	ps := &brokerv1.PollSummary{SourceId: id, Polls: uint32(len(o.seqs)), StreamDropped: uint32(o.dropped)} //nolint:gosec // G115: bounded above
	if len(o.seqs) > 0 {
		ps.FirstReceipt, ps.LastReceipt = o.seqs[0], o.seqs[0]
		for _, q := range o.seqs {
			ps.FirstReceipt, ps.LastReceipt = min(ps.FirstReceipt, q), max(ps.LastReceipt, q)
		}
		rs, err := s.read(o.seqs)
		if err != nil {
			s.log.Error("watch: poll summary without its receipts", "source", id, "err", err)
		}
		h := watchwire.ReceiptsHash(rs)
		ps.ReceiptsHash = h[:]
	}
	s.mu.Lock()
	s.pending = append(s.pending, ps)
	if over := len(s.pending) - MaxQueuedSummaries; over > 0 {
		s.log.Warn("watch: poll summaries dropped while the tunnel is down", "count", over)
		dropped := s.pending[:over]
		s.pending = append([]*brokerv1.PollSummary(nil), s.pending[over:]...)
		for _, d := range dropped {
			if d.GetSourceId() != id {
				s.save(d.GetSourceId())
			}
		}
	}
	s.save(id)
	s.mu.Unlock()
	s.sendPending()
}

// Connected gives the summaries the session's sender and sends what waited.
func (s *PollSummaries) Connected(snd Sender) {
	s.mu.Lock()
	s.sender = snd
	s.mu.Unlock()
	s.sendPending()
}

// Disconnected drops the sender; summaries wait for the next session.
func (s *PollSummaries) Disconnected() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sender = nil
}

func (s *PollSummaries) sendPending() {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	for {
		s.mu.Lock()
		snd := s.sender
		if snd == nil || len(s.pending) == 0 {
			s.mu.Unlock()
			return
		}
		ps := s.pending[0]
		s.mu.Unlock()
		if err := snd.SendPollSummary(ps); err != nil {
			return
		}
		s.mu.Lock()
		if len(s.pending) > 0 && s.pending[0] == ps {
			s.pending = s.pending[1:]
			s.save(ps.GetSourceId())
		}
		s.mu.Unlock()
	}
}
