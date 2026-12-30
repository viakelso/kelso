package tunnelhub

import (
	"context"
	"fmt"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/watchwire"
)

// IntakeQueue is how many batches (and the hub's rejections) a session holds for its intake worker. When it is
// full, a batch or a rejection is dropped without an ack (the broker re-sends the batch), so call results keep
// flowing while intake is slow.
const IntakeQueue = 16

// SummaryQueue is how many PollSummaries, SourceStatus and BudgetShare frames a session holds for its intake worker,
// in a queue of their own that the worker drains before batches. The broker doesn't re-send a summary and no later
// summary covers its range, nor re-send a source's state or a connection's budget share before it changes or the
// next session, so they mustn't wait behind slow batches nor be dropped with them; they are small and rare (a summary
// per source every 15 min or 100 polls, a state at most once a minute per source), and this is the broker's own
// bound on held summaries. The receive loop never waits for it: a summary that finds it full, or is otherwise lost
// (the session ends first, the intake fails), is logged as an error with its range; reconcile then reports its polls
// as poll_unlogged. A lost state or share is logged too; the broker reports it again on its next session.
const SummaryQueue = 4096

// BatchRejecter is implemented by an intake (Config.Intake) that audits the batches the hub rejects before the
// intake (broken chunking, too large): Rejected logs the rejection with the batch's receipt and returns the
// rejected ack, which the hub sends only then. Without it the hub sends the rejected ack unlogged.
type BatchRejecter interface {
	Rejected(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch, reason string) (*brokerv1.WatchAck, error)
}

// watchIn is a session's watch intake: the reassembly of chunked batches (receive goroutine only) and a bounded
// queue worked by one goroutine, which keeps the broker's frame order (and so each source's order).
type watchIn struct {
	ss        *session
	on        bool
	queue     chan watchItem
	summaries chan watchItem // summaries, source states and budget shares (SummaryQueue)
	hdr       *brokerv1.WatchBatch
	asm       *watchwire.Assembly
}

type watchItem struct {
	batch   *brokerv1.WatchBatch
	reject  string // a batch the hub rejects for this reason (BatchRejecter)
	summary *brokerv1.PollSummary
	status  *brokerv1.SourceStatus
	share   *brokerv1.BudgetShare
}

// newWatchIn starts the intake worker when the hub has an intake and the broker announced the watch protocol; it
// stops with ctx or the session.
func newWatchIn(ctx context.Context, ss *session) *watchIn {
	w := &watchIn{ss: ss, on: ss.h.cfg.Intake != nil && ss.hello.GetWatchProtocol() > 0}
	if w.on {
		w.queue = make(chan watchItem, IntakeQueue)
		w.summaries = make(chan watchItem, SummaryQueue)
		go w.work(ctx)
	}
	return w
}

func (w *watchIn) log(ctx context.Context, msg string, args ...any) {
	w.ss.h.cfg.Log.WarnContext(ctx, msg, append([]any{"workspace", string(w.ss.wsp), "broker", string(w.ss.brk)}, args...)...)
}

// batch takes a WatchBatch frame. Without an intake, or from a broker that didn't announce the watch protocol, it is
// refused with a log line and no ack: the broker keeps its cursor, so nothing is lost and nothing half-accepted.
func (w *watchIn) batch(ctx context.Context, b *brokerv1.WatchBatch) {
	if !w.on {
		w.log(ctx, "watch batch refused: no watch intake", "source", trim(b.GetSourceId(), 64))
		return
	}
	w.hdr, w.asm = nil, nil // a new header abandons an unfinished batch
	if b.GetChunks() > 0 {
		asm, err := watchwire.NewAssembly(b.GetChunks())
		if err != nil || len(b.GetPages()) > 0 || len(b.GetCursorAfter()) > watchwire.MaxCursorBytes {
			w.reject(ctx, b, b.GetSourceId(), b.GetEpoch(), b.GetSeq(), "chunking")
			return
		}
		w.hdr, w.asm = b, asm
		return
	}
	if watchwire.CheckBatch(b.GetCursorAfter(), b.GetPages()) != nil {
		w.reject(ctx, b, b.GetSourceId(), b.GetEpoch(), b.GetSeq(), "too_large")
		return
	}
	w.submit(ctx, watchItem{batch: b})
}

// chunk takes a WatchBatchChunk of the batch whose header came last.
func (w *watchIn) chunk(ctx context.Context, c *brokerv1.WatchBatchChunk) {
	if !w.on {
		return
	}
	h := w.hdr
	if h == nil || c.GetSourceId() != h.GetSourceId() || c.GetEpoch() != h.GetEpoch() || c.GetSeq() != h.GetSeq() {
		w.hdr, w.asm = nil, nil
		w.reject(ctx, nil, c.GetSourceId(), c.GetEpoch(), c.GetSeq(), "chunking") // no header: nothing to audit
		return
	}
	pages, done, err := w.asm.Add(c.GetIndex(), c.GetData())
	if err != nil {
		w.hdr, w.asm = nil, nil
		w.reject(ctx, h, h.GetSourceId(), h.GetEpoch(), h.GetSeq(), "chunking")
		return
	}
	if !done {
		return
	}
	w.hdr, w.asm = nil, nil
	h.Pages = pages
	w.submit(ctx, watchItem{batch: h})
}

// summary takes a PollSummary frame into the summary queue, without waiting (see SummaryQueue).
func (w *watchIn) summary(ctx context.Context, s *brokerv1.PollSummary) {
	w.control(ctx, watchItem{summary: s})
}

// status takes a SourceStatus frame into the summary queue.
func (w *watchIn) status(ctx context.Context, s *brokerv1.SourceStatus) {
	w.control(ctx, watchItem{status: s})
}

// share takes a BudgetShare frame into the summary queue.
func (w *watchIn) share(ctx context.Context, b *brokerv1.BudgetShare) {
	w.control(ctx, watchItem{share: b})
}

// control queues a summary, a state or a share without waiting (see SummaryQueue).
func (w *watchIn) control(ctx context.Context, it watchItem) {
	if !w.on {
		w.lostItem(ctx, it, "no watch intake")
		return
	}
	select {
	case <-w.ss.done:
		w.lostItem(ctx, it, "session ended")
		return
	default:
	}
	select {
	case w.summaries <- it:
	default:
		w.lostItem(ctx, it, "summary queue full")
	}
}

// lostItem logs a queued summary, state or share that never reached the intake.
func (w *watchIn) lostItem(ctx context.Context, it watchItem, why string) {
	switch {
	case it.summary != nil:
		w.lost(ctx, it.summary, why)
	case it.status != nil:
		w.log(ctx, "source state lost; the broker reports it again on its next session", "source",
			trim(it.status.GetSourceId(), 64), "state", trim(it.status.GetState(), 16), "why", why)
	case it.share != nil:
		w.log(ctx, "budget share lost; the broker reports it again on its next session", "connection",
			trim(it.share.GetConnectionId(), 64), "why", why)
	}
}

// lost logs a summary that never reached the audit log, with its range, as an error: its polls will show as
// poll_unlogged at reconcile, and this line is what explains them.
func (w *watchIn) lost(ctx context.Context, s *brokerv1.PollSummary, why string) {
	w.ss.h.cfg.Log.ErrorContext(ctx, "poll summary lost", "broker", string(w.ss.brk), "source", trim(s.GetSourceId(), 64),
		"first_receipt", s.GetFirstReceipt(), "last_receipt", s.GetLastReceipt(), "polls", s.GetPolls(), "why", why)
}

// submit queues a batch or a rejection without waiting.
func (w *watchIn) submit(ctx context.Context, it watchItem) {
	select {
	case w.queue <- it:
	default:
		src := it.summary.GetSourceId()
		if it.batch != nil {
			src = it.batch.GetSourceId()
		}
		w.log(ctx, "watch intake queue full: dropped, the broker re-sends", "source", trim(src, 64))
	}
}

// reject answers a batch the gateway can never accept, so the broker skips it (with a gap) instead of re-sending it.
// With its header (b) and a BatchRejecter intake, the worker audits the rejection first and sends the ack after.
func (w *watchIn) reject(ctx context.Context, b *brokerv1.WatchBatch, src string, epoch, seq uint64, reason string) {
	w.log(ctx, "watch batch rejected", "source", trim(src, 64), "reason", reason)
	if _, ok := w.ss.h.cfg.Intake.(BatchRejecter); ok && b != nil {
		w.submit(ctx, watchItem{batch: b, reject: reason})
		return
	}
	_ = w.ss.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_WatchAck{WatchAck: &brokerv1.WatchAck{
		SourceId: trim(src, 64), Epoch: epoch, Seq: seq, Rejected: true, Reason: reason}}})
}

// work hands queued items to the intake, one at a time, summaries first, until the session ends. Summaries still
// queued then are logged as lost.
func (w *watchIn) work(ctx context.Context) {
	defer w.drainLost(ctx)
	for {
		select {
		case it := <-w.summaries:
			w.handle(ctx, it)
			continue
		default:
		}
		select {
		case it := <-w.summaries:
			w.handle(ctx, it)
		case it := <-w.queue:
			w.handle(ctx, it)
		case <-w.ss.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

// drainLost logs the summaries left in the queue when the worker stops.
func (w *watchIn) drainLost(ctx context.Context) {
	for {
		select {
		case it := <-w.summaries:
			w.lostItem(ctx, it, "session ended")
		default:
			return
		}
	}
}

// handle runs the intake for one item and sends a batch's ack after the intake committed it. A panic in the intake
// loses that item's ack (the broker re-sends), never the worker.
func (w *watchIn) handle(ctx context.Context, it watchItem) {
	h := w.ss.h
	defer func() {
		if v := recover(); v != nil {
			h.cfg.Log.Error("watch intake panicked", "broker", string(w.ss.brk), "type", fmt.Sprintf("%T", v))
		}
	}()
	switch {
	case it.summary != nil:
		if err := h.cfg.Intake.Summary(ctx, w.ss.wsp, w.ss.brk, it.summary); err != nil {
			w.lost(ctx, it.summary, err.Error())
		}
		return
	case it.status != nil:
		if err := h.cfg.Intake.SourceStatus(ctx, w.ss.wsp, w.ss.brk, it.status); err != nil {
			w.log(ctx, "source state", "source", trim(it.status.GetSourceId(), 64), "err", err)
		}
		return
	case it.share != nil:
		if err := h.cfg.Intake.BudgetShare(ctx, w.ss.wsp, w.ss.brk, it.share); err != nil {
			w.log(ctx, "budget share", "connection", trim(it.share.GetConnectionId(), 64), "err", err)
		}
		return
	}
	var ack *brokerv1.WatchAck
	var err error
	if it.reject != "" {
		ack, err = h.cfg.Intake.(BatchRejecter).Rejected(ctx, w.ss.wsp, w.ss.brk, it.batch, it.reject)
	} else {
		ack, err = h.cfg.Intake.Batch(ctx, w.ss.wsp, w.ss.brk, it.batch)
	}
	if err != nil {
		w.log(ctx, "watch batch", "source", trim(it.batch.GetSourceId(), 64), "err", err)
		return
	}
	if ack != nil {
		_ = w.ss.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_WatchAck{WatchAck: ack}})
	}
}
