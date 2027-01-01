// Package watch holds the broker side of the watch protocol as ports (23 Sources and
// the broker): the scheduler that polls sources, the stream host that keeps service streams open, and the batch
// emitter between them and the tunnel. It also implements state.SourceStore. watchfake has in-memory fakes of each.
//
// The tunnel client (broker/internal/tunnel) announces Hello.watch_protocol 1 only when it has a Scheduler, hands
// it WatchAck and SourceRenew frames, and gives it a Sender for the current session.
package watch

import (
	"context"
	"errors"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Protocol is the Hello.watch_protocol this package speaks.
const Protocol = 1

// ErrNoSession is returned by a Sender when the tunnel is down; the frame was not sent.
var ErrNoSession = errors.New("watch: no tunnel session")

// Sender sends watch frames on the current tunnel session.
type Sender interface {
	SendWatchBatch(b *brokerv1.WatchBatch) error
	SendPollSummary(s *brokerv1.PollSummary) error
}

// Scheduler polls sources at their cadence within the rate group's poll share, never slower than a source's cap
// (23 Latency classes and caps), and commits a source's cursor only when the gateway acked the batch carrying it.
type Scheduler interface {
	// Run polls until ctx ends.
	Run(ctx context.Context) error
	// Connected gives the scheduler the session's sender; Disconnected takes it away (polls pause, nothing is lost:
	// unacked batches are re-sent on the next session).
	Connected(s Sender)
	Disconnected()
	// Ack takes a WatchAck from the gateway. An ack of another epoch, or of a seq never sent, is ignored. A rejected
	// ack (the gateway can never take that batch) commits the batch's cursor like an ack and marks the source's
	// next batch gap, so the source moves on instead of re-sending the batch forever.
	Ack(a *brokerv1.WatchAck)
	// Renew takes a SourceRenew: exp clamped to at most 24 hours after receipt (brokerlocal.ClampSourceExp); an
	// unknown or lapsed source is ignored, and exp ≤ now ends the source. The renewal is persisted first
	// (state.State.RenewSource, so a restarted broker keeps it) and applied only once stored; a failed write is
	// logged and the source keeps its old exp until the next hourly renewal. Renewals change no state digest.
	Renew(r *brokerv1.SourceRenew)
	// Sources tells the scheduler the stored sources changed (a SOURCE proposal applied).
	Sources(changed []brokerlocal.SourceRecord)
	// StreamState tells the scheduler whether a source's stream is up. While it is missing or down, the scheduler
	// polls the source at its cap; while it is up, at the manifest's reconcile cadence.
	StreamState(sourceID string, up bool)
	// StreamCovers tells the scheduler whether a standing stream has taken a source on, for SourceStatus.covering.
	StreamCovers(sourceID string, up bool)
}

// StreamHost keeps the streams of a connection's manifest open for the sources that use them (WebSocket, socket
// mode, long-poll), filters messages to the watched targets, and emits batches through a BatchEmitter.
type StreamHost interface {
	Run(ctx context.Context) error
	// Sources tells the host which sources exist now.
	Sources(all []brokerlocal.SourceRecord)
}

// Batch is one batch of a source before the emitter numbers it.
type Batch struct {
	Pages       [][]byte // raw pages after the leak scan, the target filter and the size caps (watchwire limits)
	CursorAfter []byte   // the cursor to commit once the batch is acked
	Gap         bool     // the source knows it missed changes
	Receipt     []byte   // COSE_Sign1(receipt v2) of the poll or stream read
	// Streamed marks a batch whose pages all came over a stream: the emitter lists every
	// page in WatchBatch.streamed_pages. A stream batch carries no CursorAfter (the source's poll cursor stays as
	// committed; PollScheduler's commit keeps it), and a long-poll stream commits its own resume point.
	Streamed bool
	// Queued, when set, is told the batch's seq before the batch can be sent, and so before its ack can commit it.
	Queued func(seq uint64)
}

// Ticket is an emitted batch.
type Ticket interface {
	Epoch() uint64
	Seq() uint64
	// Committed is closed when the gateway's ack for this batch arrived and the cursor was committed; it is never
	// closed if the session drops first (the batch is re-sent with the same seq).
	Committed() <-chan struct{}
}

// BatchEmitter numbers batches per source and epoch, computes their hash (pkg/watchwire.BatchHash) and sends
// them. Emit blocks while a source has watchwire.MaxUnacked batches unacked, so a slow gateway slows the source
// instead of growing memory.
type BatchEmitter interface {
	Emit(ctx context.Context, sourceID string, b Batch) (Ticket, error)
}

// Summaries counts what produced no batch: empty polls (each with its receipt's log position) and stream messages
// the target filter dropped; it sends a PollSummary per source at most every watchwire.MaxSummaryPolls polls.
type Summaries interface {
	Count(sourceID string, receipt uint64)
	Dropped(sourceID string, n int)
}
