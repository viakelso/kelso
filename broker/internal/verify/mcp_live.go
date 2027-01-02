package verify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/mcpclient"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// Waiting live questions hold a connection to the service each. One connection's questions must not take every place.
const (
	mcpLiveSessions              = 256
	mcpLiveSessionsPerConnection = 16
)

var errLiveSessionLost = errors.New("original MCP session is no longer available")

type liveLifetime struct {
	ctx    context.Context
	cancel context.CancelFunc
	stop   func() bool
}

func newLiveLifetime(parent context.Context) *liveLifetime {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	if parent.Err() != nil {
		cancel()
	}
	return &liveLifetime{ctx: ctx, cancel: cancel, stop: context.AfterFunc(parent, cancel)}
}
func (l *liveLifetime) attach(parent context.Context) {
	l.stop = context.AfterFunc(parent, l.cancel)
	if parent.Err() != nil {
		l.cancel()
	}
}
func (l *liveLifetime) detach() bool { return l.stop() && l.ctx.Err() == nil }
func (l *liveLifetime) end()         { l.stop(); l.cancel() }

type liveSession struct {
	session      *mcpclient.Session
	life         *liveLifetime
	connection   string
	retained     bool
	stream       io.Closer
	secrets      [][]byte        // what earlier requests carried: the rest of the original response is scanned for it
	ending       context.Context // done once the service no longer waits
	sent         func(Delivery)  // Result.Sent of the question now held
	handout      *handout
	stopWatching context.CancelFunc
}

// handout orders a question's end notice after the question itself. Guarded by liveSessions.mu.
type handout struct {
	sent bool
	owed *brokerv1.ServiceQuestionEnd
}

// release ends the original request. The caller has already taken the entry out of the waiting ones.
func (l *liveSession) release() {
	l.stopWatching()
	l.life.end()
	if l.stream != nil {
		_ = l.stream.Close()
	}
	l.clearSecrets()
}

func (l *liveSession) clearSecrets() {
	for _, secret := range l.secrets {
		clear(secret)
	}
	l.secrets = nil
}

type liveSessions struct {
	mu       sync.Mutex
	entries  map[string]*liveSession
	closed   bool
	watching sync.WaitGroup
}

// full reports whether one more question of connection con would exceed a bound. The caller holds mu.
func (l *liveSessions) full(con string) bool {
	n := 0
	for _, entry := range l.entries {
		if entry.connection == con {
			n++
		}
	}
	return l.closed || len(l.entries) >= mcpLiveSessions || n >= mcpLiveSessionsPerConnection
}

// liveRoom is asked before elicitation is advertised: a service that can't be given an answer should not ask.
func (e *Executor) liveRoom(con string) bool {
	e.live.mu.Lock()
	full := e.live.full(con)
	e.live.mu.Unlock()
	if full || e.c.State == nil {
		return !full
	}
	kept, err := e.c.State.Store().MCPContinuations(con)
	return err == nil && kept < mcpContinuationsPerConnection
}

// ServiceQuestionEnds is a bounded, best-effort report channel. A dropped notice is never retried as a response.
func (e *Executor) ServiceQuestionEnds() <-chan *brokerv1.ServiceQuestionEnd { return e.questionEnds }

func (e *Executor) holdLive(id string, entry *liveSession, deadline time.Time) error {
	e.live.mu.Lock()
	defer e.live.mu.Unlock()
	if e.live.full(entry.connection) {
		return &OutboundError{Code: grant.RefusalServiceQuestionLimit, Detail: "mcp_live_sessions"}
	}
	if !entry.life.detach() {
		return errLiveSessionLost
	}
	if e.live.entries == nil {
		e.live.entries = map[string]*liveSession{}
	}
	watching, stop := context.WithCancel(entry.life.ctx)
	entry.stopWatching, entry.retained = stop, true
	e.live.entries[id] = entry
	h := &handout{}
	entry.handout, entry.sent = h, func(d Delivery) { e.questionSent(id, entry, h, d) }
	ending, wait := entry.ending, max(deadline.Sub(e.c.Now()), 0)
	e.live.watching.Go(func() {
		expired := time.NewTimer(wait)
		defer expired.Stop()
		reason := brokerv1.ServiceQuestionEnd_REASON_UNSPECIFIED
		select {
		case <-watching.Done():
			return
		case <-expired.C: // the gateway has the same deadline
		case <-ending.Done():
			reason = brokerv1.ServiceQuestionEnd_STREAM_LOST
			if errors.Is(context.Cause(ending), mcpclient.ErrServiceCancelled) {
				reason = brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED
			}
		}
		e.endLive(id, entry, reason)
	})
	return nil
}

// dropLive takes the entry id out of the waiting ones, if it is still expected.
func (e *Executor) dropLive(id string, expected *liveSession) bool {
	e.live.mu.Lock()
	defer e.live.mu.Unlock()
	if e.live.entries[id] != expected {
		return false
	}
	delete(e.live.entries, id)
	return true
}

// questionSent tells of a question's way to the gateway. One that didn't get there asks nobody and keeps no place.
// Where nobody knows, the gateway is told that it is over, which changes nothing for one it never saw.
func (e *Executor) questionSent(id string, entry *liveSession, h *handout, d Delivery) {
	e.live.mu.Lock()
	h.sent = true
	owed := h.owed
	e.live.mu.Unlock()
	if d != Sent {
		e.forgetLive(id, entry)
	}
	if d == SentUnknown && owed == nil {
		owed = &brokerv1.ServiceQuestionEnd{Continuation: id, Reason: brokerv1.ServiceQuestionEnd_SESSION_GONE}
	}
	if d != NotSent && owed != nil {
		e.reportEnd(owed)
	}
}

func (e *Executor) reportEnd(end *brokerv1.ServiceQuestionEnd) {
	select {
	case e.questionEnds <- end:
	default:
	}
}

// DropServiceQuestion ends the question id, which the gateway gave up, and frees its place. No notice goes back. An id that isn't
// waiting, an answer being sent included, changes nothing.
func (e *Executor) DropServiceQuestion(id string) {
	e.live.mu.Lock()
	entry := e.live.entries[id]
	e.live.mu.Unlock()
	if entry != nil {
		e.forgetLive(id, entry)
		return
	}
	if e.c.State == nil {
		return
	}
	if err := e.c.State.Store().DropMCPQuestion(id, mcpclient.StatelessVersion); err != nil {
		e.c.Log.Warn("an MCP question nobody will answer could not be removed")
	}
}

// forgetLive ends a waiting question with its sealed record: no answer and no lookup will come for it.
func (e *Executor) forgetLive(id string, entry *liveSession) {
	if !e.dropLive(id, entry) {
		return
	}
	entry.release()
	e.dropLiveRecord(entry.connection, id)
}

func (e *Executor) dropLiveRecord(connection, id string) {
	if e.c.State == nil {
		return
	}
	if err := e.c.State.Store().DropMCPContinuation(connection, id); err != nil {
		e.c.Log.Warn("an MCP question nobody can answer could not be removed")
	}
}

// endLive ends a question the service no longer waits for. Without a reason, at the deadline, it goes unreported.
func (e *Executor) endLive(id string, entry *liveSession, reason brokerv1.ServiceQuestionEnd_Reason) {
	if !e.dropLive(id, entry) {
		return
	}
	entry.release()
	if reason != brokerv1.ServiceQuestionEnd_REASON_UNSPECIFIED {
		end := &brokerv1.ServiceQuestionEnd{Continuation: id, Reason: reason}
		e.live.mu.Lock()
		sent := entry.handout.sent
		if !sent {
			entry.handout.owed = end
		}
		e.live.mu.Unlock()
		if sent {
			e.reportEnd(end)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), DefaultTimeout)
	defer cancel()
	e.endLiveRecord(ctx, entry.connection, id, e.questionKeep())
}
func (e *Executor) endLiveRecord(ctx context.Context, connection, id string, retention time.Duration) {
	if e.c.State == nil {
		return
	}
	row, err := e.c.State.Store().MCPContinuation(ctx, connection, id)
	if err != nil {
		return
	}
	defer row.Clear()
	if row.Stage == store.MCPEnded {
		return
	}
	raw, _ := json.Marshal(storedMCPResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionClosed, Detail: "service_question_no_response"})
	if err := e.c.State.Store().EndMCPContinuation(ctx, row, raw, mcpContinuationMaxBytes, retention); err != nil && !errors.Is(err, store.ErrMCPExpired) { // at its deadline retention runs already
		e.c.Log.Warn("MCP ended question retention could not be updated")
	}
}

func (e *Executor) takeLive(ctx context.Context, id, connection string) (*liveSession, error) {
	e.live.mu.Lock()
	entry := e.live.entries[id]
	if entry != nil && entry.connection == connection {
		delete(e.live.entries, id)
	} else {
		entry = nil
	}
	e.live.mu.Unlock()
	if entry == nil {
		return nil, errLiveSessionLost
	}
	entry.stopWatching()
	if entry.life.ctx.Err() != nil {
		entry.release()
		return nil, errLiveSessionLost
	}
	entry.retained = false
	entry.life.attach(ctx)
	return entry, nil
}

// CloseServiceQuestions releases original service streams at shutdown. The next Hello closes earlier-run questions.
func (e *Executor) CloseServiceQuestions() {
	e.live.mu.Lock()
	e.live.closed = true
	entries := e.live.entries
	e.live.entries = nil
	e.live.mu.Unlock()
	for _, entry := range entries {
		entry.release()
	}
	e.live.watching.Wait()
}

// SweepServiceQuestions ends what no watcher sees: the questions of a removed connection, and sealed session-bound
// questions of an earlier run, which cannot survive a broker restart.
func (e *Executor) SweepServiceQuestions(ctx context.Context) {
	if e.c.State == nil {
		return
	}
	e.live.mu.Lock()
	entries := maps.Clone(e.live.entries)
	e.live.mu.Unlock()
	for id, entry := range entries {
		row, err := e.c.State.Store().MCPContinuation(ctx, entry.connection, id)
		if errors.Is(err, store.ErrNotFound) {
			e.endLive(id, entry, brokerv1.ServiceQuestionEnd_SESSION_GONE)
		}
		if row != nil {
			row.Clear()
		}
	}
	old, err := e.c.State.Store().StaleMCPQuestions(e.c.State.Run(), mcpclient.StatelessVersion, mcpLiveSessions)
	if err != nil {
		return
	}
	for _, row := range old {
		retention := time.Duration(row.DropAt-row.Deadline) * time.Millisecond
		if retention <= 0 {
			retention = e.questionKeep()
		}
		e.endLiveRecord(ctx, row.Binding.Connection, row.ID, retention)
	}
}
