package verify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/mcpclient"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

const mcpLiveSessions = 256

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
	timer        *time.Timer
	retained     bool
	stream       io.Closer
	ending       mcpclient.LiveEnding
	stopWatching context.CancelFunc
}
type liveSessions struct {
	mu       sync.Mutex
	entries  map[string]*liveSession
	closed   bool
	watching sync.WaitGroup
}

// ServiceQuestionEnds is a bounded, best-effort report channel. A dropped notice is never retried as a response.
func (e *Executor) ServiceQuestionEnds() <-chan *brokerv1.ServiceQuestionEnd { return e.questionEnds }

func (e *Executor) holdLive(id string, entry *liveSession, deadline time.Time) error {
	e.live.mu.Lock()
	defer e.live.mu.Unlock()
	if e.live.closed || len(e.live.entries) >= mcpLiveSessions {
		return &OutboundError{Code: grant.RefusalServiceQuestionLimit, Detail: "mcp_live_sessions"}
	}
	if !entry.life.detach() {
		return errLiveSessionLost
	}
	if e.live.entries == nil {
		e.live.entries = map[string]*liveSession{}
	}
	expired := make(chan struct{})
	watching, stop := context.WithCancel(entry.life.ctx)
	entry.stopWatching = stop
	entry.timer = time.AfterFunc(max(deadline.Sub(e.c.Now()), 0), func() { close(expired) })
	entry.retained = true
	e.live.entries[id] = entry
	e.live.watching.Add(1)
	go func() {
		defer e.live.watching.Done()
		select {
		case <-watching.Done():
			return
		case <-expired:
			e.endLive(id, entry, brokerv1.ServiceQuestionEnd_SESSION_GONE)
		case <-entry.ending.Done:
			reason := brokerv1.ServiceQuestionEnd_STREAM_LOST
			if entry.ending.Cancelled() {
				reason = brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED
			}
			e.endLive(id, entry, reason)
		}
	}()
	return nil
}

func (e *Executor) dropLive(id string, expected *liveSession) bool {
	e.live.mu.Lock()
	entry := e.live.entries[id]
	if entry != nil && (expected == nil || entry == expected) {
		delete(e.live.entries, id)
	} else {
		entry = nil
	}
	e.live.mu.Unlock()
	if entry == nil {
		return false
	}
	entry.timer.Stop()
	entry.stopWatching()
	entry.life.end()
	if entry.stream != nil {
		_ = entry.stream.Close()
	}
	return true
}
func (e *Executor) endLive(id string, entry *liveSession, reason brokerv1.ServiceQuestionEnd_Reason) {
	if !e.dropLive(id, entry) {
		return
	}
	select {
	case e.questionEnds <- &brokerv1.ServiceQuestionEnd{Continuation: id, Reason: reason}:
	default:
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
	if err := e.c.State.Store().EndMCPContinuation(ctx, row, raw, mcpContinuationMaxBytes, retention); err != nil {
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
	entry.timer.Stop()
	entry.stopWatching()
	if entry.life.ctx.Err() != nil {
		entry.life.end()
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
		entry.timer.Stop()
		entry.stopWatching()
		entry.life.end()
		if entry.stream != nil {
			_ = entry.stream.Close()
		}
	}
	e.live.watching.Wait()
}

// SweepServiceQuestions also ends sealed session-bound questions that cannot survive a broker restart.
func (e *Executor) SweepServiceQuestions(ctx context.Context) {
	e.live.mu.Lock()
	entries := make(map[string]*liveSession, len(e.live.entries))
	for id, entry := range e.live.entries {
		entries[id] = entry
	}
	e.live.mu.Unlock()
	for id, entry := range entries {
		select {
		case <-entry.ending.Done:
			reason := brokerv1.ServiceQuestionEnd_STREAM_LOST
			if entry.ending.Cancelled() {
				reason = brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED
			}
			e.endLive(id, entry, reason)
			continue
		default:
		}
		if e.c.State == nil {
			continue
		}
		row, err := e.c.State.Store().MCPContinuation(ctx, entry.connection, id)
		if err != nil {
			e.endLive(id, entry, brokerv1.ServiceQuestionEnd_SESSION_GONE)
		}
		if row != nil {
			row.Clear()
		}
	}
	if e.c.State == nil {
		return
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
