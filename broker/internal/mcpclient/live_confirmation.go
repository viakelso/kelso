package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/grant"
)

type liveCall struct {
	events     *eventStream
	request    int
	serverID   json.RawMessage
	digest     []byte
	accounted  int64
	watch      chan liveEvent
	watchDone  chan struct{}
	ended      atomic.Bool
	endLimit   atomic.Bool
	cancelled  atomic.Bool
	endContext context.Context
	end        context.CancelFunc
	notice     context.Context
	endNotice  context.CancelFunc
}

// HeldLive reports whether a server request is awaiting a person's answer on the original response stream.
func (s *Session) HeldLive() bool { return s != nil && s.held != nil && s.held.serverID != nil }

// LiveEnding observes the original response independently of the response POST's acknowledgement.
// A completed tool response may arrive before that acknowledgement, and must not cancel the accepted POST.
type LiveEnding struct {
	Done      <-chan struct{}
	cancelled *atomic.Bool
}

func (e LiveEnding) Cancelled() bool { return e.cancelled != nil && e.cancelled.Load() }
func (s *Session) LiveEnding() LiveEnding {
	if s.held == nil {
		return LiveEnding{}
	}
	return LiveEnding{Done: s.held.notice.Done(), cancelled: &s.held.cancelled}
}

// Protocol returns the negotiated version, which binds a held question to its original protocol.
func (s *Session) Protocol() string { return s.version }

// Rebind replaces the authorization transport for the next answer. The old response stream survives, but its
// remaining allowance can only shrink. A fresh grant cannot reset the original call's response budget.
func (s *Session) Rebind(t Transport, budget int64) error {
	if !s.HeldLive() || budget <= 0 {
		return streamLimit()
	}
	if s.held.ended.Load() {
		return s.held.endFailure()
	}
	s.chargeLive()
	s.t = t
	s.Budget = min(s.Budget, s.used+budget)
	return nil
}

func (s *Session) startLive(resp *Response, id int) (*message, error) {
	if s.held != nil {
		_ = resp.BodyStream.Close()
		return nil, &Error{Sent: true, Reason: "another live tool response"}
	}
	limit := s.Budget - s.used
	if resp.StreamBytes > 0 {
		limit = min(limit, resp.StreamBytes)
	}
	events, err := newEventStream(resp.BodyStream, limit)
	if err != nil {
		_ = resp.BodyStream.Close()
		return nil, err
	}
	endContext, end := context.WithCancel(context.Background())
	notice, endNotice := context.WithCancel(context.Background())
	s.held = &liveCall{events: events, request: id, endContext: endContext, end: end, notice: notice, endNotice: endNotice}
	return s.readLive()
}

func (s *Session) readLive() (_ *message, err error) {
	h := s.held
	s.chargeLive()
	h.events.limit.Store(min(h.events.limit.Load(), h.events.read.Load()+max(s.Budget-s.used, 0)))
	defer func() {
		s.chargeLiveCall(h)
		if err != nil {
			h.finish()
			_ = h.events.Close()
			s.held = nil
		}
	}()
	for {
		var data []byte
		var e error
		if h.watch != nil {
			next := <-h.watch
			h.watch = nil
			data, e = next.data, next.err
		} else {
			data, e = h.events.next()
		}
		if e != nil {
			if e == io.EOF {
				e = &Error{Sent: true, Reason: "live response ended without the tool result"}
			}
			return nil, e
		}
		if !utf8.Valid(data) {
			return nil, &Error{Sent: true, Confirmation: true, Reason: "live message is not UTF-8"}
		}
		var m message
		if json.Unmarshal(data, &m) != nil || m.JSONRPC != "2.0" {
			return nil, &Error{Sent: true, Reason: "live response is not a JSON-RPC message"}
		}
		if isAnswer(&m, h.request) {
			h.finish()
			_ = h.events.Close()
			s.held = nil
			return &m, nil
		}
		if m.ID == nil {
			continue
		}
		if m.Method != "elicitation/create" || m.Result != nil || m.Error != nil || !requestID(m.ID) {
			return nil, &Error{Sent: true, Confirmation: true, Reason: "live server request is not supported"}
		}
		if _, e := grant.JSONHash(data); e != nil {
			return nil, &Error{Sent: true, Confirmation: true, Reason: "live message JSON is invalid"}
		}
		raw, e := json.Marshal(map[string]any{"resultType": resultInputRequired, "inputRequests": map[string]json.RawMessage{"elicitation": data}})
		if e != nil {
			return nil, &Error{Sent: true, Reason: "live question"}
		}
		round, e := ReadConfirmation(raw, *s.confirmation)
		if e != nil {
			return nil, e
		}
		h.digest = bytes.Clone(round.Digest)
		round.ClearState()
		h.serverID = bytes.Clone(m.ID)
		h.watchQuestion()
		return &message{Result: raw, asked: true}, nil
	}
}

func requestID(raw json.RawMessage) bool {
	if len(raw) == 0 || len(raw) > 256 {
		return false
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return false
	}
	switch v := value.(type) {
	case string:
		return v != ""
	case json.Number:
		_, err := grant.JSONHash(raw)
		return err == nil
	}
	return false
}

func (s *Session) continueLive(ctx context.Context, previous *ConfirmationRound, decisions map[string]ConfirmationAnswer, write bool) (ConfirmationResult, error) {
	h := s.held
	if h.serverID == nil || previous.RequestID != h.request || !bytes.Equal(previous.Digest, h.digest) {
		return ConfirmationResult{}, &Error{Reason: "live answer does not match the held question"}
	}
	if h.ended.Load() {
		return ConfirmationResult{}, h.endFailure()
	}
	s.chargeLive()
	if s.used >= s.Budget {
		return ConfirmationResult{}, streamLimit()
	}
	responses, err := previous.InputResponses(decisions)
	if err != nil {
		return ConfirmationResult{}, err
	}
	defer clear(responses)
	var values map[string]json.RawMessage
	if json.Unmarshal(responses, &values) != nil || len(values) != 1 || values["elicitation"] == nil {
		return ConfirmationResult{}, &Error{Reason: "live answer is invalid"}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.serverID, "result": values["elicitation"]})
	if err != nil {
		return ConfirmationResult{}, &Error{Reason: "live answer"}
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(h.endContext, cancel)
	defer cancel()
	defer stop()
	if h.endContext.Err() != nil {
		return ConfirmationResult{}, h.endFailure()
	}
	// Clear before sending: even an ambiguous response must not make this answer dispatchable a second time.
	clear(h.serverID)
	h.serverID = nil
	resp, err := s.t(ctx, Request{Body: body, Header: s.header(), Call: true, Write: write})
	clear(body)
	if err != nil {
		if h.ended.Load() {
			return ConfirmationResult{}, h.endFailure()
		}
		return ConfirmationResult{}, err
	}
	if resp.BodyStream != nil {
		_ = resp.BodyStream.Close()
		return ConfirmationResult{}, &Error{Sent: true, Reason: "live answer received a stream"}
	}
	s.used += int64(len(resp.Body))
	if s.used > s.Budget {
		return ConfirmationResult{}, streamLimit()
	}
	if resp.Status != http.StatusAccepted || len(resp.Body) != 0 {
		return ConfirmationResult{}, &Error{Sent: true, Status: resp.Status, Reason: "live answer not accepted"}
	}
	raw, err := s.readLive()
	if err != nil {
		return ConfirmationResult{}, err
	}
	return s.confirmationResult(raw)
}

type liveEvent struct {
	data []byte
	err  error
}

func liveEnded() error {
	return &Error{Sent: true, LiveEnded: true, Reason: "original live service question ended"}
}

// LiveCloser closes only the original response body and can interrupt its reader during shutdown or expiry.
func (s *Session) LiveCloser() io.Closer {
	if s.held == nil {
		return nil
	}
	return s.held.events
}

func (s *Session) chargeLive() {
	if s.held == nil {
		return
	}
	s.chargeLiveCall(s.held)
}

func (s *Session) chargeLiveCall(h *liveCall) {
	read := h.events.read.Load()
	s.used += read - h.accounted
	h.accounted = read
}

// Watch one next message while the person decides. Service cancellation and a disconnected stream must be known
// before an answer is sent. One buffered event bounds memory without consuming another question out of order.
func (h *liveCall) watchQuestion() {
	h.watch = make(chan liveEvent, 1)
	h.watchDone = make(chan struct{})
	next, done := h.watch, h.watchDone
	id := bytes.Clone(h.serverID)
	go func() {
		defer close(done)
		for {
			data, err := h.events.next()
			if err != nil {
				if refusal, ok := errors.AsType[*Error](err); ok && refusal.ResponseLimit {
					h.endLimit.Store(true)
				}
				_ = h.events.Close()
				h.ended.Store(true)
				h.finish()
				next <- liveEvent{err: h.endFailure()}
				return
			}
			var m struct {
				message
				Params struct {
					RequestID json.RawMessage `json:"requestId"`
				} `json:"params"`
			}
			if json.Unmarshal(data, &m) == nil && m.JSONRPC == "2.0" {
				if m.ID == nil && m.Method == "notifications/cancelled" && sameRequestID(m.Params.RequestID, id) {
					h.cancelled.Store(true)
					_ = h.events.Close()
					h.ended.Store(true)
					h.finish()
					next <- liveEvent{err: liveEnded()}
					return
				}
				if m.ID == nil {
					continue
				}
				if isAnswer(&m.message, h.request) {
					h.endNotice()
					_ = h.events.Close()
					h.ended.Store(true)
				}
			}
			next <- liveEvent{data: data}
			return
		}
	}()
}

func (h *liveCall) endFailure() error {
	if h.endLimit.Load() {
		return &Error{Sent: true, LiveEnded: true, ResponseLimit: true, Reason: "mcp_response_max_bytes exceeded"}
	}
	return liveEnded()
}

func sameRequestID(a, b json.RawMessage) bool {
	first, err := grant.JSONHash(a)
	if err != nil {
		return false
	}
	second, err := grant.JSONHash(b)
	return err == nil && bytes.Equal(first, second)
}

func (h *liveCall) finish() { h.endNotice(); h.end() }
