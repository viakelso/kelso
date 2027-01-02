package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"viakelso.com/kelso/pkg/grant"
)

var (
	// ErrServiceCancelled is the cause of a live question's end when the service itself withdrew it.
	ErrServiceCancelled = errors.New("the service cancelled its question")
	// errAnswered: the tool's own result arrived. It may overtake the acknowledgement of our answer, so it does not
	// stop an answer that is being sent.
	errAnswered = errors.New("the tool call is finished")
)

type liveCall struct {
	events    *eventStream
	request   int
	serverID  json.RawMessage
	digest    []byte
	refused   int // questions answered with an error, because no person could
	accounted int64
	watch     chan liveEvent
	over      context.Context // done when the question can no longer be answered; its cause says why
	end       context.CancelCauseFunc
}

// HeldLive reports whether a server request is awaiting a person's answer on the original response stream.
func (s *Session) HeldLive() bool { return s != nil && s.held != nil && s.held.serverID != nil }

// LiveEnding is done once the service no longer waits for the held answer; its cause is ErrServiceCancelled when the
// service withdrew the question.
func (s *Session) LiveEnding() context.Context { return s.held.over }

// Protocol returns the negotiated version, which binds a held question to its original protocol.
func (s *Session) Protocol() string { return s.version }

// Rebind replaces the authorization transport for the next answer. The old response stream survives, but its
// remaining allowance can only shrink. A fresh grant cannot reset the original call's response budget.
func (s *Session) Rebind(t Transport, budget int64) error {
	if !s.HeldLive() || budget <= 0 {
		return streamLimit()
	}
	if s.held.over.Err() != nil {
		return s.held.endFailure()
	}
	s.chargeLive()
	s.t = t
	s.Budget = min(s.Budget, s.used+budget)
	return nil
}

// maxRefusedQuestions bounds the requests one call makes the broker send to refuse what a service asks.
const maxRefusedQuestions = 32

func (s *Session) startLive(ctx context.Context, resp *Response, id int) (*message, error) {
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
	over, end := context.WithCancelCause(context.Background())
	s.held = &liveCall{events: events, request: id, over: over, end: end}
	return s.readLive(ctx)
}

// readLive reads on to the tool's result or the next question a person can answer.
func (s *Session) readLive(ctx context.Context) (_ *message, err error) {
	h := s.held
	s.chargeLive()
	h.events.limit.Store(min(h.events.limit.Load(), h.events.read.Load()+max(s.Budget-s.used, 0)))
	defer func() {
		s.chargeLiveCall(h)
		if err != nil {
			s.dropLive()
		}
	}()
	for {
		var data []byte
		var e error
		if h.watch != nil {
			next := <-h.watch
			h.watch, h.events.maxEvent = nil, 0
			data, e = next.data, next.err
		} else {
			data, e = h.events.next()
		}
		if e != nil {
			if errors.Is(e, io.EOF) {
				e = &Error{Sent: true, Reason: "live response ended without the tool result"}
			}
			return nil, e
		}
		// What is neither the answer nor a question is skipped, as in a buffered answer: a server's ping or notification
		// must not turn a call that works into an unknown outcome.
		var m message
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if isAnswer(&m, h.request) {
			s.dropLive()
			return &m, nil
		}
		if !isQuestion(&m) || !requestID(m.ID) { // without an id it takes no answer
			continue
		}
		raw, e := json.Marshal(map[string]any{"resultType": resultInputRequired, "inputRequests": map[string]json.RawMessage{"elicitation": data}})
		if e != nil {
			return nil, &Error{Sent: true, Reason: "live question"}
		}
		round, e := ReadConfirmation(raw, *s.confirmation)
		if e != nil {
			if h.refused++; h.refused > maxRefusedQuestions {
				return nil, e
			}
			s.refuseQuestion(ctx, m.ID)
			continue
		}
		h.digest = bytes.Clone(round.Digest)
		round.ClearState()
		h.serverID = bytes.Clone(m.ID)
		h.watchQuestion(s.confirmation.Bytes)
		return &message{Result: raw, asked: true}, nil
	}
}

// refuseQuestion tells the service that its question can't be shown, so that its tool goes on without the answer. It
// decides nothing for a person. A service that doesn't take it is waited for within the call's own limits.
func (s *Session) refuseQuestion(ctx context.Context, id json.RawMessage) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{
		"code": -32602, "message": "this client shows a person only a choice between given answers"}})
	if err != nil {
		return
	}
	resp, err := s.t(ctx, Request{Body: body, Header: s.header()})
	if err != nil {
		return
	}
	s.used += int64(len(resp.Body))
	if resp.BodyStream != nil {
		_ = resp.BodyStream.Close()
	}
}

// Overtaken reports whether the service already stopped waiting for the question just asked, and how the call ended.
func (s *Session) Overtaken(ctx context.Context) (ConfirmationResult, bool, error) {
	if !s.HeldLive() || s.held.over.Err() == nil {
		return ConfirmationResult{}, false, nil
	}
	s.held.serverID = nil
	raw, err := s.readLive(ctx)
	if err != nil {
		return ConfirmationResult{}, true, err
	}
	result, err := s.confirmationResult(raw)
	return result, true, err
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
	stop := context.AfterFunc(h.over, func() {
		if !errors.Is(context.Cause(h.over), errAnswered) {
			cancel()
		}
	})
	defer cancel()
	defer stop()
	if h.over.Err() != nil {
		return ConfirmationResult{}, h.endFailure()
	}
	// Clear before sending: even an ambiguous response must not make this answer dispatchable a second time.
	clear(h.serverID)
	h.serverID = nil
	resp, err := s.t(ctx, Request{Body: body, Header: s.header(), Call: true, Write: write})
	clear(body)
	if err != nil {
		if h.over.Err() != nil {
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
	if !accepted(resp.Status) {
		return ConfirmationResult{}, &Error{Sent: true, Status: resp.Status, Reason: "live answer not accepted"}
	}
	raw, err := s.readLive(ctx)
	if err != nil {
		return ConfirmationResult{}, err
	}
	return s.confirmationResult(raw)
}

type liveEvent struct {
	data []byte
	err  error
}

func (h *liveCall) endFailure() error {
	var limit *Error
	if errors.As(context.Cause(h.over), &limit) && limit.ResponseLimit {
		return &Error{Sent: true, LiveEnded: true, ResponseLimit: true, Reason: limit.Reason}
	}
	return &Error{Sent: true, LiveEnded: true, Reason: "original live service question ended"}
}

// dropLive lets go of the original response; nothing can be answered on it afterwards.
func (s *Session) dropLive() {
	if s.held != nil {
		s.held.end(nil)
		_ = s.held.events.Close()
		s.held = nil
	}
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

// watchQuestion reads on while the person decides, so that a cancellation or a lost stream is known before an answer is
// sent. It keeps one event, the next question or the tool's result; maxEvent bounds the memory each waiting stream holds.
func (h *liveCall) watchQuestion(maxEvent int) {
	next := make(chan liveEvent, 1)
	h.watch, h.events.maxEvent = next, maxEvent
	id := bytes.Clone(h.serverID)
	ended := func(cause error) {
		_ = h.events.Close()
		h.end(cause)
		next <- liveEvent{err: h.endFailure()}
	}
	go func() {
		for {
			data, err := h.events.next()
			if err != nil {
				ended(err)
				return
			}
			var m struct {
				message
				Params struct {
					RequestID json.RawMessage `json:"requestId"`
				} `json:"params"`
			}
			if json.Unmarshal(data, &m) != nil {
				continue
			}
			switch {
			case m.JSONRPC == "2.0" && m.ID == nil && m.Method == "notifications/cancelled" && sameRequestID(m.Params.RequestID, id):
				ended(ErrServiceCancelled)
				return
			case isAnswer(&m.message, h.request):
				_ = h.events.Close()
				h.end(errAnswered)
			case !isQuestion(&m.message):
				continue
			}
			next <- liveEvent{data: data}
			return
		}
	}()
}

func isQuestion(m *message) bool {
	return m.JSONRPC == "2.0" && m.ID != nil && m.Method == "elicitation/create"
}

func sameRequestID(a, b json.RawMessage) bool {
	first, err := grant.JSONHash(a)
	if err != nil {
		return false
	}
	second, err := grant.JSONHash(b)
	return err == nil && bytes.Equal(first, second)
}
