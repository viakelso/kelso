package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
)

// ConfirmationResult contains either the ordinary tool envelope or the question that interrupted it, never both.
// A question is not a successful result and must not enter the ordinary content path.
type ConfirmationResult struct {
	Result   json.RawMessage
	Question *ConfirmationRound
}

// CallToolForPerson is available only to a caller that enabled Confirmations and can hold a call for a person's answer.
// The production executor keeps that capability disabled until its approval flow can complete it.
func (s *Session) CallToolForPerson(ctx context.Context, name string, args json.RawMessage, write bool) (ConfirmationResult, error) {
	return s.confirmationCall(ctx, name, args, write, nil)
}

// ContinueTool echoes a held round's state and exact requested values, without interpreting the opaque state. The caller
// must bind name, args, round and decisions to the held call, recheck current rights, and durably claim dispatch first.
// This wire primitive has no retry: an uncertain transport result must never cause another dispatch.
func (s *Session) ContinueTool(ctx context.Context, name string, args json.RawMessage, write bool, previous *ConfirmationRound, decisions map[string]ConfirmationAnswer) (ConfirmationResult, error) {
	if previous == nil || previous.RequestID <= 0 || previous.RequestID == int(^uint(0)>>1) || int64(previous.RequestID) >= maxExactInt {
		return ConfirmationResult{}, fmt.Errorf("mcp: held confirmation is missing")
	}
	responses, err := previous.InputResponses(decisions)
	if err != nil {
		return ConfirmationResult{}, err
	}
	defer clear(responses)
	state := previous.StateForRequest()
	defer clear(state)
	// A restored stateless client starts its counter again. A continuation must still use a different JSON-RPC id.
	if s.next < previous.RequestID {
		s.next = previous.RequestID
	}
	extra := map[string]any{"inputResponses": responses}
	if state != nil {
		extra["requestState"] = state
	}
	return s.confirmationCall(ctx, name, args, write, extra)
}

func (s *Session) confirmationCall(ctx context.Context, name string, args json.RawMessage, write bool, extra map[string]any) (ConfirmationResult, error) {
	if !s.stateless || s.confirmation == nil {
		return ConfirmationResult{}, fmt.Errorf("mcp: person answering is not enabled for this protocol")
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	params := map[string]any{"name": name, "arguments": args}
	for key, value := range extra {
		params[key] = value
	}
	raw, _, err := s.request(ctx, "tools/call", params, write)
	if err != nil {
		return ConfirmationResult{}, err
	}
	if raw.asked {
		q, err := ReadConfirmation(raw.Result, *s.confirmation)
		if err != nil {
			return ConfirmationResult{}, err
		}
		q.RequestID = s.next
		return ConfirmationResult{Question: q}, nil
	}
	envelope := map[string]json.RawMessage{"result": raw.Result}
	if raw.Error != nil {
		envelope = map[string]json.RawMessage{"error": raw.Error}
	}
	result, err := json.Marshal(envelope)
	if err != nil {
		return ConfirmationResult{}, &Error{Sent: true, Reason: "answer"}
	}
	return ConfirmationResult{Result: result}, nil
}

// CanConfirm reports whether this session can pass a finite stateless question to a person.
func (s *Session) CanConfirm() bool { return s != nil && s.stateless && s.confirmation != nil }
