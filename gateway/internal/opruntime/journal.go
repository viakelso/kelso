package opruntime

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

type journalWay struct {
	Grant []byte
	Way   string
}
type runtimeJournalState struct {
	ReadAudits                                                        []journalReadAudit
	Grants, Receipts                                                  [][]byte
	Openings                                                          []tlog.Opening
	Consumer                                                          string
	Ways                                                              []journalWay
	Status, HTTPStatus                                                int
	Answered, Blank, ToolRan, Wrote, Earlier, Stopped, Lost, Unsigned bool
	Last, MCPSlot                                                     string
	Open                                                              int64
	Slots                                                             []string
}

func (c *runCtx) journalState() runtimeJournalState {
	c.mu.Lock()
	defer c.mu.Unlock()
	state := runtimeJournalState{Grants: c.grants, Openings: c.openings, Consumer: c.consumer, Status: c.status,
		HTTPStatus: c.httpStatus, Answered: c.answered, Blank: c.blank, ToolRan: c.toolRan, Wrote: c.wrote,
		Earlier: c.earlier, Stopped: c.stopped, Lost: c.lost, Unsigned: c.unsigned, Last: c.last, MCPSlot: c.mcpSlot,
		Slots: core.SlotsUsed(c)}
	for _, gid := range c.grants {
		state.Receipts = append(state.Receipts, c.receipts[string(gid)])
	}
	for _, way := range c.ways {
		state.Ways = append(state.Ways, journalWay{Grant: way.gid, Way: way.way})
	}
	if n, ok := c.Value(openGrantsKey{}).(*atomic.Int64); ok {
		state.Open = n.Load()
	}
	return state
}
func (c *runCtx) restoreJournalState(raw json.RawMessage) error {
	var state runtimeJournalState
	if json.Unmarshal(raw, &state) != nil || len(state.Grants) != len(state.Receipts) {
		return core.ErrJournalChanged
	}
	c.mu.Lock()
	c.grants, c.openings, c.consumer, c.status = state.Grants, state.Openings, state.Consumer, state.Status
	c.httpStatus, c.answered, c.blank, c.toolRan = state.HTTPStatus, state.Answered, state.Blank, state.ToolRan
	c.wrote, c.earlier, c.stopped, c.lost, c.unsigned = state.Wrote, state.Earlier, state.Stopped, state.Lost, state.Unsigned
	c.last, c.mcpSlot = state.Last, state.MCPSlot
	c.receipts = make(map[string][]byte, len(state.Grants))
	for i, gid := range state.Grants {
		c.receipts[string(gid)] = state.Receipts[i]
	}
	c.ways = nil
	for _, way := range state.Ways {
		c.ways = append(c.ways, grantWay{gid: way.Grant, way: way.Way})
	}
	c.mu.Unlock()
	if n, ok := c.Value(openGrantsKey{}).(*atomic.Int64); ok {
		n.Store(state.Open)
	}
	core.UseSlots(c, state.Slots...)
	return nil
}

type journalResponse[T any] struct {
	NoRetry bool         `json:"no_retry,omitempty"`
	Value   T            `json:"value"`
	NotSent bool         `json:"not_sent"`
	Error   *kelso.Error `json:"error,omitempty"`
}

// A step is intercepted before useGrant and start. Reusing the checked response restores its original provenance,
// and cannot count an approval grant or start another audit execution for a request that already ran.
func journalSend[T any](c *runCtx, kind string, identity any, send func(core.JournalRequest) (T, bool, error), waiting func(T) bool) (T, bool, error) {
	var zero T
	journal := core.CallJournalFrom(c)
	if journal == nil {
		return send(core.JournalRequest{Phase: core.JournalFresh})
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return zero, false, core.ErrJournalChanged
	}
	key, err := grant.JSONHash(raw)
	if err != nil {
		return zero, false, core.ErrJournalChanged
	}
	invoked := false
	output, err := journal.Step(c, kind, [32]byte(key), func(request core.JournalRequest) (core.JournalOutput, error) {
		invoked = true
		value, notSent, err := send(request)
		if kelso.CodeOf(err) == problem.UnknownOutcome {
			return core.JournalOutput{}, errors.Join(core.ErrJournalUnknown, err)
		}
		response := journalResponse[T]{Value: value, NotSent: notSent}
		var continued *serviceResponseError
		response.NoRetry = errors.As(err, &continued)
		if err != nil {
			var ke *kelso.Error
			if !errors.As(ErrorFor(err), &ke) {
				return core.JournalOutput{}, core.ErrJournalChanged
			}
			safe := *ke
			safe.Err = nil
			response.Error = &safe
		}
		data, encodeErr := json.Marshal(response)
		if encodeErr != nil {
			return core.JournalOutput{}, core.ErrJournalChanged
		}
		meta, encodeErr := json.Marshal(c.journalState())
		if encodeErr != nil {
			return core.JournalOutput{}, core.ErrJournalChanged
		}
		return core.JournalOutput{Data: data, Meta: meta, Waiting: waiting != nil && waiting(value)}, nil
	})
	if err != nil {
		return zero, false, journalFailure(err)
	}
	var response journalResponse[T]
	if json.Unmarshal(output.Data, &response) != nil {
		return zero, false, journalFailure(core.ErrJournalChanged)
	}
	if !invoked {
		if err := c.restoreJournalState(output.Meta); err != nil {
			return zero, false, journalFailure(err)
		}
	}
	if response.Error != nil {
		if response.NoRetry {
			return response.Value, response.NotSent, &serviceResponseError{response.Error}
		}
		return response.Value, response.NotSent, response.Error
	}
	return response.Value, response.NotSent, nil
}

func journalFailure(err error) error {
	if errors.Is(err, core.ErrJournalWaiting) {
		return err
	}
	code := problem.Conflict
	if errors.Is(err, core.ErrJournalUnknown) || errors.Is(err, core.ErrJournalPersistence) {
		code = problem.UnknownOutcome
		if ke, ok := errors.AsType[*kelso.Error](err); ok && errors.Is(err, core.ErrOutcomeExplained) {
			return &kelso.Error{Code: code, Detail: ke.Detail, Refusal: ke.Refusal, Unanswered: ke.Unanswered, Err: err}
		}
	}
	return kelso.Wrap(code, err, err.Error())
}

func journalHTTPIdentity(slot, target string, hash []byte) any {
	return struct{ Slot, Target, Hash string }{slot, target, hex.EncodeToString(hash)}
}

// A response to a held call is never retried as an original tool call, even when its known refusal ordinarily
// permits pacing. The marker is retained with the step's response, so replay keeps the same rule.
type serviceResponseError struct{ error }

func (e *serviceResponseError) Unwrap() error { return e.error }

func (c *runCtx) journalDispatch(gid []byte) error {
	journal := core.CallJournalFrom(c)
	if journal == nil {
		return nil
	}
	state := c.journalState()
	state.Grants = append(append([][]byte(nil), state.Grants...), gid)
	state.Receipts = append(append([][]byte(nil), state.Receipts...), nil)
	raw, err := json.Marshal(state)
	if err != nil {
		return core.ErrJournalChanged
	}
	defer clear(raw)
	return journal.BeforeDispatch(c, raw)
}

// JournalExecution is the last private runtime metadata of an already checked operation journal. The pipeline
// seals it with each version so that a later refusal still logs the requests that may have left before restart.
func JournalExecution(raw []byte, previous core.RunResult) (core.RunResult, error) {
	var journal struct {
		Steps []struct {
			Output core.JournalOutput
			Held   *core.JournalOutput
		}
	}
	if json.Unmarshal(raw, &journal) != nil {
		return previous, core.ErrJournalChanged
	}
	var meta json.RawMessage
	for _, step := range journal.Steps {
		for _, output := range []*core.JournalOutput{&step.Output, step.Held} {
			if output == nil || len(output.Meta) == 0 {
				continue
			}
			var state runtimeJournalState
			if json.Unmarshal(output.Meta, &state) != nil {
				return previous, core.ErrJournalChanged
			}
			if len(state.ReadAudits) == 0 {
				meta = output.Meta
			}
		}
	}
	if len(meta) == 0 {
		return previous, nil
	}
	var state runtimeJournalState
	if json.Unmarshal(meta, &state) != nil || len(state.Grants) != len(state.Receipts) {
		return previous, core.ErrJournalChanged
	}
	previous.Grants, previous.Receipts, previous.Openings = state.Grants, state.Receipts, state.Openings
	previous.Consumer, previous.Status, previous.Answered, previous.Last = state.Consumer, state.Status, state.Answered, state.Last
	previous.NothingSent = state.Open == 0
	return previous, nil
}

// JournalReadAudits names the separately audited read requests that may have left after a pause. The caller
// appends only entries whose promised id is absent, in the same transaction that ends the interrupted call.
func JournalReadAudits(raw []byte) ([]core.AuditEntry, error) {
	var saved journalSnapshotReads
	if json.Unmarshal(raw, &saved) != nil {
		return nil, core.ErrJournalChanged
	}
	var entries []core.AuditEntry
	seen := map[string]bool{}
	for _, step := range saved.Steps {
		for _, output := range []*core.JournalOutput{&step.Output, step.Held} {
			if output == nil || len(output.Meta) == 0 {
				continue
			}
			var state runtimeJournalState
			if json.Unmarshal(output.Meta, &state) != nil {
				return nil, core.ErrJournalChanged
			}
			for _, pending := range state.ReadAudits {
				entry := pending.Entry
				entry.ID = pending.ID
				if entry.ID == "" || entry.Kind != core.AuditCall || entry.Event != EventRead {
					return nil, core.ErrJournalChanged
				}
				if !seen[entry.ID] {
					seen[entry.ID] = true
					entries = append(entries, entry)
				}
			}
		}
	}
	return entries, nil
}

type journalSnapshotReads struct {
	Steps []struct {
		Output core.JournalOutput
		Held   *core.JournalOutput
	}
}

// AuditEntry.ID is intentionally absent from its public JSON; the private journal keeps that promised id separately.
type journalReadAudit struct {
	ID    string
	Entry core.AuditEntry
}
