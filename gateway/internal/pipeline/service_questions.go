package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// ServiceQuestions owns the sealed call, human response and result. The ordinary approval interface still owns
// eligibility, evidence and its inbox; this part is enabled only with the complete person-answering path.
type ServiceQuestions interface {
	ServiceWork(context.Context, core.WorkspaceID, string) ([]core.ApprovalID, string, error)
	ClaimServiceWork(context.Context, core.WorkspaceID, core.ApprovalID) (core.ServiceClaim, error)
	SweepServiceQuestions(context.Context, core.WorkspaceID) error
	ClaimService(context.Context, core.WorkspaceID, core.ApprovalID) (core.ServiceClaim, error)
	ReleaseServiceCall(context.Context, core.WorkspaceID, core.CallID, int64, string) error
	SaveServiceCall(context.Context, core.WorkspaceID, core.CallID, int64, string, core.Origin, []byte) (int64, error)
	EndServiceCallIn(context.Context, *store.Queries, core.WorkspaceID, core.CallID, int64, string, core.Origin, string, string, string, []byte) error
	StoredServiceResult(context.Context, core.Principal, core.Approval) (core.ServiceStoredResult, bool, error)
}

type serviceRun struct {
	flow  *core.ServiceCall
	claim *core.ServiceClaim
}

// serviceCall is sealed with its workspace. Function pointers and connector implementations are never persisted:
// the current catalog resolves the same definition, and the journal requires the same checked request prefix.
type serviceCall struct {
	V          int              `json:"v"`
	Journal    json.RawMessage  `json:"journal"`
	Definition string           `json:"definition"`
	Input      json.RawMessage  `json:"input"`
	DH         [32]byte         `json:"dh"`
	ReadUntil  time.Time        `json:"read_until"`
	Until      time.Time        `json:"until"`
	Parent     core.ApprovalID  `json:"parent,omitempty"`
	Read       core.ApprovalID  `json:"read,omitempty"`
	NoWrite    bool             `json:"no_write,omitempty"`
	Raw        *core.RawRequest `json:"raw,omitempty"`
	MCP        *core.MCPCall    `json:"mcp,omitempty"`
	Entry      string           `json:"entry,omitempty"`
	Summary    string           `json:"summary"`
	Prefix     core.RunResult   `json:"prefix"`
}

func (r *run) serviceContext(ctx context.Context, rr core.RunRequest) context.Context {
	if r.p.cfg.ServiceQuestions == nil {
		return ctx
	}
	if r.service == nil {
		// File transfer and keeper callbacks have effects outside the broker-step journal. Until they have their own
		// durable steps a question there is explicitly unsupported; their ordinary path does not change.
		if r.renewal != nil || r.browser != nil || r.shape != nil || r.desc.File != nil || r.def.Keep != nil {
			return ctx
		}
		r.service = &serviceRun{flow: &core.ServiceCall{Journal: core.NewCallJournal(r.p.cfg.Clock.Now(), core.ServiceCallJournalMaxBytes)}}
	}
	return core.WithServiceCall(ctx, r.service.flow)
}

func (r *run) holdService(ctx context.Context, rr core.RunRequest, res core.RunResult) (CallResponse, error) {
	if r.service == nil || res.ServiceQuestion == nil {
		return CallResponse{}, kelso.New(problem.InvalidInput, "service_question_unsupported: this call cannot be held")
	}
	journal, err := r.service.flow.Journal.Snapshot()
	if err != nil {
		return CallResponse{}, err
	}
	defer clear(journal)
	prefix := res
	prefix.ServiceQuestion, prefix.Output, prefix.File = nil, nil, nil
	saved := serviceCall{V: 1, Journal: journal, Definition: rr.Def.Hash, Input: rr.Input, DH: rr.DH, Until: rr.Until, ReadUntil: rr.ReadUntil, Parent: rr.Approval,
		Read: rr.Read, NoWrite: rr.NoWrite, Raw: rr.Raw, MCP: rr.MCP, Summary: r.summary, Prefix: prefix}
	if r.start != nil {
		saved.Entry = r.start.EntryID()
	}
	payload, err := json.Marshal(saved)
	if err != nil {
		return CallResponse{}, err
	}
	defer clear(payload)
	dec := r.decision
	dec.Outcome, dec.NoBatch, dec.Floor = core.OutcomeAsk, true, false
	var version int64
	if r.service.claim != nil {
		version = r.service.claim.Version
	}
	h := core.HoldRequest{Call: r.call, Descriptor: r.desc, Decision: dec, DH: r.dh, N: 1, Input: r.input,
		Origin: r.origin(), Scopes: r.def.Scopes, TiedHistory: r.def.TiedHistory,
		Summary: questionSummary(r.summary, r.desc), Service: &core.ServiceHold{Question: *res.ServiceQuestion, OriginalApproval: saved.Parent, Version: version, Payload: payload}}
	if rr.MCP != nil {
		h.RH = rr.MCP.AH
	}
	if rr.Raw != nil {
		h.RH = rr.Raw.RH
	}
	a, err := r.p.cfg.Approvals.Hold(ctx, h)
	if err != nil {
		return CallResponse{}, err
	}
	if r.start != nil {
		r.start.Suspend()
	}
	r.emit(ctx, Event{Type: "approval.requested", Approval: a.ID})
	return CallResponse{Call: r.call, Status: StatusApprovalRequired, Decision: r.decision, DH: r.dh, Approval: &a}, nil
}

// questionSummary names the call the service asks about. A tool's name is the service's own text, shown as such like any summary.
func questionSummary(call string, d core.Descriptor) string {
	const asks = "The service asks for a person's response"
	if call == "" {
		return asks
	}
	return SafeSummary(asks+": "+call, targetIDs(d.Targets)...)
}

func serviceHeld(resp CallResponse) bool {
	return resp.Status == StatusApprovalRequired && resp.Approval != nil && resp.Approval.Kind == "service"
}

// A journal failure after an intent is uncertain, irrespective of whether the operation was classified as a read.
func serviceRunError(err error) error {
	switch {
	case errors.Is(err, core.ErrJournalUnknown), errors.Is(err, core.ErrJournalPersistence):
		if ke, ok := errors.AsType[*kelso.Error](err); ok && errors.Is(err, core.ErrOutcomeExplained) {
			return &kelso.Error{Code: problem.UnknownOutcome, Sent: true, Reached: kelso.ReachedUnknown, Detail: ke.Detail, Refusal: ke.Refusal, Unanswered: ke.Unanswered}
		}
		return &kelso.Error{Code: problem.UnknownOutcome, Sent: true, Reached: kelso.ReachedUnknown, Detail: "the interrupted call's outcome is unknown; do not repeat it"}
	case errors.Is(err, core.ErrJournalChanged):
		return kelso.Wrap(problem.Conflict, err, "the call no longer takes the same steps as when the service asked")
	case errors.Is(err, core.ErrJournalLimit):
		return kelso.Wrap(problem.Conflict, err, "the call is too large to be held for a person's response")
	case errors.Is(err, core.ErrJournalParallel):
		return kelso.Wrap(problem.Conflict, err, "the call did several things at once, so it can't be held for a person's response")
	default:
		return err
	}
}
