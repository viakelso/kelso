package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
)

func (p *Pipeline) executeService(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (CallResponse, error) {
	ctx, end := core.HoldAnswers(audit.OneLimit(ctx), core.APICopies)
	defer end()
	cl, err := p.cfg.ServiceQuestions.ClaimService(ctx, wsp, id)
	if err != nil {
		return CallResponse{}, err
	}
	return p.runService(ctx, wsp, id, cl)
}

func (p *Pipeline) dropQuestion(wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string) {
	if p.cfg.DropQuestion != nil {
		p.cfg.DropQuestion(wsp, broker, run, continuation)
	}
}

// recovered is how a call ends whose executor stopped while an answer may have been on its way: whatever keeps its result
// from being read, nobody knows whether the answer arrived.
func recovered(err error) error {
	if known := serviceRunError(err); kelso.CodeOf(known) == problem.UnknownOutcome {
		return known
	}
	ke := &kelso.Error{}
	if !errors.Is(err, core.ErrJournalChanged) && !errors.Is(err, core.ErrJournalLimit) && !errors.Is(err, core.ErrJournalParallel) {
		_ = errors.As(err, &ke) // the journal's own reasons tell nobody anything
	}
	detail := "the interrupted call's outcome is unknown; do not repeat it"
	if ke.Code != "" {
		detail = "the service response's outcome is unknown; do not repeat the call. Its result could not be read: " + strings.TrimSuffix(core.WhyRefused(ke), ".")
	}
	return &kelso.Error{Code: problem.UnknownOutcome, Sent: true, Reached: kelso.ReachedUnknown, Refusal: ke.Refusal, Detail: detail}
}

func (p *Pipeline) runService(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, cl core.ServiceClaim) (_ CallResponse, runErr error) {
	ended, published := false, false
	defer func() {
		// Its answer may have been sent: then the broker no longer has it waiting, and this changes nothing. One that isn't bound to a
		// session still waits there while its call hasn't ended.
		if runErr != nil && (cl.Live || ended) {
			p.dropQuestion(wsp, cl.Broker, cl.Run, cl.Continuation)
		}
	}()
	defer func() {
		if !ended && !published {
			_ = p.cfg.ServiceQuestions.ReleaseServiceCall(context.WithoutCancel(ctx), wsp, cl.Approval.Call, cl.Version, cl.Executor)
		}
	}()
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	var err error
	var saved serviceCall
	if json.Unmarshal(cl.Payload, &saved) != nil || saved.V != 1 || saved.Parent != cl.OriginalApproval || len(saved.Journal) == 0 {
		if cl.Recover {
			return CallResponse{}, recovered(nil)
		}
		return CallResponse{}, kelso.New(problem.Internal, "the interrupted call cannot be opened; no response was sent")
	}
	r := &run{p: p, call: cl.Approval.Call, pr: cl.Descriptor.Principal, input: cl.Input, approval: cl.OriginalApproval,
		desc: cl.Descriptor, summary: saved.Summary, dh: saved.DH, decision: cl.Decision, decided: true, again: cl.Again, read: saved.Read, by: cl.Origin.Slots}
	core.UseSlots(r.with(ctx), cl.Origin.Slots...)
	if len(cl.Origin.Slots) == 0 {
		core.UseSlots(r.with(ctx), "default")
	}
	ctx = r.with(ctx)
	r.def = core.OpDef{Connection: r.desc.Connection}
	if r.desc.Op != nil {
		r.def.Op = *r.desc.Op
	}
	r.service = &serviceRun{claim: &cl}
	var notify []func(context.Context)
	r.joint = &Ending{In: func(ctx context.Context, q *store.Queries, resp CallResponse, runErr error) error {
		notify = nil
		reads, err := opruntime.JournalReadAudits(saved.Journal)
		if err != nil {
			return err
		}
		for _, entry := range reads {
			if entry.Workspace != wsp || entry.Fields["call"] != string(r.call) {
				return core.ErrJournalChanged
			}
			entered, err := q.CallStartEntered(ctx, string(wsp), entry.ID, string(r.call))
			if err != nil {
				return err
			}
			if !entered {
				if err := p.cfg.Audit.Append(ctx, q, entry); err != nil {
					return err
				}
			}
		}
		execution := resultOf(runErr)
		for _, aid := range []core.ApprovalID{id, cl.OriginalApproval} {
			if aid == "" || aid == id && (cl.Declined || cl.Settled) {
				continue
			}
			after, err := p.cfg.Approvals.FinishIn(ctx, q, wsp, aid, execution)
			if err != nil {
				return err
			}
			if after != nil {
				notify = append(notify, after)
			}
		}
		payload, err := r.serviceResult(resp, runErr)
		if err != nil {
			return err
		}
		defer clear(payload)
		status, code := "completed", ""
		if runErr != nil {
			status, code = "refused", string(kelso.CodeOf(runErr))
			if kelso.CodeOf(runErr) == problem.UnknownOutcome {
				status = "unknown"
			}
		}
		return p.cfg.ServiceQuestions.EndServiceCallIn(ctx, q, wsp, r.call, cl.Version, cl.Executor, r.origin(), status, code, FailureReason(runErr), payload)
	}, Done: func() { ended = true }}
	defer func() {
		if ended {
			for _, fn := range notify {
				fn(ctx)
			}
		}
	}()
	fail := func(err error) (CallResponse, error) {
		if cl.Recover {
			err = recovered(err)
		} else {
			err = r.unanswered(serviceRunError(err), saved.Prefix)
		}
		return CallResponse{}, r.refuseAfterSend(ctx, err, saved.Prefix)
	}
	if p.cfg.Starts != nil {
		op, tier := r.opTier()
		call := callstart.Call{ID: r.call, Principal: r.pr, Connection: r.desc.Connection, Approval: cl.OriginalApproval, Decision: r.decision, Op: op, Tier: tier}
		if saved.Entry == "" {
			r.start = p.cfg.Starts.Open(call)
		} else {
			r.start, err = p.cfg.Starts.Resume(ctx, call, saved.Entry)
		}
		if err != nil {
			return fail(err)
		}
	}
	if cl.Refusal != nil {
		refusal := cl.Refusal
		if cl.Recover {
			refusal = &kelso.Error{Code: problem.UnknownOutcome, Sent: true, Reached: kelso.ReachedUnknown, Detail: "the service response's outcome is unknown; current access or policy prevents retrieving its result"}
		}
		return fail(refusal)
	}
	// The continuation never repeats Describe or its lookups: the stored canonical input and descriptor are what
	// the person answered. Current catalog visibility, definition and per-order policy checks still apply.
	rr := core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Input: r.input, DH: r.dh, Approval: cl.OriginalApproval,
		Raw: saved.Raw, MCP: saved.MCP, ReadUntil: saved.ReadUntil, Read: saved.Read, NoWrite: saved.NoWrite, Until: saved.Until, Broker: cl.Broker}
	switch {
	case saved.MCP != nil:
		rr, err = r.approvedMCP(ctx, cl.Claimed)
	case saved.Raw != nil:
		rr, err = r.approvedRaw(ctx, cl.Claimed)
	default:
		if r.desc.Op == nil {
			return fail(kelso.New(problem.NotFound, "op"))
		}
		r.def, r.op, err = p.cfg.Catalog.Resolve(ctx, r.pr, string(r.desc.Connection.ID), r.desc.Op.ID, r.desc.Op.Version)
		if err == nil && r.def.Hash != saved.Definition {
			err = kelso.New(problem.DefinitionChanged, "the operation's definition changed after the service asked")
		}
		rr.Def, rr.Op = r.def, r.op
	}
	if err != nil {
		return fail(err)
	}
	rr.ReadUntil = saved.ReadUntil
	rr.Approval, rr.Broker, rr.Read, rr.NoWrite, rr.Until = cl.OriginalApproval, cl.Broker, saved.Read, saved.NoWrite, saved.Until
	r.raw, r.mcp = rr.Raw, rr.MCP
	if err = p.cfg.Consents.Kept(ctx, wsp, cl.Origin); err != nil {
		return fail(err)
	}
	if err = r.usable(ctx); err != nil {
		return fail(err)
	}
	if err = p.checkOutbound(ctx, r.desc, r.input); err != nil {
		return fail(err)
	}

	journal, err := core.RestoreCallJournal(saved.Journal, core.ServiceCallJournalMaxBytes, func(ctx context.Context, raw []byte) error {
		saved.Journal = append(json.RawMessage(nil), raw...)
		var err error
		saved.Prefix, err = opruntime.JournalExecution(raw, saved.Prefix)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(saved)
		if err != nil {
			return err
		}
		defer clear(payload)
		next, err := p.cfg.ServiceQuestions.SaveServiceCall(ctx, wsp, r.call, cl.Version, cl.Executor, r.origin(), payload)
		if err == nil {
			cl.Version = next
		}
		return err
	})
	if err != nil {
		return fail(err)
	}
	journal.AnswerReady()
	if cl.Recover {
		journal.RecoveryReady()
	}
	r.service.flow = &core.ServiceCall{Journal: journal, Reply: cl.Reply, Approval: id}
	resp, err := r.execute(ctx, rr)
	if serviceHeld(resp) {
		published = true
		return resp, err
	}
	if !ended && err == nil {
		return CallResponse{}, &kelso.Error{Code: problem.UnknownOutcome, Sent: true, Reached: kelso.ReachedUnknown, Detail: "the interrupted call's end could not be recorded; do not repeat it"}
	}
	return resp, err
}

// unanswered is err of a call that stopped before the person's response to the service left.
func (r *run) unanswered(err error, res core.RunResult) error {
	if r.service.claim.Live {
		return core.UnansweredLive(err)
	}
	return core.Unanswered(err, len(res.Grants) > 1)
}

// unsent reports whether the run had a person's response to send, and certainly didn't.
func (r *run) unsent() bool {
	return r.service != nil && r.service.claim != nil && !r.service.claim.Recover && !r.service.flow.Journal.Dispatched()
}

type serviceResult struct {
	V          int             `json:"v"`
	Response   CallResponse    `json:"response"`
	Error      *kelso.Error    `json:"error,omitempty"`
	Descriptor core.Descriptor `json:"descriptor"`
	Read       bool            `json:"read"`
	Way        string          `json:"way"`
	Shown      []core.OpRef    `json:"shown,omitempty"`
	Failed     bool            `json:"failed,omitempty"`
}

func (r *run) serviceResult(resp CallResponse, err error) ([]byte, error) {
	result := serviceResult{V: 1, Response: resp, Descriptor: r.desc, Read: r.isRead(), Way: r.way, Shown: r.shown, Failed: r.hidErrors}
	if err != nil {
		var known *kelso.Error
		if errors.As(err, &known) {
			copy := *known
			copy.Err = nil
			result.Error = &copy
		} else {
			result.Error = kelso.New(problem.Internal, "the interrupted call ended without an available result")
		}
	}
	return json.Marshal(result)
}

// MaintainServiceQuestions uses the existing recovery job. Pending human decisions execute once; dead executors
// resume through the journal, where an uncertain response is a result-only lookup and never another dispatch.
func (p *Pipeline) MaintainServiceQuestions(ctx context.Context, wsp core.WorkspaceID) error {
	if p.cfg.ServiceQuestions == nil {
		return nil
	}
	var failed error
	after := ""
	for ctx.Err() == nil {
		ids, next, err := p.cfg.ServiceQuestions.ServiceWork(ctx, wsp, after)
		if err != nil {
			return errors.Join(failed, err)
		}
		if len(ids) == 0 {
			break
		}
		after = next
		for _, id := range ids {
			callCtx, end := core.HoldAnswers(audit.OneLimit(ctx), core.APICopies)
			cl, err := p.cfg.ServiceQuestions.ClaimServiceWork(callCtx, wsp, id)
			if err == nil {
				_, err = p.runService(callCtx, wsp, id, cl)
			}
			end()
			// A question that ended without an answer has this recorded outcome; the round didn't fail.
			code := kelso.CodeOf(err)
			over := cl.Refusal != nil && (code == problem.UnknownOutcome || code == problem.ApprovalExpired)
			if err != nil && !over && code != problem.ApprovalClosed {
				failed = errors.Join(failed, err)
			}
		}
	}
	return errors.Join(failed, p.cfg.ServiceQuestions.SweepServiceQuestions(ctx, wsp))
}
