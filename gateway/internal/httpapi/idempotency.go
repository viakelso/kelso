package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// ReplayedHeader marks a response that repeats the outcome of an earlier request with the same Idempotency-Key.
const ReplayedHeader = "Idempotent-Replayed"

// replayMeta is an outcome's metadata as idempotency_keys.response keeps it: the call id with the decision of an
// executed call, or the problem of a failed one: its code, call and approval ids, the deciding rule id, the
// broker refusal code and the reason, or the id of a created watch or subscription. Never the op's output, nor a problem's detail (which could echo a value of the request or
// the service).
type replayMeta struct {
	Call     string            `json:"call,omitempty"`
	Approval string            `json:"approval,omitempty"`
	Status   string            `json:"status,omitempty"`
	Decision *gen.CallDecision `json:"decision,omitempty"`
	Code     string            `json:"code,omitempty"`
	Rule     string            `json:"rule,omitempty"`
	Layer    string            `json:"layer,omitempty"` // of the first answer's decided_by
	Refusal  string            `json:"refusal,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	Reached  string            `json:"reached,omitempty"` // kelso.Reached; a record without it is unknown

	Watch        string `json:"watch,omitempty"`
	Subscription string `json:"subscription,omitempty"`
}

// replayedDetail is the detail of a replayed problem.
const replayedDetail = "the outcome of an earlier request with this Idempotency-Key"

// requestHash identifies a request for its key: the calling principal (leaf, app and client), what it does (a call's
// connection and op as named, or the creating operation), and the input in canonical JSON (RFC 8785), so a retry that
// reorders members is the same request and anything else is another. The key's scope (idempotency.Scope) already separates principals; the hash binds them
// again. The work session is deliberately not part of it: a retry from another session of the same principal is
// the same request and replays (metadata only), never a second send.
func requestHash(p core.Principal, input json.RawMessage, what ...string) ([32]byte, error) {
	in, err := jcs.Canonicalize(input)
	if err != nil {
		return [32]byte{}, kelso.New(problem.InvalidInput, "body")
	}
	parts := []any{"kelso-idempotency-v2", string(p.ID), p.App, p.ClientID}
	for _, w := range what {
		parts = append(parts, w)
	}
	b, err := json.Marshal(append(parts, json.RawMessage(in)))
	if err != nil {
		return [32]byte{}, kelso.Wrap(problem.Internal, err, "")
	}
	return sha256.Sum256(b), nil
}

// idempotent runs call under an Idempotency-Key (13 REST resources), scoped to the calling principal: the first
// request runs and its outcome is kept; a retry with the same request gets that outcome back without running
// anything (marked Idempotent-Replayed), a held call's own outcome once its approval is settled; the same key with
// another request is a conflict. An at_most_once write is so never sent twice by a retry, its unknown_outcome included.
func (s *Server) idempotent(ctx context.Context, p core.Principal, key string, req gen.CallOpRequestObject,
	input json.RawMessage, call func(*pipeline.Ending) (gen.CallOpResponseObject, error)) (gen.CallOpResponseObject, error) {
	h, err := requestHash(p, input, string(req.Connection), req.Op)
	if err != nil {
		return nil, err
	}
	keys, scope := s.cfg.Idempotency, idempotency.Scope(p)
	info(ctx).handed = true
	prior, err := keys.Begin(ctx, p.Workspace, scope, key, h)
	if err != nil {
		// The key may belong to a request that is running or was sent: this one ran nothing, but no can't be said of
		// what the key stands for.
		if ke := (*kelso.Error)(nil); errors.As(err, &ke) {
			c := *ke
			c.Reached = kelso.ReachedUnknown
			return nil, &c
		}
		return nil, err
	}
	if prior != nil {
		info(ctx).header.Set(ReplayedHeader, "true")
		return s.replay(ctx, p, *prior)
	}
	defer keys.Running(p.Workspace, scope, key)()
	ended, freed := false, false
	res, err := call(&pipeline.Ending{
		Key: &callstart.Key{Scope: scope, Key: key, Hash: h},
		In: func(ctx context.Context, q *store.Queries, resp pipeline.CallResponse, err error) error {
			var res gen.CallOpResponseObject
			if err == nil {
				res, err = s.callResponse(ctx, resp)
			}
			if o, keep := outcomeOf(res, err); keep {
				return keys.FinishIn(ctx, q, p.Workspace, scope, key, h, o)
			}
			freed = true
			return keys.ReleaseIn(ctx, q, p.Workspace, scope, key, h)
		},
		Done: func() { ended = true },
	})
	if ended {
		return res, err
	}
	// A held call, or an end that couldn't be recorded.
	o, keep := outcomeOf(res, err)
	bg, cancel := audit.Outlive(ctx)
	defer cancel()
	if !keep && freed {
		// Whether the key was freed isn't known. A retry may hold it by now, and freeing it again would let a third request
		// send the write once more.
		return res, err
	}
	if !keep {
		if rerr := keys.Release(bg, p.Workspace, scope, key, h); rerr != nil {
			s.cfg.Log.ErrorContext(ctx, "idempotency release", "err", rerr)
		}
		return res, err
	}
	// A failure here leaves the key in flight: a retry gets conflict, then unknown_outcome, never a second send.
	if ferr := keys.Finish(bg, p.Workspace, scope, key, h, o); ferr != nil {
		s.cfg.Log.ErrorContext(ctx, "idempotency finish", "err", ferr)
	}
	return res, err
}

// idempotentCreate runs create under an Idempotency-Key as idempotent runs a call, for an operation that creates a
// resource: a retry gets the resource back as it is now through get (not_found once it was deleted; never a second
// one). create passes created on to run in its transaction, so the key keeps the id exactly when the resource exists,
// and a failure frees the key exactly when nothing was created.
func (s *Server) idempotentCreate(ctx context.Context, p core.Principal, key *string, operation string, body any,
	meta func(id string) replayMeta, get func(id string) error,
	create func(created func(context.Context, *store.Queries, string) error) error) error {
	if key == nil || s.cfg.Idempotency == nil {
		return create(nil)
	}
	input, err := json.Marshal(body)
	if err != nil {
		return kelso.New(problem.InvalidInput, "body")
	}
	h, err := requestHash(p, input, operation)
	if err != nil {
		return err
	}
	keys, scope := s.cfg.Idempotency, idempotency.Scope(p)
	prior, err := keys.Begin(ctx, p.Workspace, scope, *key, h)
	if err != nil {
		return err
	}
	if prior != nil {
		info(ctx).header.Set(ReplayedHeader, "true")
		return get(prior.Ref)
	}
	defer keys.Running(p.Workspace, scope, *key)()
	err = create(func(ctx context.Context, q *store.Queries, id string) error {
		m, err := json.Marshal(meta(id))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return keys.FinishIn(ctx, q, p.Workspace, scope, *key, h,
			idempotency.Outcome{Status: http.StatusCreated, Ref: id, Meta: m})
	})
	if err != nil {
		bg, cancel := audit.Outlive(ctx)
		defer cancel()
		if rerr := keys.Release(bg, p.Workspace, scope, *key, h); rerr != nil {
			s.cfg.Log.ErrorContext(ctx, "idempotency release", "err", rerr)
		}
	}
	return err
}

// GetIdempotencyKey says what became of the caller's request under an Idempotency-Key, without the request and
// without running anything: in progress, held, done or unknown_outcome; not_found when no such key is kept for
// exactly this principal. A held call is followed to where its approval is now.
func (s *Server) GetIdempotencyKey(ctx context.Context, req gen.GetIdempotencyKeyRequestObject) (gen.GetIdempotencyKeyResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.Idempotency == nil {
		return nil, unavailable("idempotency keys")
	}
	e, err := s.cfg.Idempotency.Lookup(ctx, p.Workspace, idempotency.Scope(p), req.Params.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	out, err := s.outcomeNow(ctx, p, e)
	if err != nil {
		return nil, err
	}
	if e.State == idempotency.Finished {
		accessuse.Count(ctx)
	}
	// What the request was takes the scopes of its own route; before it finished only its state is told.
	if e.State == idempotency.Finished {
		scopes := []string{core.ScopeOpsRead, core.ScopeOpsWrite}
		switch {
		case out.Watch != nil:
			scopes = []string{core.ScopeEventsWatch}
		case out.Subscription != nil:
			scopes = []string{core.ScopeEventsRead}
		}
		if !hasAny(p, scopes) {
			return nil, core.MissingScope(p, scopes[0])
		}
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.GetIdempotencyKey200JSONResponse(out), nil
}

// outcomeNow renders what became of p's request so far.
func (s *Server) outcomeNow(ctx context.Context, p core.Principal, e idempotency.Entry) (out gen.IdempotencyOutcome, err error) {
	switch e.State {
	case idempotency.InFlight:
		out.State = gen.IdempotencyOutcomeStateInProgress
	case idempotency.Lost:
		out.State = gen.IdempotencyOutcomeStateUnknownOutcome
		unknown := gen.IdempotencyOutcomeReachedServiceUnknown
		out.ReachedService = &unknown
	case idempotency.Finished:
		return s.lookupOutcome(ctx, p, e.Outcome)
	}
	return out, nil
}

// lookupOutcome renders a finished request's outcome for a lookup.
func (s *Server) lookupOutcome(ctx context.Context, p core.Principal, o idempotency.Outcome) (gen.IdempotencyOutcome, error) {
	var m replayMeta
	if len(o.Meta) > 0 {
		if err := json.Unmarshal(o.Meta, &m); err != nil {
			return gen.IdempotencyOutcome{}, kelso.Wrap(problem.Internal, err, "")
		}
	}
	out := gen.IdempotencyOutcome{State: gen.IdempotencyOutcomeStateDone, Call: nonEmpty(m.Call),
		Approval: nonEmpty(m.Approval), Watch: nonEmpty(m.Watch), Subscription: nonEmpty(m.Subscription)}
	done := func(st gen.IdempotencyOutcomeStatus) { out.Status = &st }
	// What the call's own answer said about the service (Problem, reached_service).
	reached := func(r kelso.Reached) {
		out.ReachedService = (*gen.IdempotencyOutcomeReachedService)(nonEmpty(string(r)))
	}
	failed := func(code string, r kelso.Reached) {
		if code == string(problem.UnknownOutcome) {
			out.State = gen.IdempotencyOutcomeStateUnknownOutcome
			reached(kelso.ReachedUnknown)
			return
		}
		if r != kelso.ReachedNo {
			r = kelso.ReachedUnknown // also a record that doesn't say
		}
		reached(r)
		done(gen.IdempotencyOutcomeStatusFailed)
		if code == "" {
			code = string(problem.Internal)
		}
		out.Code = &code
	}
	switch o.Status {
	case http.StatusCreated:
		done(gen.IdempotencyOutcomeStatusOk)
	case http.StatusOK:
		done(gen.IdempotencyOutcomeStatus(m.Status))
	case http.StatusAccepted:
		a, err := s.cfg.Approvals.Get(ctx, p.Workspace, core.ApprovalID(o.Ref))
		if err != nil {
			return gen.IdempotencyOutcome{}, err
		}
		// The approval's call is the one that runs: a request that joined an identical held call has its result.
		out.Approval, out.Call = nonEmpty(string(a.ID)), nonEmpty(string(a.Call))
		switch a.Status {
		case core.ApprovalPending, core.ApprovalApproved:
			out.State = gen.IdempotencyOutcomeStateHeld
		case core.ApprovalExecuting:
			out.State = gen.IdempotencyOutcomeStateInProgress
		case core.ApprovalExecuted:
			done(gen.IdempotencyOutcomeStatusOk)
		case core.ApprovalDenied:
			done(gen.IdempotencyOutcomeStatusDenied)
			reached(kelso.ReachedNo)
		case core.ApprovalExpired:
			done(gen.IdempotencyOutcomeStatusExpired)
			reached(kelso.ReachedNo)
		case core.ApprovalCancelled:
			done(gen.IdempotencyOutcomeStatusCancelled)
			reached(kelso.ReachedNo)
		case core.ApprovalFailed:
			code := ""
			if a.Result != nil {
				code = a.Result.Code
			}
			// The approval doesn't keep it; the call's error does, for as long as the approval wait can have it.
			var ke *kelso.Error
			r := kelso.ReachedUnknown
			if res, ok := s.cfg.Results.Look(ctx, p.Workspace, p, a); ok && errors.As(res.Err, &ke) {
				r = ke.ReachedService()
			}
			failed(code, r)
		default: // unknown, and any status added later: never a claim that the call ran or didn't
			out.State = gen.IdempotencyOutcomeStateUnknownOutcome
			reached(kelso.ReachedUnknown)
		}
	default:
		failed(m.Code, kelso.Reached(m.Reached))
	}
	return out, nil
}

// outcomeOf is what a retry gets back of a response, and whether to keep it (false: free the key).
func outcomeOf(res gen.CallOpResponseObject, err error) (idempotency.Outcome, bool) {
	if err != nil {
		var e *kelso.Error
		if !errors.As(err, &e) {
			e = kelso.New(problem.Internal, "")
		}
		// A failure before anything was sent (a refusal, an internal error, the client going away) frees the key:
		// a retry runs the call again and re-decides it against the current state. Once a request may have been
		// sent (kelso.Error.Sent), or the outcome is unknown, or an approval names it, the key is kept, so a
		// retry never sends twice.
		if !e.Sent && e.Code != problem.UnknownOutcome && e.Approval == "" {
			return idempotency.Outcome{}, false
		}
		status := http.StatusInternalServerError
		if info, ok := problem.Lookup(e.Code); ok {
			status = info.Status
		}
		var layer string
		if d := e.DecidedBy(); d != nil {
			layer = string(d.Layer)
		}
		meta, _ := json.Marshal(replayMeta{Code: string(e.Code), Call: e.Call, Approval: e.Approval, Rule: e.Rule,
			Layer: layer, Refusal: e.Refusal, Reason: e.Reason, Reached: string(e.ReachedService())})
		return idempotency.Outcome{Status: status, Ref: firstNonEmpty(e.Call, e.Approval), Meta: meta}, true
	}
	switch r := res.(type) {
	case gen.CallOp202JSONResponse:
		meta, _ := json.Marshal(replayMeta{Call: deref(r.Call)})
		return idempotency.Outcome{Status: http.StatusAccepted, Ref: r.Approval.Id, Meta: meta}, true
	case gen.CallOp200JSONResponse:
		dec := r.Decision
		meta, _ := json.Marshal(replayMeta{Call: r.Call, Status: string(r.Status), Decision: &dec})
		return idempotency.Outcome{Status: http.StatusOK, Ref: r.Call, Meta: meta}, true
	}
	meta, _ := json.Marshal(replayMeta{Code: string(problem.Internal)})
	return idempotency.Outcome{Status: http.StatusInternalServerError, Meta: meta}, true
}

// replay answers a retry with the first request's outcome: the same problem, for an executed call its call id, status
// and decision without the output, which kelso doesn't keep, or for a held call what became of it (replayHeld).
func (s *Server) replay(ctx context.Context, p core.Principal, o idempotency.Outcome) (gen.CallOpResponseObject, error) {
	var m replayMeta
	if len(o.Meta) > 0 {
		if err := json.Unmarshal(o.Meta, &m); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
	}
	switch o.Status {
	case http.StatusAccepted:
		a, err := s.cfg.Approvals.Get(ctx, p.Workspace, core.ApprovalID(o.Ref))
		if err != nil {
			return nil, err
		}
		return s.replayHeld(ctx, p, a, m.Call)
	case http.StatusOK:
		if m.Decision == nil {
			return nil, kelso.New(problem.Internal, "")
		}
		accessuse.Count(ctx)
		return gen.CallOp200JSONResponse(gen.CallResult{ActingUser: actingUser(p.ActingUser), Call: m.Call, Status: gen.CallResultStatus(m.Status),
			Decision: *m.Decision}), nil
	}
	code := problem.Code(m.Code)
	if code == "" {
		code = problem.Internal
	}
	e := kelso.New(code, replayedDetail)
	e.Call, e.Approval, e.Rule, e.Refusal, e.Reason = m.Call, m.Approval, m.Rule, m.Refusal, m.Reason
	if m.Layer != "" { // named without its rule, as the replay's detail doesn't repeat it either
		e.Layer, e.Rule = kelso.Layer(m.Layer), ""
	}
	if e.Reached = kelso.ReachedUnknown; m.Reached == string(kelso.ReachedNo) {
		e.Reached = kelso.ReachedNo
	}
	return nil, e
}

// replayHeld answers a retry of a held call (call is the retried request's own call id). The 202 only said where to
// wait, so it is repeated while the approval is open: pending, approved or executing. Once it is settled the call has
// an outcome, and that is the answer, as the approval wait gives it: the result, with its data while the gateway
// still holds it for the requester, or the problem; denied and cancelled are approval_closed, expired is
// approval_expired (as kelso_approval_wait answers them).
func (s *Server) replayHeld(ctx context.Context, p core.Principal, a core.Approval, call string) (gen.CallOpResponseObject, error) {
	ended := func(code problem.Code, detail string, reached kelso.Reached) error {
		return &kelso.Error{Code: code, Detail: detail, Call: string(a.Call), Approval: string(a.ID), Reached: reached}
	}
	switch a.Status {
	case core.ApprovalPending, core.ApprovalApproved, core.ApprovalExecuting:
		out := gen.ApprovalRequired{Status: gen.ApprovalRequiredStatusApprovalRequired, Call: nonEmpty(call)}
		out.Approval.Id, out.Approval.Summary, out.Approval.ExpiresAt = string(a.ID), a.Summary, a.ExpiresAt
		out.Approval.WaitUrl = s.waitURL(a.ID)
		info(ctx).header.Set("Location", out.Approval.WaitUrl)
		return gen.CallOp202JSONResponse(out), nil
	case core.ApprovalDenied, core.ApprovalCancelled:
		return nil, ended(problem.ApprovalClosed, string(a.Status), kelso.ReachedNo)
	case core.ApprovalExpired:
		return nil, ended(problem.ApprovalExpired, "", kelso.ReachedNo)
	}
	if held, ok := s.cfg.Results.Look(ctx, p.Workspace, p, a); ok && (!held.Once || s.cfg.Results.Use(p.Workspace, a.ID)) {
		if held.Err != nil {
			return nil, held.Err
		}
		res, err := callResult(held.Response)
		if err != nil {
			return nil, err
		}
		accessuse.Count(ctx)
		return gen.CallOp200JSONResponse(res), nil
	}
	switch a.Status {
	case core.ApprovalExecuted:
		// The decision it ran under, as the result said while it was held: the re-decision allowed it, or it wouldn't
		// have run. The rules are those it was held under; the re-decision's aren't kept.
		dec, err := callDecision(core.Decision{Outcome: core.OutcomeAllow, Rules: a.Rules}, a.DH)
		if err != nil {
			return nil, err
		}
		accessuse.Count(ctx)
		return gen.CallOp200JSONResponse(gen.CallResult{ActingUser: actingUser(a.ActingUser), Call: string(a.Call), Status: gen.CallResultStatusOk, Decision: dec}), nil
	case core.ApprovalFailed:
		code := problem.Internal
		if a.Result != nil && a.Result.Code != "" {
			code = problem.Code(a.Result.Code)
		}
		return nil, ended(code, replayedDetail, kelso.ReachedUnknown)
	}
	// unknown, and any status added later: never a claim that the call ran or didn't
	return nil, ended(problem.UnknownOutcome, replayedDetail, kelso.ReachedUnknown)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
