package approvals

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// Result codes of approvals that ended without running (approvals.result_code), next to the problem codes the
// re-decision returns.
const (
	CodeSealedInput = "sealed_input"      // the held request doesn't open (moved, tampered or its key is gone)
	CodeDescriptor  = "descriptor"        // the held descriptor no longer matches the approval
	CodeAccount     = "account_changed"   // another account or server is behind the connection of a long read since it was held (39)
	CodeRestarted   = "gateway_restart"   // its gateway ended while executing: never re-run
	CodeStopped     = core.StoppedSince   // the app or the workspace was stopped after the request was held (37)
	CodeSession     = "session_went_on"   // what the request is about stayed with the session it was held in (05)
	CodeNarrowed    = core.NarrowedSince  // the app's ceiling was lowered after the request was held (37)
	CodeAccessEnded = "access_ended"      // a service question whose requester's access ended
	CodeConsentGone = "consent_withdrawn" // a service question about an account whose use nobody agrees to any more
	MaxResultBytes  = 500                 // result summaries are short, human-readable and value-free
	sweepBatch      = 100                 // approvals expired per sweep round
	ChallengeGrace  = 1 * time.Hour       // how long spent or expired approval challenges are kept
	finishedSummary = "the held request"  // prefix of summaries about the input; never its content
)

// end moves rec to a terminal status and deletes its sealed input, as a compare-and-set from the statuses that have
// an edge to it (state.go).
func (s *Service) end(ctx context.Context, q *store.Queries, rec record, to core.ApprovalStatus, code, summary string,
	now time.Time) error {
	var c, sm *string
	if code != "" {
		c = &code
	}
	if summary != "" {
		v := truncate(summary, MaxResultBytes)
		sm = &v
	}
	fromSet := from(to)
	if to == core.ApprovalFailed || to == core.ApprovalExecuted || to == core.ApprovalUnknown {
		fromSet = []string{string(core.ApprovalExecuting)}
	}
	rows, err := q.ApprovalEnd(ctx, store.ApprovalEndParams{
		Status: string(to), Now: now, ResultCode: c, ResultSummary: sm, WorkspaceID: rec.row.WorkspaceID, ID: rec.row.ID,
		FromStatus: fromSet,
	})
	if err != nil {
		return internal("end", err)
	}
	if len(rows) == 0 {
		return kelso.New(problem.ApprovalClosed, string(rec.status()))
	}
	// An upload's staged file ends with its approval, whatever the outcome (25 Staging).
	if _, err := q.StageDeleteForCall(ctx, rec.row.WorkspaceID, rec.row.CallID); err != nil {
		return internal("end: stage", err)
	}
	return nil
}

// expireIfDue expires one open approval past its expiry (08 rule 5) and deletes its sealed input.
func (s *Service) expireIfDue(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) error {
	now := s.now()
	expired, aud := false, core.Audience{}
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		expired = false
		rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return internal("lock approval", err)
		}
		if len(rows) == 0 {
			return nil
		}
		rec, err := decodeRecord(rows[0])
		if err != nil {
			return internal("decode", err)
		}
		if !rec.due(now) {
			return nil
		}
		if err := s.end(ctx, q, rec, core.ApprovalExpired, "", "", now); err != nil {
			return err
		}
		expired, aud = true, rec.audience()
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{
			Workspace: wsp, Kind: core.AuditApproval, Event: EventExpired, Time: now,
			Fields: rec.logged(map[string]any{"approval": string(id), "was": string(rec.status()), "op": rec.row.Op,
				"connection": string(rec.connection()), "call": rec.row.CallID, "expires_at": rec.row.ExpiresAt}),
		})
	})
	if err == nil && expired {
		s.notify(id)
		s.emit(ctx, wsp, aud, SystemExpired, id, nil)
	}
	return err
}

// Sweep expires every open approval past its expiry, cancels those from before a stop and the service questions nobody's answer could go out for, and drops spent approval challenges.
// A gateway runs it every minute; readers also expire what they touch, and leave the cancelling to it. It returns how many approvals ended.
func (s *Service) Sweep(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	expired, err := s.sweepExpired(ctx, wsp, &s.expiring)
	cancelled, cerr := s.cancelOutdated(ctx, wsp)
	withdrawn, werr := s.cancelWithdrawn(ctx, wsp)
	return expired + cancelled + withdrawn, errors.Join(err, cerr, werr)
}

// cancelOutdated cancels the open approvals, given or not, that can't run any more because access was stopped or the app's
// ceiling lowered since (outdated), so that nobody is asked for them and the app hears of it. The numbers are read first and
// hold also while the workspace may not be used: what is asked for meanwhile carries later ones and stays.
func (s *Service) cancelOutdated(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	if s.cfg.InUse == nil {
		return 0, nil
	}
	now, _, err := s.cfg.InUse.Now(ctx, wsp)
	if err != nil || now == (core.Begun{}) {
		return 0, err
	}
	total, stopped := 0, map[string]bool{}
	err = s.cancelling.Each(ctx, wsp, func(ctx context.Context, after string) (due []string, err error) {
		err = s.tx(ctx, wsp, func(q *store.Queries) error {
			rows, err := q.ApprovalsFromBefore(ctx, store.ApprovalsFromBeforeParams{Stops: now.Stops, Narrowings: now.Narrowings,
				WorkspaceID: string(wsp), Now: s.now(), After: after, Lim: sweepBatch})
			if err != nil {
				return internal("outdated", err)
			}
			due = nil
			for _, r := range rows {
				due, stopped[r.ID] = append(due, r.ID), r.Stopped
			}
			return nil
		})
		return due, err
	}, func(ctx context.Context, id string) error {
		code, what := CodeNarrowed, reasonNarrowed
		if stopped[id] {
			code, what = CodeStopped, reasonStopped
		}
		err := s.cancelIn(ctx, wsp, core.ApprovalID(id), "system", "", code, what, core.ApprovalPending, core.ApprovalApproved)
		if kelso.CodeOf(err) == problem.ApprovalClosed { // it ended or runs meanwhile
			return nil
		}
		if err == nil {
			total++
		}
		return err
	})
	return total, err
}

const (
	reasonStopped  = "access was stopped"
	reasonNarrowed = "the operator's limit for the app was lowered"
)

// sweepExpired expires what is due. rows knows where the round before ended.
func (s *Service) sweepExpired(ctx context.Context, wsp core.WorkspaceID, rows *jobs.Rows) (int, error) {
	total := 0
	err := rows.Each(ctx, wsp, func(ctx context.Context, after string) (due []string, err error) {
		err = s.tx(ctx, wsp, func(q *store.Queries) error {
			var err error
			due, err = q.ApprovalDueExpiry(ctx, string(wsp), s.now(), after, sweepBatch)
			if err != nil {
				return internal("due", err)
			}
			_, err = q.ConfirmDeleteExpired(ctx, string(wsp), s.now().Add(-ChallengeGrace), []string{string(core.ConfirmApproval)})
			if err != nil {
				return internal("challenges", err)
			}
			return nil
		})
		return due, err
	}, func(ctx context.Context, id string) error {
		err := s.expireIfDue(ctx, wsp, core.ApprovalID(id))
		if err == nil {
			total++
		}
		return err
	})
	return total, err
}

// Claim implements core.ApprovalService (08 rules 1–3). In one transaction under the row lock it checks the
// approval is approved, not expired, and that its last statement is still within exp (otherwise a new passkey
// touch is needed: approval_expired, and the approval stays approved), reads the sealed input, and moves
// approved → executing while deleting the sealed input: exactly one caller wins, and nobody can run it again. The row
// names this gateway's lease, which is renewed first and must live at that moment, by the database's clock. Without it
// nothing is claimed: the approval stays approved and the answer is transient.
//
// After the commit the input is opened and the call is re-decided: the held descriptor must still match the
// approval, the requester's family and every ancestor must be unrevoked and the request inside the family's current
// constraints (TokenService.CheckLineage), the session's current taint is used (when Config.Taint is set), and the
// policy must allow it with the approval counted (PolicyEngine.Decide with Approved). Any refusal fails the
// approval (status failed with the refusal code) and returns that refusal; nothing is sent.
//
// The returned Claimed carries the stored input, the descriptor as re-decided, and the consumed statement whose
// broker and binding the grants must carry. The caller executes and then calls Finish.
func (s *Service) Claim(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Claimed, error) {
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return core.Claimed{}, kelso.New(problem.NotFound, "approval")
	}
	if err := s.expireIfDue(ctx, wsp, id); err != nil {
		return core.Claimed{}, err
	}
	holder, err := s.cfg.Lease.Hold(ctx)
	if err != nil {
		return core.Claimed{}, noLease(err)
	}
	now := s.now()
	var rec record
	var ct []byte
	var w keys.Wrapped
	var live store.ApprovalStatement
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return internal("lock approval", err)
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "approval")
		}
		if rec, err = decodeRecord(rows[0]); err != nil {
			return internal("decode", err)
		}
		if rec.ctx.ServiceQuestion {
			if _, ok := ctx.Value(serviceClaimHookKey{}).(serviceClaimHook); !ok {
				return invalid("a service question uses its held-call executor")
			}
		}
		switch rec.status() {
		case core.ApprovalApproved:
		case core.ApprovalExpired:
			return kelso.New(problem.ApprovalExpired, string(id))
		default:
			return kelso.New(problem.ApprovalClosed, string(rec.status()))
		}
		ls, err := q.ApprovalLiveStatement(ctx, string(wsp), string(id))
		if err != nil {
			return internal("live statement", err)
		}
		if len(ls) == 0 || !ls[0].Exp.After(now) {
			return kelso.New(problem.ApprovalExpired, "decided too long ago; approve again with a passkey")
		}
		live = ls[0]
		ct, w = bytes.Clone(rec.row.InputEnc), rec.wrapped()
		n, err := q.ApprovalClaim(ctx, holder, string(wsp), string(id), now)
		if err != nil {
			return internal("claim", err)
		}
		if n != 1 && rec.row.ExpiresAt.After(now) { // approved and locked, so only the lease is missing
			return noLease(nil)
		}
		if n != 1 {
			return kelso.New(problem.ApprovalClosed, string(rec.status()))
		}
		if hook, ok := ctx.Value(serviceClaimHookKey{}).(serviceClaimHook); ok && rec.ctx.ServiceQuestion {
			if err := hook(ctx, q, rec, holder); err != nil {
				return err
			}
		}
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{
			Workspace: wsp, Kind: core.AuditApproval, Event: EventExecuting, Time: now,
			Fields: rec.logged(map[string]any{"approval": string(id), "op": rec.row.Op, "connection": string(rec.connection()),
				"call": rec.row.CallID, "broker": live.BrokerID}),
		})
	})
	if err != nil {
		return core.Claimed{}, err
	}
	s.notify(id)
	rec.row.Status = string(core.ApprovalExecuting)

	held, err := s.open(ctx, wsp, rec.aad(), ct, w)
	clear(ct)
	if err != nil {
		if _, ok := ctx.Value(serviceClaimHookKey{}).(serviceClaimHook); ok && rec.ctx.ServiceQuestion {
			return core.Claimed{}, kelso.Wrap(problem.Conflict, err, finishedSummary+" does not open")
		}
		return core.Claimed{}, s.failClaim(ctx, rec, CodeSealedInput, finishedSummary+" does not open",
			kelso.Wrap(problem.Conflict, err, CodeSealedInput))
	}
	d, dec, err := s.redecide(ctx, rec, held, now, nil)
	if no := (*runRefusal)(nil); errors.As(err, &no) {
		if _, ok := ctx.Value(serviceClaimHookKey{}).(serviceClaimHook); ok && rec.ctx.ServiceQuestion {
			return core.Claimed{}, refusalCause(err)
		}
		return core.Claimed{}, s.failClaim(ctx, rec, no.code, no.summary, no.cause)
	}
	if err != nil {
		return core.Claimed{}, err
	}
	again := func(ctx context.Context, conn core.ConnectionNow) (core.Principal, error) {
		d, _, err := s.redecide(ctx, rec, held, s.now(), conn)
		if no := (*runRefusal)(nil); rec.ctx.ServiceQuestion {
			err = refusalCause(err)
		} else if errors.As(err, &no) {
			err = no.cause
		}
		return d.Principal, err
	}
	return core.Claimed{Approval: rec.view(nil, true), Descriptor: d, Input: held.Input, Statement: live.Statement,
		Decision: dec, RH: bytes.Clone(rec.row.Rh), Again: again}, nil
}

// noLease refuses a claim because this gateway doesn't hold its lease. Nothing changed, so it may be tried again.
func noLease(err error) *kelso.Error {
	e := kelso.Wrap(problem.Transient, err, "the gateway lost touch with its database; nothing was run")
	e.RetryAfter = core.BusyRetryAfter
	return e
}

// runRefusal is why a claimed approval may not run, or not go on: what the approval's end records, and what the caller is told.
type runRefusal struct {
	code, summary string
	cause         error
}

func (r *runRefusal) Error() string { return r.cause.Error() }
func (r *runRefusal) Unwrap() error { return r.cause }

// refusalCause is err as the caller of a service question's call is told it: in words where the cause is only a code.
func refusalCause(err error) error {
	no := (*runRefusal)(nil)
	if !errors.As(err, &no) {
		return err
	}
	ke := (*kelso.Error)(nil)
	if errors.As(no.cause, &ke) && ke.Code == problem.Conflict && !strings.Contains(ke.Detail, " ") {
		said := *ke
		said.Detail = strings.TrimPrefix(no.summary, "re-decision: ")
		return &said
	}
	return no.cause
}

func refuseRun(code, summary string, cause error) error { return &runRefusal{code, summary, cause} }

// redecide runs 08 rule 3 for a claimed approval and returns the descriptor and decision to execute under; a
// refusal fails the approval. The requester is re-validated (its token family's lineage, or the web session of a
// family-less user). The policy is evaluated as the database has it now: when it no longer asks, the call proceeds; when it still
// asks, the recorded approvals must satisfy the current approver rule (spec, quorum, self and floor rules, with
// each decider's current status and roles), and only then is the approval counted (DecisionContext.Approved). A
// narrowed rule or a raised quorum therefore fails the approval instead of running it.
func (s *Service) redecide(ctx context.Context, rec record, held sealedInput, now time.Time, running core.ConnectionNow) (core.Descriptor, core.Decision, error) {
	wsp := rec.workspace()
	d := held.descriptor()
	bad := d.Workspace != wsp || d.Connection.ID != rec.connection() || opName(d) != rec.row.Op ||
		!sameChain(d.Principal.Chain, rec.chain())
	if !bad && d.Op != nil {
		dh, err := grant.DescriptorHash(string(wsp), rec.target(), rec.row.Op, held.Input)
		bad = err != nil || !bytes.Equal(dh, rec.row.Dh)
	}
	if bad {
		return d, core.Decision{}, refuseRun(CodeDescriptor, finishedSummary+" does not match the approval",
			kelso.New(problem.Conflict, CodeDescriptor))
	}
	d.Now = now
	d.Principal.Chain.Hash = rec.chain().Hash
	if rec.row.FamilyID != "" {
		asked := d
		if running != nil {
			asked.Session.ID = "" // a renewal may start the next session while the call runs
		}
		p, err := s.cfg.Tokens.CheckLineage(ctx, wsp, core.FamilyID(rec.row.FamilyID), asked)
		if err != nil {
			code := string(kelso.CodeOf(err))
			why := "the requester is no longer valid (" + code + ")"
			if ke := (*kelso.Error)(nil); code == string(problem.InsufficientScope) && errors.As(err, &ke) {
				why = "the requester's login lacks a right: " + ke.Detail // names the right only, never the request
			}
			return d, core.Decision{}, refuseRun(code, "re-decision: "+why, err)
		}
		if code, what := rec.outdated(p); code != "" {
			return d, core.Decision{}, refuseRun(code, "re-decision: "+what+" after the request was held",
				kelso.New(problem.Conflict, code))
		}
		if !sameChain(p.Chain, rec.chain()) {
			return d, core.Decision{}, refuseRun(CodeDescriptor, "re-decision: the requester's chain changed",
				kelso.New(problem.Unauthenticated, "requester"))
		}
		if stayed := rec.stayed(p.Session); stayed != "" && running == nil {
			return d, core.Decision{}, refuseRun(CodeSession, "re-decision: "+stayed, kelso.New(problem.Conflict, stayed))
		}
		p.Chain.Hash = rec.chain().Hash
		d.Principal = p
		if d.Session.ID != "" && p.Session != "" {
			d.Session.ID = p.Session // it runs, and what it reads counts, in the session of now
		}
	} else {
		roles, err := s.userRequester(ctx, rec, now)
		if err != nil {
			code := string(kelso.CodeOf(err))
			return d, core.Decision{}, refuseRun(code, "re-decision: the requester is no longer valid ("+code+")", err)
		}
		d.Principal.Roles, d.Principal.WebSession = roles, rec.ctx.WebSession
		d.Principal.ActingUser = rec.ctx.ActingUser
	}
	if running != nil {
		conn, err := running(ctx, d)
		if err != nil {
			code := string(kelso.CodeOf(err))
			return d, core.Decision{}, refuseRun(code, "re-decision: the connection can't be used any more ("+code+")", err)
		}
		if rec.ctx.LongRead && conn.AccountKey != rec.ctx.ReadAccount {
			return d, core.Decision{}, refuseRun(CodeAccount, "re-decision: the connection's account changed after the request was held",
				kelso.New(problem.Conflict, CodeAccount))
		}
		d.Connection = conn
	}
	if s.cfg.Taint != nil && d.Session.ID != "" {
		t, err := s.cfg.Taint(ctx, wsp, d.Session.ID)
		if err != nil {
			return d, core.Decision{}, refuseRun(string(problem.Internal), "re-decision: session taint unavailable",
				internal("session taint", err))
		}
		d.Session.Taint = t
	}
	if rec.ctx.TwoPerson {
		// A change under the two-person rule: the rule was set when it was held, not by the policy, so the recorded
		// approvals must still meet it, with the requester's user never counted.
		if rec.ctx.Rule == nil || !s.ruleOp(rec.row.Op) {
			return d, core.Decision{}, refuseRun(CodeDescriptor, "re-decision: not a two-person change here",
				kelso.New(problem.Conflict, CodeDescriptor))
		}
		// The requester's user must still hold a role the rule names (an owner or admin): a change held by someone
		// demoted, disabled or gone since doesn't run, whoever approved it.
		roles := rec.ctx.Rule.Roles
		if slices.Contains(s.cfg.MemberRuleOps, rec.row.Op) {
			roles = nil // any active member
		}
		if err := s.requesterHolds(ctx, rec, roles); err != nil {
			code := string(kelso.CodeOf(err))
			return d, core.Decision{}, refuseRun(code, "re-decision: the requester no longer holds a role the rule names", err)
		}
		dec := core.Decision{Outcome: core.OutcomeAsk, Rules: append([]string{}, rec.row.Rules...), Floor: true, Approvers: *rec.ctx.Rule}
		if err := s.approvalsHold(ctx, rec, dec); err != nil {
			code := string(kelso.CodeOf(err))
			return d, dec, refuseRun(code, "re-decision: the approvals no longer satisfy the two-person rule", err)
		}
		dec.Outcome = core.OutcomeAllow
		return d, dec, nil
	}
	// A service requires a person's response even when kelso policy allows the call. Reuse the ordinary current
	// approver check rather than letting an allow rule bypass the service's human decision after membership changes.
	if rec.ctx.ServiceQuestion && (rec.status() == core.ApprovalApproved || rec.status() == core.ApprovalExecuting) {
		spec := rec.spec
		if rec.ctx.Rule != nil {
			spec = *rec.ctx.Rule
		}
		if err := s.approvalsHold(ctx, rec, core.Decision{Approvers: spec}); err != nil {
			const why = "the person who answered is no longer eligible to decide this service question"
			if kelso.CodeOf(err) == problem.PolicyDenied {
				err = kelso.New(problem.PolicyDenied, why)
			}
			return d, core.Decision{}, refuseRun(string(kelso.CodeOf(err)), why, err)
		}
		if err := s.serviceAuthority(ctx, rec); err != nil {
			return d, core.Decision{}, refuseRun(string(kelso.CodeOf(err)), "the chosen service response no longer has the person's permission", err)
		}
	}
	dec := s.cfg.Policy.Decide(ctx, d, core.DecisionContext{Latest: true})
	if dec.Outcome == core.OutcomeAsk {
		approvedBy := rec
		if rec.ctx.ServiceQuestion {
			var err error
			approvedBy, err = s.servicePolicyApproval(ctx, rec, now)
			if err != nil {
				return d, dec, refuseRun(string(kelso.CodeOf(err)), "kelso's own approval no longer permits the service response", err)
			}
		}
		if err := s.approvalsHold(ctx, approvedBy, dec); err != nil {
			if kelso.CodeOf(err) != problem.PolicyDenied {
				return d, dec, refuseRun(string(kelso.CodeOf(err)), "re-decision: approvers unavailable", err)
			}
			ke := kelso.New(problem.PolicyDenied, "the approval no longer satisfies the approver rule")
			if len(dec.Rules) > 0 {
				ke.Rule = dec.Rules[0]
			}
			return d, dec, refuseRun(string(problem.PolicyDenied),
				"re-decision: the approvals no longer satisfy the approver rule ("+strings.Join(dec.Rules, ", ")+")", ke)
		}
		dec = s.cfg.Policy.Decide(ctx, d, core.DecisionContext{Approved: true, Latest: true})
	}
	if dec.Outcome != core.OutcomeAllow {
		ke := core.Denial(dec)
		if ke.Code != problem.CeilingDenied { // there it says what the operator left out
			ke.Detail = ""
		}
		return d, dec, refuseRun(string(ke.Code),
			"re-decision: "+string(dec.Outcome)+" ("+strings.Join(dec.Rules, ", ")+")", ke)
	}
	return d, dec, nil
}

// outdated says why the record can't run any more, or be joined, for its requester as they are now: it was held before the
// latest stop, or before something was taken out of the app's ceiling, also when that was undone since. "" is neither.
func (r record) outdated(now core.Principal) (code, what string) {
	switch {
	case now.ManagedEpoch != r.row.ManagedEpoch:
		return CodeStopped, reasonStopped
	case now.ManagedNarrowings != r.row.ManagedNarrowings:
		return CodeNarrowed, reasonNarrowed
	}
	return "", ""
}

// stayed says, when the request was held in another session than now, what it is about that didn't go on with the session: kelso's
// own operations act on what belongs to one. It says what to do instead. "" is nothing.
func (r record) stayed(now core.SessionID) string {
	if r.row.SessionID == nil || *r.row.SessionID == string(now) || !strings.HasPrefix(r.row.Op, core.InternalOpPrefix) {
		return ""
	}
	what, next := "what "+r.row.Op+" was asked for", "make a new request in the present session"
	if id := r.bind["withheld_id"]; id != "" {
		what, next = "the withheld item "+id, "read it again in the present session, then make a new request"
	}
	return what + " stayed with the work session it belongs to, and the agent works in a later one: " + next
}

// userRequester re-validates a requester without a token family: the user is active and the web session the
// request came from is unrevoked and within its lifetime. It returns the user's current workspace-wide roles.
func (s *Service) userRequester(ctx context.Context, rec record, now time.Time) ([]string, error) {
	user := rec.chain().Root()
	if len(rec.row.Chain) != 1 || user.Kind() != ids.KindUser || rec.ctx.WebSession == "" {
		return nil, kelso.New(problem.Unauthenticated, "requester")
	}
	// The session: unended, inside its absolute lifetime, and still acting as the requester (an idle session may
	// come back; the identity side keeps it).
	if s.cfg.Sessions == nil {
		return nil, kelso.New(problem.Unauthenticated, "requester session ended")
	}
	ws, err := s.cfg.Sessions.WebSession(ctx, rec.workspace(), rec.ctx.WebSession)
	switch {
	case kelso.CodeOf(err) == problem.NotFound:
		return nil, kelso.New(problem.Unauthenticated, "requester session ended")
	case err != nil:
		return nil, internal("requester session", err)
	case ws.Ended || ws.User != core.UserID(user) || !now.Before(ws.ExpiresAt):
		return nil, kelso.New(problem.Unauthenticated, "requester session ended")
	}
	var roles []string
	err = s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		st, err := q.ApprovalUserState(ctx, rec.row.WorkspaceID, string(user))
		if err != nil {
			return internal("requester state", err)
		}
		if len(st) == 0 || st[0].Status != userActive {
			return kelso.New(problem.Unauthenticated, "requester")
		}
		// Nobody signs in to a managed workspace on the web, and without a token nothing here asks the live check.
		side, err := q.GetManagedSide(ctx, rec.row.WorkspaceID)
		if err != nil {
			return internal("requester's workspace", err)
		}
		if side.Manager != "" {
			return kelso.New(problem.Unauthenticated, "requester")
		}
		roles = st[0].Roles
		return nil
	})
	return roles, err
}

// requesterHolds reports whether the requester's user is active and holds one of roles workspace-wide now
// (level_required otherwise); no roles requires only that the user is active.
func (s *Service) requesterHolds(ctx context.Context, rec record, roles []string) error {
	user := rec.chain().Root()
	return s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		st, err := q.ApprovalUserState(ctx, rec.row.WorkspaceID, string(user))
		if err != nil {
			return internal("requester state", err)
		}
		if len(st) == 0 || st[0].Status != userActive || len(roles) > 0 && !slices.ContainsFunc(st[0].Roles, func(r string) bool { return slices.Contains(roles, r) }) {
			return kelso.New(problem.LevelRequired, "the requester no longer holds a role the rule names")
		}
		return nil
	})
}

// userActive is the users.status of a user who may act.
const userActive = "active"

// approvalsHold reports whether the recorded approve decisions satisfy the approver rule of dec, the policy's
// current ask: at least max(1, min) distinct users who are active, are in the spec with their current roles (with
// a resolver: among the users it resolves the spec to now), and aren't the requester themselves (ownRequest) unless the spec allows self-approval outside the floor (08 Who may
// decide).
// policy_denied when they don't.
func (s *Service) approvalsHold(ctx context.Context, rec record, dec core.Decision) error {
	spec := dec.Approvers
	need := max(1, spec.Min)
	clients := s.cfg.Clients
	if snapshots, ok := clients.(core.ClientDecisionSnapshotter); ok {
		var err error
		clients, err = snapshots.Snapshot(ctx, rec.workspace())
		if err != nil {
			return err
		}
	}
	count := 0
	err := s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		decs, err := q.ApprovalDecisions(ctx, rec.row.WorkspaceID, rec.row.ID)
		if err != nil {
			return internal("decisions", err)
		}
		// With a resolver the deciders must also be among the users the current rule resolves to now (a personal
		// connection's owner only); a rule nobody can meet any more counts nobody.
		var resolved []core.UserID
		if s.cfg.Approvers != nil {
			users, err := resolve(ctx, q, rec.workspace(), rec.connection(), spec)
			if err == nil {
				users, err = eligibleOf(users, rec.ctx.TwoPerson, rec.chain(), spec)
			}
			switch {
			case kelso.CodeOf(err) == problem.NoEligibleApprover:
				return kelso.New(problem.PolicyDenied, "approver rule")
			case err != nil:
				return internal("resolve approvers", err)
			}
			resolved = users
		}
		seen := map[string]bool{}
		for _, x := range decs {
			if x.Verdict != rec.yes() || seen[x.ByPrincipal] {
				continue
			}
			if ok, err := s.clientDecisionCounts(ctx, clients, q, rec.workspace(), x, spec, dec.Floor); err != nil {
				return err
			} else if !ok {
				continue
			}
			seen[x.ByPrincipal] = true
			u := core.UserID(x.ByPrincipal)
			if ownRequest(rec.chain(), rec.ctx.App, u) && (!spec.AllowSelf || dec.Floor || spec.HumanOnly) {
				continue
			}
			st, err := q.ApprovalUserState(ctx, rec.row.WorkspaceID, string(u))
			if err != nil {
				return internal("approver state", err)
			}
			if len(st) == 0 || st[0].Status != userActive {
				continue
			}
			// The resolver applied the spec to the current roles, and gives a personal connection's owner alone
			// whatever the spec names; without one, the spec itself.
			if s.cfg.Approvers != nil && !slices.Contains(resolved, u) ||
				s.cfg.Approvers == nil && !inSpec(spec, u, st[0].Roles, rec.ctx.ConnectionOwner) {
				continue
			}
			count++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if count < need {
		return kelso.New(problem.PolicyDenied, "approver rule")
	}
	return nil
}

func sameChain(a, b core.Chain) bool {
	if len(a.IDs) != len(b.IDs) {
		return false
	}
	for i := range a.IDs {
		if a.IDs[i] != b.IDs[i] {
			return false
		}
	}
	return true
}

// failClaim ends a claimed approval as failed and returns cause (or the store error, if recording failed).
func (s *Service) failClaim(ctx context.Context, rec record, code, summary string, cause error) error {
	if err := s.Finish(ctx, rec.workspace(), rec.id(), core.ExecutionResult{
		Status: core.ApprovalFailed, Code: code, Summary: summary,
	}); err != nil {
		return err
	}
	var ke *kelso.Error
	if errors.As(cause, &ke) {
		ke.Approval = string(rec.id())
	}
	return cause
}

// Finish implements core.ApprovalService: an executing approval ends as executed, failed or unknown, with a short
// result code and summary (no content). The sealed input is already gone. The call has run by then, so the end is
// recorded also when the caller has gone (audit.Ran).
func (s *Service) Finish(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) error {
	var after func(context.Context)
	var closed error // there is nothing to end, so no entry is lost
	err := audit.Ran(ctx, wsp, core.AuditApproval, func(ctx context.Context) (err error) {
		after, closed, err = s.finishNow(ctx, wsp, id, r)
		return err
	})
	if err = cmp.Or(err, closed); err != nil {
		return err
	}
	after(ctx)
	return nil
}

// finishNow is finishIn in a transaction of its own, for as long as ctx lives.
func (s *Service) finishNow(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (after func(context.Context), closed, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		after, closed, err = s.finishIn(ctx, q, wsp, id, r)
		return err
	})
	return after, closed, err
}

// FinishIn implements core.ApprovalService: Finish in the transaction that records the call's end.
func (s *Service) FinishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error) {
	after, _, err := s.finishIn(ctx, q, wsp, id, r)
	return after, err
}

// finishIn ends approval id in q's transaction. closed says why there was nothing to end (after is then nil). after runs
// once the transaction is committed.
func (s *Service) finishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.ApprovalID,
	r core.ExecutionResult) (after func(context.Context), closed, err error) {
	switch r.Status {
	case core.ApprovalExecuted, core.ApprovalFailed, core.ApprovalUnknown:
	default:
		return nil, nil, invalid("status")
	}
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return nil, kelso.New(problem.NotFound, "approval"), nil
	}
	code := truncate(r.Code, 64)
	summary := r.Summary
	if !utf8.ValidString(summary) {
		summary = strings.ToValidUTF8(summary, "\uFFFD")
	}
	now := s.now()
	rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
	if err != nil {
		return nil, nil, internal("lock approval", err)
	}
	if len(rows) == 0 {
		return nil, kelso.New(problem.NotFound, "approval"), nil
	}
	rec, err := decodeRecord(rows[0])
	if err != nil {
		return nil, nil, internal("decode", err)
	}
	if rec.status() != core.ApprovalExecuting {
		return nil, kelso.New(problem.ApprovalClosed, string(rec.status())), nil
	}
	if err := s.end(ctx, q, rec, r.Status, code, summary, now); err != nil {
		return nil, nil, err
	}
	if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{
		Workspace: wsp, Kind: core.AuditApproval, Event: EventFinished, Time: now,
		Fields: rec.logged(map[string]any{"approval": string(id), "result": string(r.Status), "code": code,
			"summary": truncate(summary, MaxResultBytes), "op": rec.row.Op, "connection": string(rec.connection()),
			"call": rec.row.CallID}),
	}); err != nil {
		return nil, nil, err
	}
	aud := rec.audience()
	return func(ctx context.Context) { // not the transaction's
		s.notify(id)
		typ := SystemExecuted
		if r.Status != core.ApprovalExecuted {
			typ = SystemFailed
		}
		s.emit(ctx, wsp, aud, typ, id, map[string]any{"status": string(r.Status), "code": code})
	}, nil, nil
}

// UseGrant counts one grant signed for an executing approval against its consumed statement: at most n grants
// (06 Consumption at the gateway), and only before the statement's exp. The pipeline calls it before signing each
// grant; approval_closed means no further grant may be signed.
func (s *Service) UseGrant(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) error {
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return kelso.New(problem.NotFound, "approval")
	}
	now := s.now()
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGet(ctx, string(wsp), string(id))
		if err != nil {
			return internal("get", err)
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "approval")
		}
		if rows[0].Status != string(core.ApprovalExecuting) {
			rec, err := decodeRecord(rows[0])
			if err != nil {
				return internal("service grant", err)
			}
			if !rec.ctx.ServiceQuestion || rec.status() != core.ApprovalDenied {
				return kelso.New(problem.ApprovalClosed, rows[0].Status)
			}
			active, err := q.ServiceQuestionMayCount(ctx, string(wsp), string(id))
			if err != nil {
				return internal("service grant", err)
			}
			if !active {
				return kelso.New(problem.ApprovalClosed, "the service response is not executing")
			}
		}
		live, err := q.ApprovalLiveStatement(ctx, string(wsp), string(id))
		if err != nil {
			return internal("live statement", err)
		}
		if len(live) == 0 {
			return kelso.New(problem.ApprovalClosed, "no statement")
		}
		n, err := q.ApprovalUseGrant(ctx, string(wsp), string(id), live[0].Nonce, now)
		if err != nil {
			return internal("use grant", err)
		}
		if n != 1 {
			return kelso.New(problem.ApprovalClosed, "grants used up or statement expired")
		}
		return nil
	})
}

// ReturnGrant gives back one grant UseGrant counted for an executing approval that no broker executed: the router
// refused it before sending, or the broker refused it rate_limited or endpoint_unreachable without running it (06
// Held requests). It applies to the live statement, the one UseGrant counted against; approval_closed when the
// approval no longer executes or no grant is counted.
func (s *Service) ReturnGrant(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) error {
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return kelso.New(problem.NotFound, "approval")
	}
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGet(ctx, string(wsp), string(id))
		if err != nil {
			return internal("get", err)
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "approval")
		}
		if rows[0].Status != string(core.ApprovalExecuting) {
			return kelso.New(problem.ApprovalClosed, rows[0].Status)
		}
		live, err := q.ApprovalLiveStatement(ctx, string(wsp), string(id))
		if err != nil {
			return internal("live statement", err)
		}
		if len(live) == 0 {
			return kelso.New(problem.ApprovalClosed, "no statement")
		}
		n, err := q.ApprovalReturnGrant(ctx, string(wsp), string(id), live[0].Nonce)
		if err != nil {
			return internal("return grant", err)
		}
		if n != 1 {
			return kelso.New(problem.ApprovalClosed, "no grant counted")
		}
		return nil
	})
}

// recoverWait is how long ending one approval may keep the others waiting.
const recoverWait = 5 * time.Second

// Recover turns the workspace's approvals whose gateway ended while executing them into unknown (08 rule 1: never
// re-run), and returns how many. An execution belongs to a gateway that is gone when that holds no lease any more, or
// when the row names none. If the gateway goes on after all, its Finish is refused. One that fails doesn't stop the others.
func (s *Service) Recover(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	total, after := 0, ""
	var failed error
	for {
		var open []store.ApprovalExecutingRow
		if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
			open, err = q.ApprovalExecuting(ctx, string(wsp), after, s.now(), sweepBatch)
			return err
		}); err != nil || len(open) == 0 {
			return total, cmp.Or(err, failed)
		}
		live, err := s.cfg.Lease.Live(ctx) // after the executions were read (store.Lease)
		if err != nil {
			return total, internal("leases", err)
		}
		for _, a := range open {
			after = a.ID
			if !leftOver(a.Executor, live) {
				continue
			}
			fctx, cancel := context.WithTimeout(ctx, recoverWait)
			// Not Finish, which goes on after its caller's time to save the entry: here the next round tries again.
			tell, closed, err := s.finishNow(fctx, wsp, core.ApprovalID(a.ID), core.ExecutionResult{
				Status: core.ApprovalUnknown, Code: CodeRestarted, Summary: "the gateway ended during execution",
			})
			cancel()
			switch {
			case err != nil:
				failed = cmp.Or(failed, err)
			case closed == nil: // otherwise it ended meanwhile
				total++
				tell(ctx)
			}
		}
	}
}

// LeftOver returns those of wsps with an approval for Recover.
func (s *Service) LeftOver(ctx context.Context, wsps []core.WorkspaceID) (out []core.WorkspaceID, err error) {
	s.mu.Lock()
	for key := range s.serviceReleases {
		if slices.Contains(wsps, key.workspace) && !slices.Contains(out, key.workspace) {
			out = append(out, key.workspace)
		}
	}
	s.mu.Unlock()
	open, err := s.cfg.Store.OpenExecutions(ctx, wsps)
	if err != nil || len(open) == 0 {
		return out, err
	}
	live, err := s.cfg.Lease.Live(ctx) // after the executions were read (store.Lease)
	if err != nil {
		return nil, err
	}
	for _, e := range open {
		if leftOver(e.Executor, live) && !slices.Contains(out, e.Workspace) {
			out = append(out, e.Workspace)
		}
	}
	return out, nil
}

func leftOver(executor *string, live map[string]bool) bool {
	return executor == nil || !live[*executor]
}

// MaxLocks bounds the lock keys one held call records.
const MaxLocks = 64

// LockHolder implements core.ApprovalService: an approval of con holding one of keys (recorded at Hold) that is
// approved and not expired, or executing; "" when there is none. A waiting op's call is refused while there is one
// (pipeline, manifest locks).
func (s *Service) LockHolder(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, keys []string) (core.ApprovalID, error) {
	if len(keys) == 0 {
		return "", nil
	}
	var out core.ApprovalID
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		got, err := q.ApprovalLockHolder(ctx, string(wsp), string(con), s.now(), keys)
		if err != nil {
			return internal("lock holder", err)
		}
		if len(got) > 0 {
			out = core.ApprovalID(got[0])
		}
		return nil
	})
	return out, err
}
