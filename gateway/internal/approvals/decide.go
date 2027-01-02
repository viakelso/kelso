package approvals

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// Verdicts.
const (
	VerdictApprove = "approve"
	VerdictAnswer  = "answer" // the chosen response to a service's own question, which may say no
	VerdictDeny    = "deny"
)

// yes is the verdict that lets rec go on.
func (r record) yes() string {
	if r.ctx.ServiceQuestion {
		return VerdictAnswer
	}
	return VerdictApprove
}

// fits refuses a verdict that isn't for rec, so that nobody's answer is taken for an approval.
func (r record) fits(verdict string) error {
	switch {
	case verdict == VerdictDeny || verdict == r.yes():
		return nil
	case r.ctx.ServiceQuestion:
		return invalid("a service's question is answered, not approved: the verdict is answer")
	}
	return invalid("only a service's question is answered")
}

// MaxReasonBytes bounds a cancel reason kept in the audit log.
const MaxReasonBytes = 200

// errBadEvidence is what every evidence failure looks like to the caller: no reason, no bytes.
func errBadEvidence() *kelso.Error { return kelso.New(problem.Unauthenticated, "approval evidence") }

// Decide implements core.ApprovalService (08 Who may decide, 06 Approval statement).
//
// An approve, and the answer to a service's question, carries evidence: a WebAuthn assertion over a statement (or batch) built by Statement for this
// principal. The assertion is verified with pkg/evidence against the passkey's registered key; the decider the
// evidence names (Verified.Who, unsigned) must be the credential's user and the user behind p. Then, in one
// transaction with the decision and the approval.decided audit entry: the statement's challenge is spent, every
// item is checked against its approval and consumed once as (aid, nonce), and an approval whose quorum of distinct
// users is reached becomes approved. A replayed statement, a statement past exp (a new touch is needed) or a second
// approve of an approved approval whose statement is still valid are refused. An approved approval whose last
// statement expired before execution is renewed by one more touch of any eligible user, not the whole quorum
// again (08 rule 3, "one more passkey touch"); the re-decision at claim still checks the recorded quorum. A batch
// statement may be submitted for a subset of its items; its challenge is spent, so the rest need a new touch.
//
// A deny needs only a session of an eligible decider; any valid deny ends a pending approval and deletes its sealed
// input. Several ids are decided all or nothing.
func (s *Service) Decide(ctx context.Context, p core.Principal, in core.DecisionInput) (core.Approval, error) {
	dec, err := ResolveDecider(p)
	if err != nil {
		return core.Approval{}, err
	}
	if len(in.IDs) == 0 || len(in.IDs) > MaxBatch {
		return core.Approval{}, invalid("approvals")
	}
	for i, id := range in.IDs {
		if ids.Check(ids.PrefixApproval, string(id)) != nil {
			return core.Approval{}, kelso.New(problem.NotFound, "approval")
		}
		if slices.Contains(in.IDs[:i], id) {
			return core.Approval{}, invalid("approvals repeat")
		}
	}
	if !utf8.ValidString(in.Comment) || utf8.RuneCountInString(in.Comment) > MaxCommentChars {
		return core.Approval{}, invalid("comment")
	}
	if in.PreviewMS < 0 {
		return core.Approval{}, invalid("preview_ms")
	}
	for _, id := range in.IDs {
		if err := s.expireIfDue(ctx, p.Workspace, id); err != nil {
			return core.Approval{}, err
		}
	}
	switch in.Verdict {
	case VerdictDeny:
		err = s.deny(ctx, dec, in)
	case VerdictApprove, VerdictAnswer:
		err = s.approve(ctx, dec, in)
	default:
		return core.Approval{}, invalid("verdict")
	}
	if err != nil {
		return core.Approval{}, err
	}
	for _, id := range in.IDs {
		s.notify(id)
		if r, _, err := s.load(ctx, p.Workspace, id); err == nil {
			s.emit(ctx, p.Workspace, r.audience(), SystemDecided, id, map[string]any{"verdict": in.Verdict})
		}
	}
	rec, decs, err := s.load(ctx, p.Workspace, in.IDs[0])
	if err != nil {
		return core.Approval{}, err
	}
	return s.shown(ctx, rec.view(decs, true))
}

// lockOpen locks an approval for a decision and checks it is still open and p may decide it.
func lockOpen(ctx context.Context, q *store.Queries, dec Decider, id core.ApprovalID, withPasskey bool) (record, error) {
	wsp := dec.Principal.Workspace
	rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
	if err != nil {
		return record{}, internal("lock approval", err)
	}
	if len(rows) == 0 {
		return record{}, kelso.New(problem.NotFound, "approval")
	}
	rec, err := decodeRecord(rows[0])
	if err != nil {
		return record{}, internal("decode", err)
	}
	if err := CanDecide(dec, rec.subject(), withPasskey); err != nil {
		return record{}, err
	}
	return rec, nil
}

func (s *Service) deny(ctx context.Context, dec Decider, in core.DecisionInput) error {
	wsp := dec.Principal.Workspace
	now := s.now()
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		for _, id := range in.IDs {
			rec, err := lockOpen(ctx, q, dec, id, false)
			if err != nil {
				return err
			}
			if rec.ctx.ServiceQuestion && len(in.IDs) != 1 {
				return kelso.New(problem.NotGroupable, "a service question is decided on its own")
			}
			switch {
			case rec.due(now) || rec.status() == core.ApprovalExpired:
				return kelso.New(problem.ApprovalExpired, string(id))
			case rec.status() != core.ApprovalPending:
				return kelso.New(problem.ApprovalClosed, string(rec.status()))
			}
			declined, err := s.declineService(ctx, q, rec)
			if err != nil {
				return err
			}
			if err := s.end(ctx, q, rec, core.ApprovalDenied, "", "denied", now); err != nil {
				return err
			}
			if err := s.insertDecision(ctx, q, rec, dec, in, nil, nil, nil); err != nil {
				return err
			}
			entry := decidedEntry(rec, dec.User, VerdictDeny, nil, nil, nil, now)
			if err := s.serviceDecisionAudit(ctx, q, rec, declined.Nonce, &entry); err != nil {
				return err
			}
			if err := s.cfg.Audit.Append(ctx, q, entry); err != nil {
				return err
			}
		}
		return nil
	})
}

// verifyEvidence decodes approval evidence for dec, has the evidence verifier check it as the decision's evidence set
// (Config.Verifier; the passkey check by default), and returns it with the statement it confirms.
func (s *Service) verifyEvidence(ctx context.Context, dec Decider, raw []byte) (evidence.Evidence, evidence.Verified, error) {
	ev, err := evidence.DecodeEvidence(raw)
	if err != nil {
		return evidence.Evidence{}, evidence.Verified{}, invalid("evidence")
	}
	// One touch over a batch is submitted once; the index is per item (set when each item is recorded), so a batch
	// submitted without one is read as a batch.
	if ev.I == nil {
		if _, err := evidence.DecodeBatch(ev.ST); err == nil {
			zero := uint(0)
			ev.I = &zero
		}
	}
	v, err := statementOf(ev)
	if err != nil {
		return evidence.Evidence{}, evidence.Verified{}, errBadEvidence()
	}
	if core.UserID(dec.Principal.Root()) != dec.User {
		return evidence.Evidence{}, evidence.Verified{}, errBadEvidence()
	}
	if _, err := s.verifier().Verify(ctx, dec.Principal, ev.ST, evidence.Challenge(ev.ST),
		evidence.DecisionEvidence{{WebAuthn: &ev}}); err != nil {
		return evidence.Evidence{}, evidence.Verified{}, err
	}
	return ev, v, nil
}

// statementOf decodes the statement or batch item the evidence names (as evidence.VerifyAssertion does, without
// the signature, which the verifier checks).
func statementOf(ev evidence.Evidence) (evidence.Verified, error) {
	v := evidence.Verified{Who: ev.Who}
	if ev.I == nil {
		st, err := evidence.DecodeStatement(ev.ST)
		if err != nil {
			return v, err
		}
		v.Statement = st
		return v, nil
	}
	b, err := evidence.DecodeBatch(ev.ST)
	if err != nil {
		return v, err
	}
	if *ev.I >= uint(len(b.Items)) {
		return v, errors.New("batch index out of range")
	}
	v.InBatch, v.Batch, v.Index, v.Statement = true, b, int(*ev.I), b.Items[*ev.I]
	return v, nil
}

// passkey returns the registered key of a credential: through the passkey directory when there is one (only a passkey
// whose provenance reaches wsp), else through PasskeyKeys.
func (s *Service) passkey(ctx context.Context, wsp core.WorkspaceID, cred []byte) (core.PasskeyKey, error) {
	if s.cfg.Directory != nil {
		r, err := s.cfg.Directory.Credential(ctx, wsp, cred)
		return r.PasskeyKey, err
	}
	return s.cfg.Passkeys.PublicKey(ctx, wsp, cred)
}

// items maps each approval id of in to its statement item and batch index.
func items(v evidence.Verified, list []core.ApprovalID) (map[core.ApprovalID]int, error) {
	out := map[core.ApprovalID]int{}
	if !v.InBatch {
		if len(list) != 1 || string(list[0]) != v.Statement.Aid {
			return nil, kelso.New(problem.Conflict, "the statement is for another approval")
		}
		out[list[0]] = 0
		return out, nil
	}
	for _, id := range list {
		idx := slices.IndexFunc(v.Batch.Items, func(st evidence.Statement) bool { return st.Aid == string(id) })
		if idx < 0 {
			return nil, kelso.New(problem.Conflict, "the statement is for another approval")
		}
		out[id] = idx
	}
	return out, nil
}

func (s *Service) approve(ctx context.Context, dec Decider, in core.DecisionInput) error {
	wsp := dec.Principal.Workspace
	if in.ChallengeID == "" || len(in.Evidence) == 0 { // the confirmer checks the id's form
		return invalid("evidence and challenge_id are required to approve or answer")
	}
	ev, v, err := s.verifyEvidence(ctx, dec, in.Evidence)
	if err != nil {
		return err
	}
	idx, err := items(v, in.IDs)
	if err != nil {
		return err
	}
	for _, id := range in.IDs {
		if err := s.stillResolved(ctx, dec, id); err != nil {
			return err
		}
	}
	bound := evidence.Challenge(ev.ST)
	now := s.now()
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		spent, err := s.confirmer().Spend(ctx, q, dec.Principal, core.ConfirmChallengeID(in.ChallengeID), core.ConfirmApproval, bound)
		if kelso.CodeOf(err) == problem.NotFound {
			return kelso.New(problem.ApprovalClosed, "statement challenge used or expired")
		}
		if err != nil {
			return err
		}
		// Every evidence the challenge was confirmed with is the decider's own: a passkey or a link of another user
		// never decides for the caller, so quorum counts the people who confirmed.
		for _, e := range spent {
			if e.User != "" && e.User != dec.User {
				return errBadEvidence()
			}
		}
		for _, id := range in.IDs {
			i := idx[id]
			item := v.Statement
			if v.InBatch {
				item = v.Batch.Items[i]
			}
			if err := s.approveOne(ctx, q, dec, in, ev, item, i, v.InBatch, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) approveOne(ctx context.Context, q *store.Queries, dec Decider, in core.DecisionInput, ev evidence.Evidence,
	item evidence.Statement, i int, inBatch bool, now time.Time) error {
	wsp := dec.Principal.Workspace
	rec, err := lockOpen(ctx, q, dec, core.ApprovalID(item.Aid), true)
	if err != nil {
		return err
	}
	switch {
	case rec.due(now) || rec.status() == core.ApprovalExpired:
		return kelso.New(problem.ApprovalExpired, item.Aid)
	case rec.status() == core.ApprovalApproved:
		live, err := q.ApprovalLiveStatement(ctx, string(wsp), item.Aid)
		if err != nil {
			return internal("live statement", err)
		}
		if len(live) > 0 && live[0].Exp.After(now) {
			return kelso.New(problem.ApprovalClosed, "already approved")
		}
	case rec.status() != core.ApprovalPending:
		return kelso.New(problem.ApprovalClosed, string(rec.status()))
	}
	if rec.ctx.ServiceQuestion && inBatch {
		return kelso.New(problem.NotGroupable, "a service question is decided on its own")
	}
	if err := rec.fits(in.Verdict); err != nil {
		return err
	}
	if rec, err = s.serviceDecisionRecord(ctx, q, dec.Principal, rec, item, true); err != nil {
		return err
	}
	if !matches(item, rec) {
		return kelso.New(problem.Conflict, "the statement does not match the approval")
	}
	if err := approvable(ctx, q, rec); err != nil { // somebody may have withdrawn since the statement was made
		return err
	}
	rows, err := q.ApprovalGetStatement(ctx, string(wsp), item.Aid, item.Nonce)
	if err != nil {
		return internal("get statement", err)
	}
	if len(rows) == 0 || !bytes.Equal(rows[0].Statement, ev.ST) || rows[0].BrokerID != item.Brk {
		return kelso.New(problem.Conflict, "unknown statement")
	}
	switch row := rows[0]; {
	case row.ConsumedAt != nil:
		return kelso.New(problem.ApprovalClosed, "statement already used")
	case !row.Exp.After(now):
		return kelso.New(problem.ApprovalExpired, "statement expired; sign a new one")
	}
	n, err := q.ApprovalConsumeStatement(ctx, now, string(wsp), item.Aid, item.Nonce)
	if err != nil {
		return internal("consume statement", err)
	}
	if n != 1 {
		return kelso.New(problem.ApprovalClosed, "statement already used")
	}
	one := ev
	if inBatch {
		u := uint(i)
		one.I = &u
	}
	encEv, err := one.Encode()
	if err != nil {
		return internal("encode evidence", err)
	}
	if err := s.chooseServiceAnswer(ctx, q, rec, item.Nonce); err != nil {
		return err
	}
	if err := s.insertDecision(ctx, q, rec, dec, in, ev.ST, encEv, ev.Cred); err != nil {
		return err
	}
	brk := item.Brk
	if rec.status() == core.ApprovalPending {
		decs, err := q.ApprovalDecisions(ctx, string(wsp), item.Aid)
		if err != nil {
			return internal("decisions", err)
		}
		if rec.approvals(decs) >= int(rec.row.Quorum) {
			if n, err := q.ApprovalApprove(ctx, now, &brk, string(wsp), item.Aid); err != nil || n != 1 {
				return internal("approve", errorOr(err, "no row"))
			}
		}
	} else if n, err := q.ApprovalRetouch(ctx, &brk, string(wsp), item.Aid); err != nil || n != 1 {
		return internal("retouch", errorOr(err, "no row"))
	}
	e := decidedEntry(rec, dec.User, in.Verdict, ev.ST, encEv, ev.Cred, now)
	e.Fields["method"] = string(core.ConfirmPasskey) // the method the person confirmed in (ADR-0027 §1)
	if err := s.serviceDecisionAudit(ctx, q, rec, item.Nonce, &e); err != nil {
		return err
	}
	return s.appendDecision(ctx, q, e, inBatch)
}

// appendDecision logs a decision in the transaction that takes it. An entry too large to hold its evidence whole undoes the
// decision, because the log could never prove it.
func (s *Service) appendDecision(ctx context.Context, q *store.Queries, e core.AuditEntry, inBatch bool) error {
	err := s.cfg.Audit.Append(ctx, q, e)
	if errors.Is(err, tlog.ErrEntryTooLarge) {
		detail := "the decision's evidence is too large for the audit log, so nothing was decided"
		if inBatch {
			detail += ": choose fewer"
		}
		return invalid(detail)
	}
	return err
}

func (s *Service) insertDecision(ctx context.Context, q *store.Queries, rec record, dec Decider, in core.DecisionInput,
	st, ev, cred []byte) error {
	return s.insertDecisionVia(ctx, q, rec, dec, in, st, ev, cred, "", nil)
}

// insertDecisionVia is insertDecision for a decision a client app made for dec's user with the step-up methods amr
// (35 Client approvals); app "" is kelso's own page.
func (s *Service) insertDecisionVia(ctx context.Context, q *store.Queries, rec record, dec Decider, in core.DecisionInput,
	st, ev, cred []byte, app core.AppID, amr []string) error {
	var comment *string
	if in.Comment != "" {
		c := in.Comment
		comment = &c
	}
	var ms *int32
	if in.PreviewMS > 0 {
		v := int32(min(in.PreviewMS, 1<<30))
		ms = &v
	}
	verdict := in.Verdict
	level := dec.Principal.Level
	if level == "" {
		level = core.LevelStandard
	}
	if err := q.ApprovalInsertDecision(ctx, store.ApprovalInsertDecisionParams{
		WorkspaceID: rec.row.WorkspaceID, ID: ids.New(ids.PrefixApprovalDec), ApprovalID: rec.row.ID,
		ByPrincipal: string(dec.User), Level: string(level), Verdict: verdict, Comment: comment, Statement: st,
		Evidence: ev, CredentialID: cred, PreviewOpened: in.PreviewSeen, PreviewMs: ms, Now: s.now(),
		ViaApp: strOrNil(string(app)), StepUp: amr,
	}); err != nil {
		return internal("insert decision", err)
	}
	return nil
}

// decidedEntry builds the approval.decided audit entry (08 Evidence, 12 What is logged) with the audit package's
// ApprovalDecided, so its members and encodings are the ones `kelso audit verify-approval` (pkg/tlog) reads:
// evidence as the exact bytes (standard base64 in the JSON entry; the statement is inside), credential_id as base64url
// without padding (audit.CredentialKey, as in passkey.registered). The decider is the human user, which the
// evidence's who names. The call, chain, connection and op are added. A deny carries no statement or evidence.
func decidedEntry(rec record, decider core.UserID, verdict string, st, ev, cred []byte, at time.Time) core.AuditEntry {
	extra := rec.logged(map[string]any{
		"call": rec.row.CallID, "chain": rec.row.Chain, "connection": string(rec.connection()), "op": rec.row.Op,
	})
	if rec.ctx.Floor && st != nil {
		extra["floor"] = true // as the statement says (ADR-0027 §7); offline verification checks they agree
	}
	return audit.ApprovalDecided(rec.workspace(), rec.id(), core.PrincipalID(decider), verdict, st, ev, cred, at, extra)
}

// Cancel implements core.ApprovalService: the requester's chain, or anyone who may decide it, cancels a pending
// approval. Its sealed input is deleted.
func (s *Service) Cancel(ctx context.Context, p core.Principal, id core.ApprovalID, reason string) (core.Approval, error) {
	rec, _, err := s.load(ctx, p.Workspace, id)
	if err != nil {
		return core.Approval{}, err
	}
	allowed := canCancelAsRequester(p, rec.subject())
	if !allowed {
		if d, err := ResolveDecider(p); err == nil && CanDecide(d, rec.subject(), false) == nil {
			allowed = true
		}
	}
	if !allowed {
		if v, _ := see(p, rec, s.clientGrant(ctx, p)); !v {
			return core.Approval{}, kelso.New(problem.NotFound, "approval")
		}
		return core.Approval{}, kelso.New(problem.InsufficientScope, "cancel")
	}
	if err := s.cancel(ctx, p.Workspace, id, string(p.ID), core.AppID(p.App), reason); err != nil {
		return core.Approval{}, err
	}
	v, err := s.View(ctx, p, id)
	return v.Approval, err
}

// Withdraw cancels a pending approval on the gateway's own account (08 State machine: the requester's chain was
// revoked, or the policy no longer asks). by names the cause in the audit entry ("system", a family id, …).
func (s *Service) Withdraw(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, by, reason string) (core.Approval, error) {
	if _, _, err := s.load(ctx, wsp, id); err != nil {
		return core.Approval{}, err
	}
	if err := s.cancel(ctx, wsp, id, by, "", reason); err != nil {
		return core.Approval{}, err
	}
	return s.Get(ctx, wsp, id)
}

// WithdrawAll cancels those of the approvals ids that still wait, on the gateway's own account. One that fails doesn't keep the
// others.
func (s *Service) WithdrawAll(ctx context.Context, wsp core.WorkspaceID, ids []string, by, reason string) error {
	var errs []error
	for _, id := range ids {
		if err := s.cancel(ctx, wsp, core.ApprovalID(id), by, "", reason); err != nil && kelso.CodeOf(err) != problem.ApprovalClosed {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// cancel ends a pending approval as cancelled. The reason is stored as given (truncated); it is escaped when shown.
// app is the app that cancelled through its own token or an agent it minted (by is then its user or agent), so the
// audit entry and the event name it.
func (s *Service) cancel(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, by string, app core.AppID, reason string) error {
	return s.cancelIn(ctx, wsp, id, by, app, codeCancelled, reason, core.ApprovalPending)
}

// codeCancelled is the result code of an approval that someone cancelled.
const codeCancelled = "cancelled"

// cancelIn is cancel for an approval in one of the statuses in, with the code its result says.
func (s *Service) cancelIn(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, by string, app core.AppID, code, reason string, in ...core.ApprovalStatus) error {
	reason = truncate(reason, MaxReasonBytes)
	now := s.now()
	var aud core.Audience
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return internal("lock approval", err)
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "approval")
		}
		rec, err := decodeRecord(rows[0])
		if err != nil {
			return internal("decode", err)
		}
		if !slices.Contains(in, rec.status()) || rec.due(now) {
			return kelso.New(problem.ApprovalClosed, string(rec.status()))
		}
		if err := s.end(ctx, q, rec, core.ApprovalCancelled, code, reason, now); err != nil {
			return err
		}
		aud = rec.audience()
		f := rec.logged(map[string]any{"approval": string(id), "by": by, "reason": reason, "op": rec.row.Op,
			"connection": string(rec.connection()), "call": rec.row.CallID})
		if app != "" {
			f["app"] = string(app)
		}
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditApproval, Event: EventCancelled,
			Time: now, Fields: f})
	})
	if err != nil {
		return err
	}
	s.notify(id)
	data := map[string]any{"by": cancelledBy(by)}
	if app != "" {
		data["app"] = string(app)
	}
	s.emit(ctx, wsp, aud, SystemCancelled, id, data)
	return nil
}

// cancelledBy is who cancelled, as the cancelled event names it: a principal id as is, the gateway's own causes
// ("system", a family id) as "system".
func cancelledBy(by string) string {
	switch core.PrincipalID(by).Kind() {
	case ids.KindUser, ids.KindAgent, ids.KindDevice, ids.KindApp, ids.KindService:
		return by
	}
	return "system"
}

// truncate cuts s to at most n bytes at a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func errorOr(err error, msg string) error {
	if err != nil {
		return err
	}
	return kelso.New(problem.Internal, msg)
}
