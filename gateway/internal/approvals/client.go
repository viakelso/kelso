package approvals

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// Client approvals (docs/design/35-client-approvals.md): a registered app whose admin turned on
// signed_approval_decisions approves or rejects a held call for the person it acts for. Its own token for the
// person builds kelso's statement for the approval (ClientStatement); after its own step-up of the person it sends
// a decision signed with its registered key over the statement's hash (ClientDecide); a reject needs no statement. The person decides: every
// eligibility check of kelso's page applies to them, and the decision is recorded as theirs, through the app.

var _ core.ClientApprovalService = (*Service)(nil)

// Client-approval refusals the policy asks for (problem client_approval_refused).
const (
	RefusedKelsoPage = "kelso_page" // the approver spec keeps the approval on kelso's page (kelso_page_only)
	RefusedStepUp    = "step_up"    // the step-up the client reported isn't one the spec accepts (client_step_up)
)

// DetailReplayed is client_decision_invalid's detail for a decision whose jti was used before.
const DetailReplayed = "replayed"

// DetailTooLarge is invalid_input's detail for a request whose statement the audit log couldn't hold: an app can only
// reject it, without a statement.
const DetailTooLarge = "too_large"

// ResolveClientDecider returns the person a client app decides for (35 Client approvals, Verification 1): p is the
// app's own token for a user (the app set, the user its subject, no agent in between), holding approvals:decide and
// DPoP-bound. Anything else is insufficient_scope.
func ResolveClientDecider(p core.Principal) (Decider, error) {
	root := p.Root()
	if p.App == "" || root.Kind() != ids.KindUser || p.ID != root || len(p.Chain.IDs) != 1 || p.WebSession != "" ||
		!p.DPoP {
		return Decider{}, kelso.New(problem.InsufficientScope, "a client app's own token for a person decides here")
	}
	if !p.HasScope(core.ScopeApprovalsDecide) {
		return Decider{}, core.MissingScope(p, core.ScopeApprovalsDecide)
	}
	return Decider{User: core.UserID(root), Principal: p}, nil
}

// clientGrant is what a client decider's app may do now (35 Eligibility). decide: signed_approval_decisions on and
// approvals:decide in the app's scopes; all: that, and approvals:read_all in the token and in the app's scopes, so
// the app reads and decides every approval its person may decide. A token outlives a change of the app (the setting
// or its scopes), so both are read from the app on every use, never from the token alone.
type clientGrant struct {
	decide, all bool
}

// grantOf is p's grant through its app a, which has the setting on.
func grantOf(p core.Principal, a core.AppClient) clientGrant {
	decide := slices.Contains(a.Scopes, core.ScopeApprovalsDecide)
	return clientGrant{decide: decide,
		all: decide && p.HasScope(core.ScopeApprovalsReadAll) && slices.Contains(a.Scopes, core.ScopeApprovalsReadAll)}
}

// clientGrant is p's grant now: none when p isn't a client decider (ResolveClientDecider) or its app doesn't have
// the setting on.
func (s *Service) clientGrant(ctx context.Context, p core.Principal) clientGrant {
	g, _ := s.clientGrantIn(ctx, nil, p)
	return g
}

// clientGrantIn is clientGrant reading the app in q (nil: a transaction of its own); an error is one reading it,
// never a disabled app.
func (s *Service) clientGrantIn(ctx context.Context, q *store.Queries, p core.Principal) (clientGrant, error) {
	if _, err := ResolveClientDecider(p); err != nil || s.cfg.Clients == nil {
		return clientGrant{}, nil
	}
	// Delivery already verified this asserted principal against the live ceiling. Reading it avoids an identity
	// transaction inside the delivery's workspace transaction.
	if q != nil && p.ActingUser != nil && p.Ceiling != nil {
		return grantOf(p, core.AppClient{Scopes: p.Ceiling.Scopes}), nil
	}
	a, err := s.cfg.Clients.DecisionClient(ctx, q, p.Workspace, core.AppID(p.App))
	switch {
	case err == nil:
		return grantOf(p, a), nil
	case kelso.CodeOf(err) == problem.ClientApprovalDisabled, kelso.CodeOf(err) == problem.NotFound:
		return clientGrant{}, nil
	}
	return clientGrant{}, err
}

// decidingClient reads p's app for a decision or a statement: client_approval_disabled without the setting, and
// insufficient_scope when approvals:decide is no longer in the app's scopes.
func (s *Service) decidingClient(ctx context.Context, cl core.ClientDecisions, p core.Principal) (clientGrant, error) {
	a, err := cl.DecisionClient(ctx, nil, p.Workspace, core.AppID(p.App))
	if err != nil {
		return clientGrant{}, err
	}
	g := grantOf(p, a)
	if !g.decide {
		return g, core.MissingScope(p, core.ScopeApprovalsDecide)
	}
	return g, nil
}

// InboxVisible implements events.ApprovalVisibility: whether app reader p sees approval id now through its approval
// inbox (approvals:read_all with the setting on, and an approval its person may decide; 35 Client approvals), read
// in q, the delivery's transaction. An approval that is gone isn't seen.
func (s *Service) InboxVisible(ctx context.Context, q *store.Queries, p core.Principal, id core.ApprovalID) (bool, error) {
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return false, nil
	}
	if g, err := s.clientGrantIn(ctx, q, p); !g.all || err != nil {
		return false, err
	}
	rows, err := q.ApprovalGet(ctx, string(p.Workspace), string(id))
	if err != nil {
		return false, internal("get", err)
	}
	if len(rows) == 0 {
		return false, nil
	}
	rec, err := decodeRecord(rows[0])
	if err != nil {
		return false, internal("decode", err)
	}
	d, err := ResolveClientDecider(p)
	if err != nil {
		return false, nil
	}
	return clientMayDecide(d, rec.subject(), true, true) == nil, nil
}

// inboxAudience widens aud, an approval event's audience, to the approval inboxes that may see it (35 Client
// approvals): the subscriptions of the apps with approvals:read_all and the setting on (InboxClients), owned by a
// person who may decide the approval as the resolver names them now (any person without a resolver or a rule).
// They get the event with visibility scope approvals:read_all, and delivery asks InboxVisible for each reader, so
// this only narrows where it is queued. A failure leaves aud as it is: the event stays best effort.
func (s *Service) inboxAudience(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, aud core.Audience) core.Audience {
	if s.cfg.Clients == nil || aud.Reach != nil {
		return aud
	}
	clients, err := s.cfg.Clients.InboxClients(ctx, wsp)
	if err != nil || len(clients) == 0 {
		return aud
	}
	var users []core.UserID
	if s.cfg.Approvers != nil {
		var rec record
		err := s.tx(ctx, wsp, func(q *store.Queries) error {
			rows, err := q.ApprovalGet(ctx, string(wsp), string(id))
			if err != nil || len(rows) == 0 {
				return errors.Join(err, errBadRecord)
			}
			rec, err = decodeRecord(rows[0])
			return err
		})
		if err != nil {
			return aud
		}
		if rec.ctx.Rule != nil {
			if users, err = s.resolveFor(ctx, wsp, core.ConnectionID(rec.connection()), rec.row.Op, rec.chain(), *rec.ctx.Rule); err != nil || len(users) == 0 {
				return aud
			}
		}
	}
	aud.Reach = func(root core.PrincipalID, client string) bool {
		return root.Kind() == ids.KindUser && slices.Contains(clients, client) &&
			(users == nil || slices.Contains(users, core.UserID(root)))
	}
	aud.ReachScope = core.ScopeApprovalsReadAll
	return aud
}

// clientMayDecide reports whether a client decider may decide sub (35 Eligibility): only an approval the app reads in
// full, and only one the person may decide as on kelso's page (CanDecide). The app reads its own requests for the
// person (visibleAsRequester) and, with approvals:read_all (all), every approval the person may decide; never
// another person's. An approval the app can't read is not_found, as to GET, so the app never decides blind nor
// learns that the approval exists.
func clientMayDecide(dec Decider, sub Subject, approve, all bool) error {
	switch {
	case visibleAsRequester(dec.Principal, sub):
		return CanDecide(dec, sub, approve)
	case all && CanDecide(dec, sub, approve) == nil:
		return nil
	}
	return kelso.New(problem.NotFound, "approval")
}

// clientPolicy checks what the approval asks of a client's decision (35 Policy). amr nil checks only
// kelso_page_only (a statement is built before the step-up, and a reject needs no particular step-up). Under the
// floor (human_only: a human confirms) an approve must report a step-up of the person: ["none"] says none happened.
func clientPolicy(spec core.ApproverSpec, floor bool, amr []string) error {
	if spec.KelsoPageOnly {
		return kelso.New(problem.ClientApprovalRefused, RefusedKelsoPage)
	}
	if amr == nil {
		return nil
	}
	if (floor || spec.HumanOnly) && slices.Equal(amr, []string{core.StepUpNone}) {
		return kelso.New(problem.ClientApprovalRefused, RefusedStepUp)
	}
	if len(spec.ClientStepUp) > 0 &&
		!slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(spec.ClientStepUp, m) }) {
		return kelso.New(problem.ClientApprovalRefused, RefusedStepUp)
	}
	return nil
}

// clients returns the configured verifier of client decisions; without one, no app has the setting.
func (s *Service) clients() (core.ClientDecisions, error) {
	if s.cfg.Clients == nil {
		return nil, kelso.New(problem.ClientApprovalDisabled, "")
	}
	return s.cfg.Clients, nil
}

// ClientStatement implements core.ClientApprovalService: the statement of one approval, built as Statement builds
// one for kelso's page (broker now, iat now, exp at most StatementLifetime later and never past the approval's
// expiry, a fresh nonce) and stored, without a WebAuthn challenge.
func (s *Service) ClientStatement(ctx context.Context, p core.Principal, id core.ApprovalID) (core.ClientStatement, error) {
	dec, err := ResolveClientDecider(p)
	if err != nil {
		return core.ClientStatement{}, err
	}
	cl, err := s.clients()
	if err != nil {
		return core.ClientStatement{}, err
	}
	g, err := s.decidingClient(ctx, cl, p)
	if err != nil {
		return core.ClientStatement{}, err
	}
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return core.ClientStatement{}, kelso.New(problem.NotFound, "approval")
	}
	if err := s.expireIfDue(ctx, p.Workspace, id); err != nil {
		return core.ClientStatement{}, err
	}
	rec, _, err := s.load(ctx, p.Workspace, id)
	if err != nil {
		return core.ClientStatement{}, err
	}
	if err := clientMayDecide(dec, rec.subject(), true, g.all); err != nil {
		return core.ClientStatement{}, err
	}
	if err := s.resolvedNow(ctx, nil, dec, rec); err != nil {
		return core.ClientStatement{}, err
	}
	if err := clientPolicy(rec.spec, rec.ctx.Floor, nil); err != nil {
		return core.ClientStatement{}, err
	}
	now := s.now()
	if err := s.openForTouch(ctx, rec, now); err != nil {
		return core.ClientStatement{}, err
	}
	if rec, err = s.prepareServiceRecord(ctx, p, rec); err != nil {
		return core.ClientStatement{}, err
	}
	brk, err := s.statementBroker(ctx, p.Workspace, []record{rec})
	if err != nil {
		return core.ClientStatement{}, err
	}
	iat := now.Truncate(time.Second)
	exp := iat.Add(StatementLifetime)
	if e := rec.row.ExpiresAt.Truncate(time.Second); e.Before(exp) {
		exp = e
	}
	if !exp.After(now) {
		return core.ClientStatement{}, kelso.New(problem.ApprovalExpired, "approval")
	}
	item, err := statementFor(rec, brk, iat, exp)
	if err != nil {
		return core.ClientStatement{}, internal("build statement", err)
	}
	st, err := item.Encode()
	if err != nil {
		return core.ClientStatement{}, internal("encode statement", err)
	}
	if fitsAlone(st, false) != nil {
		return core.ClientStatement{}, invalid(DetailTooLarge)
	}
	err = s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if err := q.ApprovalInsertStatement(ctx, store.ApprovalInsertStatementParams{
			WorkspaceID: string(p.Workspace), ApprovalID: item.Aid, Nonce: item.Nonce, Statement: st, BrokerID: string(brk),
			Iat: iat, Exp: exp, N: int32(item.N), //nolint:gosec // n ≤ 1000
			ClientApp: &p.App, ClientUser: (*string)(&dec.User),
		}); err != nil {
			return internal("insert statement", err)
		}
		return s.insertServiceAnswer(ctx, q, rec, item)
	})
	if err != nil {
		return core.ClientStatement{}, err
	}
	return core.ClientStatement{Approval: id, Statement: st, Hash: sha256.Sum256(st), Broker: brk, ExpiresAt: exp}, nil
}

// ClientDecide implements core.ClientApprovalService (35 Verification): the caller, the app's setting and the
// signed decision (Config.Clients), the person's eligibility as on kelso's page, what the policy asks of a client's
// decision, and then, in one transaction with the approval locked, the statement the decision names (a reject may
// name none), the jti spent once, the statement consumed, the decision recorded through the app and the approval.decided entry. An approve
// that reaches the quorum makes the approval approved, to execute as after a passkey approval; a reject denies it.
func (s *Service) ClientDecide(ctx context.Context, p core.Principal, id core.ApprovalID, compact string) (core.Approval, error) {
	a, err := s.clientDecide(ctx, p, id, compact)
	if err != nil {
		s.ClientRefused(ctx, p, id, err)
	}
	return a, err
}

// AuditClientRefused is the audit event of a client decision kelso refused (35 Audit): an invalid decision (a bad
// signature, a key the app doesn't have, claims that don't fit, a stale decision or step-up, a replay), a body the
// route doesn't take, a statement that isn't the approval's, an approval no longer open, a person who may not decide
// it, or a decision the policy keeps on kelso's page. From the app's own DPoP-bound token, each is a sign of a key
// mismatch, a compromise, a broken client or a race the app should see.
const AuditClientRefused = "approval.client_refused"

// ClientRefused implements core.ClientApprovalService: it records err, a refusal of p's app's decision on approval
// id, as approval.client_refused with the problem and its detail as the reason. A caller that isn't an app's token
// sent no client decision, and an internal error is no refusal: neither is recorded. The entry is best-effort, as
// the lifecycle events are: the refusal stands either way.
func (s *Service) ClientRefused(ctx context.Context, p core.Principal, id core.ApprovalID, err error) {
	var ke *kelso.Error
	if p.App == "" || !errors.As(err, &ke) || ke.Code == problem.Internal {
		return
	}
	reason := ke.Detail
	if reason == "" {
		reason = string(ke.Code)
	}
	f := map[string]any{"decider": string(p.ID), "app": p.App, "problem": string(ke.Code), "reason": reason}
	audit.AddAccess(f, p.Access)
	if ids.Check(ids.PrefixApproval, string(id)) == nil {
		f["approval"] = string(id) // a malformed id from the path isn't logged
	}
	e := core.AuditEntry{Workspace: p.Workspace, Kind: core.AuditApproval, Event: AuditClientRefused, Time: s.now(), Fields: f}
	_ = audit.Refused(ctx, p.Workspace, e.Kind, func(ctx context.Context) error {
		return s.tx(ctx, p.Workspace, func(q *store.Queries) error { return s.cfg.Audit.Append(ctx, q, e) })
	})
}

func (s *Service) clientDecide(ctx context.Context, p core.Principal, id core.ApprovalID, compact string) (core.Approval, error) {
	dec, err := ResolveClientDecider(p)
	if err != nil {
		return core.Approval{}, err
	}
	cl, err := s.clients()
	if err != nil {
		return core.Approval{}, err
	}
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return core.Approval{}, kelso.New(problem.NotFound, "approval")
	}
	g, err := s.decidingClient(ctx, cl, p)
	if err != nil {
		return core.Approval{}, err
	}
	app := core.AppID(p.App)
	cd, err := cl.VerifyDecision(ctx, p.Workspace, app, compact, core.ClientDecisionWant{User: dec.User, Approval: id})
	if err != nil {
		return core.Approval{}, err
	}
	if err := s.expireIfDue(ctx, p.Workspace, id); err != nil {
		return core.Approval{}, err
	}
	rec, _, err := s.load(ctx, p.Workspace, id)
	if err != nil {
		return core.Approval{}, err
	}
	approve, verdict := true, cd.Decision
	if verdict != VerdictApprove && verdict != VerdictAnswer {
		approve, verdict = false, VerdictDeny
	}
	if err := clientMayDecide(dec, rec.subject(), approve, g.all); err != nil {
		return core.Approval{}, err
	}
	if err := rec.fits(verdict); err != nil {
		return core.Approval{}, err
	}
	if err := s.resolvedNow(ctx, nil, dec, rec); err != nil {
		return core.Approval{}, err
	}
	// A reject needs no particular step-up, as on kelso's page; kelso_page_only still keeps the approval there.
	amr := cd.AMR
	if !approve {
		amr = nil
	}
	if err := clientPolicy(rec.spec, rec.ctx.Floor, amr); err != nil {
		return core.Approval{}, err
	}
	if cd.Spend != nil {
		if err := cd.Spend(ctx); err != nil {
			return core.Approval{}, err
		}
	}
	err = s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		return s.clientDecideTx(ctx, q, dec, id, cd, verdict)
	})
	if err != nil {
		return core.Approval{}, err
	}
	s.notify(id)
	r, decs, err := s.load(ctx, p.Workspace, id)
	if err != nil {
		return core.Approval{}, err
	}
	s.emit(ctx, p.Workspace, r.audience(), SystemDecided, id, map[string]any{"verdict": verdict})
	return s.shown(ctx, r.view(decs, true))
}

// clientDecideTx is ClientDecide's transaction.
func (s *Service) clientDecideTx(ctx context.Context, q *store.Queries, dec Decider, id core.ApprovalID,
	cd core.ClientDecision, verdict string) error {
	wsp := dec.Principal.Workspace
	now := s.now()
	rec, err := lockOpen(ctx, q, dec, id, verdict != VerdictDeny)
	if err != nil {
		return err
	}
	if err := s.resolvedNow(ctx, q, dec, rec); err != nil {
		return err
	}
	switch {
	case rec.due(now) || rec.status() == core.ApprovalExpired:
		return kelso.New(problem.ApprovalExpired, string(id))
	case rec.status() == core.ApprovalApproved && verdict != VerdictDeny:
		live, err := q.ApprovalLiveStatement(ctx, string(wsp), string(id))
		if err != nil {
			return internal("live statement", err)
		}
		if len(live) > 0 && live[0].Exp.After(now) {
			return kelso.New(problem.ApprovalClosed, "already approved")
		}
	case rec.status() != core.ApprovalPending:
		return kelso.New(problem.ApprovalClosed, string(rec.status()))
	}
	if cd.StatementHash == nil && verdict != VerdictDeny {
		return kelso.New(problem.Conflict, "statement")
	}
	if verdict != VerdictDeny {
		if err := approvable(ctx, q, rec); err != nil { // as in approveOne
			return err
		}
	}
	var (
		row  store.ApprovalStatement // empty for a reject that names no statement
		item evidence.Statement
	)
	if cd.StatementHash != nil {
		if row, item, err = s.clientStatement(ctx, q, dec.Principal, rec, cd.App, dec.User, cd.StatementHash, now, verdict != VerdictDeny); err != nil {
			return err
		}
	}
	n, err := q.AppSpendClientJTI(ctx, string(wsp), string(cd.App), cd.JTIHash, cd.Expiry)
	switch {
	case err != nil:
		return internal("spend jti", err)
	case n == 0:
		return kelso.New(problem.ClientDecisionInvalid, DetailReplayed)
	}
	if cd.StatementHash != nil {
		if n, err := q.ApprovalConsumeStatement(ctx, now, string(wsp), item.Aid, item.Nonce); err != nil {
			return internal("consume statement", err)
		} else if n != 1 {
			return kelso.New(problem.ApprovalClosed, "statement already used")
		}
	}
	chosenNonce := item.Nonce
	if verdict == VerdictDeny {
		declined, err := s.declineService(ctx, q, rec)
		if err != nil {
			return err
		}
		chosenNonce = declined.Nonce
	} else if err := s.chooseServiceAnswer(ctx, q, rec, item.Nonce); err != nil {
		return err
	}
	in := core.DecisionInput{Verdict: verdict}
	if err := s.insertDecisionVia(ctx, q, rec, dec, in, row.Statement, []byte(cd.JWS), nil, cd.App,
		slices.Clone(cd.AMR)); err != nil {
		return err
	}
	if verdict == VerdictDeny {
		if err := s.end(ctx, q, rec, core.ApprovalDenied, "", "denied", now); err != nil {
			return err
		}
	} else {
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
	}
	entry := clientDecidedEntry(rec, dec.User, verdict, row.Statement, cd, now)
	if err := s.serviceDecisionAudit(ctx, q, rec, chosenNonce, &entry); err != nil {
		return err
	}
	return s.appendDecision(ctx, q, entry, false)
}

// clientStatement finds the statement of rec whose SHA-256 is hash: built by app for user (ClientStatement; never one
// kelso's page built, nor another app's or person's), unused, unexpired, and still describing the approval exactly.
func (s *Service) clientStatement(ctx context.Context, q *store.Queries, p core.Principal, rec record, app core.AppID, user core.UserID, hash []byte,
	now time.Time, checkPermission bool) (store.ApprovalStatement, evidence.Statement, error) {
	rows, err := q.ApprovalStatementsOf(ctx, rec.row.WorkspaceID, rec.row.ID)
	if err != nil {
		return store.ApprovalStatement{}, evidence.Statement{}, internal("statements", err)
	}
	for _, row := range rows {
		sum := sha256.Sum256(row.Statement)
		if subtle.ConstantTimeCompare(sum[:], hash) != 1 || row.ClientApp == nil || *row.ClientApp != string(app) ||
			row.ClientUser == nil || *row.ClientUser != string(user) {
			continue
		}
		switch {
		case row.BatchIndex != nil:
			return row, evidence.Statement{}, kelso.New(problem.Conflict, "statement")
		case row.ConsumedAt != nil:
			return row, evidence.Statement{}, kelso.New(problem.ApprovalClosed, "statement already used")
		case !row.Exp.After(now):
			return row, evidence.Statement{}, kelso.New(problem.ApprovalExpired, "statement expired; build a new one")
		}
		item, err := evidence.DecodeStatement(row.Statement)
		if err == nil {
			rec, err = s.serviceDecisionRecord(ctx, q, p, rec, item, checkPermission)
		}
		if err != nil || item.Aid != rec.row.ID || item.Brk != row.BrokerID || !matches(item, rec) {
			return row, evidence.Statement{}, kelso.New(problem.Conflict, "statement")
		}
		return row, item, nil
	}
	return store.ApprovalStatement{}, evidence.Statement{}, kelso.New(problem.Conflict, "statement")
}

// clientDecidedEntry is the approval.decided entry of a client's decision (35 Audit): the person as decider, the
// statement, no passkey evidence, and the client's decision with what verified it.
func clientDecidedEntry(rec record, user core.UserID, verdict string, st []byte, cd core.ClientDecision, at time.Time) core.AuditEntry {
	e := decidedEntry(rec, user, verdict, st, nil, nil, at)
	e.Fields["via"] = "client"
	e.Fields["app"] = string(cd.App)
	e.Fields["client_decision"] = cd.JWS
	e.Fields["client_key"] = map[string]any{"kid": cd.KeyID, "jkt": cd.KeyThumbprint, "jwk": cd.KeyJWK}
	e.Fields["amr"] = slices.Clone(cd.AMR)
	if !cd.AuthTime.IsZero() {
		e.Fields["auth_time"] = cd.AuthTime.UTC().Format(time.RFC3339)
	}
	return e
}

// clientDecisionCounts reports whether a recorded decision counts under spec at execution (08 rule 3: the policy now):
// a decision on kelso's page always; one a client app made only while the app may still decide
// (signed_approval_decisions on, approvals:decide in its scopes, the app active) and the spec accepts it (kelso_page_only, client_step_up).
func (s *Service) clientDecisionCounts(ctx context.Context, clients core.ClientDecisions, q *store.Queries, wsp core.WorkspaceID, d store.ApprovalDecision, spec core.ApproverSpec, floor bool) (bool, error) {
	if d.ViaApp == nil {
		return true, nil
	}
	if clientPolicy(spec, floor, d.StepUp) != nil || clients == nil {
		return false, nil
	}
	a, err := clients.DecisionClient(ctx, q, wsp, core.AppID(*d.ViaApp))
	switch {
	case err == nil:
		return slices.Contains(a.Scopes, core.ScopeApprovalsDecide), nil
	case kelso.CodeOf(err) == problem.ClientApprovalDisabled:
		return false, nil
	}
	return false, err
}

func strOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
