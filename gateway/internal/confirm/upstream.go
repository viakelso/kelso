package confirm

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/pkg/evidence"
)

// The upstream callback of a confirmation (ADR-0027 §2.4, §2.5). The relying party has checked the round trip
// (state, binder, iss, the code exchange, the ID token's signature, iss, aud, azp, exp, iat, the derived nonce, and
// acr_any/amr_any when configured). This checks what only the confirmation knows: the challenge is still open and of
// the current method, the token's (iss, sub) is the challenge user's link, auth_time is present, after the challenge
// (minus the skew) and strictly later than the link's last accepted one, and a password-only sign-in isn't accepted
// unless the workspace allows it. Then, in one transaction opened after every provider call: the challenge is spent
// (or, for a step-up, marked confirmed) with used_at IS NULL, the token joins the consumed set, the link's
// last_auth_at moves to auth_time, and the confirmed thing is done. Every refusal appends confirm.failed with its
// reason.

// refusal is a refused confirmation: the audit reason and the problem the browser gets. A refusal with cause set is
// no refusal but an error on the way there, returned as is and not logged as confirm.failed.
type refusal struct {
	reason string
	err    *kelso.Error
	cause  error
}

func broken(what string, err error) *refusal {
	return &refusal{err: kelso.New(problem.Internal, ""), cause: internal(what, err)}
}

func refuse(reason string, code kelso.Code, detail string) *refusal {
	return &refusal{reason: reason, err: kelso.New(code, detail)}
}

func (r *refusal) Error() string { return r.err.Error() }

// Complete is the callback hook (httpapi.Config.UpstreamConfirm) for an accepted round trip of purpose confirm. It
// starts no session.
func (s *Service) Complete(ctx context.Context, res upstream.Result, _ core.ClientInfo) (*core.SignedIn, error) {
	apr, pks, err := s.deps()
	if err != nil {
		return nil, err
	}
	now := s.now()
	ch, r := s.check(ctx, res, now)
	if r != nil {
		return nil, s.failed(ctx, res, r)
	}
	// The decider of an approval is the person whose web session started it, as that session stands now.
	var p core.Principal
	if ch.Purpose == string(core.ConfirmApproval) {
		if p, err = pks.SessionPrincipal(ctx, res.User, deref(ch.SessionID)); kelso.CodeOf(err) == problem.Unauthenticated {
			return nil, s.failed(ctx, res, refuse(audit.ConfirmFailedSession, problem.Unauthenticated,
				"the web session that started the confirmation has ended"))
		} else if err != nil {
			return nil, err
		}
	}
	tokenHash := sha256.Sum256([]byte(res.IDToken))
	var decided []core.ApprovalID
	err = s.tx(ctx, func(q *store.Queries) error {
		params := store.ConfirmSpendUnconfirmedParams{Now: now, WorkspaceID: s.wsp(), ID: ch.ID, Purpose: ch.Purpose,
			Method: string(core.ConfirmUpstream)}
		// The method is read again here, so a switch committed since check can't let this callback through.
		st, err := s.settingsIn(ctx, q)
		if err != nil {
			return err
		}
		if st.Method == core.ConfirmPasskey {
			return refuse(audit.ConfirmFailedMethod, problem.ConfirmationMethodMismatch, "the confirmation method changed")
		}
		switch {
		case ch.Floor:
			// A floor action under floor_passkey (ADR-0027 §7): the upstream half only. The passkey half
			// (ConfirmPasskey) confirms the step-up, or records the approval with both evidences.
			if !floorOn(st) {
				return refuse(audit.ConfirmFailedMethod, problem.ConfirmationMethodMismatch, "the confirmation settings changed")
			}
			up := store.ConfirmMarkUpstreamOKParams{Now: now, IdtHash: tokenHash[:], UpstreamIss: res.Issuer,
				UpstreamSub: res.Subject, WorkspaceID: s.wsp(), ID: ch.ID, Purpose: ch.Purpose}
			if ch.Purpose == string(core.ConfirmApproval) {
				client := res.ClientID
				exp := res.ExpiresAt
				up.UpstreamIdt, up.UpstreamKey, up.UpstreamClient, up.UpstreamExp = &res.IDToken, res.KeyJWK(), &client, &exp
			}
			_, err = q.ConfirmMarkUpstreamOK(ctx, up)
		case ch.Purpose == string(core.ConfirmStepUp):
			// A step-up is confirmed here and spent by the repeated request (VerifyStepUp), against its hash; who at
			// the provider confirmed it goes on the challenge, for the step_up entry.
			_, err = q.ConfirmMarkConfirmed(ctx, store.ConfirmMarkConfirmedParams{Now: now, IdtHash: tokenHash[:],
				UpstreamIss: &res.Issuer, UpstreamSub: &res.Subject, WorkspaceID: s.wsp(), ID: ch.ID, Purpose: ch.Purpose,
				Method: string(core.ConfirmUpstream)})
		default:
			if floorOn(st) {
				// An approval challenge made before it counted as a floor action's: refused rather than decided
				// with one factor (the settings switch ends open challenges; this holds whatever ran in between).
				floor, ferr := s.floorApprovals(ctx, q, ch.Reference)
				if ferr != nil {
					return ferr
				}
				if floor {
					return refuse(audit.ConfirmFailedFloor, problem.FloorPasskeyRequired, "this approval needs a passkey as well; confirm it again")
				}
			}
			_, err = q.ConfirmSpendUnconfirmed(ctx, params)
		}
		if store.IsNotFound(err) {
			return refuse(audit.ConfirmFailedReplay, problem.UpstreamAuthFailed, "the confirmation was used or expired")
		}
		if err != nil {
			return internal("spend challenge", err)
		}
		if _, err := q.ConfirmConsumeToken(ctx, s.wsp(), tokenHash[:], res.ExpiresAt, now); store.IsNotFound(err) {
			return refuse(audit.ConfirmFailedReplay, problem.UpstreamAuthFailed, "the sign-in was used before")
		} else if err != nil {
			return internal("consume token", err)
		}
		link, err := s.cfg.Upstream.FindLink(ctx, q, res)
		if err != nil && kelso.CodeOf(err) != problem.NotFound {
			return err
		}
		if err != nil || !eq(ch.UserID, string(link.User)) {
			return refuse(audit.ConfirmFailedLink, problem.UpstreamAuthFailed, "")
		}
		if n, err := q.ConfirmLinkAdvance(ctx, res.AuthTime, s.wsp(), link.ID); err != nil {
			return internal("advance link", err)
		} else if n != 1 {
			return refuse(audit.ConfirmFailedAuthTime, problem.ConfirmationStale, "this sign-in at the provider confirmed something already")
		}
		if ch.Purpose != string(core.ConfirmApproval) || ch.Floor {
			return nil
		}
		decided, err = apr.DecideUpstream(ctx, q, p, approvals.UpstreamDecision{Challenge: core.ConfirmChallengeID(ch.ID),
			ChallengeCreatedAt: ch.CreatedAt, Bound: ch.BoundHash, Reference: ch.Reference, Issuer: res.Issuer,
			Subject: res.Subject, IDToken: res.IDToken, Key: res.Key(), ClientID: res.ClientID, FloorPasskey: floorOn(st)})
		switch code := kelso.CodeOf(err); {
		case err == nil:
			return nil
		case code == problem.UpstreamAuthFailed:
			reason := audit.ConfirmFailedToken
			if evidence.UpstreamReasonOf(err) == evidence.ReasonNonce {
				reason = audit.ConfirmFailedNonce
			}
			return refuse(reason, problem.UpstreamAuthFailed, "")
		case code == problem.Internal || code == "":
			return err
		default:
			// The approval service refused the decision (the decider may not decide it, it expired or closed, the
			// statement was used): a refusal like any other (ADR-0027 §2.4), with the service's problem.
			var ke *kelso.Error
			if !errors.As(err, &ke) {
				return err
			}
			return &refusal{reason: audit.ConfirmFailedApproval, err: ke}
		}
	})
	var rr *refusal
	if errors.As(err, &rr) {
		return nil, s.failed(ctx, res, rr)
	}
	if err != nil {
		return nil, err
	}
	s.decided(ctx, apr, decided)
	return nil, nil
}

// check reads the challenge a round trip completes and checks what can be checked before the transaction. Whether
// it is still unspent is not among them: the conditional spend in the deciding transaction is the one guard (a used,
// denied or confirmed challenge is refused there as replay), so no earlier read can stand in for it.
func (s *Service) check(ctx context.Context, res upstream.Result, now time.Time) (store.ConfirmChallenge, *refusal) {
	var ch store.ConfirmChallenge
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(ctx, s.wsp(), string(res.Challenge))
		return err
	})
	switch {
	case store.IsNotFound(err) || (err == nil && !eq(ch.UserID, string(res.User))):
		return ch, refuse(audit.ConfirmFailedExpired, problem.UpstreamAuthFailed, "")
	case err != nil:
		return ch, broken("read challenge", err)
	}
	// The relying party compared the token's nonce with its round trip's; the token must also carry the nonce derived
	// for this very challenge (purpose, id, bound value), whatever handed the result here.
	tok, err := evidence.ParseIDToken(res.IDToken)
	if err != nil || subtle.ConstantTimeCompare([]byte(tok.Claims.Nonce),
		[]byte(evidence.UpstreamNonce(ch.Purpose, ch.ID, ch.BoundHash))) != 1 {
		return ch, refuse(audit.ConfirmFailedNonce, problem.UpstreamAuthFailed, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return ch, broken("read settings", err)
	}
	if ch.Method != string(core.ConfirmUpstream) || st.Method == core.ConfirmPasskey {
		return ch, refuse(audit.ConfirmFailedMethod, problem.ConfirmationMethodMismatch, "the confirmation method changed")
	}
	// After the method: a method switch ends every open challenge (it expires then), and is refused as such.
	if !now.Before(ch.ExpiresAt) {
		return ch, refuse(audit.ConfirmFailedExpired, problem.UpstreamAuthFailed, "the confirmation expired; start again")
	}
	p, err := s.cfg.Upstream.Provider(ctx, res.IdP)
	if err != nil {
		return ch, refuse(audit.ConfirmFailedLink, problem.UpstreamAuthFailed, "")
	}
	skew := p.Settings.Skew()
	switch {
	case res.AuthTime.IsZero():
		return ch, refuse(audit.ConfirmFailedAuthTime, problem.ConfirmationStale, "the provider sent no auth_time")
	case res.AuthTime.Before(ch.CreatedAt.Add(-skew)):
		return ch, refuse(audit.ConfirmFailedAuthTime, problem.ConfirmationStale, "sign in again at the provider")
	case res.AuthTime.After(now.Add(skew)):
		return ch, refuse(audit.ConfirmFailedAuthTime, problem.ConfirmationStale, "auth_time is in the future")
	}
	// ADR-0027 §6: unless password-only providers are allowed, the admin must have said what a strong sign-in looks
	// like (acr_any or amr_any, which the relying party enforced), and a password alone never counts
	// (upstream.Settings.Proves). It is this confirmation's own token that must prove it, under per_person too: no
	// earlier sign-in decides it.
	if !p.Settings.Proves(res.ACR, res.AMR, st.AllowPasswordOnly) {
		return ch, refuse(audit.ConfirmFailedPasswordOnly, problem.UpstreamAuthFailed,
			"the provider's sign-in can't be told from a password alone")
	}
	return ch, nil
}

// Refused is the callback hook for a round trip the relying party refused (httpapi.Config.Confirmations): it
// appends confirm.failed with the reason, and answers a missing, old or future auth_time as confirmation_stale.
func (s *Service) Refused(ctx context.Context, res upstream.Result, err error) error {
	if kelso.CodeOf(err) != problem.UpstreamAuthFailed {
		return err // upstream_unavailable and internal errors are no refusal of the person
	}
	why := upstream.RefusalReason(err)
	r := &refusal{reason: audit.ConfirmFailedToken, err: kelso.New(problem.UpstreamAuthFailed, "")}
	switch {
	case why == "binder":
		r.reason = audit.ConfirmFailedBinder
	case why == "nonce":
		r.reason = audit.ConfirmFailedNonce
	case why == "acr" || why == "amr":
		r.reason = audit.ConfirmFailedACRAMR
	case why == "no fresh authentication" || strings.HasPrefix(why, "auth_time"):
		r.reason, r.err = audit.ConfirmFailedAuthTime, kelso.New(problem.ConfirmationStale, "sign in again at the provider")
	}
	return s.failed(ctx, res, r)
}

// failed appends confirm.failed for a refused confirmation, also when the caller has gone, and returns the refusal's
// problem.
func (s *Service) failed(ctx context.Context, res upstream.Result, r *refusal) error {
	if r.cause != nil {
		return r.cause
	}
	f := map[string]any{"reason": r.reason, "challenge_id": string(res.Challenge), "user": string(res.User),
		"method": string(core.ConfirmUpstream)}
	if res.IdP != "" {
		f["idp"] = string(res.IdP)
	}
	if res.Subject != "" {
		f["iss"], f["sub"] = res.Issuer, res.Subject
	}
	if err := s.refused(ctx, f); err != nil {
		return internal("audit confirm.failed", err)
	}
	s.cfg.Log.Info("confirmation refused", "workspace", s.wsp(), "reason", r.reason, "challenge", string(res.Challenge))
	return r.err
}

// refused appends confirm.failed with the fields f, also when the caller has gone.
func (s *Service) refused(ctx context.Context, f map[string]any) error {
	return audit.Refused(ctx, s.cfg.Workspace, core.AuditAuth, func(ctx context.Context) error {
		return s.tx(ctx, func(q *store.Queries) error {
			return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth,
				Event: audit.EventConfirmFailed, Time: s.now(), Fields: f})
		})
	})
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
