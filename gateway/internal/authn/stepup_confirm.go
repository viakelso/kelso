package authn

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/evidence"
)

// Step-ups and confirmations in either method (ADR-0027). Which methods a person may use comes from Config.Confirmer;
// without one (and tests that don't wire it) it is passkey. An upstream step-up is a challenge the upstream callback
// confirmed, which the repeated request spends through the Confirmer against its hash.

// requireMethod refuses with confirmation_method_mismatch unless the workspace's confirmation settings take a
// confirmation of user in want (ADR-0027 §1): the method under passkey or upstream; under per_person a passkey
// always, and the provider only from a person whose latest accepted token there proves it. Without a Confirmer (and
// tests that don't wire it) only a passkey.
func (s *Service) requireMethod(ctx context.Context, user core.UserID, want core.ConfirmMethod) error {
	if s.cfg.Confirmer == nil {
		if want != core.ConfirmPasskey {
			return kelso.New(problem.ConfirmationMethodMismatch, "this workspace confirms with a passkey")
		}
		return nil
	}
	return s.cfg.Confirmer.Accepts(ctx, s.cfg.Workspace, user, want)
}

// verifyUpstreamStepUp spends an upstream step-up (ADR-0027 §2.6): a challenge of this caller (leaf principal and
// binder) that the callback confirmed, for exactly this request hash, once. The spend and the step_up entry share a
// transaction; a refusal spends nothing, so a confirmation presented with another request stays usable for its own.
// A refusal counts against the user's step-up failures and is logged as confirm.failed (rate-capped, as a refused
// passkey step-up's assertion.failed is), after the spend's transaction rolled back.
func (s *Service) verifyUpstreamStepUp(ctx context.Context, p core.Principal, bind string, requestHash [32]byte, id, userKey string) error {
	refused := kelso.New(problem.StepUpRequired, "the upstream confirmation is not for this request, or was used; confirm again")
	// What the person confirmed must still be what the request does: checked on the caller's own challenge for this
	// request, before it is spent; any other is refused by the spend below.
	var own store.ConfirmChallenge
	var shown []string
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		own, err = q.ConfirmGet(ctx, s.wsp(), id)
		return err
	}); err == nil && sameStr(own.PrincipalID, string(p.ID)) && subtle.ConstantTimeCompare(own.BoundHash, requestHash[:]) == 1 {
		if shown, err = s.sameStatement(ctx, p, own); err != nil {
			return err
		}
	} else if err != nil && !store.IsNotFound(err) {
		return internal("get challenge", err)
	}
	sctx := s.cfg.Confirmer.Prepare(ctx, p, core.ConfirmChallengeID(id), core.ConfirmStepUp)
	err := s.tx(ctx, func(q *store.Queries) error {
		ev, err := s.cfg.Confirmer.Spend(sctx, q, p, core.ConfirmChallengeID(id), core.ConfirmStepUp, requestHash[:])
		if err != nil {
			return err
		}
		ch, err := q.ConfirmGet(ctx, s.wsp(), id)
		if err != nil {
			return internal("get challenge", err)
		}
		f := map[string]any{"user": string(p.Root()), "principal": string(p.ID), "binder": bind,
			"method": string(core.ConfirmUpstream), "summary": deref(ch.Summary), "request_hash": b64(requestHash[:]),
			"challenge_id": ch.ID, "expires_at": ch.ExpiresAt}
		stepUpConnection(f, ch)
		for _, e := range ev {
			if e.Kind == evidence.KindUpstream {
				f["iss"], f["sub"] = e.Issuer, e.Subject
			}
		}
		if len(ev) > 1 {
			f["floor"] = true // the passkey half as well
		}
		return s.audit(ctx, q, core.AuditAdmin, EventStepUp, f)
	})
	switch kelsoCode(err) {
	case "":
		core.VerifiedStepUpShown(ctx, shown)
		return nil
	case problem.Internal, problem.ConfirmationMethodMismatch, problem.UpstreamUnavailable:
		return err
	}
	if ferr := s.upstreamStepUpFailed(ctx, p, id, userKey, err); ferr != nil {
		return ferr
	}
	if c := kelsoCode(err); c == problem.StepUpDenied || c == problem.FloorPasskeyRequired {
		return err
	}
	return refused
}

// upstreamStepUpFailed counts a refused upstream step-up against the user and appends confirm.failed with the
// challenge and why it couldn't be spent, read from the challenge as it stands (the spend was rolled back), also when
// the caller has gone.
func (s *Service) upstreamStepUpFailed(ctx context.Context, p core.Principal, id, userKey string, cause error) error {
	now := s.now()
	if !s.limiter.fail(userKey, now) {
		return nil
	}
	entry := func(ctx context.Context, q *store.Queries) error {
		reason := audit.ConfirmFailedRequest
		if kelsoCode(cause) == problem.NotFound {
			ch, err := q.ConfirmGet(ctx, s.wsp(), id)
			switch {
			case store.IsNotFound(err):
				reason = audit.ConfirmFailedExpired
			case err != nil:
				return internal("get challenge", err)
			case ch.DeniedAt != nil:
				reason = audit.ConfirmFailedDenied
			case ch.UsedAt != nil:
				reason = audit.ConfirmFailedReplay
			case !now.Before(ch.ExpiresAt):
				reason = audit.ConfirmFailedExpired
			case ch.ConfirmedAt == nil:
				reason = audit.ConfirmFailedUnconfirmed
			}
		} else if kelsoCode(cause) == problem.StepUpDenied {
			reason = audit.ConfirmFailedDenied
		} else if kelsoCode(cause) == problem.FloorPasskeyRequired {
			reason = audit.ConfirmFailedFloor
		}
		return s.audit(ctx, q, core.AuditAuth, audit.EventConfirmFailed, map[string]any{"reason": reason,
			"challenge_id": id, "user": string(p.Root()), "principal": string(p.ID), "method": string(core.ConfirmUpstream)})
	}
	return audit.Refused(ctx, s.cfg.Workspace, core.AuditAuth, func(ctx context.Context) error {
		return s.tx(ctx, func(q *store.Queries) error { return entry(ctx, q) })
	})
}

// SessionPrincipal returns the principal of user acting through their web session session, as Authenticate would
// for a request carrying it: the session, its grant here and its account must be in force, and the session's member
// must be user (the two-sided check). The upstream callback decides an approval as the person whose session started
// the confirmation (its own request carries no session cookie: the cookie is SameSite=Strict).
func (s *Service) SessionPrincipal(ctx context.Context, user core.UserID, session string) (core.Principal, error) {
	refused := kelso.New(problem.Unauthenticated, "the web session that started the confirmation has ended")
	if ids.Check(ids.PrefixWebSession, session) != nil || ids.Check(ids.PrefixUser, string(user)) != nil {
		return core.Principal{}, refused
	}
	st, err := s.WebSession(ctx, s.cfg.Workspace, session)
	if kelso.CodeOf(err) == problem.NotFound || (err == nil && (st.Ended || st.User != user)) {
		return core.Principal{}, refused
	}
	if err != nil {
		return core.Principal{}, err
	}
	var p core.Principal
	err = s.tx(ctx, func(q *store.Queries) error {
		var err error
		p, err = s.userPrincipal(ctx, q, string(user), session, time.Time{}, st.DPoPJKT != "")
		return err
	})
	return p, err
}

// ConfirmOptions returns WebAuthn request options over challenge for p's user (their passkeys that reach the
// workspace), valid until exp: a confirmation challenge in the passkey method that isn't a step-up (a link).
func (s *Service) ConfirmOptions(ctx context.Context, p core.Principal, challenge []byte, exp time.Time) (json.RawMessage, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return nil, err
	}
	allow, err := s.allowList(ctx, string(p.Root()))
	if err != nil {
		return nil, err
	}
	pk, err := rp.RequestOptions(challenge, allow, int(time.Until(exp)/time.Millisecond))
	if err != nil {
		return nil, internal("request options", err)
	}
	return pk, nil
}

// VerifyConfirmAssertion verifies a passkey assertion (AuthenticationResponseJSON) over challenge by one of p's user's
// passkeys, records its use, and applies the provider's rule to an idp passkey. Failures count against the user
// and the client address, as a hand-off's do, and answer with the one public refusal.
func (s *Service) VerifyConfirmAssertion(ctx context.Context, p core.Principal, challenge []byte, credential json.RawMessage, c core.ClientInfo) error {
	now := s.now()
	userKey := core.ClientInfo{RemoteAddr: keyHandOff + string(p.Root())}
	for _, k := range []core.ClientInfo{c, userKey} {
		if err := s.limiter.check(k.RemoteAddr, now); err != nil {
			return err
		}
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return err
	}
	var reason, passkey string
	var upstreamErr error
	err = func() error {
		a, err := webauthn.ParseAssertion(credential)
		if err != nil {
			reason = string(webauthn.ReasonOf(err))
			return err
		}
		d, err := s.passkeyOf(ctx, a, p.Root())
		if err != nil {
			reason = "credential"
			return err
		}
		passkey = d.row.ID
		if err := s.verify(ctx, rp, challenge, a, d.row, now, true); err != nil {
			reason = string(webauthn.ReasonOf(err))
			return err
		}
		if err := s.upstreamPasskey(ctx, s.cfg.Workspace, d.rec); err != nil {
			upstreamErr = err
			return err
		}
		return nil
	}()
	if err == nil || upstreamErr != nil {
		return err
	}
	switch kelsoCode(err) {
	case problem.Internal, problem.Transient:
		return err
	}
	s.limiter.fail(userKey.RemoteAddr, now)
	return s.failed(ctx, c, reason, passkey, nil)
}
