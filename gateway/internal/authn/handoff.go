package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Owner confirmations handed off by the CLI (28 Owner confirmations from the CLI). A hand-off is a confirmation
// challenge (confirm_challenges) of purpose "connection" whose challenge is the statement's own, SHA-256("kelso-connection-v1" ‖ st):
// the assertion it collects is valid only as that statement's confirmation, which the gateway and the broker check
// when the create presents it. bound_request keeps the statement for the browser page, handoff the deposited
// assertion. A step-up challenge is a MAC over a request, so neither can be spent as the other.

// Purposes of the confirmation challenges this package creates and sweeps (confirm_challenges.purpose): step-ups and
// connection confirmation hand-offs. Approval challenges belong to package approvals.
var (
	purposeStepUp     = string(core.ConfirmStepUp)
	purposeConnection = string(core.ConfirmConnection)
	ownPurposes       = []string{purposeStepUp, purposeConnection}
)

// maxHandOffStatement bounds a statement kept for a hand-off (a record is a few KiB at most).
const maxHandOffStatement = 16 << 10

// OpenConnectionHandOff implements core.ConfirmationHandOffs.
func (s *Service) OpenConnectionHandOff(ctx context.Context, p core.Principal, st []byte, summary string, exp time.Time) (core.ConfirmationHandOffStatus, error) {
	if p.Workspace != s.cfg.Workspace {
		return core.ConfirmationHandOffStatus{}, kelso.New(problem.Unauthenticated, "")
	}
	bind, err := s.binder(p)
	if err != nil {
		return core.ConfirmationHandOffStatus{}, err
	}
	now := s.now()
	if len(st) == 0 || len(st) > maxHandOffStatement || !now.Before(exp) || exp.Sub(now) > core.ConfirmationLifetime {
		return core.ConfirmationHandOffStatus{}, kelso.New(problem.InvalidInput, "statement")
	}
	if r := []rune(summary); len(r) > 500 {
		summary = string(r[:500])
	}
	if err := s.issue(keyIssue+string(p.Root()), now); err != nil {
		return core.ConfirmationHandOffStatus{}, err
	}
	user, leaf := string(p.Root()), string(p.ID)
	challenge := brokerlocal.ConfirmationChallenge(st)
	if _, err := s.allowList(ctx, user); err != nil {
		return core.ConfirmationHandOffStatus{}, err
	}
	var out core.ConfirmationHandOffStatus
	err = s.tx(ctx, func(q *store.Queries) error {
		row, err := q.ConfirmCreate(ctx, store.ConfirmCreateParams{
			WorkspaceID: s.wsp(), ID: ids.New(ids.PrefixConfirmChallenge), Purpose: purposeConnection,
			Method: string(core.ConfirmPasskey), Challenge: challenge,
			UserID: &user, SessionID: &bind, PrincipalID: &leaf, BoundHash: challenge, BoundRequest: bytes.Clone(st),
			Summary: &summary, ExpiresAt: exp, Now: now,
		})
		if err != nil {
			return internal("create challenge", err)
		}
		out = core.ConfirmationHandOffStatus{ChallengeID: row.ID, Status: core.HandOffPending, ExpiresAt: row.ExpiresAt}
		_, err = q.ConfirmDeleteExpired(ctx, s.wsp(), now.Add(-CeremonyTTL), ownPurposes)
		return err
	})
	if err != nil {
		return core.ConfirmationHandOffStatus{}, err
	}
	return out, nil
}

// ConnectionHandOffStatus implements core.ConfirmationHandOffs: only the principal and binder that opened the
// hand-off see it.
func (s *Service) ConnectionHandOffStatus(ctx context.Context, p core.Principal, id string) (core.ConfirmationHandOffStatus, error) {
	notFound := kelso.New(problem.NotFound, "hand-off")
	bind, err := s.binder(p)
	if err != nil || p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixConfirmChallenge, id) != nil {
		return core.ConfirmationHandOffStatus{}, notFound
	}
	var ch store.ConfirmChallenge
	err = s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(ctx, s.wsp(), id)
		return err
	})
	if store.IsNotFound(err) || (err == nil && (ch.Purpose != purposeConnection || !sameStr(ch.PrincipalID, string(p.ID)) || !sameStr(ch.SessionID, bind))) {
		return core.ConfirmationHandOffStatus{}, notFound
	}
	if err != nil {
		return core.ConfirmationHandOffStatus{}, internal("get challenge", err)
	}
	out := core.ConfirmationHandOffStatus{ChallengeID: ch.ID, Status: core.HandOffPending, ExpiresAt: ch.ExpiresAt}
	switch {
	case !s.now().Before(ch.ExpiresAt):
		out.Status = core.HandOffExpired
	case ch.Handoff != nil:
		out.Status, out.Credential = core.HandOffCompleted, json.RawMessage(bytes.Clone(ch.Handoff))
	}
	return out, nil
}

// connectionHandOff returns a pending hand-off the browser session p may complete: the same root user, unexpired and
// not completed yet; not_found otherwise, so the page can't probe other users' hand-offs.
func (s *Service) connectionHandOff(ctx context.Context, q *store.Queries, p core.Principal, id string, now time.Time) (store.ConfirmChallenge, error) {
	notFound := kelso.New(problem.NotFound, "hand-off")
	if p.WebSession == "" || p.ID != p.Root() || p.Workspace != s.cfg.Workspace || p.Root().Kind() != ids.KindUser ||
		ids.Check(ids.PrefixConfirmChallenge, id) != nil {
		return store.ConfirmChallenge{}, notFound
	}
	ch, err := q.ConfirmGet(ctx, s.wsp(), id)
	if store.IsNotFound(err) {
		return store.ConfirmChallenge{}, notFound
	}
	if err != nil {
		return store.ConfirmChallenge{}, internal("get challenge", err)
	}
	if ch.Purpose != purposeConnection || !sameStr(ch.UserID, string(p.Root())) || ch.UsedAt != nil || ch.DeniedAt != nil || ch.Handoff != nil ||
		!now.Before(ch.ExpiresAt) {
		return store.ConfirmChallenge{}, notFound
	}
	return ch, nil
}

// ConnectionHandOff implements core.ConfirmationHandOffs.
func (s *Service) ConnectionHandOff(ctx context.Context, p core.Principal, id string) (core.ConfirmationHandOff, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.ConfirmationHandOff{}, err
	}
	now := s.now()
	var ch store.ConfirmChallenge
	if err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = s.connectionHandOff(ctx, q, p, id, now)
		return err
	}); err != nil {
		return core.ConfirmationHandOff{}, err
	}
	allow, err := s.allowList(ctx, string(p.Root()))
	if err != nil {
		return core.ConfirmationHandOff{}, err
	}
	pk, err := rp.RequestOptions(ch.Challenge, allow, int(ch.ExpiresAt.Sub(now)/time.Millisecond))
	if err != nil {
		return core.ConfirmationHandOff{}, internal("request options", err)
	}
	return core.ConfirmationHandOff{ChallengeID: ch.ID, Statement: bytes.Clone(ch.BoundRequest), Options: pk,
		RequestedBy: requester(ch), ExpiresAt: ch.ExpiresAt}, nil
}

// CompleteConnectionHandOff implements core.ConfirmationHandOffs. The assertion is verified now (origin, RP ID,
// UV, signature, a passkey of the same user, the statement's challenge) without spending the counter, as a step-up
// hand-off's is, and kept for the opener. Failures count against both the user and the client address.
func (s *Service) CompleteConnectionHandOff(ctx context.Context, p core.Principal, id string, credential json.RawMessage, c core.ClientInfo) error {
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
	a, perr := webauthn.ParseAssertion(credential)
	var reason, passkey string
	err = func() error {
		var ch store.ConfirmChallenge
		if err := s.tx(ctx, func(q *store.Queries) error {
			var err error
			ch, err = s.connectionHandOff(ctx, q, p, id, now)
			return err
		}); err != nil {
			return err
		}
		if perr != nil {
			reason = string(webauthn.ReasonOf(perr))
			return perr
		}
		d, err := s.passkeyOf(ctx, a, p.Root())
		if err != nil {
			reason = "credential"
			return err
		}
		passkey = d.row.ID
		if err := s.verify(ctx, rp, ch.Challenge, a, d.row, now, false); err != nil {
			reason = string(webauthn.ReasonOf(err))
			return err
		}
		// The deposit re-checks the challenge's state (unused, undenied, unexpired, no hand-off yet) in its update.
		return s.tx(ctx, func(q *store.Queries) error {
			if _, err := q.ConfirmDepositHandoff(ctx, store.ConfirmDepositHandoffParams{Handoff: credential, Now: now,
				WorkspaceID: s.wsp(), ID: ch.ID, Purpose: purposeConnection, Method: string(core.ConfirmPasskey)}); store.IsNotFound(err) {
				return kelso.New(problem.Conflict, "the confirmation was completed already")
			} else if err != nil {
				return internal("deposit hand-off", err)
			}
			return nil
		})
	}()
	switch kelsoCode(err) {
	case "", problem.Internal, problem.NotFound, problem.Conflict, problem.Transient: // transient: errRegistrationPending
		return err
	}
	s.limiter.fail(userKey.RemoteAddr, now)
	return s.failed(ctx, c, reason, passkey, nil)
}

var _ core.ConfirmationHandOffs = (*Service)(nil)
