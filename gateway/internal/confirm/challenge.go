package confirm

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// visible reports whether p may see or complete ch: the principal and binder that created it, or the same user's own
// web session (the browser a CLI hands its confirmation off to). Anyone else gets not_found.
func visible(ch store.ConfirmChallenge, p core.Principal) bool {
	if owns(ch, p) {
		return true
	}
	return p.WebSession != "" && p.ID == p.Root() && eq(ch.UserID, string(p.Root()))
}

// get reads a challenge p may see.
func (s *Service) get(ctx context.Context, p core.Principal, id string) (store.ConfirmChallenge, error) {
	notFound := kelso.New(problem.NotFound, "challenge")
	if p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixConfirmChallenge, id) != nil {
		return store.ConfirmChallenge{}, notFound
	}
	var ch store.ConfirmChallenge
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(ctx, s.wsp(), id)
		return err
	})
	if store.IsNotFound(err) || (err == nil && !visible(ch, p)) {
		return store.ConfirmChallenge{}, notFound
	}
	if err != nil {
		return store.ConfirmChallenge{}, internal("get challenge", err)
	}
	return ch, nil
}

// Status returns a challenge's state for p (the web popup's and the CLI hand-off's poll): pending, confirmed (the
// callback confirmed or spent it), denied or expired.
func (s *Service) Status(ctx context.Context, p core.Principal, id string) (core.ConfirmChallenge, string, string, error) {
	ch, err := s.get(ctx, p, id)
	if err != nil {
		return core.ConfirmChallenge{}, "", "", err
	}
	st := core.ConfirmStatusPending
	switch {
	case ch.DeniedAt != nil:
		st = core.ConfirmStatusDenied
	case ch.UsedAt != nil || ch.ConfirmedAt != nil:
		st = core.ConfirmStatusConfirmed
	case !s.now().Before(ch.ExpiresAt):
		st = core.ConfirmStatusExpired
	case ch.UpstreamOkAt != nil:
		st = core.ConfirmStatusUpstreamOK
	}
	out := core.ConfirmChallenge{ID: core.ConfirmChallengeID(ch.ID), Purpose: core.ConfirmPurpose(ch.Purpose),
		Reference: ch.Reference, Method: core.ConfirmMethod(ch.Method), ExpiresAt: ch.ExpiresAt}
	return out, st, deref(ch.Summary), nil
}

// ConfirmPasskey completes a passkey challenge with an assertion over its bound value (POST
// /v1/confirm/{challenge}/passkey): a link confirmation made for a passkey, marked confirmed for the link round trip
// to spend; the passkey half of a floor action's upstream challenge (floorPasskey). Where the settings don't take the
// person's passkey (upstream mode) it confirms nothing else (confirmation_method_mismatch). Approvals keep POST /v1/approvals/decide and
// step-ups their hand-off.
func (s *Service) ConfirmPasskey(ctx context.Context, p core.Principal, id string, credential json.RawMessage, c core.ClientInfo) (string, error) {
	_, pks, err := s.deps()
	if err != nil {
		return "", err
	}
	ch, err := s.get(ctx, p, id)
	if err != nil {
		return "", err
	}
	if ch.Method == string(core.ConfirmUpstream) && ch.Floor {
		return s.floorPasskey(ctx, p, ch, credential, c)
	}
	if ch.Method != string(core.ConfirmPasskey) {
		return "", kelso.New(problem.ConfirmationMethodMismatch, "this confirmation is at the identity provider")
	}
	if err := s.Accepts(ctx, p.Workspace, core.UserID(p.Root()), core.ConfirmPasskey); err != nil {
		return "", err
	}
	if ch.Purpose != string(core.ConfirmLink) {
		return "", kelso.New(problem.InvalidInput, "an approval is decided with POST /v1/approvals/decide, a step-up through its hand-off")
	}
	now := s.now()
	if ch.UsedAt != nil || ch.ConfirmedAt != nil || ch.DeniedAt != nil || !now.Before(ch.ExpiresAt) {
		return "", kelso.New(problem.NotFound, "challenge")
	}
	if err := pks.VerifyConfirmAssertion(ctx, p, ch.Challenge, credential, c); err != nil {
		return "", err
	}
	err = s.tx(ctx, func(q *store.Queries) error {
		_, err := q.ConfirmMarkConfirmed(ctx, store.ConfirmMarkConfirmedParams{Now: now, WorkspaceID: s.wsp(), ID: ch.ID,
			Purpose: ch.Purpose, Method: ch.Method})
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "challenge")
		}
		return err
	})
	if err != nil {
		return "", internal("confirm", err)
	}
	return core.ConfirmStatusConfirmed, nil
}

// LinkBound is the bound value of the caller's link confirmation for provider idp (upstream.LinkBound): the
// workspace, the provider and the caller's user, so the link round trip's nonce binds exactly that link.
func (s *Service) LinkBound(ctx context.Context, p core.Principal, idp string) ([]byte, error) {
	if s.cfg.Upstream == nil {
		return nil, kelso.New(problem.NotFound, "identity provider")
	}
	if p.ID != p.Root() || p.Root().Kind() != ids.KindUser || p.App != "" {
		return nil, kelso.New(problem.InsufficientScope, "identities are linked by the person, from their own session")
	}
	if ok, err := s.cfg.Upstream.ProviderExists(ctx, core.IdentityProviderID(idp)); err != nil {
		return nil, err
	} else if !ok {
		return nil, kelso.New(problem.NotFound, "identity provider")
	}
	return upstream.LinkBound(s.cfg.Workspace, core.IdentityProviderID(idp), core.UserID(p.Root())), nil
}
