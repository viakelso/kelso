package apps

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Client approvals (docs/design/35-client-approvals.md): an app whose admin turned on signed_approval_decisions
// sends a decision on a held call signed with a key of its registered JWKS. The registry checks the setting and
// the JWS; the approval service checks eligibility, the statement and the jti in the transaction that records the
// decision.

var _ core.ClientDecisions = (*Registry)(nil)

func clientApprovalDisabled() error { return kelso.New(problem.ClientApprovalDisabled, "") }

func decisionInvalid(err error) error {
	detail := tokens.ErrDecisionSignature.Error()
	for _, e := range []error{tokens.ErrDecisionClaims, tokens.ErrDecisionExpired, tokens.ErrDecisionStepUpStale} {
		if errors.Is(err, e) {
			detail = e.Error()
		}
	}
	return kelso.New(problem.ClientDecisionInvalid, detail)
}

// decisionApp reads an active app with signed_approval_decisions on, in q or, when q is nil, a transaction of its
// own.
func (r *Registry) decisionApp(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, app core.AppID) (row, error) {
	var out row
	read := func(q *store.Queries) error {
		a, err := get(ctx, q, wsp, app, lockNone)
		out = a
		return err
	}
	var err error
	if q != nil {
		err = read(q)
	} else {
		err = r.cfg.Tx(ctx, wsp, read)
	}
	switch {
	case kelso.CodeOf(err) == problem.NotFound:
		return row{}, clientApprovalDisabled()
	case err != nil:
		return row{}, err
	case out.App.Status != StatusActive || !out.Client.SignedApprovalDecisions:
		return row{}, clientApprovalDisabled()
	}
	return out, nil
}

// DecisionClient implements core.ClientDecisions.
func (r *Registry) DecisionClient(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, app core.AppID) (core.AppClient, error) {
	a, err := r.decisionApp(ctx, q, wsp, app)
	if err != nil {
		return core.AppClient{}, err
	}
	return a.view().AppClient, nil
}

// InboxClients implements core.ClientDecisions.
func (r *Registry) InboxClients(ctx context.Context, wsp core.WorkspaceID) ([]string, error) {
	var out []string
	err := r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		out, err = q.AppInboxClients(ctx, string(wsp), core.ScopeApprovalsReadAll)
		return err
	})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return out, nil
}

// VerifyDecision implements core.ClientDecisions: the setting, then the JWS's shape, its signature with the app's
// registered keys (inline, or from its JWKS URL, refetched once on an unknown kid as client authentication does),
// and its claims against the issuer, the app, want and the app's approval_max_age.
func (r *Registry) VerifyDecision(ctx context.Context, wsp core.WorkspaceID, app core.AppID, compact string, want core.ClientDecisionWant) (core.ClientDecision, error) {
	a, err := r.decisionApp(ctx, nil, wsp, app)
	if err != nil {
		return core.ClientDecision{}, err
	}
	d, err := tokens.ParseClientDecision(compact)
	if err != nil {
		return core.ClientDecision{}, decisionInvalid(err)
	}
	// iss is checked against the caller's app before any key is looked at: a decision naming another client never
	// makes kelso fetch that client's keys.
	if d.ClientID != a.App.ClientID {
		return core.ClientDecision{}, decisionInvalid(tokens.ErrDecisionClaims)
	}
	if err := r.verifyDecisionSignature(ctx, wsp, a, d); err != nil {
		return core.ClientDecision{}, err
	}
	view := a.view().AppClient
	if err := d.Check(tokens.DecisionCheck{Issuer: r.cfg.Issuer, Client: a.App.ClientID, Subject: string(want.User),
		Approval: string(want.Approval), MaxAge: view.MaxAge(), Now: r.now()}); err != nil {
		return core.ClientDecision{}, decisionInvalid(err)
	}
	out := core.ClientDecision{App: app, JWS: compact, Decision: d.Decision(), StatementHash: d.StatementHash(),
		AMR: d.AMR(), JTIHash: d.JTIHash(), Expiry: d.Expiry(), KeyID: d.KeyID, KeyThumbprint: d.KeyThumbprint(), KeyJWK: d.KeyJWK()}
	if at, ok := d.AuthTime(); ok {
		out.AuthTime = at
	}
	return out, nil
}

// verifyDecisionSignature is verify's key handling for a decision. A set from the JWKS URL is logged (app.keys_seen)
// before the decision is accepted, so its approval.decided entry always follows the entry that logged its key; an
// inline set was logged with the registration or change that set it.
func (r *Registry) verifyDecisionSignature(ctx context.Context, wsp core.WorkspaceID, app row, d *tokens.ClientDecision) error {
	if app.Client.JwksUrl == nil {
		keys, err := tokens.ParseClientJWKS(app.Client.Jwks)
		if err != nil {
			return decisionInvalid(tokens.ErrDecisionSignature)
		}
		if d.VerifySignature(keys) != nil {
			return decisionInvalid(tokens.ErrDecisionSignature)
		}
		return nil
	}
	k := cacheKey{wsp: wsp, app: core.AppID(app.App.ID), url: *app.Client.JwksUrl}
	keys, ok, err := r.keys.get(ctx, k, false)
	if err != nil {
		r.cfg.Log.Warn("app jwks", "app", app.App.ID, "err", err.Error())
	}
	if ok {
		err = d.VerifySignature(keys)
		if err == nil {
			return r.urlKeysSeen(ctx, k, keys, decisionInvalid(tokens.ErrDecisionSignature))
		}
		if !errors.Is(err, tokens.ErrClientKeyUnknown) {
			return decisionInvalid(tokens.ErrDecisionSignature)
		}
	}
	keys, ok, err = r.keys.get(ctx, k, true)
	if err != nil {
		r.cfg.Log.Warn("app jwks", "app", app.App.ID, "err", err.Error())
	}
	if !ok || d.VerifySignature(keys) != nil {
		return decisionInvalid(tokens.ErrDecisionSignature)
	}
	return r.urlKeysSeen(ctx, k, keys, decisionInvalid(tokens.ErrDecisionSignature))
}
