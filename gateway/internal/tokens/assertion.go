package tokens

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

func (s *Service) grantAssertion(ctx context.Context, home core.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	fail := func(err error) (core.TokenResult, error) {
		var ke *kelso.Error
		if errors.As(err, &ke) && ke.Code == problem.InvalidInput {
			return core.TokenResult{}, refusedParameter(ke)
		}
		return core.TokenResult{}, asOAuth(err)
	}
	registry, ok := s.managing.(AssertingApps)
	if !ok {
		return fail(oauthErr("unsupported_grant_type", ""))
	}
	if lacks, err := s.proofLacksNonce(ctx, home, req.DPoP); err != nil {
		return fail(err)
	} else if lacks {
		return fail(s.dpopOAuthErr(ctx, home, errUseNonce))
	}
	c, err := registry.VerifyActing(ctx, s.issuer, req.ClientAssertionType, req.ClientAssertion)
	if err != nil {
		return fail(err)
	}
	if req.ClientID != "" && req.ClientID != string(c.App) {
		return fail(kelso.New(problem.InvalidClient, ""))
	}
	a, spend, err := c.Assertion(ctx, req.Assertion)
	if err != nil {
		return fail(err)
	}
	for _, p := range []struct{ name, value string }{{"scope", req.Scope}, {"kelso_session", req.KelsoSession}, {"kelso_session_taint", req.KelsoSessionTaint}, {"kelso_taint_from", req.KelsoTaintFrom}, {"kelso_constraints", req.KelsoConstraints}} {
		if p.value != "" {
			return fail(kelso.New(problem.InvalidInput, p.name))
		}
	}
	if req.KelsoWork != "" {
		if err := checkWorkKey(req.KelsoWork); err != nil {
			return fail(err)
		}
	}
	aud := req.Resource
	if aud == "" {
		aud = s.issuer + "/v1"
	}
	if _, ok := s.resourceAudience(aud); !ok {
		return fail(oauthErr("invalid_target", "resource"))
	}
	if req.DPoP == "" {
		return fail(oauthErr("invalid_dpop_proof", "proof required"))
	}
	proof, err := s.tokenProof(ctx, home, req)
	if err != nil {
		return fail(err)
	}
	if err := s.spendOAuth(proof); err != nil {
		return fail(err)
	}
	if err := spend(ctx); err != nil {
		return fail(err)
	}
	var user store.User
	check := func(q *store.Queries, st core.Standing) error {
		if st.App != c.App {
			return &kelso.Error{Code: problem.WorkspaceUnknown, History: st.History}
		}
		side, err := q.GetManagedSide(ctx, string(a.Workspace))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		retired, refusal := st.Check(core.ManagedSide{App: core.AppID(side.Manager), History: side.History, Kid: c.Kid})
		if retired {
			return kelso.New(problem.InvalidClient, "")
		}
		if refusal != nil {
			return refusal
		}
		user, err = q.TeamExternalUser(ctx, string(a.Workspace), a.External)
		if store.IsNotFound(err) || err == nil && user.Status == "left" {
			return &kelso.Error{Code: problem.UserUnknown, History: st.History}
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		held, err := q.UserHoldForReading(ctx, string(a.Workspace), user.ID)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(held) != 1 || held[0] == "left" {
			return &kelso.Error{Code: problem.UserUnknown, History: st.History}
		}
		if held[0] == core.UserDisabled {
			return kelso.New(problem.UserDisabled, "")
		}
		return withinCeiling(st, a.Scopes)
	}
	st := s.standing(ctx, a.Workspace)
	if st.Refusal != nil && st.Refusal.Code == problem.CheckUnavailable {
		return fail(st.Refusal)
	}
	if st.App != c.App {
		return fail(&kelso.Error{Code: problem.WorkspaceUnknown, History: st.History})
	}
	err = s.st.WithWorkspace(ctx, a.Workspace, func(q *store.Queries) error { return check(q, st) })
	if err != nil {
		return fail(st.Fault(err, true))
	}
	counted := user.ID
	if err := c.CountUser(ctx, a.Workspace, core.PrincipalID(counted)); err != nil {
		return fail(err)
	}
	var minted minted
	var state core.WorkState
	st = s.standing(ctx, a.Workspace)
	err = s.st.WithWorkspace(ctx, a.Workspace, func(q *store.Queries) error {
		if err := check(q, st); err != nil {
			return err
		}
		if user.ID != counted {
			return &kelso.Error{Code: problem.UserUnknown, History: st.History}
		}
		if err := q.EnsureManagedApp(ctx, string(a.Workspace), string(c.App)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.EnsureManagedClient(ctx, store.EnsureManagedClientParams{WorkspaceID: string(a.Workspace), AppID: string(c.App), Scopes: AllScopes, Automation: strPtr(string(st.Automation)), Floor: string(st.MintTaintFloor)}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		var key []byte
		if req.KelsoWork != "" {
			key = hashWorkKey(a.Workspace, c.App, core.PrincipalID(user.ID), req.KelsoWork)
		}
		work, err := s.lockWork(ctx, q, a.Workspace, core.PrincipalID(user.ID), c.App, key)
		if err != nil {
			return err
		}
		if state = ""; key != nil {
			state = work.state()
		}
		session, err := s.ownSession(ctx, q, work, st.Automation)
		if err != nil {
			return err
		}
		_, bound, err := userBound(ctx, q, a.Workspace, user.ID)
		if err != nil {
			return err
		}
		scopes := intersectScopes(a.Scopes, bound)
		if !subsetScopes(a.Scopes, bound) {
			return oauthErr("invalid_scope", "scope")
		}
		end := s.now().Add(s.cfg.AccessTTL)
		minted, err = s.createFamily(ctx, q, nil, familySpec{actingUser: &core.ActingUser{ID: core.UserID(user.ID), ExternalID: a.External, StatedBy: c.App}, wsp: a.Workspace, id: ids.New(ids.PrefixFamily), principal: core.PrincipalID(user.ID), root: core.PrincipalID(user.ID), level: core.LevelStandard, scopes: scopes,
			wsid: session.ID, jkt: proof.jkt, clientID: string(c.App), app: c.App, aud: aud, notAfter: &end, grant: GrantUserAssertion})
		if err != nil {
			return err
		}
		n, err := q.SetManagedFamily(ctx, c.Kid, key, string(a.Workspace), minted.issue.family)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if n != 1 {
			return kelso.New(problem.Internal, "")
		}
		return s.appendAudit(ctx, q, a.Workspace, "token.assertion_issued", map[string]any{"family": minted.issue.family, "app": string(c.App), "kid": c.Kid, "session": session.ID,
			"acting_user": core.ActingUser{ID: core.UserID(user.ID), ExternalID: a.External, StatedBy: c.App}})
	})
	if err != nil {
		return fail(st.Fault(err, true))
	}
	out, err := s.finish(ctx, minted, "")
	out.History, out.WorkState = st.History, state
	return out, err
}
