package httpapi

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// The workspace's upstream identity provider (at most one). The relying party (upstream.Service) validates, pins the
// discovery document's hosts, seals the client secret and audits settings.idp_changed; these handlers translate and
// take the step-up.

// genProvider is p as the API shows it; eventsURL is where its deprovisioning events are posted.
func genProvider(p upstream.Provider, eventsURL string) (gen.IdentityProvider, error) {
	st := p.Settings
	out := gen.IdentityProvider{Id: string(p.ID), Issuer: p.Issuer, ClientId: p.ClientID,
		ClientAuth: gen.IdentityProviderClientAuth(p.ClientAuth), AllowedHosts: p.Hosts, CreatedAt: p.CreatedAt,
		DisplayName: nonEmpty(p.DisplayName), ClientSecretSet: &p.SecretSet, SkewSeconds: &st.SkewS,
		AllowPrivateNetwork: &st.AllowPrivateNetwork, SigninPromptLogin: &st.SigninPromptLogin,
		RecheckIntervalSeconds: &st.RecheckIntervalS, ReauthIntervalSeconds: &st.ReauthIntervalS,
		OfflineAccess: &st.OfflineAccess, EventsSecretSet: &p.EventsSecretSet, EventsJwt: &st.EventsJWT,
		EventsUrl: &eventsURL}
	if sub := st.EventsSubject(); sub != "" {
		out.EventsSubject = &sub
	}
	if typ := st.EventsType(); typ != "" {
		out.EventsType = &typ
	}
	if out.AllowedHosts == nil {
		out.AllowedHosts = []string{}
	}
	if w := p.Warnings(); len(w) > 0 {
		out.Warnings = &w
	}
	if st.ACRValues != nil {
		out.AcrValues = &st.ACRValues
	}
	if st.ExtraScopes != nil {
		out.ExtraScopes = &st.ExtraScopes
	}
	if st.ACRAny != nil {
		out.AcrAny = &st.ACRAny
	}
	if st.AMRAny != nil {
		out.AmrAny = &st.AMRAny
	}
	if len(st.ClientJWK) > 0 {
		var jwk map[string]any
		if err := json.Unmarshal(st.ClientJWK, &jwk); err != nil {
			return gen.IdentityProvider{}, kelso.Wrap(problem.Internal, err, "client jwk")
		}
		out.ClientPublicJwk = &jwk
	}
	return out, nil
}

func providerInput(b gen.IdentityProviderInput) upstream.ProviderInput {
	in := upstream.ProviderInput{DisplayName: b.DisplayName, Issuer: b.Issuer, ClientID: b.ClientId,
		ClientAuth: string(b.ClientAuth), ClientSecret: b.ClientSecret, ClientKey: b.ClientKey,
		ClientKeyID: b.ClientKeyId, ExtraScopes: b.ExtraScopes, ACRValues: b.AcrValues, ACRAny: b.AcrAny,
		AMRAny: b.AmrAny, SkewSeconds: b.SkewSeconds, AllowPrivateNetwork: b.AllowPrivateNetwork,
		SigninPromptLogin: b.SigninPromptLogin, RecheckSeconds: b.RecheckIntervalSeconds,
		ReauthSeconds: b.ReauthIntervalSeconds, OfflineAccess: b.OfflineAccess, EventsSecret: b.EventsSecret,
		EventsJWT: b.EventsJwt, EventsSubject: b.EventsSubject, EventsType: b.EventsType}
	if b.AcceptHosts != nil {
		in.AcceptHosts = *b.AcceptHosts
	}
	return in
}

func (s *Server) providers() (*upstream.Service, error) {
	if s.cfg.Upstream == nil {
		return nil, kelso.New(problem.Internal, "identity providers are not available in this build")
	}
	return s.cfg.Upstream, nil
}

func idpID(v string) (core.IdentityProviderID, error) {
	if ids.Check(ids.PrefixIdentityProvider, v) != nil {
		return "", kelso.New(problem.NotFound, "identity provider")
	}
	return core.IdentityProviderID(v), nil
}

// ListIdentityProviders lists the workspace's providers.
func (s *Server) ListIdentityProviders(ctx context.Context, _ gen.ListIdentityProvidersRequestObject) (gen.ListIdentityProvidersResponseObject, error) {
	up, err := s.providers()
	if err != nil {
		return nil, err
	}
	ps, err := up.Providers(ctx)
	if err != nil {
		return nil, err
	}
	out := gen.ListIdentityProviders200JSONResponse{Items: make([]gen.IdentityProvider, 0, len(ps))}
	for _, p := range ps {
		g, err := genProvider(p, up.EventsURL(p.ID))
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, g)
	}
	return out, nil
}

// CreateIdentityProvider adds the workspace's provider (step-up; conflict when one exists).
func (s *Server) CreateIdentityProvider(ctx context.Context, req gen.CreateIdentityProviderRequestObject) (gen.CreateIdentityProviderResponseObject, error) {
	up, err := s.providers()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if b.AcceptHosts != nil {
		return nil, kelso.New(problem.InvalidInput, "accept_hosts is for a changed discovery document (PUT)")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	pv, err := up.Create(ctx, providerInput(*b), upstream.ChangeOptions{By: core.UserID(p.ID), StepUp: true, Principal: p})
	if a, ok := heldApproval(err); ok {
		// An addition, held for a second owner or admin (ADR-0027 §4).
		return gen.CreateIdentityProvider202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	g, err := genProvider(pv, up.EventsURL(pv.ID))
	if err != nil {
		return nil, err
	}
	return gen.CreateIdentityProvider201JSONResponse{Body: g,
		Headers: gen.CreateIdentityProvider201ResponseHeaders{ETag: nonEmpty(pv.ETag())}}, nil
}

// GetIdentityProvider returns one provider with its ETag.
func (s *Server) GetIdentityProvider(ctx context.Context, req gen.GetIdentityProviderRequestObject) (gen.GetIdentityProviderResponseObject, error) {
	up, err := s.providers()
	if err != nil {
		return nil, err
	}
	id, err := idpID(req.Idp)
	if err != nil {
		return nil, err
	}
	pv, err := up.Provider(ctx, id)
	if err != nil {
		return nil, err
	}
	g, err := genProvider(pv, up.EventsURL(pv.ID))
	if err != nil {
		return nil, err
	}
	return gen.GetIdentityProvider200JSONResponse{Body: g,
		Headers: gen.GetIdentityProvider200ResponseHeaders{ETag: nonEmpty(pv.ETag())}}, nil
}

// UpdateIdentityProvider changes a provider: a step-up when the change widens (the relying party decides),
// If-Match against its ETag when sent, accept_hosts for a changed discovery document.
func (s *Server) UpdateIdentityProvider(ctx context.Context, req gen.UpdateIdentityProviderRequestObject) (gen.UpdateIdentityProviderResponseObject, error) {
	up, err := s.providers()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id, err := idpID(req.Idp)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	ctx, given, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	pv, err := up.Update(ctx, id, providerInput(*b), upstream.ChangeOptions{By: core.UserID(p.ID), StepUp: given,
		IfMatch: str(req.Params.IfMatch), Principal: p})
	if a, ok := heldApproval(err); ok {
		// A new issuer or client, or a weakening of what the provider must prove, held for a second owner or admin.
		return gen.UpdateIdentityProvider202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	g, err := genProvider(pv, up.EventsURL(pv.ID))
	if err != nil {
		return nil, err
	}
	return gen.UpdateIdentityProvider200JSONResponse{Body: g,
		Headers: gen.UpdateIdentityProvider200ResponseHeaders{ETag: nonEmpty(pv.ETag())}}, nil
}

// DeleteIdentityProvider removes a provider (step-up; refused while it is the confirmation method or someone's
// last way in).
func (s *Server) DeleteIdentityProvider(ctx context.Context, req gen.DeleteIdentityProviderRequestObject) (gen.DeleteIdentityProviderResponseObject, error) {
	up, err := s.providers()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id, err := idpID(req.Idp)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	if err := up.Delete(ctx, id, upstream.ChangeOptions{By: core.UserID(p.ID), StepUp: true}); err != nil {
		return nil, err
	}
	return gen.DeleteIdentityProvider204Response{}, nil
}
