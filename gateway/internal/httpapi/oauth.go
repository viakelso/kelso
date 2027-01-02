package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// DiscoverySource provides /.well-known/kelso: the gateway identity, the audit log's pinned keys and origin, the
// build. It is wired by the gateway command, which owns the identity key and the TLS binding.
type DiscoverySource interface {
	Discovery(ctx context.Context, wsp core.WorkspaceID) (gen.Discovery, error)
}

// GetDiscovery serves /.well-known/kelso.
func (s *Server) GetDiscovery(ctx context.Context, _ gen.GetDiscoveryRequestObject) (gen.GetDiscoveryResponseObject, error) {
	if s.cfg.Discovery == nil {
		return nil, unavailable("discovery")
	}
	d, err := s.cfg.Discovery.Discovery(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	return gen.GetDiscovery200JSONResponse(d), nil
}

// GetAuthorizationServerMetadata serves RFC 8414 metadata.
func (s *Server) GetAuthorizationServerMetadata(ctx context.Context, _ gen.GetAuthorizationServerMetadataRequestObject) (gen.GetAuthorizationServerMetadataResponseObject, error) {
	m, err := s.cfg.AS.Metadata(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	return gen.GetAuthorizationServerMetadata200JSONResponse(m), nil
}

// GetProtectedResourceMetadata serves RFC 9728 metadata for /v1 or /mcp.
func (s *Server) GetProtectedResourceMetadata(ctx context.Context, req gen.GetProtectedResourceMetadataRequestObject) (gen.GetProtectedResourceMetadataResponseObject, error) {
	switch req.Resource {
	case gen.GetProtectedResourceMetadataParamsResourceV1, gen.GetProtectedResourceMetadataParamsResourceMcp:
	default:
		return nil, kelso.New(problem.NotFound, "resource")
	}
	m, err := s.cfg.AS.ProtectedResourceMetadata(ctx, s.cfg.Workspace, string(req.Resource))
	if err != nil {
		return nil, err
	}
	return gen.GetProtectedResourceMetadata200JSONResponse(m), nil
}

// JWKSMaxAge is how long a client may cache the JWKS (Cache-Control max-age). It is well inside the token key's 1-hour
// overlap (ADR-0047), so a verifier that honours it sees a new key before the previous one stops verifying. A verifier
// that meets a token whose kid is not in its copy refetches the JWKS at once (kelso's own verifier does, at most once
// a second), rather than waiting for its copy to expire.
const JWKSMaxAge = 5 * time.Minute

// OauthJWKS serves the token signing keys, cacheable for JWKSMaxAge.
func (s *Server) OauthJWKS(ctx context.Context, _ gen.OauthJWKSRequestObject) (gen.OauthJWKSResponseObject, error) {
	raw, err := s.cfg.AS.JWKS(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "public, max-age="+strconv.Itoa(int(JWKSMaxAge/time.Second)))
	var o gen.JSONObject
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return gen.OauthJWKS200JSONResponse(o), nil
}

// requestURL is the URL of the request as the client addressed it (the DPoP htu).
func (s *Server) requestURL(ctx context.Context) string {
	return s.cfg.PublicOrigin + info(ctx).r.URL.EscapedPath()
}

// OauthDeviceAuthorization starts RFC 8628 device authorization, limited per client address.
func (s *Server) OauthDeviceAuthorization(ctx context.Context, req gen.OauthDeviceAuthorizationRequestObject) (gen.OauthDeviceAuthorizationResponseObject, error) {
	ri := info(ctx)
	if ok, wait := s.devices.allow(ri.clientAddr, s.now()); !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "device authorization", RetryAfter: wait}
		s.auditRefusal(ri.r, nil, err)
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	dr := core.DeviceAuthorizationRequest{ClientID: b.ClientId, DPoP: ri.r.Header.Get("DPoP"), Method: http.MethodPost,
		URL: s.requestURL(ctx)}
	if ri.clientAddr.IsValid() {
		dr.ClientAddr = ri.clientAddr.String()
	}
	if b.Scope != nil {
		dr.Scope = *b.Scope
	}
	if b.AgentName != nil || b.AgentMachine != nil || b.AgentConnection != nil {
		dr.Pairing = &core.AgentPairingRequest{}
		if b.AgentName != nil {
			dr.Pairing.Name = *b.AgentName
		}
		if b.AgentMachine != nil {
			dr.Pairing.Machine = *b.AgentMachine
		}
		if b.AgentConnection != nil {
			dr.Pairing.Connection = *b.AgentConnection
		}
	}
	g, err := s.cfg.AS.DeviceAuthorization(ctx, s.cfg.Workspace, dr)
	if err != nil {
		if status, oe, ok := s.oauthError(ctx, err); ok {
			if status >= http.StatusInternalServerError {
				return gen.OauthDeviceAuthorization500JSONResponse(oe), nil
			}
			return gen.OauthDeviceAuthorization400JSONResponse{OAuthErrorJSONResponse: gen.OAuthErrorJSONResponse(oe)}, nil
		}
		return nil, err
	}
	ri.header.Set("Cache-Control", "no-store")
	out := gen.DeviceAuthorizationResponse{DeviceCode: g.DeviceCode, UserCode: g.UserCode,
		VerificationUri: g.VerificationURI, VerificationUriComplete: nonEmpty(g.VerificationURIComplete),
		ExpiresIn: g.ExpiresIn}
	if g.AgentPairing {
		out.AgentPairing = &g.AgentPairing
	}
	if g.Interval > 0 {
		iv := g.Interval
		out.Interval = &iv
	}
	return gen.OauthDeviceAuthorization200JSONResponse(out), nil
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// OauthToken is the token endpoint: device code, refresh, authorization code, token exchange.
func (s *Server) OauthToken(ctx context.Context, req gen.OauthTokenRequestObject) (gen.OauthTokenResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	ri := info(ctx)
	ri.header.Set("Cache-Control", "no-store")
	tr := core.TokenRequest{Assertion: str(b.Assertion), GrantType: b.GrantType, DeviceCode: str(b.DeviceCode), ClientID: str(b.ClientId),
		RefreshToken: str(b.RefreshToken), Code: str(b.Code), CodeVerifier: str(b.CodeVerifier),
		RedirectURI: str(b.RedirectUri), SubjectToken: str(b.SubjectToken), SubjectTokenType: str(b.SubjectTokenType),
		ActorToken: str(b.ActorToken), ActorTokenType: str(b.ActorTokenType), Resource: str(b.Resource),
		Scope: str(b.Scope), ClientAssertion: str(b.ClientAssertion), ClientAssertionType: str(b.ClientAssertionType),
		KelsoConstraints: str(b.KelsoConstraints), KelsoSession: str(b.KelsoSession),
		KelsoTaintFrom: str(b.KelsoTaintFrom), KelsoWork: str(b.KelsoWork), Method: http.MethodPost, URL: s.requestURL(ctx)}
	if b.KelsoSessionTaint != nil {
		tr.KelsoSessionTaint = string(*b.KelsoSessionTaint)
	}
	if req.Params.DPoP != nil {
		tr.DPoP = *req.Params.DPoP
	}
	if ri.clientAddr.IsValid() {
		tr.ClientAddr = ri.clientAddr.String()
	}
	res, err := s.cfg.AS.Token(ctx, s.cfg.Workspace, tr)
	if err != nil {
		if status, oe, ok := s.oauthError(ctx, err); ok {
			switch {
			case status == http.StatusUnauthorized:
				return gen.OauthToken401JSONResponse(oe), nil
			case status == http.StatusTooManyRequests:
				return gen.OauthToken429JSONResponse(oe), nil
			case status == http.StatusServiceUnavailable:
				return gen.OauthToken503JSONResponse(oe), nil
			case status >= http.StatusInternalServerError:
				return gen.OauthToken500JSONResponse(oe), nil
			}
			return gen.OauthToken400JSONResponse{OAuthErrorJSONResponse: gen.OAuthErrorJSONResponse(oe)}, nil
		}
		return nil, err
	}
	if res.DPoPNonce != "" {
		ri.header.Set("DPoP-Nonce", res.DPoPNonce)
	}
	out := gen.TokenResponse{AccessToken: res.AccessToken, TokenType: gen.TokenResponseTokenType(res.TokenType),
		ExpiresIn: res.ExpiresIn, RefreshToken: nonEmpty(res.RefreshToken), Scope: nonEmpty(res.Scope),
		IssuedTokenType: nonEmpty(res.IssuedTokenType), KelsoSession: nonEmpty(string(res.Session)), AuthorizationExpiresAt: timeOrNil(res.AccessEnds),
		History: nonEmpty(res.History)}
	if res.WorkState != "" {
		state := gen.TokenResponseKelsoWorkState(res.WorkState)
		out.KelsoWorkState = &state
	}
	return gen.OauthToken200JSONResponse(out), nil
}

// OauthAuthorize is the authorization endpoint (authorization code with PKCE). A signed-in user is redirected back
// to the client (or to the interaction page); errors the client may see go back as RFC 6749 errors.
func (s *Server) OauthAuthorize(ctx context.Context, req gen.OauthAuthorizeRequestObject) (gen.OauthAuthorizeResponseObject, error) {
	pr := req.Params
	ar := core.AuthorizeRequest{ResponseType: string(pr.ResponseType), ClientID: pr.ClientId, RedirectURI: pr.RedirectUri,
		CodeChallenge: pr.CodeChallenge, CodeChallengeMethod: string(pr.CodeChallengeMethod), State: str(pr.State),
		Scope: str(pr.Scope), Resource: pr.Resource, DPoPJKT: str(pr.DpopJkt), Ticket: str(pr.KelsoTicket)}
	if pr.KelsoLevel != nil {
		ar.Level = core.Level(*pr.KelsoLevel)
	}
	ar.TTL = ttlOf(pr.KelsoTtl)
	var p *core.Principal
	if pp, ok := core.PrincipalFrom(ctx); ok {
		p = &pp
	}
	res, err := s.cfg.AS.Authorize(ctx, s.cfg.Workspace, p, ar)
	if err != nil {
		if _, oe, ok := s.oauthError(ctx, err); ok {
			return gen.OauthAuthorize400JSONResponse{OAuthErrorJSONResponse: gen.OAuthErrorJSONResponse(oe)}, nil
		}
		return nil, err
	}
	loc := res.RedirectURI
	if loc == "" && res.Interaction != "" {
		// Sign-in and consent both happen on the web admin's consent page, which reads the request from its query.
		loc = ConsentPath + "?" + info(ctx).r.URL.RawQuery
	}
	if loc == "" {
		return nil, kelso.New(problem.Internal, "")
	}
	return gen.OauthAuthorize302Response{Headers: gen.OauthAuthorize302ResponseHeaders{Location: &loc}}, nil
}

// ConsentPath is the web admin's consent page for /oauth2/authorize.
const ConsentPath = "/authorize"

func authorizeRequest(b gen.AuthorizeParams) core.AuthorizeRequest {
	ar := core.AuthorizeRequest{ResponseType: b.ResponseType, ClientID: b.ClientId, RedirectURI: b.RedirectUri,
		CodeChallenge: b.CodeChallenge, CodeChallengeMethod: b.CodeChallengeMethod, State: str(b.State),
		Scope: str(b.Scope), Resource: b.Resource, DPoPJKT: str(b.DpopJkt), Ticket: str(b.KelsoTicket)}
	if b.KelsoLevel != nil {
		ar.Level = core.Level(*b.KelsoLevel)
	}
	ar.TTL = ttlOf(b.KelsoTtl)
	return ar
}

// ttlOf is kelso_ttl (seconds) as a duration; 0 when absent. A value below the minimum stays non-zero, so the
// token service refuses it rather than reading it as the default.
func ttlOf(s *int) time.Duration {
	if s == nil {
		return 0
	}
	if *s <= 0 || *s > int(tokensMaxTTL/time.Second) {
		return -1
	}
	return time.Duration(*s) * time.Second
}

// tokensMaxTTL bounds kelso_ttl before it becomes a duration (the token service's own cap is lower).
const tokensMaxTTL = 7 * 24 * time.Hour

// DescribeAuthorization is what the consent page shows of an authorization request.
func (s *Server) DescribeAuthorization(ctx context.Context, req gen.DescribeAuthorizationRequestObject) (gen.DescribeAuthorizationResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	c, err := s.cfg.AS.DescribeAuthorization(ctx, p, authorizeRequest(gen.AuthorizeParams(*b)))
	if err != nil {
		return nil, err
	}
	scopes := c.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	// client_name and redirect_uri are display-escaped, as the API declares: the client chose both.
	out := gen.AuthorizationConsent{ClientId: c.ClientID, ClientName: nonEmpty(displayLine(c.ClientName)),
		RedirectUri: displayLine(c.RedirectURI), Resource: nonEmpty(c.Resource), Scopes: scopes, Error: nonEmpty(c.Error),
		Device: nonEmpty(displayLine(c.Device))}
	if r := c.Remote; r != nil {
		out.Remote = &gen.RemoteSignIn{AskedFrom: nonEmpty(r.AskedFrom), AskedAt: r.AskedAt.UTC(),
			DeviceSignedInAt: r.DeviceSignedInAt.UTC(), Check: r.Check}
	}
	if c.Level != "" {
		l := gen.Level(c.Level)
		out.Level = &l
	}
	if t := c.TopSession; t != nil {
		out.TopSession = &struct {
			DefaultS   int  `json:"default_s"`
			MaxS       int  `json:"max_s"`
			RequestedS *int `json:"requested_s,omitempty"`
		}{DefaultS: int(t.Default / time.Second), MaxS: int(t.Max / time.Second)}
		if t.Requested > 0 {
			r := int(t.Requested / time.Second)
			out.TopSession.RequestedS = &r
		}
	}
	// An empty list is kept: it is a registered app's consent for a user with no connections, and the page must
	// answer it with [] (null is refused).
	if c.Connections != nil {
		cs := make([]gen.ConsentConnection, len(c.Connections))
		for i, cc := range c.Connections {
			sel := cc.Selected
			cs[i] = gen.ConsentConnection{Id: string(cc.ID), Service: cc.Service, Label: displayLine(cc.Label), Selected: &sel}
		}
		out.Connections = &cs
		rules := nonNil(c.Rules)
		out.Rules = &rules
	}
	return gen.DescribeAuthorization200JSONResponse(out), nil
}

// DecideAuthorization allows (with a passkey step-up bound to this request) or denies an authorization request.
func (s *Server) DecideAuthorization(ctx context.Context, req gen.DecideAuthorizationRequestObject) (gen.DecideAuthorizationResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	d := core.AuthorizationDecision{}
	switch b.Verdict {
	case "allow":
		if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
			return nil, err
		}
		d.Allow, d.PasskeyAt = true, s.now()
	case "deny":
	default:
		return nil, kelso.New(problem.InvalidInput, "verdict")
	}
	if b.Connections != nil {
		if len(*b.Connections) > 1000 {
			return nil, kelso.New(problem.InvalidInput, "connections")
		}
		d.Connections = make([]core.ConnectionID, 0, len(*b.Connections))
		for _, id := range *b.Connections {
			if ids.Check(ids.PrefixConnection, id) != nil {
				return nil, kelso.New(problem.InvalidInput, "connections")
			}
			d.Connections = append(d.Connections, core.ConnectionID(id))
		}
	}
	if b.Rules != nil {
		d.Rules = nonNil(*b.Rules) // checked by the registry
	}
	ar := authorizeRequest(gen.AuthorizeParams{ClientId: b.ClientId, CodeChallenge: b.CodeChallenge,
		CodeChallengeMethod: b.CodeChallengeMethod, KelsoLevel: b.KelsoLevel, RedirectUri: b.RedirectUri,
		Resource: b.Resource, ResponseType: b.ResponseType, Scope: b.Scope, State: b.State, DpopJkt: b.DpopJkt,
		KelsoTicket: b.KelsoTicket, KelsoTtl: b.KelsoTtl})
	res, err := s.cfg.AS.DecideAuthorization(ctx, p, ar, d)
	if err != nil {
		return nil, err
	}
	return gen.DecideAuthorization200JSONResponse{RedirectUri: res.RedirectURI}, nil
}

// StartRemoteSignIn is a CLI device starting a copy-the-code sign-in (kelso login --admin --remote): the ticket
// records where it called from, which the consent page shows.
func (s *Server) StartRemoteSignIn(ctx context.Context, req gen.StartRemoteSignInRequestObject) (gen.StartRemoteSignInResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	addr := ""
	if ca := info(ctx).clientAddr; ca.IsValid() {
		addr = ca.String()
	}
	t, err := s.cfg.AS.StartRemoteSignIn(ctx, p, b.CodeChallenge, addr)
	if err != nil {
		return nil, err
	}
	return gen.StartRemoteSignIn200JSONResponse{Ticket: t.Ticket, Check: t.Check, ExpiresAt: t.ExpiresAt.UTC()}, nil
}

// OauthRevoke is RFC 7009 revocation: always 200, whether or not the token was known.
func (s *Server) OauthRevoke(ctx context.Context, req gen.OauthRevokeRequestObject) (gen.OauthRevokeResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	hint := ""
	if b.TokenTypeHint != nil {
		hint = string(*b.TokenTypeHint)
	}
	if err := s.cfg.AS.Revoke(ctx, s.cfg.Workspace, b.Token, hint); err != nil {
		// RFC 7009 2.2: an unknown or invalid token is still 200; a client that failed authentication is not.
		_, oe, ok := s.oauthError(ctx, err)
		if !ok {
			return nil, err
		}
		if oe.Error == "invalid_client" {
			return nil, kelso.New(problem.Unauthenticated, "invalid_client")
		}
	}
	return gen.OauthRevoke200Response{}, nil
}

// OAuthDonePath is the web admin's page for the end of a connection's OAuth sign-in (22 Screens: Connections). The
// callback always sends the browser there with 303, so the provider's code and state leave the address bar and the
// history at once, and the page (not the API) says what happened: in a window the admin opened for the sign-in it
// tells the admin's tab and closes; otherwise it goes to the connection's page.
const OAuthDonePath = "/oauth-done"

// OAuthCallbackPath is the path of the gateway's OAuth callback: every connector's OAuth app registers the gateway's
// origin with it as its redirect URI, and brokers learn that URL in Welcome.oauth_callback.
const OAuthCallbackPath = "/oauth/callback"

// Results of a connection's OAuth sign-in, as OAuthDone names them.
const (
	OAuthConnected = "connected" // the broker stored the credential
	OAuthDenied    = "denied"    // the provider answered with an error: consent was not given
	OAuthRefused   = "refused"   // the broker refused the account after it took the state; reason is the refusal code
	OAuthError     = "error"     // anything else; reason is the problem code, never more
)

// Reasons of a sign-in that ended at the service (OAuthDenied): the provider's error parameter, classified into a
// fixed set so nothing from the request is echoed (06 OAuth apps: Errors the setup wizard explains). The setup
// guides' troubleshooting entries are keyed by these (api/manifests GuideTroubleCodes).
const (
	ReasonAccessDenied     = "access_denied"         // the person (or, at Google, an unverified app's Testing audience) didn't allow it
	ReasonRedirectMismatch = "redirect_uri_mismatch" // the app doesn't list this gateway's callback URL
	ReasonInvalidScope     = "invalid_scope"         // the app may not ask for a scope the connector needs
	ReasonClientUnknown    = "unauthorized_client"   // the client id is wrong, or the app may not use this flow
	ReasonAppBlocked       = "app_blocked"           // an administrator's policy, an internal-only app or a suspended app
	ReasonProviderError    = "provider_error"        // any other error the service named
	// ReasonScopesMissing goes with OAuthConnected: the broker stored the credential, but the service granted
	// fewer scopes than the sign-in asked for (a consent screen that lets the person untick some).
	ReasonScopesMissing = "scopes_missing"
	// ReasonHostApp goes with OAuthRefused in a workspace that an app manages: the host of its broker pool has no OAuth app for
	// it, or none that the service accepts. Nobody in the workspace can change that.
	ReasonHostApp = "host_oauth_app"
)

// providerErrors maps the error codes services put on the redirect to a reason.
var providerErrors = map[string]string{
	"access_denied":             ReasonAccessDenied,
	"redirect_uri_mismatch":     ReasonRedirectMismatch,
	"invalid_redirect_uri":      ReasonRedirectMismatch,
	"bad_redirect_uri":          ReasonRedirectMismatch,
	"invalid_scope":             ReasonInvalidScope,
	"unauthorized_client":       ReasonClientUnknown,
	"invalid_client":            ReasonClientUnknown,
	"invalid_client_id":         ReasonClientUnknown,
	"unsupported_response_type": ReasonClientUnknown,
	"admin_policy_enforced":     ReasonAppBlocked,
	"org_internal":              ReasonAppBlocked,
	"application_suspended":     ReasonAppBlocked,
	"access_blocked":            ReasonAppBlocked,
}

// ProviderErrorReason classifies the error parameter of a provider's redirect; an unknown or empty code is
// ReasonProviderError.
func ProviderErrorReason(code string) string {
	if r, ok := providerErrors[code]; ok {
		return r
	}
	return ReasonProviderError
}

// OAuthDone is the callback's answer: a 303 to OAuthDonePath with the connection (when the gateway or the broker
// vouched for the state), the result and a reason code. It carries no detail: the page maps known codes to text.
func OAuthDone(con, result, reason string) gen.OauthCallback303Response {
	q := url.Values{"result": {result}}
	if con != "" {
		q.Set("connection", con)
	}
	if reason != "" {
		q.Set("reason", reason)
	}
	loc := OAuthDonePath + "?" + q.Encode()
	return gen.OauthCallback303Response{Headers: gen.OauthCallback303ResponseHeaders{Location: &loc}}
}

const oauthCallbackPath = "/oauth/callback"

// callbackUnreadable answers a callback whose parameters can't be read, such as one that comes twice. Like every answer
// there it is for a person: nobody can say whose sign-in it was, so the connect page's cookie decides who reads it.
func (s *Server) callbackUnreadable(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(ConnectCookie); err == nil && s.cfg.Connect != nil {
		connectUnreadable.write(w)
		return
	}
	_ = OAuthDone("", OAuthError, string(problem.InvalidInput)).VisitOauthCallbackResponse(w)
}

// OauthCallback receives a connector OAuth app's redirect and routes it to the broker that started the flow,
// limited per client address and, for a state the gateway didn't hand out, overall (the route is public; see
// DefaultCallbackLimit and DefaultCallbackGlobalLimit). It is a navigation, so
// every answer, a refusal included, is a redirect to the web admin's result page (OAuthDone) with the problem code
// only; an internal cause goes to the log. A connect session's state goes to connectReturned instead.
func (s *Server) OauthCallback(ctx context.Context, req gen.OauthCallbackRequestObject) (gen.OauthCallbackResponseObject, error) {
	ri := info(ctx)
	fail := func(err error) (gen.OauthCallbackResponseObject, error) {
		code := problemOf(err).Code
		if code == gen.ErrorCode(problem.Internal) {
			s.cfg.Log.ErrorContext(ctx, "internal error", "method", http.MethodGet, "path", oauthCallbackPath, "err", err)
		}
		return OAuthDone("", OAuthError, string(code)), nil
	}
	if s.cfg.Admin == nil {
		return fail(unavailable("connection administration"))
	}
	now := s.now()
	ok, wait := s.callbacks.allow(ri.clientAddr, now)
	if !ok && s.cfg.Connect != nil {
		if _, err := ri.r.Cookie(ConnectCookie); err == nil { // a managed product's customer has no use for the admin's page
			return connectBusy(wait, connectCallbacksBusy), nil
		}
	}
	if ok && s.cfg.Connect != nil {
		wsp, id, err := s.cfg.ConnectSessionOf(ctx, req.Params.State)
		if err != nil {
			return s.connectFailed(ctx, ri.r, err), nil
		}
		if id != "" {
			return s.connectReturned(ctx, wsp, id, req.Params), nil
		}
	}
	if ok && !s.cfg.Admin.OAuthStateBegun(ctx, req.Params.State) {
		ok, wait = s.callbacksAll.allow(netip.Addr{}, now)
	}
	if !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "oauth callback", RetryAfter: wait}
		s.auditRefusal(ri.r, nil, err)
		return fail(err)
	}
	out, err := s.cfg.Admin.OauthCallback(ctx, req)
	if err != nil {
		return fail(err)
	}
	return out, nil
}
