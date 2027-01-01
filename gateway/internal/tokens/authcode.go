package tokens

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/url"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Authorization code + PKCE (05 Authorization server; OAuth 2.1, RFC 9700): S256 only, exact redirect URI matching
// (loopback ports excepted, RFC 8252 §7.3), resource required (RFC 8707), iss in the response (RFC 9207), codes
// single-use for 60 s, and a reused code revokes what it was redeemed for.
//
// This grant serves the top level: a human at the keyboard gets a short, non-refreshable token after a fresh passkey
// assertion (05 Access levels). It also issues standard user families for kelso's own clients. The consent page is the
// web admin's (/authorize): it shows the client, scopes, resource and level and takes a passkey step-up.

// authz is a checked authorization request: everything needed to issue its code or send it back with an error.
type authz struct {
	req    core.AuthorizeRequest
	client Client
	aud    string
	level  core.Level
	scopes []string
	ttl    time.Duration // the admin session's length (top only); 0 is TopTTL
}

// back is the redirect to the client carrying params, state and iss (RFC 9207).
func (a authz) back(issuer string, params url.Values) (core.AuthorizeResult, error) {
	u, err := url.Parse(a.req.RedirectURI)
	if err != nil {
		return core.AuthorizeResult{}, oauthErr("invalid_request", "redirect_uri")
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	if a.req.State != "" {
		q.Set("state", a.req.State)
	}
	q.Set("iss", issuer)
	u.RawQuery = q.Encode()
	return core.AuthorizeResult{RedirectURI: u.String()}, nil
}

// fail is the redirect to the client with an RFC 6749 §4.1.2.1 error.
func (a authz) fail(issuer, code, desc string) (core.AuthorizeResult, error) {
	v := url.Values{"error": {code}}
	if desc != "" {
		v.Set("error_description", desc)
	}
	return a.back(issuer, v)
}

// checkAuthorize checks an authorization request. An error about the client or the redirect URI comes back as err
// and is never redirected (RFC 6749 §4.1.2.1); any other is redirected, and comes back as a non-nil bad.
func (s *Service) checkAuthorize(ctx context.Context, wsp core.WorkspaceID, req core.AuthorizeRequest) (a authz, bad *core.OAuthError, err error) {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return authz{}, nil, oauthInternal(errors.New("tokens: malformed workspace"))
	}
	c, err := s.lookupClient(ctx, wsp, req.ClientID)
	if err != nil {
		return authz{}, nil, err
	}
	if !redirectAllowed(c, req.RedirectURI) {
		return authz{}, nil, oauthErr("invalid_request", "redirect_uri")
	}
	a = authz{req: req, client: c}
	var ok bool
	refuse := func(code, desc string) (authz, *core.OAuthError, error) {
		return a, &core.OAuthError{Code: code, Description: desc, Status: 400}, nil
	}
	if !c.allows(GrantAuthorizationCode) {
		return refuse("unauthorized_client", "")
	}
	if req.ResponseType != "code" {
		return refuse("unsupported_response_type", "")
	}
	if req.CodeChallengeMethod != "S256" || !validPKCE(req.CodeChallenge) {
		return refuse("invalid_request", "PKCE S256 is required")
	}
	if len(req.State) > 512 {
		return refuse("invalid_request", "state")
	}
	// dpop_jkt binds the code to the key that will redeem it (RFC 9449 §10). kelso's CLI must send it with a
	// loopback redirect, which any local process can read, and with the copy-the-code page, whose code the user
	// carries to the terminal by hand; the consent then checks that it is one of the user's devices (boundDevice).
	if req.DPoPJKT != "" && !validJKT(req.DPoPJKT) {
		return refuse("invalid_request", "dpop_jkt")
	}
	if req.DPoPJKT == "" && c.DeviceBound && loopbackURI(req.RedirectURI) {
		return refuse("invalid_request", "dpop_jkt is required for a loopback redirect")
	}
	if req.DPoPJKT == "" && c.DeviceBound && req.RedirectURI == s.issuer+CopyCodePath {
		return refuse("invalid_request", "dpop_jkt is required for the copy-the-code redirect")
	}
	if a.aud, ok = s.resourceAudience(req.Resource); !ok {
		return refuse("invalid_target", "")
	}
	switch req.Level {
	case "", core.LevelStandard:
		a.level = core.LevelStandard
	case core.LevelTop:
		// The top level is kelso's own: only a device-bound first-party client (the CLI) gets it, and the step-up
		// binder accepts only top families of those clients (05 Access levels).
		if !c.DeviceBound {
			return refuse("invalid_request", "level top is for kelso's own CLI")
		}
		a.level = core.LevelTop
	default:
		return refuse("invalid_request", "level")
	}
	// kelso_ttl is the length of an admin session, so it goes with the top level only, within the operator's cap.
	if req.TTL != 0 {
		switch {
		case a.level != core.LevelTop:
			return refuse("invalid_request", "kelso_ttl is for the top level")
		case req.TTL < time.Minute || req.TTL > s.cfg.TopMaxTTL:
			return refuse("invalid_request", "kelso_ttl: from 1m to "+s.cfg.TopMaxTTL.String()+" on this gateway")
		}
		a.ttl = req.TTL.Truncate(time.Second)
	}
	if a.scopes, ok = parseScope(req.Scope); !ok {
		return refuse("invalid_scope", "")
	}
	if a.scopes == nil {
		a.scopes = DefaultScopes
	}
	// Session-only scopes (admin areas, deciding approvals) need the passkey-backed top level: a standard family is
	// refreshable for 30 days and must not carry them (05 Scopes). The one exception is approvals:decide for an app
	// whose ceiling has it, which it may only while signed_approval_decisions is on: such a token decides nothing by
	// itself, each decision needs the app's own signature over a fresh step-up (35 Client approvals).
	if a.level != core.LevelTop {
		keep := c.App != "" && slices.Contains(c.AppScopes, core.ScopeApprovalsDecide) &&
			slices.Contains(a.scopes, core.ScopeApprovalsDecide)
		if a.scopes = withoutSessionOnly(a.scopes); keep {
			a.scopes = append(a.scopes, core.ScopeApprovalsDecide)
			slices.Sort(a.scopes)
		}
		if len(a.scopes) == 0 {
			return refuse("invalid_scope", "")
		}
	}
	return a, nil, nil
}

// Authorize implements core.AuthorizationServer: GET /oauth2/authorize. A navigation carries no DPoP proof, so it
// never has a principal: the answer is the consent page (an interaction), or a redirected error. The consent page
// signs the user in and decides through DecideAuthorization.
func (s *Service) Authorize(ctx context.Context, wsp core.WorkspaceID, p *core.Principal, req core.AuthorizeRequest) (core.AuthorizeResult, error) {
	a, bad, err := s.checkAuthorize(ctx, wsp, req)
	if err != nil {
		return core.AuthorizeResult{}, err
	}
	if bad != nil {
		return a.fail(s.issuer, bad.Code, bad.Description)
	}
	if p == nil || webUser(*p) != nil || p.Workspace != wsp {
		return core.AuthorizeResult{Interaction: core.InteractionSignIn}, nil
	}
	return core.AuthorizeResult{Interaction: core.InteractionConsent}, nil
}

// DescribeAuthorization implements core.AuthorizationServer: what the consent page shows. A request the client
// may not be sent back for (unknown client, redirect URI) is invalid_input; any other refusal is shown as its
// OAuth error, so the page can still send the user back with it.
func (s *Service) DescribeAuthorization(ctx context.Context, p core.Principal, req core.AuthorizeRequest) (core.AuthorizationConsent, error) {
	if err := webUser(p); err != nil {
		return core.AuthorizationConsent{}, err
	}
	a, bad, err := s.checkAuthorize(ctx, p.Workspace, req)
	if err != nil {
		var oe *core.OAuthError
		if errors.As(err, &oe) {
			return core.AuthorizationConsent{}, kelso.New(problem.InvalidInput, oe.Code+": "+oe.Description)
		}
		return core.AuthorizationConsent{}, kelso.Wrap(problem.Internal, err, "")
	}
	out := core.AuthorizationConsent{ClientID: a.client.ID, ClientName: a.client.Name, RedirectURI: req.RedirectURI}
	if bad == nil {
		bad, err = s.withinRoles(ctx, p, &a)
		if err != nil {
			return core.AuthorizationConsent{}, err
		}
	}
	if bad == nil {
		var v boundView
		v, bad, err = s.boundDevice(ctx, p, a)
		if err != nil {
			return core.AuthorizationConsent{}, err
		}
		out.Device, out.Remote = v.name, v.remote
	}
	if bad != nil {
		out.Error = bad.Code
		return out, nil
	}
	out.Resource, out.Level, out.Scopes = a.aud, a.level, a.scopes
	if a.level == core.LevelTop {
		out.TopSession = &core.TopSession{Default: s.cfg.TopTTL, Max: s.cfg.TopMaxTTL, Requested: a.ttl}
	}
	return out, s.consentChoices(ctx, p, a, &out)
}

// withinRoles narrows the request's scopes to what the user's roles allow (05 rule 1): a member asking for admin
// scopes doesn't get them, at any level. Nothing left is invalid_scope.
func (s *Service) withinRoles(ctx context.Context, p core.Principal, a *authz) (*core.OAuthError, error) {
	var bound []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		var err error
		_, bound, err = userBound(ctx, q, p.Workspace, string(p.ID))
		return err
	})
	if err != nil {
		return nil, err
	}
	if a.client.App != "" {
		// An app gets nothing above its ceiling: the consent page doesn't show it and the code doesn't carry it.
		bound = intersectScopes(bound, a.client.AppScopes)
	}
	if a.scopes = intersectScopes(a.scopes, bound); len(a.scopes) == 0 {
		return &core.OAuthError{Code: "invalid_scope", Description: "your roles allow none of the requested scopes", Status: 400}, nil
	}
	return nil, nil
}

// boundView is what boundDevice found: the device's name and, for the copy-the-code redirect, the remote sign-in.
type boundView struct {
	name   string
	remote *core.RemoteSignIn
}

// boundDevice returns, for kelso's CLI, the user's signed-in device whose key the request binds the code to. A
// request bound to a key that is none of the user's signed-in devices is refused: a link someone else made, with
// their own key, would otherwise get a code the user approved (05 Consent). The copy-the-code redirect also needs a
// ticket from that device, at most RemoteTicketTTL old (remote.go).
func (s *Service) boundDevice(ctx context.Context, p core.Principal, a authz) (boundView, *core.OAuthError, error) {
	req := a.req
	if req.DPoPJKT == "" || !a.client.DeviceBound {
		return boundView{}, nil, nil
	}
	var d store.Device
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) (err error) {
		d, err = q.GetSignedInDeviceByKey(ctx, string(p.Workspace), string(p.ID), &req.DPoPJKT)
		return err
	})
	if store.IsNotFound(err) {
		return boundView{}, &core.OAuthError{Code: "access_denied", Description: "the request is not from one of your signed-in devices", Status: 400}, nil
	}
	if err != nil {
		return boundView{}, nil, kelso.Wrap(problem.Internal, err, "")
	}
	v := boundView{name: d.Name}
	if v.name == "" {
		v.name = d.ID
	}
	if req.RedirectURI == s.issuer+CopyCodePath {
		if v.remote, err = s.remoteSignIn(ctx, p, req, d.ID); err != nil {
			return boundView{}, nil, err
		}
		if v.remote == nil {
			return boundView{}, &core.OAuthError{Code: "access_denied", Description: "the remote sign-in was not started by " +
				"this device in the last 10 minutes; run kelso login --admin --remote again", Status: 400}, nil
		}
		v.remote.DeviceSignedInAt = d.CreatedAt
	}
	return v, nil, nil
}

// DecideAuthorization implements core.AuthorizationServer: the consent page's answer. Allowing issues the code;
// the caller has checked a step-up bound to this decision (the request as received) in the workspace's
// confirmation method, a passkey assertion or an upstream confirmation spent through the Confirmer, at d.PasskeyAt
// (the top level needs it fresh; it is the top family's auth_time). Denying sends the client access_denied.
func (s *Service) DecideAuthorization(ctx context.Context, p core.Principal, req core.AuthorizeRequest, d core.AuthorizationDecision) (core.AuthorizeResult, error) {
	if err := webUser(p); err != nil {
		return core.AuthorizeResult{}, err
	}
	a, bad, err := s.checkAuthorize(ctx, p.Workspace, req)
	if err != nil {
		var oe *core.OAuthError
		if errors.As(err, &oe) {
			return core.AuthorizeResult{}, kelso.New(problem.InvalidInput, oe.Code+": "+oe.Description)
		}
		return core.AuthorizeResult{}, kelso.Wrap(problem.Internal, err, "")
	}
	if bad != nil {
		return a.fail(s.issuer, bad.Code, bad.Description)
	}
	if d.Connections != nil && a.client.App == "" {
		return core.AuthorizeResult{}, kelso.New(problem.InvalidInput, "connections are chosen only for registered apps")
	}
	if !d.Allow {
		return a.fail(s.issuer, "access_denied", "")
	}
	if bad, err := s.withinRoles(ctx, p, &a); err != nil || bad != nil {
		if err != nil {
			return core.AuthorizeResult{}, err
		}
		return a.fail(s.issuer, bad.Code, bad.Description)
	}
	if _, bad, err := s.boundDevice(ctx, p, a); err != nil || bad != nil {
		if err != nil {
			return core.AuthorizeResult{}, err
		}
		return a.fail(s.issuer, bad.Code, bad.Description)
	}
	now := s.now()
	if d.PasskeyAt.IsZero() || now.Sub(d.PasskeyAt) > s.cfg.TopFreshness || d.PasskeyAt.After(now.Add(proofFutureMax)) {
		return core.AuthorizeResult{}, kelso.New(problem.StepUpRequired, "")
	}
	var (
		passkeyAt *time.Time
		ttl       *int32
	)
	audit := map[string]any{
		"user": string(p.ID), "client_id": a.client.ID, "scopes": a.scopes, "level": string(a.level), "resource": a.aud,
		"dpop_jkt": req.DPoPJKT,
	}
	if a.level == core.LevelTop {
		t := d.PasskeyAt
		passkeyAt = &t
		// The session length the user chose, which the step-up covered (kelso_ttl), or the default.
		chosen := s.cfg.TopTTL
		if a.ttl > 0 {
			chosen = a.ttl
			n := int32(a.ttl / time.Second) //nolint:gosec // G115: checkAuthorize keeps it within TopMaxTTL, at most 24h
			ttl = &n
		}
		audit["session_ttl_s"] = int64(chosen / time.Second)
	}
	var b [32]byte
	_, _ = rand.Read(b[:])
	code := b64.EncodeToString(b[:])
	err = s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		_, err := q.InsertAuthorizationCode(ctx, store.InsertAuthorizationCodeParams{
			WorkspaceID: string(p.Workspace), ID: ids.New(ids.PrefixAuthCode), CodeHash: HashSecret(code), ClientID: a.client.ID,
			RedirectUri: req.RedirectURI, CodeChallenge: req.CodeChallenge, UserID: string(p.ID), Scopes: a.scopes,
			Level: string(a.level), Resource: a.aud, PasskeyAt: passkeyAt, ExpiresAt: now.Add(authCodeTTL), CreatedAt: now,
			DpopJkt: strPtr(req.DPoPJKT), SessionTtlS: ttl,
		})
		if err != nil {
			return err
		}
		if err := s.consent(ctx, q, p, a, d); err != nil {
			return err
		}
		return s.appendAudit(ctx, q, p.Workspace, "authorization.allowed", audit)
	})
	if err != nil {
		if c := kelso.CodeOf(err); c != problem.Internal {
			return core.AuthorizeResult{}, err // the consent's refusal, such as a connection not offered
		}
		return core.AuthorizeResult{}, kelso.Wrap(problem.Internal, err, "")
	}
	return a.back(s.issuer, url.Values{"code": {code}})
}

// consent records a registered app's consent with the connections the user left ticked (the code redemption reads it
// back through AppRegistry.Grant). Clients that are not apps have nothing to record.
func (s *Service) consent(ctx context.Context, q *store.Queries, p core.Principal, a authz, d core.AuthorizationDecision) error {
	if a.client.App == "" || s.apps == nil {
		return nil
	}
	return s.apps.Consent(ctx, q, p.Workspace, core.UserID(p.ID), a.client.App,
		core.ConsentChoice{Scopes: a.scopes, Connections: d.Connections, Rules: d.Rules})
}

// consentChoices lists, for a registered app, the connections the user may let it use, and the grant rules of their
// consent; the consent page shows them and the decision's ticked ones must be among them. A first consent has every
// connection ticked; a later one has those the app may use now, so allowing it again widens nothing the user didn't
// tick.
func (s *Service) consentChoices(ctx context.Context, p core.Principal, a authz, out *core.AuthorizationConsent) error {
	if a.client.App == "" || s.apps == nil {
		return nil
	}
	return s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) (err error) {
		if out.Connections, err = ConsentConnections(ctx, q, p.Workspace, core.UserID(p.ID)); err != nil {
			return err
		}
		c, err := q.AppGetConsent(ctx, string(p.Workspace), string(p.ID), string(a.client.App))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for i := range out.Connections {
			out.Connections[i].Selected = slices.Contains(c.Connections, string(out.Connections[i].ID))
		}
		out.Rules = c.Rules
		return nil
	})
}

// ConsentConnections returns the connections a user may let an app use, in label order: the active ones the user can use,
// each ticked. The consent page lists them, and AppRegistry.Consent accepts no other.
func ConsentConnections(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID) ([]core.ConsentConnection, error) {
	rows, err := q.ListUsableConnections(ctx, string(wsp), false, nil, string(user))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := make([]core.ConsentConnection, 0, len(rows))
	for _, c := range rows {
		if c.Status == "active" {
			out = append(out, core.ConsentConnection{ID: core.ConnectionID(c.ID), Service: c.Connector, Label: c.Label, Selected: true})
		}
	}
	return out, nil
}

// appSession creates the work session of an app's new family (ADR-0031 §3: "the family gets a new work session"):
// clean, created by the family, so the agents the app mints inherit it or take children of it.
func (s *Service) appSession(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, family string, user core.UserID) (string, error) {
	id := ids.New(ids.PrefixSession)
	now := s.now()
	if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: id,
		RootPrincipalID: string(user), CreatorFamilyID: &family, Taint: string(core.TaintNone), ConfMax: "public",
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionMax)}); err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	}
	return id, s.appendAudit(ctx, q, wsp, "session.created", map[string]any{"session": id, "family": family,
		"taint": string(core.TaintNone)})
}

// redirectAllowed matches a redirect URI exactly against the client's, except that a loopback http URI matches on
// any port (RFC 8252 §7.3).
func redirectAllowed(c Client, uri string) bool {
	if uri == "" || len(uri) > 2048 {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil || u.Fragment != "" || u.User != nil {
		return false
	}
	for _, r := range c.RedirectURIs {
		if r == uri {
			return true
		}
		ru, err := url.Parse(r)
		if err != nil || ru.Scheme != "http" || u.Scheme != "http" || !loopback(ru.Hostname()) {
			continue
		}
		if u.Hostname() == ru.Hostname() && u.EscapedPath() == ru.EscapedPath() && u.RawQuery == ru.RawQuery {
			return true
		}
	}
	return false
}

// loopbackURI reports whether uri is an http URI on a loopback address (RFC 8252 §7.3).
func loopbackURI(uri string) bool {
	u, err := url.Parse(uri)
	return err == nil && u.Scheme == "http" && loopback(u.Hostname())
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validPKCE checks a code challenge or verifier: 43–128 characters of the RFC 7636 unreserved set.
func validPKCE(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' && c != '~' {
			return false
		}
	}
	return true
}

// grantAuthorizationCode redeems a code (RFC 6749 §4.1.3 with RFC 7636 §4.6).
func (s *Service) grantAuthorizationCode(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	c, err := s.client(ctx, wsp, req.ClientID, GrantAuthorizationCode)
	if err != nil {
		return core.TokenResult{}, err
	}
	if len(req.Code) != 43 || !validPKCE(req.CodeVerifier) {
		return core.TokenResult{}, oauthErr("invalid_grant", "")
	}
	pr, err := s.tokenProof(ctx, wsp, req)
	if err != nil {
		return core.TokenResult{}, err
	}
	var (
		m      minted
		reused bool
	)
	err = s.withRefreshIDs(ctx, wsp, func(q *store.Queries, fresh *refreshIDs) error {
		ac, err := q.GetAuthorizationCode(ctx, string(wsp), HashSecret(req.Code))
		if err != nil {
			if store.IsNotFound(err) {
				return oauthErr("invalid_grant", "")
			}
			return oauthInternal(err)
		}
		now := s.now()
		if ac.UsedAt != nil {
			// A code redeemed twice: revoke what the first redemption issued (OAuth 2.1 §4.1.3).
			reused = true
			if ac.FamilyID != nil {
				if _, err := s.revokeTree(ctx, q, wsp, *ac.FamilyID, "authorization code reuse"); err != nil {
					return err
				}
			}
			return nil
		}
		if !now.Before(ac.ExpiresAt) || ac.ClientID != c.ID || ac.RedirectUri != req.RedirectURI {
			return oauthErr("invalid_grant", "")
		}
		sum := sha256.Sum256([]byte(req.CodeVerifier))
		if subtle.ConstantTimeCompare([]byte(b64.EncodeToString(sum[:])), []byte(ac.CodeChallenge)) != 1 {
			return oauthErr("invalid_grant", "")
		}
		if req.Resource != "" && req.Resource != ac.Resource {
			return oauthErr("invalid_target", "")
		}
		level := core.Level(ac.Level)
		jkt := ""
		switch {
		case pr != nil:
			jkt = pr.jkt
		case !c.AllowBearer || level != core.LevelStandard || ac.DpopJkt != nil:
			// top always needs DPoP; bearer is a capped fallback for clients configured for it.
			return oauthErr("invalid_dpop_proof", "a DPoP proof is required")
		}
		if ac.DpopJkt != nil && subtle.ConstantTimeCompare([]byte(*ac.DpopJkt), []byte(jkt)) != 1 {
			// The code is bound to the key that asked for it (RFC 9449 §10).
			return oauthErr("invalid_dpop_proof", "the code is bound to another key")
		}
		if ac.DpopJkt != nil && c.DeviceBound {
			// The device must still be the user's and signed in: one signed out since the consent gets nothing.
			if _, err := q.GetSignedInDeviceByKey(ctx, string(wsp), ac.UserID, ac.DpopJkt); err != nil {
				if store.IsNotFound(err) {
					return oauthErr("invalid_grant", "the device is no longer signed in")
				}
				return oauthInternal(err)
			}
		}
		if err := s.spendOAuth(pr); err != nil {
			return err
		}
		famID := ids.New(ids.PrefixFamily)
		if _, err := q.UseAuthorizationCode(ctx, &now, &famID, string(wsp), ac.ID); err != nil {
			if store.IsNotFound(err) {
				reused = true // a concurrent redemption won
				return nil
			}
			return oauthInternal(err)
		}
		spec := familySpec{
			wsp: wsp, id: famID, principal: core.PrincipalID(ac.UserID), root: core.PrincipalID(ac.UserID), level: level,
			scopes: ac.Scopes, jkt: jkt, clientID: c.ID, aud: ac.Resource, refreshable: true, grant: "authorization_code",
		}
		if level == core.LevelTop {
			if ac.PasskeyAt == nil || now.Sub(*ac.PasskeyAt) > s.cfg.TopFreshness+authCodeTTL {
				return oauthErr("invalid_grant", "passkey assertion too old")
			}
			// The admin session ends when the user chose (kelso_ttl), or with its first access token. A session longer
			// than an access token is refreshable, with the code's DPoP key only, until then: the access tokens
			// stay short and the family's not_after bounds every refresh (05 Access levels).
			ttl := s.cfg.TopTTL
			if ac.SessionTtlS != nil && *ac.SessionTtlS > 0 {
				ttl = min(time.Duration(*ac.SessionTtlS)*time.Second, s.cfg.TopMaxTTL)
			}
			at, err := q.DatabaseClock(ctx, string(wsp))
			if err != nil {
				return oauthInternal(err)
			}
			na := at.Add(ttl)
			spec.notAfter, spec.authTime, spec.refreshable = &na, ac.PasskeyAt, ttl > s.cfg.TopTTL
		}
		user, err := q.GetUser(ctx, string(wsp), ac.UserID)
		if err != nil || user.Status != "active" {
			return oauthErr("invalid_grant", "")
		}
		// A registered app's family acts with the app, within its ceilings and the user's consent; the connections
		// the user unticked become the family's connection constraint.
		if c.App != "" {
			g, err := s.appGrant(ctx, q, wsp, core.AppGrantRequest{App: c.App, User: core.UserID(ac.UserID), Scopes: ac.Scopes, Level: level})
			if err != nil {
				return err
			}
			if !subsetScopes(ac.Scopes, g.Scopes) {
				return oauthErr("invalid_grant", "scope above the app's grant")
			}
			spec.app, spec.cons.Connections = c.App, connectionStrings(g.Connections)
			if spec.wsid, err = s.appSession(ctx, q, wsp, famID, core.UserID(ac.UserID)); err != nil {
				return err
			}
		}
		m, err = s.createFamily(ctx, q, fresh, spec)
		return err
	})
	if err != nil {
		return core.TokenResult{}, asOAuth(err)
	}
	if reused {
		return core.TokenResult{}, oauthErr("invalid_grant", "")
	}
	return s.finish(ctx, m, "")
}
