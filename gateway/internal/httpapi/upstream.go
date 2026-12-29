package httpapi

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// Upstream sign-in, linking and the caller's links (ADR-0026, ADR-0027 §2).

// UpstreamSignIn is what the passkey service (authn) does with the workspace's upstream provider.
type UpstreamSignIn interface {
	// UpstreamBindKey is the thumbprint of the DPoP key the begin request proved ("" without a proof when unbound
	// sessions are allowed).
	UpstreamBindKey(ctx context.Context, c core.ClientInfo) (string, error)
	// UpstreamEnrolCode spends an enrol code for a link: its member and the code's id.
	UpstreamEnrolCode(ctx context.Context, code string, c core.ClientInfo) (core.UserID, string, error)
	// CompleteUpstream signs in or links after an accepted callback; si is nil for a link by a signed-in user.
	CompleteUpstream(ctx context.Context, res upstream.Result, c core.ClientInfo) (*core.SignedIn, error)
}

// UpstreamHook completes an accepted callback whose purpose another service owns: a confirmation or a link for an
// invite. It returns the session to start, if any.
type UpstreamHook func(ctx context.Context, res upstream.Result, c core.ClientInfo) (*core.SignedIn, error)

// maxReturnTo bounds return_to (the spec's maxLength).
const maxReturnTo = 512

// returnPath checks return_to: a path on this gateway's web origin ("/" when absent). Anything that could leave the
// origin (a scheme, "//host", a backslash, a control character) is refused.
func returnPath(p *string) (string, error) {
	if p == nil || *p == "" {
		return "/", nil
	}
	v := *p
	bad := len(v) > maxReturnTo || v[0] != '/' || strings.HasPrefix(v, "//") || strings.ContainsAny(v, "\\")
	for _, c := range v {
		if c < 0x21 || c == 0x7f {
			bad = true
		}
	}
	if bad {
		return "", kelso.New(problem.InvalidInput, "return_to must be a path on this origin")
	}
	return v, nil
}

// webUser is the user a principal may link or unlink an identity for: a web session's user, or the user at the top
// level of one of their devices (kelso login --admin). Agents, apps and ordinary device tokens may not.
func webUser(p core.Principal) (core.UserID, error) {
	u, err := notifyUser(p)
	if err != nil {
		return "", kelso.New(problem.InsufficientScope, "identities are managed from the web admin or after kelso login --admin")
	}
	return u, nil
}

func (s *Server) upstreamService() (*upstream.Service, UpstreamSignIn, error) {
	if s.cfg.Upstream == nil || s.cfg.UpstreamSignIn == nil {
		return nil, nil, kelso.New(problem.Internal, "upstream sign-in is not available in this build")
	}
	return s.cfg.Upstream, s.cfg.UpstreamSignIn, nil
}

// BeginUpstream starts a round trip to the workspace's provider. The request carries Kelso-Request: 1 whatever the
// session (a cross-site form can't begin one). Purposes:
//   - sign_in, without a session: the session the callback starts is bound to the DPoP key this request proves;
//   - link with enrol_code, without a session: the code (spent here) names the member; the callback links and signs in;
//   - link with invite and display_name, without a session: the callback creates the account and its membership,
//     links and signs in;
//   - link by a signed-in user: challenge_id is their link confirmation (purpose link, bound to the provider and user);
//   - confirm: challenge_id is the caller's confirmation challenge (method upstream).
func (s *Server) BeginUpstream(ctx context.Context, req gen.BeginUpstreamRequestObject) (gen.BeginUpstreamResponseObject, error) {
	ri := info(ctx)
	if err := s.sameOriginPost(ri.r, true); err != nil {
		return nil, err
	}
	up, si, err := s.upstreamService()
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	ret, err := returnPath(b.ReturnTo)
	if err != nil {
		return nil, err
	}
	br := upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: s.cfg.Workspace,
		Purpose: core.UpstreamPurpose(b.Purpose)}, ReturnTo: ret}
	if b.Idp != nil {
		br.IdP = core.IdentityProviderID(*b.Idp)
	}
	if b.ChallengeId != nil {
		br.Challenge = core.ConfirmChallengeID(*b.ChallengeId)
	}
	if c, err := ri.r.Cookie(upstream.BinderCookie); err == nil {
		br.Binder = c.Value
	}
	p, signedIn := core.PrincipalFrom(ctx)
	ci := clientInfo(ctx)
	enrol := b.EnrolCode != nil && *b.EnrolCode != ""
	invite := b.Invite != nil && *b.Invite != ""
	if (invite || b.DisplayName != nil) && (br.Purpose != core.UpstreamLink || enrol || br.Challenge != "" || signedIn) {
		return nil, kelso.New(problem.InvalidInput, "invite and display_name go with purpose link, without a session, enrol code or challenge")
	}
	switch br.Purpose {
	case core.UpstreamSignIn:
		if enrol || br.Challenge != "" {
			return nil, kelso.New(problem.InvalidInput, "sign_in takes neither enrol_code nor challenge_id")
		}
		if br.DPoPJKT, err = si.UpstreamBindKey(ctx, ci); err != nil {
			return nil, err
		}
	case core.UpstreamLink:
		switch {
		case invite:
			// A new account joins by the invite through the provider (29 Invitations, step 3): the invite is checked
			// here and its link challenge names it; the callback joins (Config.UpstreamInvite).
			if s.cfg.Team == nil {
				return nil, notWired("the team service")
			}
			name := ""
			if b.DisplayName != nil {
				name = *b.DisplayName
			}
			if br.DPoPJKT, err = si.UpstreamBindKey(ctx, ci); err != nil {
				return nil, err
			}
			if br.Challenge, err = s.cfg.Team.BeginInviteLink(ctx, s.cfg.Workspace, *b.Invite, name, upstream.RequestTTL); err != nil {
				return nil, err
			}
		case enrol && br.Challenge == "":
			if br.DPoPJKT, err = si.UpstreamBindKey(ctx, ci); err != nil {
				return nil, err
			}
			if br.User, br.EnrolCode, err = si.UpstreamEnrolCode(ctx, *b.EnrolCode, ci); err != nil {
				return nil, err
			}
		case !enrol && br.Challenge != "" && signedIn:
			if br.User, err = webUser(p); err != nil {
				return nil, err
			}
			br.Session = p.WebSession
		default:
			return nil, kelso.New(problem.InvalidInput, "link takes an enrol_code, or a session and its link confirmation (challenge_id)")
		}
	case core.UpstreamConfirm:
		if enrol || br.Challenge == "" || !signedIn {
			return nil, kelso.New(problem.InvalidInput, "confirm takes a session and its challenge_id")
		}
		if br.User, err = webUser(p); err != nil {
			return nil, err
		}
		br.Session = p.WebSession
	default:
		return nil, kelso.New(problem.InvalidInput, "purpose")
	}
	red, err := up.BeginFor(ctx, br)
	if err != nil {
		return nil, err
	}
	binder := red.SetBinder
	if binder == "" {
		binder = br.Binder // the browser's own, sent again with a fresh lifetime
	}
	ri.header.Add("Set-Cookie", binderCookie(binder, red.ExpiresAt.Sub(s.now())).String())
	return gen.BeginUpstream200JSONResponse{Url: red.URL, ExpiresAt: red.ExpiresAt}, nil
}

// binderCookie is the browser's binder (ADR-0027 §2): host-only (__Host-), Secure, HttpOnly, SameSite=Lax so it
// comes back with the provider's top-level redirect. Its value changes only when the browser had none, so two tabs
// of one browser share it. It lasts as long as the round trip just begun (the request's expiry): the binder is only
// compared with that request's hash, so a longer cookie would widen nothing and a shorter one breaks slow sign-ins.
// Each begin sends it again, so a tab begun later still finds it at its callback.
func binderCookie(v string, lifetime time.Duration) *http.Cookie {
	return &http.Cookie{Name: upstream.BinderCookie, Value: v, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: max(1, int((lifetime+time.Second-1)/time.Second))}
}

// UpstreamCallback accepts the provider's answer (upstream.Service.CompleteRequest checks state, binder, iss, the
// code exchange and the ID token), then signs in, links or confirms, and sends the browser back.
func (s *Server) UpstreamCallback(ctx context.Context, req gen.UpstreamCallbackRequestObject) (gen.UpstreamCallbackResponseObject, error) {
	up, si, err := s.upstreamService()
	if err != nil {
		return nil, err
	}
	ri := info(ctx)
	ci := clientInfo(ctx)
	// The callback limits the connection OAuth callback has (CallbackLimit), with budgets of its own.
	now := s.now()
	ok, wait := s.upCallbacks.allow(ri.clientAddr, now)
	if ok && (req.Params.State == nil || !up.StateBegun(ctx, *req.Params.State)) {
		ok, wait = s.upCallbacksAll.allow(netip.Addr{}, now)
	}
	if !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "upstream callback", RetryAfter: wait}
		s.auditRefusal(ri.r, nil, err)
		if navigation(ri.r) {
			return s.callbackFailed(failureRateLimited, ""), nil
		}
		return nil, err
	}
	q := map[string]string{}
	for k, v := range map[string]*string{"state": req.Params.State, "code": req.Params.Code, "iss": req.Params.Iss,
		"error": req.Params.Error, "error_description": req.Params.ErrorDescription} {
		if v != nil {
			q[k] = *v
		}
	}
	binder := ""
	if c, err := ri.r.Cookie(upstream.BinderCookie); err == nil {
		binder = c.Value
	}
	res, err := up.CompleteRequest(ctx, q, binder)
	if err != nil {
		kind := failureOf(err)
		if res.Purpose == core.UpstreamConfirm && s.cfg.Confirmations != nil {
			// A refused confirmation is logged with its reason (confirm.failed).
			err = s.cfg.Confirmations.Refused(ctx, res, err)
		}
		if navigation(ri.r) {
			return s.callbackFailed(kind, res.ReturnTo), nil
		}
		return nil, err
	}
	var signed *core.SignedIn
	switch {
	case res.Purpose == core.UpstreamConfirm:
		if s.cfg.UpstreamConfirm == nil {
			return nil, notWired("confirmations")
		}
		signed, err = s.cfg.UpstreamConfirm(ctx, res, ci)
	case res.Purpose == core.UpstreamLink && res.User == "" && res.EnrolCode == "":
		if s.cfg.UpstreamInvite == nil {
			return nil, notWired("invites")
		}
		signed, err = s.cfg.UpstreamInvite(ctx, res, ci)
	default:
		signed, err = si.CompleteUpstream(ctx, res, ci)
	}
	if err != nil {
		if navigation(ri.r) && kelso.CodeOf(err) != problem.Internal {
			return s.callbackFailed(failureOf(err), res.ReturnTo), nil
		}
		return nil, err
	}
	if signed != nil {
		ri.header.Add("Set-Cookie", authn.SessionCookie(*signed).String())
	}
	loc := strings.TrimSuffix(s.cfg.PublicOrigin, "/") + res.ReturnTo
	return gen.UpstreamCallback303Response{Headers: gen.UpstreamCallback303ResponseHeaders{Location: &loc}}, nil
}

// ListIdentities lists the caller's links to the workspace's provider.
func (s *Server) ListIdentities(ctx context.Context, _ gen.ListIdentitiesRequestObject) (gen.ListIdentitiesResponseObject, error) {
	up, _, err := s.upstreamService()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := webUser(p)
	if err != nil {
		return nil, err
	}
	links, err := up.Links(ctx, u)
	if err != nil {
		return nil, err
	}
	out := gen.ListIdentities200JSONResponse{Items: make([]gen.LinkedIdentity, 0, len(links))}
	for _, l := range links {
		out.Items = append(out.Items, gen.LinkedIdentity{Id: l.ID, Idp: string(l.IdP), Issuer: l.Issuer,
			Subject: l.Subject, CreatedAt: l.CreatedAt, LastAuthAt: l.LastAuthAt})
	}
	return out, nil
}

// UnlinkIdentity removes one of the caller's links, with a step-up; never their last way in.
func (s *Server) UnlinkIdentity(ctx context.Context, req gen.UnlinkIdentityRequestObject) (gen.UnlinkIdentityResponseObject, error) {
	up, _, err := s.upstreamService()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := webUser(p)
	if err != nil {
		return nil, err
	}
	if ids.Check(ids.PrefixOIDCLink, req.Identity) != nil {
		return nil, kelso.New(problem.NotFound, "identity")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	if err := up.Unlink(ctx, u, req.Identity); err != nil {
		return nil, err
	}
	return gen.UnlinkIdentity204Response{}, nil
}

// FailedPath is the web admin's page a browser lands on when the provider's round trip ends without a sign-in, a
// link or a confirmation (screens/upstream-failed.tsx): it says why, in a few kinds, and in a popup tells the page
// that started the round trip and closes.
const FailedPath = "/upstream/failed"

// The kinds of a failed callback a person is told. They say what to do, not which check failed: the reason itself
// is logged (confirm.failed, auth.assertion_failed) and never shown.
const (
	failureExpired      = "expired"       // the round trip's state is unknown, used or expired: start again
	failureOtherBrowser = "other_browser" // it came back to another browser than the one that began it
	failureProvider     = "provider"      // the provider ended it with an error (the person cancelled there, say)
	failureStrength     = "strength"      // the sign-in lacked the method the workspace asks a confirmation for
	failureStale        = "stale"         // the provider didn't ask for a fresh sign-in
	failureNotAccepted  = "not_accepted"  // kelso didn't accept the account (not linked, not invited, another person)
	failureUnavailable  = "unavailable"   // the provider didn't answer
	failureRateLimited  = "rate_limited"
	failureRefused      = "refused" // any other refusal of the provider's answer
)

// failureOf is the kind of a failed callback's error.
func failureOf(err error) string {
	why := upstream.RefusalReason(err)
	switch {
	case why == "no state" || why == "unknown, reused or expired state":
		return failureExpired
	case why == "binder":
		return failureOtherBrowser
	case strings.HasPrefix(why, "provider error"):
		return failureProvider
	case why == "acr" || why == "amr":
		return failureStrength
	case why == "no fresh authentication":
		return failureStale
	}
	switch kelso.CodeOf(err) {
	case problem.ConfirmationStale:
		return failureStale
	case problem.Unauthenticated, problem.NotFound, problem.Conflict, problem.ConfirmationMethodMismatch:
		return failureNotAccepted
	case problem.UpstreamUnavailable:
		return failureUnavailable
	case problem.RateLimited:
		return failureRateLimited
	}
	return failureRefused
}

// navigation reports whether the callback is a browser's top-level navigation (the provider's redirect), which gets
// a page, rather than a client that reads a problem document.
func navigation(r *http.Request) bool {
	if r == nil {
		return false
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// callbackFailed sends a browser to FailedPath with the failure's kind and the path the round trip would have
// returned to (the return page of a popup names its challenge), when it is one of this origin's paths.
func (s *Server) callbackFailed(kind, returnTo string) gen.UpstreamCallbackResponseObject {
	v := url.Values{"reason": {kind}}
	if returnTo != "" {
		if p, err := returnPath(&returnTo); err == nil {
			v.Set("to", p)
		}
	}
	loc := strings.TrimSuffix(s.cfg.PublicOrigin, "/") + FailedPath + "?" + v.Encode()
	return gen.UpstreamCallback303Response{Headers: gen.UpstreamCallback303ResponseHeaders{Location: &loc}}
}
