package authn

import (
	"context"
	"crypto/subtle"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Authenticate implements core.Authenticator: step 1 of the pipeline for a web session. The session's cookie
// decides, with the CSRF and DNS-rebinding defences of 22 Authentication to the API:
//
//   - Host must be the workspace origin's host;
//   - a state-changing method needs Origin equal to the workspace origin and, with a body, content-type
//     application/json;
//   - the session must be unrevoked and inside its idle and absolute expiry, with an unended grant for the
//     workspace, its account active, and the account an active member there on both sides (store.CheckMembership:
//     membership_inconsistent when the sides disagree);
//   - a session bound to a DPoP key needs a valid proof with that key on every request (htu is the workspace origin and
//     the request path); an unbound session is refused unless Config.AllowUnboundSessions, and its requests with a
//     body need Kelso-Request: 1 (CheckRequestHeader);
//   - a session the upstream provider admitted (grant method idp) needs its provider to exist and the user to pass
//     the provider's recheck (Config.Upstream).
//
// Each request moves the idle expiry forward (written at most every 15 s), except background polls that carry
// Kelso-Background: 1.
func (s *Service) Authenticate(ctx context.Context, r *http.Request) (core.Principal, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.Principal{}, err
	}
	// The API verifies access tokens itself (httpapi, mcpserver); a request that brings one is no web session's.
	if len(r.Header.Values("Authorization")) > 0 {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	var cookie string
	n := 0
	for _, c := range r.Cookies() {
		if c.Name == core.WebSessionCookie {
			cookie = c.Value
			n++
		}
	}
	if n != 1 || !sessionCookie(cookie) { // a made-up one that isn't even of the form costs no read
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	if err := checkBrowserRequest(r, rp.Origin); err != nil {
		return core.Principal{}, err
	}
	now := s.now()
	var ws identitydb.GetSessionForWorkspaceRow
	err = s.cfg.Identity.WithWebSession(ctx, func(q *identitydb.Queries) error {
		var err error
		ws, err = q.GetSessionForWorkspace(ctx, s.wsp(), sha([]byte(cookie)), now)
		if store.IsNotFound(err) || (err == nil && ws.AccountStatus != "active") {
			return kelso.New(problem.Unauthenticated, "")
		}
		if err != nil {
			return internal("get web session", err)
		}
		return nil
	})
	if err != nil {
		return core.Principal{}, err
	}
	// Between the transactions: the proof's nonce is checked with a workspace key, which is read from the database.
	switch {
	case ws.DpopJkt != nil:
		if err := s.checkSessionProof(ctx, r, rp.Origin, *ws.DpopJkt); err != nil {
			return core.Principal{}, err
		}
	case !s.cfg.AllowUnboundSessions:
		return core.Principal{}, kelso.New(problem.InvalidDPoP, "the web session is not bound to a key")
	default:
		// An unbound session's request with a body carries Kelso-Request (csrf.go).
		if err := CheckRequestHeader(r, false); err != nil {
			return core.Principal{}, err
		}
	}
	// A background poll (Kelso-Background: 1) is not activity: an open page that polls must not keep an
	// unattended session alive (22 Web admin).
	idleAt := ws.IdleExpiresAt
	if now.Sub(ws.LastSeenAt) >= touchEvery && r.Header.Get(BackgroundHeader) != "1" {
		if err := s.cfg.Identity.WithIdentityFor(ctx, s.cfg.Workspace, func(q *identitydb.Queries) error {
			return q.TouchAccountSession(ctx, now, now.Add(s.cfg.IdleTimeout), ws.ID)
		}); err != nil {
			return core.Principal{}, internal("touch web session", err)
		}
		idleAt = now.Add(s.cfg.IdleTimeout)
	}
	p, err := s.actingAs(ctx, admitted{session: ws.ID, account: ws.AccountID, method: ws.Method, idp: ws.IdpID, at: ws.CreatedAt,
		provenance: ws.PasskeyProvenance, provenanceWsp: ws.PasskeyIdpWorkspace, bound: ws.DpopJkt != nil})
	if err != nil {
		return core.Principal{}, err
	}
	p.WebSessionExpiresAt, p.WebSessionIdle = ws.AbsoluteExpiresAt, s.cfg.IdleTimeout
	if idleAt.After(ws.AbsoluteExpiresAt) {
		idleAt = ws.AbsoluteExpiresAt
	}
	p.WebSessionIdleExpiresAt = idleAt
	return p, nil
}

// admitted is a web session in force with its grant for the workspace: what says whom it acts as, and who vouches for it.
type admitted struct {
	session, account, method  string
	idp                       *string
	at                        time.Time
	provenance, provenanceWsp *string // of the passkey that admitted it
	bound                     bool    // to a DPoP key
}

// actingAs answers the principal of a session in force, as its member, its roles and its identity provider stand now.
func (s *Service) actingAs(ctx context.Context, a admitted) (core.Principal, error) {
	// The principal only through the two-sided membership check (29 Two-sided membership): a disabled or left
	// membership, or one side alone, ends access at this request.
	user, err := s.dir.member(ctx, a.account, s.cfg.Workspace)
	switch {
	case errors.Is(err, store.ErrMembershipInconsistent):
		return core.Principal{}, kelso.New(problem.MembershipInconsistent, "")
	case errors.Is(err, store.ErrNotMember):
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	case err != nil:
		return core.Principal{}, err
	}
	// A session the workspace's provider admitted follows the provider (ADR-0026 §6): it ends when its link (or the
	// provider) is removed or needs a fresh sign-in, and the backstop asks the provider about the user at most once
	// per its recheck interval.
	// A session an idp passkey of the workspace admitted follows the provider as the passkey does.
	switch {
	case a.method == grantIdP:
		err = s.checkUpstreamSession(ctx, a.session, a.idp, a.at, user)
	case a.provenance != nil && idpPasskeyHere(*a.provenance, a.provenanceWsp, s.cfg.Workspace):
		err = s.checkIdPPasskeySession(ctx, a.session, a.at, user)
	}
	if err != nil {
		return core.Principal{}, err
	}
	var p core.Principal
	err = s.tx(ctx, func(q *store.Queries) error {
		var err error
		p, err = s.userPrincipal(ctx, q, string(user), a.session, a.at, a.bound)
		return err
	})
	return p, err
}

// Current answers p, a principal Authenticate returned, as its web session stands now, for a response that outlives its
// request: everything Authenticate checks but the request itself. It doesn't count as activity: an open page alone must
// not keep an unattended session alive.
func (s *Service) Current(ctx context.Context, p core.Principal) (core.Principal, error) {
	row, err := s.session(ctx, p)
	if err != nil {
		return core.Principal{}, err
	}
	if !s.now().Before(row.IdleExpiresAt) {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	now, err := s.actingAs(ctx, admitted{session: row.ID, account: row.AccountID, method: row.Method, idp: row.IdpID,
		at: row.CreatedAt, provenance: row.PasskeyProvenance, provenanceWsp: row.PasskeyIdpWorkspace, bound: row.DpopJkt != nil})
	if err != nil {
		return core.Principal{}, err
	}
	now.WebSessionExpiresAt, now.WebSessionIdle, now.WebSessionIdleExpiresAt = p.WebSessionExpiresAt, p.WebSessionIdle, row.IdleExpiresAt
	return now, nil
}

// checkBrowserRequest applies the Host, Origin and content-type checks to a cookie-authenticated request.
func checkBrowserRequest(r *http.Request, origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return kelso.New(problem.Unauthenticated, "")
	}
	if !strings.EqualFold(r.Host, u.Host) {
		return kelso.New(problem.Unauthenticated, "host")
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}
	if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != origin {
		return kelso.New(problem.Unauthenticated, "origin")
	}
	if r.ContentLength != 0 {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			return kelso.New(problem.InvalidInput, "content-type must be application/json")
		}
	}
	return nil
}

// checkSessionProof requires a DPoP proof made with the key the session is bound to.
func (s *Service) checkSessionProof(ctx context.Context, r *http.Request, origin, want string) error {
	proofs := r.Header.Values("DPoP")
	if s.cfg.DPoP == nil || len(proofs) != 1 {
		return kelso.New(problem.InvalidDPoP, "")
	}
	jkt, err := s.cfg.DPoP.VerifyProof(ctx, proofs[0], r.Method, htu(origin, r))
	if errors.Is(err, store.ErrBusy) {
		return internal("check session proof", err) // not the proof's fault: the browser tries again
	}
	if err != nil || subtle.ConstantTimeCompare([]byte(jkt), []byte(want)) != 1 {
		return kelso.New(problem.InvalidDPoP, "")
	}
	return nil
}

// htu is the request URL a DPoP proof must name: the configured origin and the path, without query and fragment
// (RFC 9449 §4.3). The Host header is not trusted for it.
func htu(origin string, r *http.Request) string { return origin + r.URL.EscapedPath() }

// userPrincipal is a user acting directly through a web session: chain [usr], level standard (top is minted only
// by authorization code + PKCE with a fresh passkey, 05 Access levels), roles and scopes from the user's
// workspace-wide role bindings.
func (s *Service) userPrincipal(ctx context.Context, q *store.Queries, user, session string, authTime time.Time, bound bool) (core.Principal, error) {
	roles, err := q.ListUserRoles(ctx, s.wsp(), user)
	if err != nil {
		return core.Principal{}, internal("list roles", err)
	}
	var names []string
	var perms []string
	for _, r := range roles {
		if r.Scope != "workspace" {
			continue // connection-scoped roles act through connection membership, not scopes
		}
		names = append(names, r.Name)
		perms = append(perms, r.Permissions...)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	return core.Principal{
		Workspace: s.cfg.Workspace, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
		Roles: names, Scopes: ScopesFor(perms), Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}},
		DPoP: bound, WebSession: session, AuthTime: authTime,
	}, nil
}

// permissionScopes maps the fixed permissions of the open build (store.BuiltinRoles, 14 Roles) to the scopes a
// user's web session carries (05 Scopes). admin:* scopes exist only for user sessions, today not for agents, except
// admin:propose (30 Agent-driven setup), which every admin holds and may give an agent: it changes nothing.
var permissionScopes = map[store.Permission][]string{
	store.PermOwnersManage:      {core.ScopeAdminUsers, core.ScopeAdminAudit},
	store.PermMembersManage:     {core.ScopeAdminUsers},
	store.PermConnectionsManage: {core.ScopeAdminConnections, core.ScopeCatalogRead, core.ScopeAdminPropose},
	store.PermConnectionsUse:    {core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeContentRelease},
	// A person with connections of their own decides their approvals (14 Approvals in a team: a personal
	// connection's go to its owner); eligibility says which.
	store.PermConnectionPersonal: {core.ScopeAdminPersonalConnections, core.ScopeApprovalsDecide},
	store.PermPoliciesManage:     {core.ScopeAdminPolicy, core.ScopeAdminPropose},
	store.PermBrokersManage:      {core.ScopeAdminBrokers, core.ScopeAdminPropose},
	store.PermAppsManage:         {core.ScopeAdminApps},
	store.PermApprovalsDecide:    {core.ScopeApprovalsDecide, core.ScopeApprovalsWait},
	store.PermAuditRead:          {core.ScopeAuditRead},
}

// TokenScopesFor returns the sorted scopes a token family rooted at a user with these permissions may hold (05
// rule 1): what the user's web session holds, plus, for a user who may use connections, the raw doors (http:raw,
// graphql:raw) and approvals:wait (waiting for their own held calls). A family asks for less; the token service
// intersects at issue and again on every use. Under ADR-0031 every user may let an app mint agents (agents:mint), as
// every user mints their own; a user who may use connections may also let it watch them (events:watch) and read the
// approvals of its chain (approvals:read); a user who may decide approvals may let it read every approval they may
// decide (approvals:read_all, 35). What an app actually holds is further bounded by its ceiling and the consent
// (AppRegistry.Grant).
func TokenScopesFor(perms []string) []string {
	out := append(ScopesFor(perms), core.ScopeAgentsMint)
	if slices.Contains(out, core.ScopeApprovalsDecide) {
		// A person who may decide approvals may let an app with signed_approval_decisions read them all (35).
		out = append(out, core.ScopeApprovalsReadAll)
	}
	if slices.Contains(perms, string(store.PermConnectionsUse)) {
		out = append(out, core.ScopeHTTPRaw, core.ScopeGraphQLRaw, core.ScopeApprovalsWait, core.ScopeEventsWatch,
			core.ScopeApprovalsRead)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ScopesFor returns the sorted scopes of a set of permissions. Every user session can read and manage its own
// events; unknown permissions grant nothing.
func ScopesFor(perms []string) []string {
	out := []string{core.ScopeEventsRead}
	for _, p := range perms {
		out = append(out, permissionScopes[store.Permission(p)]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
