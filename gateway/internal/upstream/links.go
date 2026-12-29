package upstream

import (
	"context"
	"net/url"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
)

// Link is a user's link to the workspace's provider (oidc_links).
type Link struct {
	ID         string
	User       core.UserID
	IdP        core.IdentityProviderID
	Issuer     string
	Subject    string
	CreatedAt  time.Time
	LastAuthAt *time.Time
}

func linkOf(r store.OidcLink) Link {
	return Link{ID: r.ID, User: core.UserID(r.UserID), IdP: core.IdentityProviderID(r.IdpID), Issuer: r.Issuer,
		Subject: r.Subject, CreatedAt: r.CreatedAt, LastAuthAt: r.LastAuthAt}
}

// FindLink returns, in q's transaction, the link of res's (iss, sub) at res's provider among this workspace's links
// only (29 Two kinds of sign-in, two reaches): not_found when there is none. Nothing but iss and sub decides who it is.
func (s *Service) FindLink(ctx context.Context, q *store.Queries, res Result) (Link, error) {
	r, err := q.UpstreamLinkBySubject(ctx, s.wsp(), string(res.IdP), res.Issuer, res.Subject)
	if store.IsNotFound(err) {
		return Link{}, kelso.New(problem.NotFound, "link")
	}
	if err != nil {
		return Link{}, internal("find link", err)
	}
	return linkOf(r), nil
}

// NewLinkID returns the id a new link will have (its refresh token is sealed to it before the transaction).
func NewLinkID() string { return ids.New(ids.PrefixOIDCLink) }

// Refresh is a provider refresh token sealed for one link.
type Refresh = *sealed

// SignedIn records, in q's transaction, an accepted sign-in on link: last_auth_at moves forward, a new refresh token
// replaces the kept one, the link counts as checked, and upstream.signed_in is appended.
func (s *Service) SignedIn(ctx context.Context, q *store.Queries, link Link, res Result, refresh Refresh) error {
	enc, wdek, kref := secretColumns(refresh)
	if err := q.UpstreamLinkSignedIn(ctx, store.UpstreamLinkSignedInParams{AuthAt: authAt(res, s.now()),
		Now: s.now(), SetRefresh: refresh != nil, RefreshEnc: enc, RefreshWdek: wdek, RefreshKref: kref,
		WorkspaceID: s.wsp(), ID: link.ID}); err != nil {
		return internal("record sign-in", err)
	}
	s.mu.Lock()
	delete(s.checks, link.User)
	s.mu.Unlock()
	return s.audit(ctx, q, core.AuditAuth, audit.EventUpstreamSignedIn, map[string]any{"user": string(link.User),
		"idp": string(link.IdP)})
}

// authAt is the token's auth_time, or now for a provider that sent none on a sign-in.
func authAt(res Result, now time.Time) time.Time {
	if res.AuthTime.IsZero() {
		return now
	}
	return res.AuthTime
}

// CreateLink links res's (iss, sub) to user in q's transaction and appends upstream.linked (user, idp, iss, sub: the
// members offline verification of upstream evidence reads). A subject linked already, to anyone, is a conflict.
func (s *Service) CreateLink(ctx context.Context, q *store.Queries, id string, user core.UserID, res Result, refresh Refresh, via string) (Link, error) {
	at := authAt(res, s.now())
	// The user's other links are named in the entry: a recovery by enrol code keeps them (and the passkeys), so
	// the log shows what else still reaches the membership.
	others, err := q.UpstreamLinksForUser(ctx, s.wsp(), string(user))
	if err != nil {
		return Link{}, internal("list links", err)
	}
	other := make([]string, 0, len(others))
	for _, o := range others {
		other = append(other, o.ID)
	}
	r, err := q.UpstreamLinkInsert(ctx, store.UpstreamLinkInsertParams{WorkspaceID: s.wsp(), ID: id,
		UserID: string(user), IdpID: string(res.IdP), Issuer: res.Issuer, Subject: res.Subject, LastAuthAt: &at,
		Now: s.now()})
	if store.IsUniqueViolation(err) {
		return Link{}, kelso.New(problem.Conflict, "this identity is linked already")
	}
	if err != nil {
		return Link{}, internal("insert link", err)
	}
	link := linkOf(r)
	if refresh != nil {
		enc, wdek, kref := secretColumns(refresh)
		if err := q.UpstreamLinkChecked(ctx, store.UpstreamLinkCheckedParams{Now: s.now(), SetRefresh: true,
			RefreshEnc: enc, RefreshWdek: wdek, RefreshKref: kref, WorkspaceID: s.wsp(), ID: id}); err != nil {
			return Link{}, internal("store refresh token", err)
		}
	}
	return link, s.audit(ctx, q, core.AuditAuth, audit.EventUpstreamLinked, map[string]any{"user": string(user),
		"idp": string(res.IdP), "iss": res.Issuer, "sub": res.Subject, "link": id, "via": via, "other_links": other})
}

// Links lists user's links.
func (s *Service) Links(ctx context.Context, user core.UserID) ([]Link, error) {
	var out []Link
	err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.UpstreamLinksForUser(ctx, s.wsp(), string(user))
		if err != nil {
			return internal("list links", err)
		}
		for _, r := range rows {
			out = append(out, linkOf(r))
		}
		return nil
	})
	return out, err
}

// Unlink removes one of user's links (the caller verified the step-up). It is refused (conflict) when it is the
// user's last way in: no other link and no passkey that reaches the workspace. upstream.unlinked records it.
func (s *Service) Unlink(ctx context.Context, user core.UserID, id string) error {
	if ids.Check(ids.PrefixOIDCLink, id) != nil {
		return kelso.New(problem.NotFound, "identity")
	}
	links, err := s.Links(ctx, user)
	if err != nil {
		return err
	}
	var target *Link
	for i := range links {
		if links[i].ID == id {
			target = &links[i]
		}
	}
	if target == nil {
		return kelso.New(problem.NotFound, "identity")
	}
	if len(links) == 1 {
		ok, err := s.hasPasskey(ctx, user)
		if err != nil {
			return err
		}
		if !ok {
			return kelso.New(problem.Conflict, "this is your last way in; register a passkey first")
		}
	}
	err = s.tx(ctx, func(q *store.Queries) error {
		n, err := q.UpstreamLinkDelete(ctx, s.wsp(), id, string(user))
		if err != nil {
			return internal("delete link", err)
		}
		if n == 0 {
			return kelso.New(problem.NotFound, "identity")
		}
		if err := s.audit(ctx, q, core.AuditAuth, audit.EventUpstreamUnlinked, map[string]any{"user": string(user),
			"idp": string(target.IdP), "iss": target.Issuer, "sub": target.Subject, "link": id}); err != nil {
			return err
		}
		return s.endAdmitted(ctx, q, []string{string(user)}, "upstream_unlinked")
	})
	if err == nil {
		s.mu.Lock()
		delete(s.checks, user)
		s.mu.Unlock()
	}
	return err
}

// endAdmitted ends, in q's transaction, what the removed links of users admitted: their upstream web sessions end at
// their next request (CheckSession finds no link) and their token families are revoked here, with the work sessions
// the families created (token.family_revoked). A family doesn't record how its user signed in, so every family
// rooted at the user goes: the CLI signs in again.
func (s *Service) endAdmitted(ctx context.Context, q *store.Queries, users []string, reason string) error {
	if len(users) == 0 {
		return nil
	}
	now := s.now()
	fams, err := q.UpstreamRevokeUserFamilies(ctx, now, reason, s.wsp(), users)
	if err != nil {
		return internal("revoke families", err)
	}
	return audit.FamiliesRevoked(ctx, q, s.cfg.Audit, s.cfg.Workspace, now, fams, reason)
}

// SealIDToken seals res's ID token for the web session it admits, for RP-initiated logout.
func (s *Service) SealIDToken(ctx context.Context, res Result, session string) (Refresh, error) {
	sl, err := s.seal(ctx, idTokenAAD(s.cfg.Workspace, session), []byte(res.IDToken))
	if err != nil {
		return nil, err
	}
	return &sl, nil
}

// RecordSession keeps, in q's transaction, the sealed ID token of the sign-in that admitted session, until expires.
func (s *Service) RecordSession(ctx context.Context, q *store.Queries, session string, user core.UserID, res Result, idt Refresh, expires time.Time) error {
	if err := q.UpstreamSessionInsert(ctx, store.UpstreamSessionInsertParams{WorkspaceID: s.wsp(), SessionID: session,
		IdpID: string(res.IdP), UserID: string(user), IDTokenEnc: idt.enc, IDTokenWdek: idt.w.DEK,
		IDTokenKref: idt.w.KeyRef, Now: s.now(), ExpiresAt: expires}); err != nil {
		return internal("record session", err)
	}
	_, err := q.UpstreamSessionSweep(ctx, s.wsp(), s.now())
	return err
}

// EndSessionURL is where sign-out sends the browser after kelso's own session ended (RP-initiated logout, ADR-0026
// §7): the provider's end_session_endpoint with id_token_hint, client_id and post_logout_redirect_uri, when the
// session was admitted by the provider and discovery advertises the endpoint; "" otherwise. The kept ID token is
// removed either way. A provider that can't be reached gives "" (kelso's session ended already).
func (s *Service) EndSessionURL(ctx context.Context, session string) (string, error) {
	if ids.Check(ids.PrefixWebSession, session) != nil {
		return "", nil
	}
	var row store.UpstreamSession
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		row, err = q.UpstreamSessionTake(ctx, s.wsp(), session)
		return err
	})
	if store.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", internal("take session", err)
	}
	p, err := s.provider(ctx, core.IdentityProviderID(row.IdpID))
	if err != nil {
		return "", nil //nolint:nilerr // the provider is gone: nothing to log out of
	}
	doc, err := s.discovery(ctx, p)
	if err != nil || doc.EndSessionEndpoint == "" {
		return "", nil //nolint:nilerr // kelso's session ended; the provider's can't be reached or isn't advertised
	}
	idt, err := s.open(ctx, idTokenAAD(s.cfg.Workspace, session),
		sealed{enc: row.IDTokenEnc, w: keys.Wrapped{DEK: row.IDTokenWdek, KeyRef: row.IDTokenKref}})
	if err != nil {
		return "", err
	}
	u, err := url.Parse(doc.EndSessionEndpoint)
	if err != nil {
		return "", nil //nolint:nilerr // a malformed endpoint: nothing to send the browser to
	}
	v := u.Query()
	v.Set("id_token_hint", string(idt))
	v.Set("client_id", p.ClientID)
	v.Set("post_logout_redirect_uri", s.PostLogoutURI())
	u.RawQuery = v.Encode()
	return u.String(), nil
}

// ProviderExists reports whether a provider still exists (a web session it admitted ends when it is removed).
func (s *Service) ProviderExists(ctx context.Context, id core.IdentityProviderID) (bool, error) {
	_, err := s.provider(ctx, id)
	if kelso.CodeOf(err) == problem.NotFound {
		return false, nil
	}
	return err == nil, err
}
