package upstream

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
)

// checked is the last recheck of a user, kept in memory until the next is due, so a busy session or family costs no
// database read per request. links is what CheckSession needs of the user's links: per provider, when a link there
// last needed a fresh sign-in (zero for never), converted to this gateway's clock, on which a session's start is
// written; nil when they couldn't be read.
type checked struct {
	until time.Time
	err   error
	links map[core.IdentityProviderID]time.Time
}

// userLock is one user's recheck lock, held by n callers.
type userLock struct {
	sync.Mutex
	n int
}

// Recheck implements core.UpstreamIdentity: the backstop of ADR-0026 §6 for a linked user. For each link, at most once
// per the provider's recheck interval, kelso refreshes at the provider with the link's refresh token. A definitive
// answer (a refused grant, tokenRequest's grantRefused, or a refreshed ID token naming another subject) ends what the
// link admitted and never the membership: the link drops its refresh token and last sign-in
// (upstream.reauth_required, with the provider's error code as the reason), and the user needs a fresh upstream
// sign-in, as a link without a refresh token does past the provider's reauth interval (default 7 days): until then,
// upstream_auth_failed. A network error, a timeout, a 5xx, a retry error or an unverifiable answer fails with
// upstream_unavailable and changes nothing. A user without links passes.
func (s *Service) Recheck(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (core.RecheckResult, error) {
	if wsp != s.cfg.Workspace {
		return s.recheckElsewhere(ctx, wsp, user)
	}
	c := s.check(ctx, user)
	return core.RecheckResult{Unavailable: kelso.CodeOf(c.err) == problem.UpstreamUnavailable}, c.err
}

// recheckElsewhere answers for a user of another workspace: a user without links passes, as at home. This service holds
// the providers of its own workspace only, so for a linked user it can't ask, and that is no reason to let them pass.
func (s *Service) recheckElsewhere(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (core.RecheckResult, error) {
	var linked bool
	if err := s.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.UpstreamLinksForUser(ctx, string(wsp), string(user))
		linked = len(rows) > 0
		return err
	}); err != nil {
		return core.RecheckResult{}, internal("list links", err)
	}
	if linked {
		return core.RecheckResult{Unavailable: true}, kelso.New(problem.UpstreamUnavailable, "")
	}
	return core.RecheckResult{}, nil
}

// check returns user's recheck, cached until it is due.
func (s *Service) check(ctx context.Context, user core.UserID) checked {
	now := s.now()
	s.mu.Lock()
	c, ok := s.checks[user]
	s.mu.Unlock()
	if ok && now.Before(c.until) {
		return c
	}
	l := s.lockUser(user)
	defer s.unlockUser(user, l)
	s.mu.Lock()
	c, ok = s.checks[user]
	s.mu.Unlock()
	if ok && now.Before(c.until) {
		return c
	}
	c = s.recheck(ctx, user, now, true)
	s.mu.Lock()
	s.checks[user] = c
	s.mu.Unlock()
	return c
}

// lockUser serialises one user's rechecks in this process: two refreshes with one refresh token at once could make
// a provider that rotates refresh tokens see a reuse. The lock is dropped when its last holder unlocks.
func (s *Service) lockUser(user core.UserID) *userLock {
	s.mu.Lock()
	l, ok := s.locks[user]
	if !ok {
		l = &userLock{}
		s.locks[user] = l
	}
	l.n++
	s.mu.Unlock()
	l.Lock()
	return l
}

func (s *Service) unlockUser(user core.UserID, l *userLock) {
	l.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.n--; l.n == 0 {
		delete(s.locks, user)
	}
}

// recheck does one recheck and says until when its answer stands. When a link changed between its read and the
// recording of a definitive answer (requireSignIn), the links are read again once (again).
func (s *Service) recheck(ctx context.Context, user core.UserID, now time.Time, again bool) checked {
	links, err := s.Links(ctx, user)
	if err != nil {
		return checked{until: now, err: err}
	}
	c := checked{until: now.Add(DefaultRecheckInterval), links: map[core.IdentityProviderID]time.Time{}}
	failed := func(err error, retry time.Duration) checked {
		c.until, c.err = now.Add(retry), err
		return c
	}
	// signin_required_at is on the database's clock and a session's start on the gateway's: CheckSession compares
	// them through this gateway's clock (local). A user without links needs no clock.
	var offset time.Duration
	if len(links) > 0 {
		if offset, err = s.clockOffset(ctx); err != nil {
			return checked{until: now, err: err}
		}
	}
	local := func(t time.Time) time.Time { return t.Add(offset) }
	var rows []store.OidcLink
	for _, l := range links {
		var row store.OidcLink
		if err := s.tx(ctx, func(q *store.Queries) error {
			var err error
			row, err = q.UpstreamLinkGet(ctx, s.wsp(), l.ID)
			return err
		}); err != nil {
			if store.IsNotFound(err) {
				continue
			}
			return checked{until: now, err: internal("get link", err)}
		}
		rows = append(rows, row)
		if t := c.links[l.IdP]; row.SigninRequiredAt != nil && local(*row.SigninRequiredAt).After(t) {
			c.links[l.IdP] = local(*row.SigninRequiredAt)
		} else if _, ok := c.links[l.IdP]; !ok {
			c.links[l.IdP] = time.Time{}
		}
	}
	for _, row := range rows {
		p, err := s.provider(ctx, core.IdentityProviderID(row.IdpID))
		if kelso.CodeOf(err) == problem.NotFound {
			continue
		}
		if err != nil {
			return failed(err, 0)
		}
		interval := p.Settings.RecheckInterval()
		if row.IdpRefreshTokenEnc == nil {
			// No refresh token: the reauth rule (the provider's reauth interval) instead of a refresh. After a
			// definitive answer only a sign-in the gateway accepted after it counts, both on the database's clock
			// (signed_in_at, which a confirmation never sets), so the clocks of the instances that recorded them
			// don't decide. last_auth_at can't stand in: a confirmation moves it, and the skew allowed for the
			// provider's clock would let an authentication from before the answer count. The skew stays where
			// auth_time is compared, at the sign-in's own round trip.
			if row.LastAuthAt == nil || !now.Before(row.LastAuthAt.Add(p.Settings.ReauthInterval())) ||
				(row.SigninRequiredAt != nil && (row.SignedInAt == nil || !row.SignedInAt.After(*row.SigninRequiredAt))) {
				return failed(kelso.New(problem.UpstreamAuthFailed, "a fresh sign-in at the identity provider is needed"),
					unavailableRetry)
			}
			c.until = minTime(c.until, row.LastAuthAt.Add(p.Settings.ReauthInterval()))
			continue
		}
		if row.LastCheckedAt != nil && now.Before(row.LastCheckedAt.Add(interval)) {
			c.until = minTime(c.until, row.LastCheckedAt.Add(interval))
			continue
		}
		reason, err := s.refresh(ctx, p, row)
		switch {
		case err != nil:
			return failed(err, unavailableRetry)
		case reason != "":
			at, err := s.requireSignIn(ctx, user, row, reason)
			if err != nil {
				return failed(err, 0)
			}
			if at.IsZero() {
				// The link no longer holds the refresh token that got the answer: a fresh sign-in replaced it, or
				// another instance recorded the answer first. What the link holds now decides.
				if !again {
					return failed(kelso.New(problem.UpstreamUnavailable, ""), 0)
				}
				return s.recheck(ctx, user, now, false)
			}
			c.links[p.ID] = local(at)
			return failed(kelso.New(problem.UpstreamAuthFailed, "a fresh sign-in at the identity provider is needed"),
				unavailableRetry)
		}
		c.until = minTime(c.until, now.Add(interval))
	}
	return c
}

// clockOffset is this gateway's clock minus the database's, read now: it converts a time the database wrote
// (signin_required_at) to this gateway's clock. The gateway's clock is read after the database's, so the latency
// moves the converted time later, never earlier: a session that began just after an answer may end, none that began
// before it stays.
func (s *Service) clockOffset(ctx context.Context) (time.Duration, error) {
	var db time.Time
	if err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		db, err = q.DatabaseClock(ctx, s.wsp())
		return err
	}); err != nil {
		return 0, internal("read the database clock", err)
	}
	return s.now().Sub(db), nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// refresh asks the provider about one link with its refresh token and records the answer. It returns the reason of a
// definitive answer (the provider's error code of a refused grant, such as invalid_grant or invalid_request, or
// subject_changed), or "" when the provider vouched for the link; any other failure is upstream_unavailable.
func (s *Service) refresh(ctx context.Context, p Provider, row store.OidcLink) (string, error) {
	unavailable := kelso.New(problem.UpstreamUnavailable, "")
	if row.IdpRefreshTokenKref == nil {
		return "", internal("refresh token", errors.New("no key reference"))
	}
	rt, err := s.open(ctx, refreshAAD(s.cfg.Workspace, row.ID),
		sealed{enc: row.IdpRefreshTokenEnc, w: keys.Wrapped{DEK: row.IdpRefreshTokenWdek, KeyRef: *row.IdpRefreshTokenKref}})
	if err != nil {
		return "", err
	}
	doc, err := s.discovery(ctx, p)
	if err != nil {
		return "", unavailable
	}
	tok, err := s.tokenRequest(ctx, p, doc, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {string(rt)}})
	var gr grantRefused
	switch {
	case errors.As(err, &gr):
		return gr.code, nil
	case err != nil:
		return "", unavailable
	}
	if tok.IDToken != "" {
		// OpenID Connect Core 1.0 §12.2: a refreshed ID token names the same iss and sub; another sub is definitive.
		cl, _, err := s.verifyIDToken(ctx, p, doc, tok.IDToken, "", time.Time{}, false, false)
		if err != nil {
			return "", unavailable
		}
		if cl.Sub != row.Subject {
			return "subject_changed", nil
		}
	}
	var refresh Refresh
	if tok.RefreshToken != "" && tok.RefreshToken != string(rt) {
		sl, err := s.seal(ctx, refreshAAD(s.cfg.Workspace, row.ID), []byte(tok.RefreshToken))
		if err != nil {
			return "", err
		}
		refresh = &sl
	}
	enc, wdek, kref := secretColumns(refresh)
	err = s.tx(ctx, func(q *store.Queries) error {
		return q.UpstreamLinkChecked(ctx, store.UpstreamLinkCheckedParams{Now: s.now(), SetRefresh: refresh != nil,
			RefreshEnc: enc, RefreshWdek: wdek, RefreshKref: kref, WorkspaceID: s.wsp(), ID: row.ID})
	})
	if err != nil {
		return "", internal("record recheck", err)
	}
	return "", nil
}

// requireSignIn records the provider's definitive answer about row: the link drops its refresh token, so the user
// needs a fresh upstream sign-in, and the sessions that began before the answer end (upstream.reauth_required). The
// membership stays as it is. It returns the time recorded (the database's clock), or zero when the link no longer
// holds row's refresh token (a fresh sign-in stored another meanwhile, and stands).
func (s *Service) requireSignIn(ctx context.Context, user core.UserID, row store.OidcLink, reason string) (time.Time, error) {
	now := s.now()
	var at time.Time
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		at, err = q.UpstreamLinkSignInRequired(ctx, store.UpstreamLinkSignInRequiredParams{Now: now,
			WorkspaceID: s.wsp(), ID: row.ID, AskedKref: row.IdpRefreshTokenKref, AskedWdek: row.IdpRefreshTokenWdek})
		if store.IsNotFound(err) {
			at = time.Time{}
			return nil
		}
		if err != nil {
			return internal("link needs sign-in", err)
		}
		return s.audit(ctx, q, core.AuditAuth, audit.EventUpstreamReauthRequired, map[string]any{"user": string(user),
			"idp": row.IdpID, "link": row.ID, "reason": reason})
	})
	return at, err
}

// CheckSession is the check of a web session the provider admitted (method idp) for user, which began at began: the
// user must still have a link at that provider that hasn't needed a fresh sign-in since (removing a link, or the
// provider, ends what it admitted), and pass Recheck. Both answers are cached with the recheck (until it is due), so
// a session costs no database read per request. A session that fails for good is refused as unauthenticated (the
// caller ends it); a link that needs a fresh sign-in answers upstream_auth_failed; an unavailable provider fails the
// request with upstream_unavailable and ends nothing.
func (s *Service) CheckSession(ctx context.Context, idp core.IdentityProviderID, user core.UserID, began time.Time) error {
	c := s.check(ctx, user)
	if c.links != nil {
		required, ok := c.links[idp]
		if !ok || began.Before(required) {
			return kelso.New(problem.Unauthenticated, "")
		}
	}
	return c.err
}

// CheckPasskey is the check of a passkey of user registered from an upstream session of this workspace (provenance
// idp), and of the web sessions it admitted, the last of which began at began (for an assertion: now). Such a passkey
// holds the provider's authority, not an independent one (ADR-0026 §6): the user must have a link that hasn't needed a
// fresh sign-in since began, and pass Recheck. Without one it is refused as unauthenticated (the caller ends the
// session, or refuses the assertion with upstream_auth_failed); a link that needs a fresh sign-in answers
// upstream_auth_failed; an unavailable provider fails with upstream_unavailable and ends nothing.
func (s *Service) CheckPasskey(ctx context.Context, user core.UserID, began time.Time) error {
	c := s.check(ctx, user)
	if c.links == nil {
		return c.err
	}
	if len(c.links) == 0 {
		return kelso.New(problem.Unauthenticated, "")
	}
	for _, required := range c.links {
		if began.Before(required) {
			return kelso.New(problem.Unauthenticated, "")
		}
	}
	return c.err
}
