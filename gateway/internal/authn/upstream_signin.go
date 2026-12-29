package authn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// Upstream sign-in and linking (ADR-0026, 29 Two kinds of sign-in, two reaches). The relying party
// (gateway/internal/upstream) verifies the provider's answer; this file decides what it admits:
//
//   - a sign-in finds the user by (iss, sub) among this workspace's links only, and starts a web session whose one
//     grant names this workspace with method idp and the provider: a passkey registered from it gets provenance idp
//     for this workspace (passkeys.go, provenanceOf);
//   - a link is made by the signed-in user with a link confirmation (Config.Confirmer), or with a first-run or
//     recovery enrol code (which also signs in); a verified e-mail never makes one.

// grantIdP is the method of a grant the upstream provider admitted (session_grants.method).
const grantIdP = "idp"

// pathUpstreamBegin is the request that begins an upstream sign-in: a DPoP proof sent with it binds the session the
// callback starts (htm POST, htu the workspace origin + this path).
const pathUpstreamBegin = "/v1/auth/upstream/begin"

// Link vias (upstream.linked's via member).
const (
	viaEnrolCode = "enrol_code"
	viaSession   = "session"
)

// checkUpstreamSession is the check of a session the provider admitted (upstream.Service.CheckSession). A session
// the provider no longer vouches for (its link removed, or needing a fresh sign-in since the session began) has its
// grant for the workspace ended, so a later sign-in doesn't revive it.
func (s *Service) checkUpstreamSession(ctx context.Context, session string, idp *string, began time.Time, user core.UserID) error {
	if s.cfg.Upstream == nil || idp == nil {
		return s.endUnvouched(ctx, session, user, grantIdP, kelso.New(problem.Unauthenticated, ""))
	}
	return s.endUnvouched(ctx, session, user, grantIdP, s.cfg.Upstream.CheckSession(ctx, core.IdentityProviderID(*idp), user, began))
}

// checkIdPPasskeySession is the check of a session an idp passkey of this workspace admitted
// (upstream.Service.CheckPasskey): it follows the provider as the passkey does, and ends as an upstream session does.
func (s *Service) checkIdPPasskeySession(ctx context.Context, session string, began time.Time, user core.UserID) error {
	if s.cfg.Upstream == nil {
		return s.endUnvouched(ctx, session, user, admittedByIdPPasskey, kelso.New(problem.Unauthenticated, ""))
	}
	return s.endUnvouched(ctx, session, user, admittedByIdPPasskey, s.cfg.Upstream.CheckPasskey(ctx, user, began))
}

// idpPasskeyHere reports whether a passkey was registered from an upstream session of wsp (provenance idp).
func idpPasskeyHere(provenance string, idpWorkspace *string, wsp core.WorkspaceID) bool {
	return provenance == string(core.ProvenanceIdP) && idpWorkspace != nil && *idpWorkspace == string(wsp)
}

// upstreamPasskey is the check of an assertion by a passkey of this workspace registered from an upstream session
// (provenance idp; upstream.Service.CheckPasskey): such a passkey holds the provider's authority, so while its user has
// no link the provider still vouches for, it signs in and confirms nothing (upstream_auth_failed). Any other passkey
// passes.
func (s *Service) upstreamPasskey(ctx context.Context, wsp core.WorkspaceID, rec core.PasskeyRecord) error {
	if wsp != s.cfg.Workspace || rec.Provenance != core.ProvenanceIdP || rec.IdPWorkspace != s.cfg.Workspace {
		return nil
	}
	var err error = kelso.New(problem.Unauthenticated, "")
	if s.cfg.Upstream != nil {
		err = s.cfg.Upstream.CheckPasskey(ctx, rec.User, s.now())
	}
	if kelso.CodeOf(err) == problem.Unauthenticated {
		return kelso.New(problem.UpstreamAuthFailed, "the passkey was registered from a sign-in at the workspace's "+
			"identity provider and the account is no longer linked there: a fresh sign-in at the identity provider is needed")
	}
	return err
}

// admittedByIdPPasskey names, in upstream.session_ended, a session an idp passkey admitted.
const admittedByIdPPasskey = "idp_passkey"

// endUnvouched ends session's grant for the workspace when err, the answer of its provider check, refuses it as
// unauthenticated, so a later sign-in doesn't revive it, and records upstream.session_ended (through the audit
// outbox, once: a grant already ended writes nothing). It returns err.
func (s *Service) endUnvouched(ctx context.Context, session string, user core.UserID, admittedBy string, err error) error {
	if kelso.CodeOf(err) != problem.Unauthenticated {
		return err
	}
	if e := s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		now := s.now()
		n, err := q.EndSessionGrant(ctx, now, endUpstream, session, s.wsp())
		if err != nil {
			return internal("end upstream grant", err)
		}
		if n == 0 {
			return nil
		}
		return s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth,
			Event: audit.EventUpstreamSessionEnded, Time: now,
			Fields: map[string]any{"user": string(user), "session": session, "admitted_by": admittedBy}})
	}); e != nil {
		return e
	}
	return err
}

// UpstreamBindKey returns the thumbprint of the DPoP key the page that begins an upstream sign-in proved (the key
// the web session the callback starts is bound to), as bindKey does for the passkey ceremonies.
func (s *Service) UpstreamBindKey(ctx context.Context, c core.ClientInfo) (string, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return "", err
	}
	jkt, err := s.bindKey(ctx, rp, c, pathUpstreamBegin)
	if err != nil || jkt == nil {
		return "", err
	}
	return *jkt, nil
}

// UpstreamEnrolCode spends a first-run or recovery enrol code for a link (kelso-gateway init --upstream, kelso-gateway
// admin enrol-code): the code names an active member with an account. It returns the member and the code's id,
// which the round trip carries to the callback. A wrong code is the one refusal (rate-limited, audited).
func (s *Service) UpstreamEnrolCode(ctx context.Context, code string, c core.ClientInfo) (core.UserID, string, error) {
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return "", "", err
	}
	norm, ok := normaliseEnrolCode(code)
	if !ok {
		return "", "", s.failed(ctx, c, "enrol_code", "", nil)
	}
	var u store.User
	var codeID string
	err := s.tx(ctx, func(q *store.Queries) error {
		ec, err := q.ConsumeEnrolCode(ctx, now, s.wsp(), sha([]byte(norm)))
		if store.IsNotFound(err) || (err == nil && ec.UserID == nil) {
			return errRefused
		}
		if err != nil {
			return internal("consume enrol code", err)
		}
		u, err = q.GetUser(ctx, s.wsp(), *ec.UserID)
		if err != nil || u.Status != core.UserActive || u.AccountID == nil {
			return errRefused
		}
		codeID = ec.ID
		return nil
	})
	if errors.Is(err, errRefused) {
		return "", "", s.failed(ctx, c, "enrol_code", "", nil)
	}
	if err != nil {
		return "", "", internal("enrol code", err)
	}
	if _, err := s.dir.member(ctx, *u.AccountID, s.cfg.Workspace); err != nil {
		return "", "", s.failed(ctx, c, "user", "", nil)
	}
	if err := s.itx(ctx, func(q *identitydb.Queries) error {
		_, err := q.DeleteCredentialLocator(ctx, locatorEnrolCode, codeID)
		return err
	}); err != nil {
		return "", "", internal("delete locator", err)
	}
	return core.UserID(u.ID), codeID, nil
}

// CompleteUpstream does what an accepted callback admits, by the round trip's purpose: a sign-in starts a web
// session; a link with an enrol code links and starts one; a link by the signed-in user spends the link confirmation
// and links (no new session: si is nil). A confirmation is not authn's. A refusal is the one unauthenticated error,
// with the reason audited.
func (s *Service) CompleteUpstream(ctx context.Context, res upstream.Result, c core.ClientInfo) (*core.SignedIn, error) {
	if s.cfg.Upstream == nil {
		return nil, kelso.New(problem.Internal, "no upstream relying party")
	}
	switch {
	case res.Purpose == core.UpstreamSignIn:
		return s.upstreamSignIn(ctx, res, c)
	case res.Purpose == core.UpstreamLink && res.EnrolCode != "":
		return s.upstreamEnrolLink(ctx, res, c)
	case res.Purpose == core.UpstreamLink && res.User != "" && res.Challenge != "":
		return nil, s.upstreamSessionLink(ctx, res, c)
	}
	return nil, kelso.New(problem.Internal, "this upstream purpose is not supported")
}

// upstreamSignIn signs in the user res's (iss, sub) is linked to in this workspace.
func (s *Service) upstreamSignIn(ctx context.Context, res upstream.Result, c core.ClientInfo) (*core.SignedIn, error) {
	var link upstream.Link
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		link, err = s.cfg.Upstream.FindLink(ctx, q, res)
		return err
	})
	if kelso.CodeOf(err) == problem.NotFound {
		return nil, s.failed(ctx, c, "upstream_unlinked", "", nil)
	}
	if err != nil {
		return nil, err
	}
	account, err := s.memberAccount(ctx, link.User)
	if err != nil {
		return nil, s.failed(ctx, c, "user", "", err)
	}
	refresh, err := s.cfg.Upstream.SealRefresh(ctx, res, link.ID)
	if err != nil {
		return nil, err
	}
	if err := s.tx(ctx, func(q *store.Queries) error {
		return s.cfg.Upstream.SignedIn(ctx, q, link, res, refresh)
	}); err != nil {
		return nil, err
	}
	return s.startUpstreamSession(ctx, account, link.User, res)
}

// upstreamEnrolLink links res's identity to the enrol code's member and signs them in.
func (s *Service) upstreamEnrolLink(ctx context.Context, res upstream.Result, c core.ClientInfo) (*core.SignedIn, error) {
	account, err := s.memberAccount(ctx, res.User)
	if err != nil {
		return nil, s.failed(ctx, c, "user", "", err)
	}
	id := upstream.NewLinkID()
	refresh, err := s.cfg.Upstream.SealRefresh(ctx, res, id)
	if err != nil {
		return nil, err
	}
	if err := s.tx(ctx, func(q *store.Queries) error {
		link, err := s.cfg.Upstream.CreateLink(ctx, q, id, res.User, res, refresh, viaEnrolCode)
		if err != nil {
			return err
		}
		return s.cfg.Upstream.SignedIn(ctx, q, link, res, nil)
	}); err != nil {
		return nil, err
	}
	if err := s.accountLinked(ctx, account); err != nil {
		return nil, err
	}
	return s.startUpstreamSession(ctx, account, res.User, res)
}

// upstreamSessionLink links res's identity to the signed-in user who began the round trip, spending their link
// confirmation (purpose link, bound upstream.LinkBound) in the same transaction as the link.
func (s *Service) upstreamSessionLink(ctx context.Context, res upstream.Result, c core.ClientInfo) error {
	if s.cfg.Confirmer == nil {
		return kelso.New(problem.Internal, "link confirmations are not wired")
	}
	account, err := s.memberAccount(ctx, res.User)
	if err != nil {
		return s.failed(ctx, c, "user", "", err)
	}
	if res.Session != "" {
		if st, err := s.WebSession(ctx, s.cfg.Workspace, res.Session); err != nil || st.Ended || st.User != res.User {
			return s.failed(ctx, c, "session", "", nil)
		}
	}
	p := core.Principal{Workspace: s.cfg.Workspace, ID: core.PrincipalID(res.User), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(res.User)}}, WebSession: res.Session}
	id := upstream.NewLinkID()
	refresh, err := s.cfg.Upstream.SealRefresh(ctx, res, id)
	if err != nil {
		return err
	}
	err = s.tx(ctx, func(q *store.Queries) error {
		if _, err := s.cfg.Confirmer.Spend(ctx, q, p, res.Challenge, core.ConfirmLink,
			upstream.LinkBound(s.cfg.Workspace, res.IdP, res.User)); err != nil {
			return err
		}
		_, err := s.cfg.Upstream.CreateLink(ctx, q, id, res.User, res, refresh, viaSession)
		return err
	})
	if err != nil {
		if kelso.CodeOf(err) == problem.Conflict || kelso.CodeOf(err) == problem.Internal {
			return err
		}
		return s.failed(ctx, c, "link_confirmation", "", nil)
	}
	return s.accountLinked(ctx, account)
}

// accountLinked appends account.linked to every workspace the account is an active member of (metadata only),
// through the audit outbox.
func (s *Service) accountLinked(ctx context.Context, account string) error {
	now := s.now()
	return s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		ms, err := q.ListActiveMemberships(ctx, account)
		if err != nil {
			return internal("list memberships", err)
		}
		for _, m := range ms {
			if err := s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: core.WorkspaceID(m.WorkspaceID),
				Kind: core.AuditAuth, Event: audit.EventAccountLinked, Time: now,
				Fields: map[string]any{"user": m.UserID}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// memberAccount returns the account of user, who must be an active member here on both sides.
func (s *Service) memberAccount(ctx context.Context, user core.UserID) (string, error) {
	var account string
	err := s.tx(ctx, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, s.wsp(), string(user))
		if err != nil {
			return err
		}
		if u.Status != core.UserActive || u.AccountID == nil {
			return errRefused
		}
		account = *u.AccountID
		return nil
	})
	if err != nil {
		return "", err
	}
	got, err := s.dir.member(ctx, account, s.cfg.Workspace)
	if err != nil {
		return "", err
	}
	if got != user {
		return "", errRefused
	}
	return account, nil
}

// startUpstreamSession starts a web session of account with one grant for this workspace, method idp and res's
// provider, bound to the DPoP key the page that began the round trip proved (refused without one unless
// AllowUnboundSessions), and keeps the sign-in's ID token for RP-initiated logout.
func (s *Service) startUpstreamSession(ctx context.Context, account string, user core.UserID, res upstream.Result) (*core.SignedIn, error) {
	var jkt *string
	switch {
	case res.DPoPJKT != "":
		jkt = &res.DPoPJKT
	case !s.cfg.AllowUnboundSessions:
		return nil, kelso.New(problem.InvalidDPoP, "a DPoP proof is required to start a web session")
	}
	now := s.now()
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	ns := newSession{id: ids.New(ids.PrefixWebSession), cookie: base64.RawURLEncoding.EncodeToString(secret),
		idle: now.Add(s.cfg.IdleTimeout), abs: now.Add(s.cfg.AbsoluteTimeout)}
	idt, err := s.cfg.Upstream.SealIDToken(ctx, res, ns.id)
	if err != nil {
		return nil, err
	}
	// The kept ID token first: alone (the session below never committed) it is only swept. sign_in goes to the audit
	// outbox in the transaction that creates the session, as a passkey sign-in's does.
	if err := s.tx(ctx, func(q *store.Queries) error {
		return s.cfg.Upstream.RecordSession(ctx, q, ns.id, user, res, idt, ns.abs)
	}); err != nil {
		return nil, err
	}
	idp := string(res.IdP)
	err = s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		if _, err := q.InsertAccountSession(ctx, identitydb.InsertAccountSessionParams{
			ID: ns.id, IDHash: sha([]byte(ns.cookie)), AccountID: account, DpopJkt: jkt, Now: now,
			IdleExpiresAt: ns.idle, AbsoluteExpiresAt: ns.abs,
		}); err != nil {
			return internal("create web session", err)
		}
		if err := q.InsertSessionGrant(ctx, identitydb.InsertSessionGrantParams{SessionID: ns.id, WorkspaceID: s.wsp(),
			Method: grantIdP, IdpID: &idp, Now: now, ExpiresAt: ns.abs}); err != nil {
			return internal("create session grant", err)
		}
		if err := q.TouchAccountSignIn(ctx, now, account); err != nil {
			return internal("record sign-in", err)
		}
		return s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth, Event: EventSignIn,
			Time: now, Fields: map[string]any{"user": string(user), "idp": idp, "session": ns.id}})
	})
	if err != nil {
		return nil, err
	}
	si, err := s.signedIn(ctx, ns, user, jkt != nil)
	if err != nil {
		return nil, err
	}
	return &si, nil
}
