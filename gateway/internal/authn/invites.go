package authn

import (
	"bytes"
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn"
)

// Joining a workspace by invite (14 Members and connections, 29 Invitations). The invite page offers three ways, each
// of which starts a web session in the workspace:
//
//   - InviteAccept: an existing account confirms the accept with one of its passkeys (an assertion over a sign-in
//     ceremony, as a sign-in): the membership is added to that account and no account is created;
//   - InviteRegisterOptions and InviteRegister: a new account registers its first passkey; the ceremony names the
//     invite and the new account's id (the WebAuthn user handle), and the account exists once the invite is accepted;
//   - UpstreamInvite: a new account links the workspace's provider, at the callback of a round trip the invite's token
//     began (team.Service.BeginInviteLink).
//
// The team side (InviteJoins) consumes the invite, checks the two-person rule again and writes both membership sides;
// a workspace whose confirmation method is upstream refuses the passkey ways (confirmation_method_mismatch).

// InviteJoins is the team side of joining by invite (*team.Service).
type InviteJoins interface {
	// InviteOpen checks token without spending it: its invite, and whether joining needs the provider.
	InviteOpen(ctx context.Context, wsp core.WorkspaceID, token string) (core.InviteID, bool, error)
	JoinWithAccount(ctx context.Context, wsp core.WorkspaceID, token string, account core.AccountID) (core.TeamUser, error)
	JoinAsNewAccount(ctx context.Context, wsp core.WorkspaceID, token string, account core.AccountID, displayName string) (core.TeamUser, error)
	JoinByInviteLink(ctx context.Context, wsp core.WorkspaceID, challenge core.ConfirmChallengeID, account core.AccountID,
		link func(ctx context.Context, q *store.Queries, user core.UserID) error) (core.TeamUser, error)
	// UndoJoin ends a membership a way of joining wrote but couldn't finish.
	UndoJoin(ctx context.Context, wsp core.WorkspaceID, user core.UserID) error
}

// Paths of the invite ways that start a web session (bindKey's htu).
const (
	pathInviteAccept   = "/v1/invites/accept"
	pathInviteRegister = "/v1/invites/register"
)

// viaInvite marks a link (upstream.linked) and a passkey (passkey.registered) made by joining with an invite;
// viaJoin a passkey of an existing account that reaches a workspace it joined.
const (
	viaInvite = "invite"
	viaJoin   = "join"
)

// UseInvites wires the team side after both services exist (the team service is built on authn's token service);
// call it before serving.
func (s *Service) UseInvites(j InviteJoins) { s.cfg.Invites = j }

func (s *Service) invites() (InviteJoins, error) {
	if s.cfg.Invites == nil {
		return nil, kelso.New(problem.Internal, "joining by invite is not wired")
	}
	return s.cfg.Invites, nil
}

// InviteRegisterOptions starts the registration of a new account named displayName by the invite token: creation
// options for an account that doesn't exist yet. The invite is checked, not spent.
func (s *Service) InviteRegisterOptions(ctx context.Context, token, displayName string, c core.ClientInfo) (core.WebAuthnOptions, error) {
	inv, err := s.invites()
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.WebAuthnOptions{}, err
	}
	if !text(displayName, 1, maxNameLen) {
		return core.WebAuthnOptions{}, kelso.New(problem.InvalidInput, "display_name: 1-64 characters")
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	id, idpRequired, err := inv.InviteOpen(ctx, s.cfg.Workspace, token)
	if err != nil {
		return core.WebAuthnOptions{}, s.inviteRefused(ctx, c, err)
	}
	if idpRequired {
		return core.WebAuthnOptions{}, kelso.New(problem.ConfirmationMethodMismatch, "this workspace confirms at its identity provider: join through it")
	}
	account := ids.New(ids.PrefixAccount)
	invite := string(id)
	var opts core.WebAuthnOptions
	err = s.itx(ctx, func(q *identitydb.Queries) error {
		ch := webauthn.NewChallenge()
		row, err := q.CreateInviteCeremony(ctx, identitydb.CreateInviteCeremonyParams{ID: ids.New(ids.PrefixChallenge),
			Challenge: ch, InviteID: &invite, NewAccountID: &account, NewAccountName: displayName,
			ExpiresAt: now.Add(CeremonyTTL), Now: now})
		if err != nil {
			return internal("create ceremony", err)
		}
		pk, err := rp.CreationOptions(ch, webauthn.User{Handle: []byte(account), Name: displayName, DisplayName: displayName}, nil, ceremonyTimeoutMS)
		if err != nil {
			return internal("creation options", err)
		}
		opts = core.WebAuthnOptions{ChallengeID: row.ID, PublicKey: pk}
		_, err = q.SweepCeremonies(ctx, now.Add(-CeremonyTTL))
		return err
	})
	if err != nil {
		return core.WebAuthnOptions{}, internal("invite registration options", err)
	}
	return opts, nil
}

// InviteRegister finishes the registration: the credential is verified, the invite accepted for the ceremony's new
// account (exactly one account and one membership, both sides), and the passkey stored with provenance account in
// the transaction that starts the session. The passkey is checked to be new before the invite is spent, so a
// credential seen before refuses the join; when it can't be stored all the same (the same credential registered
// meanwhile elsewhere), the join is undone (UndoJoin).
func (s *Service) InviteRegister(ctx context.Context, token string, resp core.WebAuthnResponse, c core.ClientInfo) (core.SignedIn, error) {
	inv, err := s.invites()
	if err != nil {
		return core.SignedIn{}, err
	}
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.SignedIn{}, err
	}
	name, ok := passkeyName(resp.Name)
	if !ok {
		return core.SignedIn{}, kelso.New(problem.InvalidInput, "name")
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.SignedIn{}, err
	}
	jkt, err := s.bindKey(ctx, rp, c, pathInviteRegister)
	if err != nil {
		return core.SignedIn{}, err
	}
	ch, err := s.consume(ctx, resp.ChallengeID, kindRegister, now)
	if err != nil || ch.InviteID == nil || ch.NewAccountID == nil || ch.NewAccountName == nil {
		return core.SignedIn{}, s.failed(ctx, c, "challenge", "", err)
	}
	// The ceremony is its invite's: begun with another token, it joins nobody.
	if id, _, perr := parseInviteID(token); perr != nil || id != *ch.InviteID {
		return core.SignedIn{}, s.failed(ctx, c, "challenge", "", nil)
	}
	cred, err := rp.VerifyRegistration(ch.Challenge, resp.Credential)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonOf(err)), "", err)
	}
	if err := s.itx(ctx, func(q *identitydb.Queries) error {
		_, err := q.GetAccountPasskeyByCredential(ctx, cred.ID)
		switch {
		case err == nil:
			return kelso.New(problem.Conflict, "this passkey was registered before; create a new one")
		case store.IsNotFound(err):
			return nil
		}
		return internal("get passkey", err)
	}); err != nil {
		return core.SignedIn{}, err
	}
	account := *ch.NewAccountID
	u, err := inv.JoinAsNewAccount(ctx, s.cfg.Workspace, token, core.AccountID(account), *ch.NewAccountName)
	if err != nil {
		return core.SignedIn{}, s.inviteRefused(ctx, c, err)
	}
	inviteRegisterHook()
	var ns newSession
	if _, err := s.register(ctx, rp, registration{account: account, name: name, cred: cred, provenance: core.ProvenanceAccount,
		via: viaInvite}, now, func(q *identitydb.Queries, pk identitydb.AccountPasskey) error {
		var err error
		ns, err = s.createSession(ctx, q, account, &pk.ID, jkt, now)
		return err
	}); err != nil {
		// The workspace and identity sides are two databases, so the join and the passkey can't commit together:
		// a passkey that can't be stored undoes the join, and no member is left without a credential.
		ctx, cancel := audit.Outlive(ctx)
		defer cancel()
		if uerr := inv.UndoJoin(ctx, s.cfg.Workspace, u.ID); uerr != nil {
			s.cfg.Log.Error("invite registration: undoing the join failed", "user", string(u.ID), "err", uerr.Error())
		}
		return core.SignedIn{}, err
	}
	return s.signedIn(ctx, ns, u.ID, jkt != nil)
}

// InviteAccept accepts token for the existing account whose passkey made the assertion (over a sign-in ceremony): a
// confirmation in the account's passkey (29 Invitations, step 2). The passkey must be an account passkey (an idp
// passkey reaches only the workspace whose provider admitted it) of an active account. The membership is added to
// that account, no account is created, and a web session starts with the passkey; the account's passkeys reach the
// workspace's log (passkey.registered, via join), as approvals they sign must verify offline there.
func (s *Service) InviteAccept(ctx context.Context, token string, resp core.WebAuthnResponse, c core.ClientInfo) (core.SignedIn, error) {
	inv, err := s.invites()
	if err != nil {
		return core.SignedIn{}, err
	}
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.SignedIn{}, err
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.SignedIn{}, err
	}
	a, err := webauthn.ParseAssertion(resp.Credential)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonMalformed), "", err)
	}
	jkt, err := s.bindKey(ctx, rp, c, pathInviteAccept)
	if err != nil {
		return core.SignedIn{}, err
	}
	ch, err := s.consume(ctx, resp.ChallengeID, kindSignIn, now)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, "challenge", "", err)
	}
	var pk identitydb.AccountPasskey
	err = s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		if len(a.CredentialID) == 0 || len(a.CredentialID) > webauthn.MaxCredentialIDBytes {
			return errRefused
		}
		if pk, err = q.GetAccountPasskeyByCredential(ctx, a.CredentialID); store.IsNotFound(err) {
			return errRefused
		} else if err != nil {
			return internal("get passkey", err)
		}
		acc, err := q.GetAccount(ctx, pk.AccountID)
		if err != nil {
			return internal("get account", err)
		}
		if acc.Status != "active" || pk.RemovedAt != nil || pk.Provenance != string(core.ProvenanceAccount) {
			return errRefused
		}
		return nil
	})
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, "credential", "", err)
	}
	if !bytes.Equal(a.UserHandle, []byte(pk.AccountID)) {
		return core.SignedIn{}, s.failed(ctx, c, "user_handle", pk.ID, nil)
	}
	// The assertion is checked and its counter recorded (refusing a counter that didn't grow, and a passkey removed
	// meanwhile) before the invite is spent.
	if err := s.verify(ctx, rp, ch.Challenge, a, pk, now, true); err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonOf(err)), pk.ID, err)
	}
	u, err := inv.JoinWithAccount(ctx, s.cfg.Workspace, token, core.AccountID(pk.AccountID))
	if err != nil {
		return core.SignedIn{}, s.inviteRefused(ctx, c, err)
	}
	var ns newSession
	err = s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		// The account locked as a recovery or a removal locks it; the passkey must still be there.
		if _, err := q.LockAccount(ctx, pk.AccountID); err != nil {
			return internal("lock account", err)
		}
		cur, err := q.GetAccountPasskey(ctx, pk.ID)
		if err != nil {
			return internal("get passkey", err)
		}
		if cur.RemovedAt != nil {
			return refusedErr()
		}
		if err := s.passkeysJoined(ctx, q, ob, rp, pk.AccountID, u.ID, now); err != nil {
			return err
		}
		if ns, err = s.createSession(ctx, q, pk.AccountID, &pk.ID, jkt, now); err != nil {
			return err
		}
		return s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth, Event: EventSignIn,
			Time: now, Fields: map[string]any{"user": string(u.ID), "passkey": pk.ID}})
	})
	if err != nil {
		// The membership stands; the person signs in with a passkey.
		return core.SignedIn{}, s.failed(ctx, c, "session", pk.ID, err)
	}
	return s.signedIn(ctx, ns, u.ID, jkt != nil)
}

// passkeysJoined appends, through the outbox, passkey.registered (via join) to the workspace's log for each active
// account passkey of account that joined as user: the entry offline verification reads a passkey's key from (12),
// which the workspace's log had no reason to hold before. Until it is delivered the passkey doesn't reach the
// workspace (ListReachingPasskeys), as after a registration.
func (s *Service) passkeysJoined(ctx context.Context, q *identitydb.Queries, ob *outbox, rp webauthn.RelyingParty, account string,
	user core.UserID, now time.Time) error {
	pks, err := q.ListAccountPasskeys(ctx, account)
	if err != nil {
		return internal("list passkeys", err)
	}
	for _, pk := range pks {
		if pk.Provenance != string(core.ProvenanceAccount) {
			continue
		}
		e := audit.PasskeyRegistered(s.cfg.Workspace, user, pk.CredentialID, pk.PublicKey, int(pk.Alg), rp.ID, rp.Origin, now)
		for k, v := range map[string]any{"passkey": pk.ID, "name": pk.Name, "via": viaJoin, "aaguid": b64(pk.Aaguid),
			"backup_eligible": pk.BackupEligible, "backup_state": pk.BackupState, "account": account,
			"provenance": pk.Provenance} {
			e.Fields[k] = v
		}
		if err := s.enqueue(ctx, q, ob, e); err != nil {
			return err
		}
	}
	return nil
}

// UpstreamInvite completes an invite's provider link at the callback (httpapi.Config.UpstreamInvite): a new account
// joins by the challenge's invite, and res's (iss, sub) is linked to the new member in the transaction that writes
// the membership, so a subject linked already (conflict) joins nobody and leaves the invite open. The member is
// signed in through the provider (grant method idp), as an enrol code's link signs in.
func (s *Service) UpstreamInvite(ctx context.Context, res upstream.Result, c core.ClientInfo) (*core.SignedIn, error) {
	inv, err := s.invites()
	if err != nil {
		return nil, err
	}
	if s.cfg.Upstream == nil {
		return nil, kelso.New(problem.Internal, "no upstream relying party")
	}
	if res.Purpose != core.UpstreamLink || res.User != "" || res.EnrolCode != "" || res.Challenge == "" {
		return nil, s.failed(ctx, c, "invite", "", nil)
	}
	// The session the callback starts needs the round trip's DPoP key; checked before the invite is spent.
	if res.DPoPJKT == "" && !s.cfg.AllowUnboundSessions {
		return nil, kelso.New(problem.InvalidDPoP, "a DPoP proof is required to start a web session")
	}
	account := ids.New(ids.PrefixAccount)
	linkID := upstream.NewLinkID()
	refresh, err := s.cfg.Upstream.SealRefresh(ctx, res, linkID)
	if err != nil {
		return nil, err
	}
	u, err := inv.JoinByInviteLink(ctx, s.cfg.Workspace, res.Challenge, core.AccountID(account),
		func(ctx context.Context, q *store.Queries, user core.UserID) error {
			link, err := s.cfg.Upstream.CreateLink(ctx, q, linkID, user, res, refresh, viaInvite)
			if err != nil {
				return err
			}
			return s.cfg.Upstream.SignedIn(ctx, q, link, res, nil)
		})
	if err != nil {
		return nil, s.inviteRefused(ctx, c, err)
	}
	if err := s.accountLinked(ctx, account); err != nil {
		return nil, err
	}
	return s.startUpstreamSession(ctx, account, u.ID, res)
}

// inviteRefused records an invalid invite (unknown, used, revoked, expired, or its creator no longer standing) as a
// refused attempt: a failure on the client's limiter and, within its cap, assertion.failed with reason invite. The
// answer stays invite_invalid, which the invite page shows; any other error passes unchanged.
func (s *Service) inviteRefused(ctx context.Context, c core.ClientInfo, err error) error {
	if kelso.CodeOf(err) == problem.InviteInvalid {
		_ = s.failed(ctx, c, "invite", "", nil)
	}
	return err
}

// inviteRegisterHook runs between an invite registration's join and its passkey's storage; a no-op outside tests.
var inviteRegisterHook = func() {}

// parseInviteID returns the invite id of an invite token (kelso_inv_<id>_<secret>), checking its shape only.
func parseInviteID(token string) (string, string, error) {
	const prefix = "kelso_inv_"
	idLen := len(ids.PrefixInvite) + ids.RandomLen
	if len(token) < len(prefix)+idLen+1 || token[:len(prefix)] != prefix || token[len(prefix)+idLen] != '_' {
		return "", "", kelso.New(problem.InviteInvalid, "")
	}
	id := token[len(prefix) : len(prefix)+idLen]
	if ids.Check(ids.PrefixInvite, id) != nil {
		return "", "", kelso.New(problem.InviteInvalid, "")
	}
	return id, token[len(prefix)+idLen+1:], nil
}
