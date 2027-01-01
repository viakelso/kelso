package team

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Joining a workspace by invite (14 Members and connections, 29 Invitations): the three ways the invite page offers,
// each through accept, so every one consumes the invite once, checks the two-person rule again (joinGated) and writes
// both membership sides.
//
//   - an existing account confirms the accept with one of its passkeys (JoinWithAccount, from authn);
//   - a new account registers its first passkey (JoinAsNewAccount, from authn, with the account id the
//     registration's WebAuthn user handle carries);
//   - a new account links the workspace's provider (BeginInviteLink when the round trip begins, JoinByInviteLink at
//     its callback, which links in the transaction that writes the membership).
//
// A workspace whose confirmation method is upstream is joined through its provider only: the passkey ways answer
// confirmation_method_mismatch there (the invite page's idp_required).

// JoinWithAccount accepts token for account, an existing account that just confirmed the accept with its passkey.
func (s *Service) JoinWithAccount(ctx context.Context, wsp core.WorkspaceID, token string, account core.AccountID) (core.TeamUser, error) {
	if s.cfg.Identity == nil {
		return core.TeamUser{}, ErrNoIdentity
	}
	name, err := s.accountName(ctx, account)
	if err != nil {
		return core.TeamUser{}, err
	}
	return s.accept(ctx, wsp, s.byToken(wsp, token), account, name, joinOpts{passkey: true, via: "account"})
}

// JoinAsNewAccount accepts token by creating account, which must not exist yet, named displayName: the account a
// passkey registration by invite gives its first passkey.
func (s *Service) JoinAsNewAccount(ctx context.Context, wsp core.WorkspaceID, token string, account core.AccountID, displayName string) (core.TeamUser, error) {
	if err := s.newAccount(ctx, account, displayName); err != nil {
		return core.TeamUser{}, err
	}
	return s.accept(ctx, wsp, s.byToken(wsp, token), account, displayName, joinOpts{passkey: true, via: "registration"})
}

// UndoJoin ends user's membership, which a way of joining wrote but couldn't finish (the new account's passkey
// couldn't be stored): the leave procedure with user.left reason join_failed, so no member is left without a way
// in, counting among the workspace's members or admins. The invite stays spent: the person asks for a new one.
func (s *Service) UndoJoin(ctx context.Context, wsp core.WorkspaceID, user core.UserID) error {
	p := core.Principal{Workspace: wsp, ID: core.PrincipalID(user), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}}
	_, err := s.leave(ctx, p, user, leaving{reason: "join_failed"})
	return err
}

// InviteOpen checks token without spending it: its invite's id, and whether joining needs the workspace's provider
// (its confirmation method is upstream).
func (s *Service) InviteOpen(ctx context.Context, wsp core.WorkspaceID, token string) (core.InviteID, bool, error) {
	o, err := s.Lookup(ctx, wsp, token)
	if err != nil {
		return "", false, err
	}
	id, _, err := ParseInvite(token)
	return id, o.IdPRequired, err
}

// BeginInviteLink checks token and returns the link challenge a round trip to the workspace's provider completes for
// it (purpose link, no user; the challenge names the invite and the new account's display name). It lives for ttl,
// and never past the invite. The provider's answer joins at JoinByInviteLink.
func (s *Service) BeginInviteLink(ctx context.Context, wsp core.WorkspaceID, token, displayName string, ttl time.Duration) (core.ConfirmChallengeID, error) {
	if !validName(displayName) {
		return "", kelso.New(problem.InvalidInput, "display_name: 1-64 characters")
	}
	id := core.ConfirmChallengeID(ids.New(ids.PrefixConfirmChallenge))
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		inv, err := s.lockOpen(ctx, q, wsp, token)
		if err != nil {
			return err
		}
		now := s.now()
		exp := now.Add(ttl)
		if inv.exp.Before(exp) {
			exp = inv.exp
		}
		return q.MemberInviteLinkChallenge(ctx, store.MemberInviteLinkChallengeParams{WorkspaceID: string(wsp),
			ID: string(id), InviteID: string(inv.id), DisplayName: displayName, ExpiresAt: exp, Now: now})
	})
	if err != nil {
		return "", internal(err)
	}
	return id, nil
}

// JoinByInviteLink completes an invite's provider link at its callback: it spends challenge, accepts its invite for a
// new account (account, which must not exist yet) and runs link in the same workspace transaction, so the
// membership, the spent invite and the link commit together or not at all. The invite's secret was checked when the
// round trip began; the invite must still be open now.
func (s *Service) JoinByInviteLink(ctx context.Context, wsp core.WorkspaceID, challenge core.ConfirmChallengeID, account core.AccountID,
	link func(ctx context.Context, q *store.Queries, user core.UserID) error) (core.TeamUser, error) {
	if ids.Check(ids.PrefixConfirmChallenge, string(challenge)) != nil {
		return core.TeamUser{}, invalid()
	}
	open := func(ctx context.Context, q *store.Queries) (openInvite, error) {
		rows, err := q.MemberSpendInviteLinkChallenge(ctx, s.now(), string(wsp), string(challenge))
		if err != nil {
			return openInvite{}, err
		}
		if len(rows) != 1 || ids.Check(ids.PrefixInvite, rows[0].Reference) != nil {
			return openInvite{}, invalid()
		}
		inv, err := s.lockInvite(ctx, q, wsp, core.InviteID(rows[0].Reference), func([]byte) bool { return true })
		inv.name = rows[0].DisplayName // checked when the round trip began
		return inv, err
	}
	// The display name is the challenge's, read in the transaction (the account itself is written after it).
	if err := s.newAccount(ctx, account, "-"); err != nil {
		return core.TeamUser{}, err
	}
	return s.accept(ctx, wsp, open, account, "", joinOpts{then: link, via: "provider"})
}

// newAccount checks that account is a well-formed id of no account yet, and the display name.
func (s *Service) newAccount(ctx context.Context, account core.AccountID, displayName string) error {
	if s.cfg.Identity == nil {
		return ErrNoIdentity
	}
	if ids.Check(ids.PrefixAccount, string(account)) != nil {
		return kelso.New(problem.InvalidInput, "account")
	}
	if !validName(displayName) {
		return kelso.New(problem.InvalidInput, "display_name: 1-64 characters")
	}
	err := s.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) error {
		_, err := q.GetAccount(ctx, string(account))
		if err == nil {
			return kelso.New(problem.Conflict, "the account exists")
		}
		if store.IsNotFound(err) {
			return nil
		}
		return err
	})
	return internal(err)
}

// accountName returns the display name of an active account.
func (s *Service) accountName(ctx context.Context, account core.AccountID) (string, error) {
	if ids.Check(ids.PrefixAccount, string(account)) != nil {
		return "", kelso.New(problem.NotFound, "account")
	}
	var name string
	err := s.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.ActiveAccount(ctx, string(account))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "account")
		}
		name = rows[0].DisplayName
		return nil
	})
	return name, internal(err)
}
