package team

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Invites (14 Members and connections, 29 Invitations): "kelso_inv_<id>_<secret>", the secret 256 bits in base62 as
// every opaque secret of 05, only its SHA-256 stored. Single use, open for the workspace's invite lifetime (7 days by
// default), with a role of at most admin. The token travels in a request body and in the web page's URL fragment,
// never in a path or query, so it reaches no request log and no Referer. kelso sends no mail: the admin passes the
// link on, and the page says an unbound invite is a bearer link.

// inviteKind is the secret kind of an invite token.
const inviteKind = "inv"

// ErrNoIdentity is returned by the calls that need the identity side when it isn't wired.
var ErrNoIdentity = kelso.New(problem.Internal, "the identity side is not wired")

// invalid is the one answer for an invite that is unknown, used, revoked or expired.
func invalid() error { return kelso.New(problem.InviteInvalid, "") }

// FormatInvite builds an invite token.
func FormatInvite(id core.InviteID, secret string) string {
	return tokens.FormatSecret(inviteKind, string(id), secret)
}

// ParseInvite splits an invite token into its id and secret part; it checks the shape only.
func ParseInvite(token string) (core.InviteID, string, error) {
	rest, ok := strings.CutPrefix(token, "kelso_"+inviteKind+"_")
	idLen := len(ids.PrefixInvite) + ids.RandomLen
	if !ok || len(rest) != idLen+1+tokens.SecretLen || rest[idLen] != '_' {
		return "", "", invalid()
	}
	id, secret := rest[:idLen], rest[idLen+1:]
	if ids.Check(ids.PrefixInvite, id) != nil {
		return "", "", invalid()
	}
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return "", "", invalid()
		}
	}
	return core.InviteID(id), secret, nil
}

// inviteRole checks an invite's role: a built-in role of at most admin.
func inviteRole(role string) error {
	if !builtinRole(role) {
		return kelso.New(problem.InvalidInput, "role: unknown role "+role)
	}
	if role == store.RoleOwner {
		return kelso.New(problem.InvalidInput, "role: an invite grants at most admin; owner is offered after joining")
	}
	return nil
}

// Invite implements core.TeamService: a new invite to role, open for ttl (the workspace's invite lifetime when 0, and
// never longer).
// The token and the page's URL are in the result only.
func (s *Service) Invite(ctx context.Context, p core.Principal, role string, ttl time.Duration) (core.Invite, error) {
	if err := inviteRole(role); err != nil {
		return core.Invite{}, err
	}
	if ttl < 0 || (ttl != 0 && ttl < time.Minute) {
		return core.Invite{}, kelso.New(problem.InvalidInput, "ttl: at least 60 seconds")
	}
	id := core.InviteID(ids.New(ids.PrefixInvite))
	secret := tokens.NewSecret()
	now := s.now()
	var out core.Invite
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		// The caller's row first, as a demotion, disable or leave locks it: the roles read next are the ones that
		// hold when the invite commits, so their sweep of the caller's invites (revokeInvitesBy) sees this one.
		if p.Root().Kind() == ids.KindUser {
			if _, err := q.TeamLockUser(ctx, string(p.Workspace), string(p.Root())); err != nil {
				return err
			}
		}
		c, err := managerOf(ctx, q, p)
		if err != nil {
			return err
		}
		if err := s.joinGated(ctx, q, p, []string{role}); err != nil {
			return err
		}
		set, err := settings(ctx, q, p.Workspace)
		if err != nil {
			return err
		}
		switch {
		case ttl == 0:
			ttl = set.InviteTTL
		case ttl > set.InviteTTL:
			return kelso.New(problem.InvalidInput, "ttl: at most the workspace's invite lifetime, "+DurationWords(set.InviteTTL))
		}
		rid, err := roleID(ctx, q, p.Workspace, role)
		if err != nil {
			return err
		}
		row, err := q.TeamInsertInvite(ctx, store.TeamInsertInviteParams{WorkspaceID: string(p.Workspace), ID: string(id),
			SecretHash: tokens.HashSecret(secret), RoleID: rid, CreatedBy: string(c.id), ExpiresAt: now.Add(ttl), Now: now})
		if err != nil {
			return err
		}
		out = core.Invite{ID: id, Role: role, CreatedBy: c.id, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
			Token: FormatInvite(id, secret)}
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserInvited,
			map[string]any{"invite": string(id), "role": role, "expires_at": row.ExpiresAt})
	})
	if err != nil {
		return core.Invite{}, internal(err)
	}
	// The locator is written with the invite, after the workspace side (29 How a request names its workspace).
	if s.cfg.Identity != nil {
		exp := out.ExpiresAt
		if err := s.cfg.Identity.AddLocator(ctx, store.LocatorInvite, string(id), p.Workspace, &exp); err != nil {
			s.cfg.Log.Warn("invite locator", "invite", string(id), "err", err.Error())
		}
	}
	return out, nil
}

// InviteURL is the page an invite's token is sent with: the token in the fragment, which browsers never send.
func (s *Service) InviteURL(token string) string { return s.cfg.Origin + "/invite#" + token }

// Invites implements core.TeamService: open invites and those that ended within the last invite lifetime, newest
// first.
func (s *Service) Invites(ctx context.Context, p core.Principal) ([]core.Invite, error) {
	var out []core.Invite
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		set, err := settings(ctx, q, p.Workspace)
		if err != nil {
			return err
		}
		rows, err := q.TeamListInvites(ctx, string(p.Workspace), s.now().Add(-set.InviteTTL), 1000)
		if err != nil {
			return err
		}
		out = make([]core.Invite, 0, len(rows))
		for _, r := range rows {
			inv := core.Invite{ID: core.InviteID(r.ID), Role: r.Role, CreatedBy: core.UserID(r.CreatedBy),
				CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, AcceptedAt: r.AcceptedAt, RevokedAt: r.RevokedAt}
			if r.AcceptedBy != nil {
				inv.AcceptedBy = core.UserID(*r.AcceptedBy)
			}
			out = append(out, inv)
		}
		return nil
	})
	return out, internal(err)
}

// RevokeInvite implements core.TeamService (invite.revoked). An invite that is used or revoked already is
// not_found.
func (s *Service) RevokeInvite(ctx context.Context, p core.Principal, id core.InviteID) error {
	if ids.Check(ids.PrefixInvite, string(id)) != nil {
		return kelso.New(problem.NotFound, "invite")
	}
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		n, err := q.TeamRevokeInvite(ctx, s.now(), string(p.Workspace), string(id))
		if err != nil {
			return err
		}
		if n == 0 {
			return kelso.New(problem.NotFound, "open invite")
		}
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventInviteRevoked, map[string]any{"invite": string(id)})
	})
	if err != nil {
		return internal(err)
	}
	s.dropLocator(ctx, p.Workspace, id)
	return nil
}

// revokeInvitesBy revokes, in the caller's transaction, the open invites user created, when user can no longer
// invite (they left or were removed, disabled, or are no owner or admin any more): they saw the tokens, and an
// unbound invite is a bearer link. The caller drops the returned invites' locators after the transaction commits.
func (s *Service) revokeInvitesBy(ctx context.Context, q *store.Queries, p core.Principal, user core.UserID, reason string) ([]core.InviteID, error) {
	revoked, err := q.TeamRevokeInvitesBy(ctx, s.now(), string(p.Workspace), string(user))
	if err != nil {
		return nil, err
	}
	out := make([]core.InviteID, 0, len(revoked))
	for _, id := range revoked {
		out = append(out, core.InviteID(id))
		if err := s.audit(ctx, q, p, core.AuditAdmin, audit.EventInviteRevoked,
			map[string]any{"invite": id, "created_by": string(user), "reason": reason}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Service) dropLocators(ctx context.Context, wsp core.WorkspaceID, revoked []core.InviteID) {
	for _, id := range revoked {
		s.dropLocator(ctx, wsp, id)
	}
}

func (s *Service) dropLocator(ctx context.Context, wsp core.WorkspaceID, id core.InviteID) {
	if s.cfg.Identity == nil {
		return
	}
	if err := s.cfg.Identity.DropLocator(ctx, store.LocatorInvite, string(id), wsp); err != nil {
		s.cfg.Log.Warn("invite locator", "invite", string(id), "err", err.Error())
	}
}

// Offer is what an invite offers, shown before accepting it.
type Offer struct {
	Workspace string // the workspace's display name
	Role      string
	ExpiresAt time.Time
	// IdPRequired is set when joining needs a link to the workspace's provider (its confirmation method is upstream).
	IdPRequired bool
}

// openInvite is a locked invite that is valid for token.
type openInvite struct {
	id   core.InviteID
	role string
	exp  time.Time
	name string // the new account's display name, when the way of joining carried it (an invite's provider link)
}

// lockOpen locks the invite token names and checks it is unused, unrevoked, unexpired and that the secret matches;
// every failure is the one answer invite_invalid.
func (s *Service) lockOpen(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, token string) (openInvite, error) {
	id, secret, err := ParseInvite(token)
	if err != nil {
		return openInvite{}, err
	}
	return s.lockInvite(ctx, q, wsp, id, func(hash []byte) bool { return tokens.SecretMatches(secret, hash) })
}

// lockInvite locks invite id and checks it is unused, unrevoked and unexpired, that its creator still stands, and that
// secretOK accepts its stored hash (an invite's provider link checked the secret when it began); every failure is
// the one answer invite_invalid.
func (s *Service) lockInvite(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.InviteID, secretOK func(hash []byte) bool) (openInvite, error) {
	rows, err := q.TeamGetInvite(ctx, string(wsp), string(id))
	if err != nil {
		return openInvite{}, err
	}
	if len(rows) != 1 {
		return openInvite{}, invalid()
	}
	r := rows[0]
	if !secretOK(r.SecretHash) || r.AcceptedAt != nil || r.RevokedAt != nil || !s.now().Before(r.ExpiresAt) {
		return openInvite{}, invalid()
	}
	// The invite is its creator's act: it holds only while they are an active owner or admin, whatever path changed
	// that (revokeInvitesBy sweeps their invites too, but this check needs no sweep to have seen the invite).
	creator, err := q.TeamGetUser(ctx, string(wsp), r.CreatedBy)
	if err != nil {
		return openInvite{}, err
	}
	if len(creator) != 1 || creator[0].Status != core.UserActive || !(caller{roles: creator[0].Roles}).manager() {
		return openInvite{}, invalid()
	}
	return openInvite{id: id, role: r.Role, exp: r.ExpiresAt}, nil
}

// Lookup returns what token offers in workspace wsp, or invite_invalid.
func (s *Service) Lookup(ctx context.Context, wsp core.WorkspaceID, token string) (Offer, error) {
	var out Offer
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		inv, err := s.lockOpen(ctx, q, wsp, token)
		if err != nil {
			return err
		}
		w, err := q.TeamWorkspaceOffer(ctx, string(wsp))
		if err != nil {
			return err
		}
		out = Offer{Workspace: w.Name, Role: inv.role, ExpiresAt: inv.exp, IdPRequired: w.ConfirmMethod == string(core.ConfirmUpstream)}
		return nil
	})
	return out, internal(err)
}

// joinOpts are what a path of joining adds to accept.
type joinOpts struct {
	// via names the way in user.joined: account (an existing account's passkey), registration (a new account's first
	// passkey) or provider (a new account linking the workspace's provider).
	via string
	// passkey: the join is confirmed with a passkey (a registration or an assertion), which a workspace whose
	// confirmation method is upstream refuses (confirmation_method_mismatch): joining there links its provider.
	passkey bool
	// then runs in the workspace transaction once the users row exists (an invite's provider link: the link).
	then func(ctx context.Context, q *store.Queries, user core.UserID) error
}

// byToken opens the invite token names, checking its secret.
func (s *Service) byToken(wsp core.WorkspaceID, token string) func(ctx context.Context, q *store.Queries) (openInvite, error) {
	return func(ctx context.Context, q *store.Queries) (openInvite, error) { return s.lockOpen(ctx, q, wsp, token) }
}

// accept consumes the invite open locks and writes the membership: the workspace side first (the users row with the
// account, the role, the invite used, user.joined), then the identity side (the account when it is new, and the
// index row).
func (s *Service) accept(ctx context.Context, wsp core.WorkspaceID, open func(ctx context.Context, q *store.Queries) (openInvite, error),
	account core.AccountID, name string, o joinOpts) (core.TeamUser, error) {
	acc := string(account)
	var out core.TeamUser
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		inv, err := open(ctx, q)
		if err != nil {
			return err
		}
		if inv.name != "" {
			name = inv.name
		}
		if o.passkey {
			w, err := q.TeamWorkspaceOffer(ctx, string(wsp))
			if err != nil {
				return err
			}
			if w.ConfirmMethod == string(core.ConfirmUpstream) {
				return kelso.New(problem.ConfirmationMethodMismatch, "this workspace confirms at its identity provider: join through it")
			}
		}
		member, err := q.TeamAccountHeld(ctx, string(wsp), acc)
		if err != nil {
			return err
		}
		if member {
			// Active, or disabled: another invite never steps around a disable.
			return kelso.New(problem.Conflict, "this account is a member of the workspace already")
		}
		// An invite above member made while the two-person rule held nothing joins only while it still does: the rule is
		// checked again here.
		if err := s.joinGated(ctx, q, core.Principal{Workspace: wsp}, []string{inv.role}); err != nil {
			return err
		}
		id, err := s.insertUser(ctx, q, wsp, newUser{name: name, account: &acc, roles: []string{inv.role}})
		if err != nil {
			return err
		}
		n, err := q.TeamAcceptInvite(ctx, s.now(), string(id), string(wsp), string(inv.id))
		if err != nil {
			return err
		}
		if n != 1 {
			return invalid()
		}
		if o.then != nil {
			if err := o.then(ctx, q, id); err != nil {
				return err
			}
		}
		if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: audit.EventUserJoined,
			Time: s.now(), Fields: map[string]any{"user": string(id), "invite": string(inv.id), "role": inv.role, "via": o.via,
				"chain": map[string]any{"root": string(id), "leaf": string(id)}}}); err != nil {
			return err
		}
		out, err = getUser(ctx, q, wsp, id)
		return err
	})
	if err != nil {
		// Two accepts racing for one account, or for one handle: the loser retries.
		if store.IsUniqueViolation(err) {
			return core.TeamUser{}, kelso.New(problem.Conflict, "a concurrent change: retry")
		}
		return core.TeamUser{}, internal(err)
	}
	if err := s.writeIndex(ctx, wsp, out.ID, account, name); err != nil {
		return core.TeamUser{}, err
	}
	return out, nil
}

// writeIndex writes the identity side of a membership the workspace side holds: the account when it doesn't exist
// yet, and the active index row. It tries twice; after that Reconcile repairs it from the workspace side.
func (s *Service) writeIndex(ctx context.Context, wsp core.WorkspaceID, user core.UserID, account core.AccountID, name string) error {
	var err error
	for range 2 {
		if err = s.cfg.Identity.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
			return ensureIndex(ctx, q, wsp, user, account, name)
		}); err == nil {
			return nil
		}
	}
	s.cfg.Log.Warn("membership index", "user", string(user), "err", err.Error())
	return kelso.Wrap(problem.Internal, err, "the membership is written; its index is repaired by the next reconcile")
}

func ensureIndex(ctx context.Context, q *identitydb.Queries, wsp core.WorkspaceID, user core.UserID, account core.AccountID, name string) error {
	if _, err := q.GetAccount(ctx, string(account)); store.IsNotFound(err) {
		if _, err := q.InsertAccount(ctx, string(account), name); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	rows, err := q.MembershipByUser(ctx, string(wsp), string(user))
	if err != nil {
		return err
	}
	if len(rows) > 0 {
		if rows[0].AccountID != string(account) {
			return errors.New("team: the index names another account for this user")
		}
		return nil
	}
	_, err = q.InsertMembership(ctx, string(account), string(wsp), string(user))
	return err
}

// Reconcile brings the identity side of the workspace's memberships in line with the workspace side, which is
// authoritative (29 The identity schema): an active users row with an account gets its account and index row when
// a write failed after the workspace side committed, and an index row whose users row has left (or names another
// account) ends. An index row whose users row it didn't read stays: the accept that wrote it may have committed after
// the read. It returns how many rows it wrote. Each is written in a transaction of its own, and one that can't be
// keeps none of the others; the error names its user.
func (s *Service) Reconcile(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	if s.cfg.Identity == nil {
		return 0, ErrNoIdentity
	}
	n, wrong := 0, map[string]repair{}
	err := s.reconciling.Each(ctx, wsp, func(ctx context.Context, after string) (users []string, err error) {
		wrong, err = s.unreconciled(ctx, wsp)
		for id := range wrong {
			if id > after {
				users = append(users, id)
			}
		}
		slices.Sort(users)
		return users, err
	}, func(ctx context.Context, id string) error {
		rows := 0
		if add := wrong[id].add; add != nil {
			if still, err := s.stillThere(ctx, wsp, *add); err != nil || !still {
				return internal(err)
			}
		}
		err := s.cfg.Identity.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) (err error) {
			rows, err = s.repair(ctx, q, wsp, wrong, id)
			return err
		})
		if err == nil {
			n += rows
		}
		return internal(err)
	})
	return n, err
}

// stillThere reads a users row again: it was read for all of them at once, and the repair of others comes before its own.
func (s *Service) stillThere(ctx context.Context, wsp core.WorkspaceID, was store.TeamAccountMembersRow) (still bool, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.TeamGetUser(ctx, string(wsp), was.ID)
		still = err == nil && len(rows) == 1 && rows[0].Status == core.UserActive && rows[0].AccountID != nil && *rows[0].AccountID == was.AccountID
		return err
	})
	return still, err
}

// repair is what the identity side of one user's membership lacks.
type repair struct {
	end []string                     // the accounts whose index rows end
	add *store.TeamAccountMembersRow // the users row without an index row
}

// repair writes what wrong says of a user and returns how many rows that were.
func (s *Service) repair(ctx context.Context, q *identitydb.Queries, wsp core.WorkspaceID, wrong map[string]repair, user string) (rows int, err error) {
	for _, acc := range wrong[user].end {
		n, err := q.EndMembership(ctx, s.now(), acc, string(wsp), user)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue // ended elsewhere meanwhile: the account may have come back and signed in since
		}
		// What the leave's identity step would have ended with it: the account's web-session grants here.
		if _, err := q.EndSessionGrants(ctx, s.now(), "member_left", acc, string(wsp)); err != nil {
			return 0, err
		}
		rows += int(n)
	}
	u := wrong[user].add
	if u == nil {
		return rows, nil
	}
	for other, r := range wrong { // an account has one active index row here: the one of a membership that left goes first
		if slices.Contains(r.end, u.AccountID) {
			n, err := s.repair(ctx, q, wsp, wrong, other)
			if err != nil {
				return 0, err
			}
			rows += n
		}
	}
	return rows + 1, ensureIndex(ctx, q, wsp, core.UserID(u.ID), core.AccountID(u.AccountID), u.DisplayName)
}

// unreconciled returns the users whose index row isn't what the workspace side says.
func (s *Service) unreconciled(ctx context.Context, wsp core.WorkspaceID) (map[string]repair, error) {
	var users []store.TeamAccountMembersRow
	if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		users, err = q.TeamAccountMembers(ctx, string(wsp))
		return err
	}); err != nil {
		return nil, internal(err)
	}
	byUser := make(map[string]store.TeamAccountMembersRow, len(users))
	for _, u := range users {
		byUser[u.ID] = u
	}
	var wrong map[string]repair
	err := s.cfg.Identity.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		wrong = map[string]repair{}
		idx, err := q.ActiveMembershipsOfWorkspace(ctx, string(wsp))
		if err != nil {
			return err
		}
		indexed := map[string]bool{}
		for _, m := range idx {
			u, ok := byUser[m.UserID]
			if !ok {
				// No users row with an account in what was read: one written after the read (an accept running
				// alongside writes its index row next), or none at all. users rows are never deleted, so this is no
				// left membership; the two-sided check admits nobody on an index row without its users row.
				continue
			}
			if u.Status != core.UserLeft && u.AccountID == m.AccountID {
				indexed[m.UserID] = true
				continue
			}
			r := wrong[m.UserID]
			r.end = append(r.end, m.AccountID)
			wrong[m.UserID] = r
		}
		for _, u := range users {
			if u.Status != core.UserActive || indexed[u.ID] {
				continue
			}
			rows, err := q.MembershipByUser(ctx, string(wsp), u.ID)
			if err != nil {
				return err
			}
			if len(rows) > 0 { // an ended row: a left membership never comes back
				continue
			}
			wrong[u.ID] = repair{add: &u}
		}
		return nil
	})
	return wrong, internal(err)
}
