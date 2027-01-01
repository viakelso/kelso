// Package team is the team core (14 Members and connections; 29 Membership, Invitations, Leaving): a workspace's users
// and their built-in roles, invites, the last-owner rule, the leave procedure, and who may use a connection
// (core.TeamService, core.Membership).
//
// A membership has two sides (29 The identity schema): the workspace's users row, which is authoritative, and the
// identity schema's index row. Every change writes the workspace side first, in its own transaction, then the index;
// a failed index write is retried from the workspace side (Reconcile, which the gateway runs at start and in its
// minute sweep, also ending the session grants of an index row it ends), and until it lands the two-sided check
// (store.CheckMembership) admits nobody on the half-written membership.
package team

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
)

// Defaults of the team's settings: plain defaults an admin changes per workspace, not caps.
const (
	// DefaultInviteTTL is how long a new invite stays open (29 Invitations: 7 days).
	DefaultInviteTTL = 7 * 24 * time.Hour
	// DefaultUsersPerWorkspace is the users a workspace holds, left ones aside (14 Scaling notes).
	DefaultUsersPerWorkspace = 1000
)

// Settings are a workspace's team settings, each at its default when the workspace sets none.
type Settings struct {
	InviteTTL         time.Duration
	UsersPerWorkspace int
}

// WatchEnforcer pauses the watches whose owner no longer stands (events.Watches.Enforce): after a leave, those of
// the member who left (reason membership).
type WatchEnforcer interface {
	Enforce(ctx context.Context, wsp core.WorkspaceID) (int, error)
}

// SubscriptionDropper deletes every subscription of a chain root (events.Queue.DeleteForChain with no client).
type SubscriptionDropper interface {
	DeleteForChain(ctx context.Context, wsp core.WorkspaceID, root core.PrincipalID, client string) (int, error)
}

// Config wires a Service.
type Config struct {
	Store *store.Store
	// Identity is the identity side (the membership index, session grants). Optional: without it accepting an invite
	// answers internal, and a leave ends the workspace side only, which the two-sided membership check already refuses.
	Identity *store.Identity
	Audit    core.AuditLog
	// Hub carries the leave procedure's narrowing change to the brokers of personal connections. Optional: without
	// it the connections are disabled at the gateway only, and the brokers learn it at their next sync.
	Hub Proposer
	// CatalogChanged is called after a change of who may see a connection; optional.
	CatalogChanged func()
	// Drafts ends what kelso keeps alive on a leaving member's personal connections (*keeper.Keeper); optional.
	Drafts interface {
		End(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error)
	}
	// Destroy orders the credentials of connections destroyed in the transaction that ends them (*admin.Admin.OrderDestroyed). It is
	// asked only for the users of a managed workspace: an ordinary one's host destroys them.
	Destroy func(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, cons []store.Connection) error
	// Reassigner moves a leaving member's pending approvals; optional.
	Reassigner core.ApprovalReassigner
	// TwoPerson holds the member changes the two-person rule covers (twoperson.go); optional.
	TwoPerson Gate
	// Watches and Subscriptions take a leaving member's watches and subscriptions; optional (without Watches the
	// watch service's own loop pauses them within its interval). Deleting a subscription deletes its watches.
	Watches       WatchEnforcer
	Subscriptions SubscriptionDropper
	// Account is the server and the kind (person, bot or "") of a connection's account, as its manifest says them
	// (*admin.Admin.Account); optional: without it, as the service reported the kind, and no server.
	Account func(store.Connection) (host, kind string)
	// Origin is the web origin invite links point to (https://gateway.example, no trailing slash).
	Origin string
	Clock  core.Clock
	Log    *slog.Logger
}

// Service implements core.TeamService on the workspace store and the identity side.
type Service struct {
	cfg         Config
	reconciling jobs.Rows // the rounds of Reconcile
}

var _ core.TeamService = (*Service)(nil)

// New returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Audit == nil {
		return nil, errors.New("team: Store and Audit are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	cfg.Origin = strings.TrimRight(cfg.Origin, "/")
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

func (s *Service) tx(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	return s.cfg.Store.WithWorkspace(ctx, wsp, fn)
}

func (s *Service) audit(ctx context.Context, q *store.Queries, p core.Principal, kind core.AuditKind, event string, f map[string]any) error {
	if f == nil {
		f = map[string]any{}
	}
	if p.ID != "" {
		f["by"] = string(p.ID)
		f["chain"] = map[string]any{"root": string(p.Root()), "leaf": string(p.ID)}
	}
	if id, ok := core.ApprovedFrom(ctx); ok {
		f["approval"] = string(id) // a change a second owner or admin approved
	}
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: p.Workspace, Kind: kind, Event: event, Time: s.now(), Fields: f})
}

// internal wraps a store error, keeping a kelso error as it is and turning not-found into not_found.
func internal(err error) error {
	var ke *kelso.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ke):
		return err
	case store.IsNotFound(err):
		return kelso.New(problem.NotFound, "")
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// Settings returns the workspace's team settings.
func (s *Service) Settings(ctx context.Context, wsp core.WorkspaceID) (Settings, error) {
	var out Settings
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		out, err = settings(ctx, q, wsp)
		return err
	})
	return out, internal(err)
}

func settings(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (Settings, error) {
	out := Settings{InviteTTL: DefaultInviteTTL, UsersPerWorkspace: DefaultUsersPerWorkspace}
	row, err := q.TeamSettings(ctx, string(wsp))
	if store.IsNotFound(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if row.InviteTtlS != nil {
		out.InviteTTL = time.Duration(*row.InviteTtlS) * time.Second
	}
	if row.UsersPerWorkspace != nil {
		out.UsersPerWorkspace = int(*row.UsersPerWorkspace)
	}
	return out, nil
}

// roleOrder are the built-in roles (store.BuiltinRoles) a user can be given.
var roleOrder = []string{store.RoleOwner, store.RoleAdmin, store.RoleApprover, store.RoleMember, store.RoleAuditor}

func builtinRole(name string) bool { return slices.Contains(roleOrder, name) }

func teamUser(id, displayName, status string, account *string, created time.Time, left *time.Time, roles []string) core.TeamUser {
	u := core.TeamUser{ID: core.UserID(id), DisplayName: displayName, Status: status, Roles: roles, CreatedAt: created, LeftAt: left}
	if account != nil {
		u.Account = core.AccountID(*account)
	}
	if u.Roles == nil {
		u.Roles = []string{}
	}
	return u
}

// caller is the calling user's row and roles, read in the change's transaction: whether the caller is an owner is
// decided on what the database holds, not on the principal's copy.
type caller struct {
	id    core.UserID
	roles []string
}

func (c caller) owner() bool { return slices.Contains(c.roles, store.RoleOwner) }

func (c caller) manager() bool { return c.owner() || slices.Contains(c.roles, store.RoleAdmin) }

// managerOf returns the caller (the chain's root user), who must be an active owner or admin.
func managerOf(ctx context.Context, q *store.Queries, p core.Principal) (caller, error) {
	c, err := userOf(ctx, q, p)
	if err != nil {
		return c, err
	}
	if !c.manager() {
		return c, kelso.New(problem.LevelRequired, "an owner or admin manages the workspace's members")
	}
	return c, nil
}

// userOf returns the caller (the chain's root user), who must be an active user of the workspace.
func userOf(ctx context.Context, q *store.Queries, p core.Principal) (caller, error) {
	root := p.Root()
	if root.Kind() != ids.KindUser {
		return caller{}, kelso.New(problem.LevelRequired, "a person manages the workspace's members")
	}
	rows, err := q.TeamGetUser(ctx, string(p.Workspace), string(root))
	if err != nil {
		return caller{}, err
	}
	if len(rows) != 1 || rows[0].Status != core.UserActive {
		return caller{}, kelso.New(problem.NotAMember, "")
	}
	return caller{id: core.UserID(root), roles: rows[0].Roles}, nil
}

// Users implements core.TeamService: every user of the workspace, left ones included.
func (s *Service) Users(ctx context.Context, p core.Principal) ([]core.TeamUser, error) {
	var out []core.TeamUser
	after := ""
	for {
		page, next, err := s.UsersPage(ctx, p, after, 500)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if next == "" {
			return out, nil
		}
		after = next
	}
}

// UsersPage returns up to limit users after the id after (keyset), and the id to continue from ("" at the end).
func (s *Service) UsersPage(ctx context.Context, p core.Principal, after string, limit int) ([]core.TeamUser, string, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []core.TeamUser
	next := ""
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		rows, err := q.TeamListUsers(ctx, string(p.Workspace), after, int32(min(limit, 1000)+1)) //nolint:gosec // bounded
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			next = rows[limit-1].ID
		}
		out = make([]core.TeamUser, 0, len(rows))
		for _, r := range rows {
			out = append(out, teamUser(r.ID, r.DisplayName, r.Status, r.AccountID, r.CreatedAt, r.LeftAt, r.Roles))
		}
		return nil
	})
	return out, next, internal(err)
}

// Self is the name of p's own user (the user at the root of its chain): its handle and display name, which anyone
// may read of themselves (/v1/me). A principal not rooted at a user has none.
func (s *Service) Self(ctx context.Context, p core.Principal) (handle, displayName string, err error) {
	root := p.Root()
	if root.Kind() != ids.KindUser {
		return "", "", nil
	}
	err = s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, string(p.Workspace), string(root))
		if err != nil {
			return err
		}
		handle, displayName = u.Handle, u.DisplayName
		return nil
	})
	if store.IsNotFound(err) {
		return "", "", nil
	}
	return handle, displayName, internal(err)
}

// WithOthers reports whether the person p stands for has colleagues in the workspace, who could go on with what it runs. It is false in
// a workspace that an app manages, whose people have no automation of the workspace's own.
func (s *Service) WithOthers(ctx context.Context, p core.Principal) (bool, error) {
	root, out := p.Root(), false
	if root.Kind() != ids.KindUser {
		return false, nil
	}
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		out, err = q.TeamHasOthers(ctx, string(p.Workspace), string(root))
		return err
	})
	return out, internal(err)
}

// User implements core.TeamService. Admins see the membership (handle, display name, roles, its account id),
// never the account's other memberships.
func (s *Service) User(ctx context.Context, p core.Principal, id core.UserID) (core.TeamUser, error) {
	var out core.TeamUser
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		var err error
		out, err = getUser(ctx, q, p.Workspace, id)
		return err
	})
	return out, internal(err)
}

func getUser(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.UserID) (core.TeamUser, error) {
	rows, err := q.TeamGetUser(ctx, string(wsp), string(id))
	if err != nil {
		return core.TeamUser{}, err
	}
	if len(rows) != 1 {
		return core.TeamUser{}, kelso.New(problem.NotFound, "user")
	}
	r := rows[0]
	return teamUser(r.ID, r.DisplayName, r.Status, r.AccountID, r.CreatedAt, r.LeftAt, r.Roles), nil
}

// CreateManaged adds a managed user without an account (27 The managed user) with roles (never owner: owner is
// offered to a member, who takes it). People join through invites.
func (s *Service) CreateManaged(ctx context.Context, p core.Principal, displayName string, roles []string) (core.TeamUser, error) {
	if !validName(displayName) {
		return core.TeamUser{}, kelso.New(problem.InvalidInput, "display_name: 1-64 characters")
	}
	for _, r := range roles {
		if !builtinRole(r) {
			return core.TeamUser{}, kelso.New(problem.InvalidInput, "roles: unknown role "+r)
		}
		if r == store.RoleOwner {
			return core.TeamUser{}, kelso.New(problem.InvalidInput, "roles: owner is offered to a member, who takes it")
		}
	}
	var out core.TeamUser
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		if err := s.joinGated(ctx, q, p, roles); err != nil {
			return err
		}
		id, err := s.insertUser(ctx, q, p.Workspace, newUser{name: displayName, roles: roles})
		if err != nil {
			return err
		}
		if err := s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserJoined,
			map[string]any{"user": string(id), "roles": roles, "managed": true}); err != nil {
			return err
		}
		out, err = getUser(ctx, q, p.Workspace, id)
		return err
	})
	return out, internal(err)
}

// newUser is what a users row is made of; external is a managing app's own name for its user.
type newUser struct {
	name              string
	account, external *string
	roles             []string
}

// insertUser writes a users row with a free handle and the roles, within the workspace's users_per_workspace setting.
func (s *Service) insertUser(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, u newUser) (core.UserID, error) {
	set, err := settings(ctx, q, wsp)
	if err != nil {
		return "", err
	}
	n, err := q.TeamCountUsers(ctx, string(wsp))
	if err != nil {
		return "", err
	}
	if n >= int64(set.UsersPerWorkspace) {
		return "", kelso.New(problem.LimitExceeded, fmt.Sprintf("users_per_workspace: the workspace holds %d users", n))
	}
	id := core.UserID(ids.New(ids.PrefixUser))
	handle := string(id) // nobody sees an app's user by a handle, and looking for a free one takes longer with each of them
	if u.external == nil {
		if handle, err = freeHandle(ctx, q, wsp, u.name); err != nil {
			return "", err
		}
	}
	if _, err := q.TeamInsertUser(ctx, store.TeamInsertUserParams{WorkspaceID: string(wsp), ID: string(id), Handle: handle,
		DisplayName: u.name, AccountID: u.account, ExternalID: u.external}); err != nil {
		return "", err
	}
	for _, r := range u.roles {
		if err := grant(ctx, q, wsp, id, r); err != nil {
			return "", err
		}
	}
	return id, nil
}

// freeHandle derives a handle (a-z, 0-9, '.', '_', '-', starting with a letter or digit, at most 64) from a display
// name, with a numeric suffix when it is taken.
func freeHandle(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, name string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.' || r == '_' || r == '-' || r == ' ':
			if b.Len() > 0 {
				b.WriteByte('-')
			}
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "member"
	}
	base = base[:min(len(base), 56)]
	for i := 1; ; i++ {
		h := base
		if i > 1 {
			h = fmt.Sprintf("%s-%d", base, i)
		}
		taken, err := q.TeamHandleTaken(ctx, string(wsp), h)
		if err != nil {
			return "", err
		}
		if !taken {
			return h, nil
		}
	}
}

func validName(s string) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= 1 && n <= 64 && strings.TrimSpace(s) != ""
}

// Update changes a user's display name and status (active or disabled). Disabling an active owner is a change that
// can end an active owner: it takes the last-owner lock, and only an owner changes an owner.
func (s *Service) Update(ctx context.Context, p core.Principal, id core.UserID, displayName, status *string) (core.TeamUser, error) {
	if displayName != nil && !validName(*displayName) {
		return core.TeamUser{}, kelso.New(problem.InvalidInput, "display_name: 1-64 characters")
	}
	if status != nil && *status != core.UserActive && *status != core.UserDisabled {
		return core.TeamUser{}, kelso.New(problem.InvalidInput, "status: active or disabled")
	}
	var out core.TeamUser
	var revoked []core.InviteID
	var held *MemberChange
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		c, err := managerOf(ctx, q, p)
		if err != nil {
			return err
		}
		target, err := lockTarget(ctx, q, p.Workspace, id)
		if err != nil {
			return err
		}
		if target.status == core.UserLeft {
			return kelso.New(problem.Conflict, "the user left the workspace")
		}
		if target.owner() && !c.owner() {
			return kelso.New(problem.LevelRequired, "only an owner changes an owner")
		}
		if status != nil && *status != target.status {
			if err := ownerStepUp(ctx, target, ""); err != nil {
				return err
			}
		}
		// Disabling another owner or admin is held under the two-person rule, and so is re-enabling anybody with more than
		// the member role, which is like giving it; nothing of the request is made then.
		change, covered := MemberDisable, target.manager()
		if status != nil && *status == core.UserActive {
			change, covered = MemberEnable, slices.ContainsFunc(target.roles, aboveMember)
		}
		if status != nil && *status != target.status && covered && id != c.id {
			if held, err = s.gated(ctx, q, p, MemberChange{Change: change, User: id}); err != nil || held != nil {
				return err
			}
		}
		now := s.now()
		if displayName != nil && *displayName != target.displayName {
			if _, err := q.TeamSetDisplayName(ctx, *displayName, now, string(p.Workspace), string(id)); err != nil {
				return err
			}
			// Approval prompts and lists show the name: a rename is on the record, with what it replaced.
			if err := s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserRoleChanged, map[string]any{"user": string(id),
				"display_name": *displayName, "previous_display_name": target.displayName}); err != nil {
				return err
			}
		}
		if status != nil && *status != target.status {
			if *status == core.UserDisabled && target.owner() {
				if err := lastOwnerCheck(ctx, q, p.Workspace, id); err != nil {
					return err
				}
			}
			if _, err := q.TeamSetUserStatus(ctx, *status, now, string(p.Workspace), string(id)); err != nil {
				return err
			}
			event := audit.EventUserDisabled
			f := map[string]any{"user": string(id), "reason": "admin"}
			if *status == core.UserActive {
				event, f = audit.EventUserRoleChanged, map[string]any{"user": string(id), "status": core.UserActive}
			}
			if err := s.audit(ctx, q, p, core.AuditAdmin, event, f); err != nil {
				return err
			}
			// A disabled user's open invites, owner offers (to or from them) and offers of agents end: re-enabling doesn't bring
			// them back.
			if *status == core.UserDisabled {
				if revoked, err = s.revokeInvitesBy(ctx, q, p, id, "creator_disabled"); err != nil {
					return err
				}
				if _, err := q.MemberDropOwnerOffers(ctx, string(p.Workspace), string(id)); err != nil {
					return err
				}
				if _, err := q.MemberDropAgentOffers(ctx, string(p.Workspace), string(id)); err != nil {
					return err
				}
			}
		}
		out, err = getUser(ctx, q, p.Workspace, id)
		return err
	})
	if err == nil && held != nil {
		return core.TeamUser{}, s.hold(ctx, p, held)
	}
	if err == nil {
		s.dropLocators(ctx, p.Workspace, revoked)
	}
	return out, internal(err)
}

// target is a user row locked for a change, with its roles.
type target struct {
	id          core.UserID
	status      string
	displayName string
	account     *string
	roles       []string
}

func (t target) owner() bool { return slices.Contains(t.roles, store.RoleOwner) }

func (t target) manager() bool { return caller{roles: t.roles}.manager() }

func lockTarget(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.UserID) (target, error) {
	if ids.Check(ids.PrefixUser, string(id)) != nil {
		return target{}, kelso.New(problem.NotFound, "user")
	}
	rows, err := q.TeamLockUser(ctx, string(wsp), string(id))
	if err != nil {
		return target{}, err
	}
	if len(rows) != 1 {
		return target{}, kelso.New(problem.NotFound, "user")
	}
	u, err := getUser(ctx, q, wsp, id)
	if err != nil {
		return target{}, err
	}
	return target{id: id, status: rows[0].Status, displayName: rows[0].DisplayName, account: rows[0].AccountID, roles: u.Roles}, nil
}
