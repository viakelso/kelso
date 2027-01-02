package httpapi

import (
	"context"
	"math"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/team"
)

// The team routes (14 Members and connections, 29 Membership, Invitations, Leaving): users and roles, invites,
// connection members and leaving a workspace, over Config.Team. Without it they answer internal.

// InviteWays are the ways of joining by invite that start a web session (*authn.Service): an existing account confirms
// with its passkey, or a new account registers its first passkey. The third way, a new account linking the workspace's
// provider, begins at BeginUpstream with the invite and completes at the callback (Config.UpstreamInvite).
type InviteWays interface {
	InviteAccept(ctx context.Context, token string, resp core.WebAuthnResponse, c core.ClientInfo) (core.SignedIn, error)
	InviteRegisterOptions(ctx context.Context, token, displayName string, c core.ClientInfo) (core.WebAuthnOptions, error)
	InviteRegister(ctx context.Context, token string, resp core.WebAuthnResponse, c core.ClientInfo) (core.SignedIn, error)
}

func (s *Server) inviteWays() (InviteWays, error) {
	if s.cfg.Invites == nil {
		return nil, notWired("invites")
	}
	return s.cfg.Invites, nil
}

func (s *Server) team() (*team.Service, error) {
	if s.cfg.Team == nil {
		return nil, notWired("the team service")
	}
	return s.cfg.Team, nil
}

func genTeamUser(u core.TeamUser) gen.TeamUser {
	out := gen.TeamUser{Id: string(u.ID), DisplayName: u.DisplayName, Status: gen.TeamUserStatus(u.Status), Roles: u.Roles,
		CreatedAt: u.CreatedAt, LeftAt: u.LeftAt}
	if out.Roles == nil {
		out.Roles = []string{}
	}
	if u.Account != "" {
		a := string(u.Account)
		out.Account = &a
	}
	return out
}

func genInvite(i core.Invite) gen.Invite {
	out := gen.Invite{Id: string(i.ID), Role: i.Role, CreatedBy: string(i.CreatedBy), CreatedAt: i.CreatedAt,
		ExpiresAt: i.ExpiresAt, AcceptedAt: i.AcceptedAt, RevokedAt: i.RevokedAt, AcceptedBy: nonEmpty(string(i.AcceptedBy))}
	return out
}

// ListUsers lists the workspace's users, left ones included.
func (s *Server) ListUsers(ctx context.Context, req gen.ListUsersRequestObject) (gen.ListUsersResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit, after := 0, ""
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if req.Params.Cursor != nil {
		after = *req.Params.Cursor
		if ids.Check(ids.PrefixUser, after) != nil {
			return nil, kelso.New(problem.InvalidInput, "cursor")
		}
	}
	users, next, err := t.UsersPage(ctx, p, after, limit)
	if err != nil {
		return nil, err
	}
	out := gen.ListUsers200JSONResponse{Items: make([]gen.TeamUser, len(users)), Complete: next == "", Next: nonEmpty(next)}
	for i, u := range users {
		out.Items[i] = genTeamUser(u)
	}
	return out, nil
}

// CreateUser adds a managed user without an account (27); people join through invites. Step-up.
func (s *Server) CreateUser(ctx context.Context, req gen.CreateUserRequestObject) (gen.CreateUserResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	var roles []string
	if req.Body.Roles != nil {
		roles = *req.Body.Roles
	}
	u, err := t.CreateManaged(ctx, p, req.Body.DisplayName, roles)
	if err != nil {
		return nil, err
	}
	return gen.CreateUser201JSONResponse(genTeamUser(u)), nil
}

// GetUser returns one user.
func (s *Server) GetUser(ctx context.Context, req gen.GetUserRequestObject) (gen.GetUserResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, err := t.User(ctx, p, core.UserID(req.User))
	if err != nil {
		return nil, err
	}
	return gen.GetUser200JSONResponse(genTeamUser(u)), nil
}

// GetUserLeaving is what removing or disabling a member stops, and which shared connections go on with an account that may be theirs.
func (s *Server) GetUserLeaving(ctx context.Context, req gen.GetUserLeavingRequestObject) (gen.GetUserLeavingResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	l, err := t.Leaving(ctx, p, core.UserID(req.User))
	if err != nil {
		return nil, err
	}
	out := gen.GetUserLeaving200JSONResponse{SharedTheirs: leavingConnections(l.Theirs), SharedUnknown: leavingConnections(l.Unknown),
		Personal: leavingConnections(l.Personal), Agents: make([]gen.LeavingAgent, len(l.Agents)), Apps: make([]gen.LeavingApp, len(l.Apps)),
		Watches: l.Watches, WatchesActive: l.WatchesActive, Drafts: l.Drafts, Requests: l.Requests, Invites: l.Invites}
	for i, a := range l.Agents {
		out.Agents[i] = gen.LeavingAgent{Id: a.ID, Name: a.Name}
		if !a.LastUsed.IsZero() {
			out.Agents[i].LastUsedAt = &a.LastUsed
		}
		if a.Offered {
			out.Agents[i].Offered = &a.Offered
		}
	}
	if len(l.AskedAbout) > 0 {
		asked := make([]gen.LeavingAgent, len(l.AskedAbout))
		for i, a := range l.AskedAbout {
			asked[i] = gen.LeavingAgent{Id: a.ID, Name: a.Name}
		}
		out.AskedAbout = &asked
	}
	for i, a := range l.Apps {
		out.Apps[i] = gen.LeavingApp{Id: a.ID, Name: a.Name}
	}
	return out, nil
}

func leavingConnections(cs []team.LeavingConnection) []gen.LeavingConnection {
	out := make([]gen.LeavingConnection, len(cs))
	for i, c := range cs {
		out[i] = gen.LeavingConnection{Id: c.ID, Label: c.Label, Connector: c.Connector, AccountLabel: nonEmpty(c.AccountLabel)}
		if c.Reason != "" {
			out[i].Reason = new(gen.LeavingConnectionReason(c.Reason))
		}
	}
	return out
}

// UpdateUser changes a user's display name or status. Step-up.
func (s *Server) UpdateUser(ctx context.Context, req gen.UpdateUserRequestObject) (gen.UpdateUserResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	var status *string
	if req.Body.Status != nil {
		st := string(*req.Body.Status)
		status = &st
	}
	u, err := t.Update(ctx, p, core.UserID(req.User), req.Body.DisplayName, status)
	if a, ok := heldApproval(err); ok { // the two-person rule
		return gen.UpdateUser202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	return gen.UpdateUser200JSONResponse(genTeamUser(u)), nil
}

// RemoveUser removes a member: the leave procedure for their membership. Step-up.
func (s *Server) RemoveUser(ctx context.Context, req gen.RemoveUserRequestObject) (gen.RemoveUserResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	left, err := t.RemoveUser(ctx, p, core.UserID(req.User))
	if a, ok := heldApproval(err); ok { // the two-person rule
		return gen.RemoveUser202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	return gen.RemoveUser200JSONResponse{Drafts: DraftsView(left.Drafts)}, nil
}

// GrantUserRole gives a user a role. Step-up. Owner takes two requests, each with its own step-up: the owner's
// offer, then the grantee's own request; both answer 204, and the user holds owner after the second.
func (s *Server) GrantUserRole(ctx context.Context, req gen.GrantUserRoleRequestObject) (gen.GrantUserRoleResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	_, err = t.GrantRole(ctx, p, core.UserID(req.User), req.Role)
	if a, ok := heldApproval(err); ok { // the two-person rule
		return gen.GrantUserRole202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	return gen.GrantUserRole204Response{}, nil
}

// RevokeUserRole takes a role from a user (last_owner for the last owner). Step-up, as for giving one: an owner's web
// session alone never demotes another owner.
func (s *Server) RevokeUserRole(ctx context.Context, req gen.RevokeUserRoleRequestObject) (gen.RevokeUserRoleResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	_, err = t.RevokeRole(ctx, p, core.UserID(req.User), req.Role)
	if a, ok := heldApproval(err); ok { // the two-person rule
		return gen.RevokeUserRole202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	return gen.RevokeUserRole204Response{}, nil
}

// ListInvites lists open and recent invites.
func (s *Server) ListInvites(ctx context.Context, _ gen.ListInvitesRequestObject) (gen.ListInvitesResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, err := t.Invites(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.ListInvites200JSONResponse{Items: make([]gen.Invite, len(list))}
	for i, inv := range list {
		out.Items[i] = genInvite(inv)
	}
	return out, nil
}

// CreateInvite creates an invite (step-up); the token and the page's URL are in this response only.
func (s *Server) CreateInvite(ctx context.Context, req gen.CreateInviteRequestObject) (gen.CreateInviteResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	var ttl time.Duration
	if req.Body.Ttl != nil {
		if *req.Body.Ttl < 60 {
			return nil, kelso.New(problem.InvalidInput, "ttl: at least 60 seconds")
		}
		if int64(*req.Body.Ttl) > int64(math.MaxInt64/time.Second) {
			return nil, kelso.New(problem.InvalidInput, "ttl: at most the workspace's invite lifetime")
		}
		ttl = time.Duration(*req.Body.Ttl) * time.Second
	}
	inv, err := t.Invite(ctx, p, req.Body.Role, ttl)
	if err != nil {
		return nil, err
	}
	out := genInvite(inv)
	out.Token, out.Url = &inv.Token, ptr(t.InviteURL(inv.Token))
	return gen.CreateInvite201JSONResponse(out), nil
}

func ptr[T any](v T) *T { return &v }

// RevokeInvite revokes an open invite.
func (s *Server) RevokeInvite(ctx context.Context, req gen.RevokeInviteRequestObject) (gen.RevokeInviteResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := t.RevokeInvite(ctx, p, core.InviteID(req.Invite)); err != nil {
		return nil, err
	}
	return gen.RevokeInvite204Response{}, nil
}

// LookupInvite shows what an invite offers; the token is in the body.
func (s *Server) LookupInvite(ctx context.Context, req gen.LookupInviteRequestObject) (gen.LookupInviteResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	o, err := t.Lookup(ctx, s.cfg.Workspace, req.Body.Token)
	if err != nil {
		return nil, err
	}
	return gen.LookupInvite200JSONResponse{Workspace: o.Workspace, Role: o.Role, ExpiresAt: o.ExpiresAt,
		IdpRequired: &o.IdPRequired}, nil
}

// AcceptInvite accepts an invite with an existing account, confirmed by one of its passkeys, and signs it in: the
// membership is added to that account and no account is created.
func (s *Server) AcceptInvite(ctx context.Context, req gen.AcceptInviteRequestObject) (gen.AcceptInviteResponseObject, error) {
	w, err := s.inviteWays()
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	cred, err := rawObject(b.Credential)
	if err != nil {
		return nil, err
	}
	si, err := w.InviteAccept(ctx, b.Token, core.WebAuthnResponse{ChallengeID: b.ChallengeId, Credential: cred}, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	cookie := authn.SessionCookie(si).String()
	return gen.AcceptInvite200JSONResponse{Body: signedInMe(si), Headers: gen.AcceptInvite200ResponseHeaders{SetCookie: &cookie}}, nil
}

// InviteRegisterOptions starts creating an account by invite: creation options for its first passkey.
func (s *Server) InviteRegisterOptions(ctx context.Context, req gen.InviteRegisterOptionsRequestObject) (gen.InviteRegisterOptionsResponseObject, error) {
	w, err := s.inviteWays()
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	o, err := w.InviteRegisterOptions(ctx, b.Token, b.DisplayName, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	c, err := webAuthnCreation(o)
	return gen.InviteRegisterOptions200JSONResponse(c), err
}

// InviteRegister creates the account by invite with its passkey and signs it in.
func (s *Server) InviteRegister(ctx context.Context, req gen.InviteRegisterRequestObject) (gen.InviteRegisterResponseObject, error) {
	w, err := s.inviteWays()
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	resp, err := attestation(gen.WebAuthnAttestation{ChallengeId: b.ChallengeId, Credential: b.Credential, Name: b.Name})
	if err != nil {
		return nil, err
	}
	si, err := w.InviteRegister(ctx, b.Token, resp, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	cookie := authn.SessionCookie(si).String()
	return gen.InviteRegister200JSONResponse{Body: signedInMe(si), Headers: gen.InviteRegister200ResponseHeaders{SetCookie: &cookie}}, nil
}

// GetConnectionMembers returns who may use a connection.
func (s *Server) GetConnectionMembers(ctx context.Context, req gen.GetConnectionMembersRequestObject) (gen.GetConnectionMembersResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	m, err := t.Members(ctx, p, core.ConnectionID(req.Connection))
	if err != nil {
		return nil, err
	}
	return gen.GetConnectionMembers200JSONResponse(genMembers(m)), nil
}

func genMembers(m team.Members) gen.ConnectionMembers {
	out := gen.ConnectionMembers{Everyone: m.Everyone, Users: make([]string, len(m.Users))}
	for i, u := range m.Users {
		out.Users[i] = string(u)
	}
	if len(m.Agents) > 0 {
		agents := make([]string, len(m.Agents))
		for i, a := range m.Agents {
			agents[i] = string(a)
		}
		out.Agents = &agents
	}
	return out
}

// PutConnectionMembers sets who may use a shared connection; a change that widens needs a step-up.
func (s *Server) PutConnectionMembers(ctx context.Context, req gen.PutConnectionMembersRequestObject) (gen.PutConnectionMembersResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	users := make([]core.UserID, len(req.Body.Users))
	for i, u := range req.Body.Users {
		users[i] = core.UserID(u)
	}
	var agents []core.AgentID
	if req.Body.Agents != nil {
		agents = make([]core.AgentID, len(*req.Body.Agents))
		for i, a := range *req.Body.Agents {
			agents[i] = core.AgentID(a)
		}
	}
	m, err := t.SetMembers(ctx, p, core.ConnectionID(req.Connection), req.Body.Everyone, users, agents, func(ctx context.Context) error {
		return s.verifyStepUp(ctx, p, req.Params.KelsoStepUp)
	})
	if err != nil {
		return nil, err
	}
	return gen.PutConnectionMembers200JSONResponse(genMembers(m)), nil
}

// LeaveWorkspace runs the leave procedure for the caller's own membership (fresh confirmation: step-up). workspace
// is the caller's workspace by id or slug; another name is not_a_member, whether or not it exists.
func (s *Server) LeaveWorkspace(ctx context.Context, req gen.LeaveWorkspaceRequestObject) (gen.LeaveWorkspaceResponseObject, error) {
	t, err := s.team()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !s.namesWorkspace(ctx, p.Workspace, req.Workspace) {
		return nil, kelso.New(problem.NotAMember, "")
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	left, err := t.LeaveSelf(ctx, p)
	if err != nil {
		return nil, err
	}
	return gen.LeaveWorkspace200JSONResponse{Drafts: DraftsView(left.Drafts)}, nil
}

// namesWorkspace reports whether name is wsp's id or slug.
func (s *Server) namesWorkspace(ctx context.Context, wsp core.WorkspaceID, name string) bool {
	if name == string(wsp) {
		return true
	}
	if s.cfg.WorkspaceSlugs == nil || name == "" {
		return false
	}
	slug, err := s.cfg.WorkspaceSlugs(ctx, wsp)
	return err == nil && slug != "" && slug == name
}
