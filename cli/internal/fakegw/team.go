package fakegw

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// TeamState is what the team, invite, connection member, personal policy, identity, provider and settings routes
// answer from and record. Routes that take a step-up check it as the gateway does: always, or only when
// the change widens (NarrowNeedsNoStepUp).
type TeamState struct {
	Users   []gen.TeamUser
	Invites []gen.Invite
	// Members and Personal (the owner's entries) are by connection id: like the gateway, these routes take no
	// label, and a value that isn't a con_ id is not_found.
	Members   map[string]gen.ConnectionMembers
	Personal  map[string]gen.PersonalPolicy
	Links     []gen.LinkedIdentity
	Providers []gen.IdentityProvider
	Confirm   gen.ConfirmationSettings
	Team      gen.TeamSettings

	// Hold answers every change the two-person rule (or a second owner or admin) holds with 202 and an approval.
	Hold bool
	// PersonalWidens makes a PUT of an owner's entry a widening (step-up required).
	PersonalWidens bool
	Followed       []string // the connections that follow the workspace again
	// WithOthers is what the caller's own description says of colleagues; nil alone in the workspace.
	WithOthers *bool
	// LastOwner refuses leaving and removal with last_owner.
	LastOwner bool
	// ConfirmChangedAfterRead changes the confirmation settings right after a GET answers them.
	ConfirmChangedAfterRead bool
	// EchoSecret refuses an identity provider change with invalid_input whose message and detail echo its client_secret,
	// as a careless gateway or proxy might: the CLI must mask it.
	EchoSecret bool

	// Agents are the workspace's own; AgentsDid is what the CLI asked for and the gateway then did, with the bodies.
	Agents    []gen.WorkspaceAgent
	Offers    []gen.AgentOffer // what the persons of agents offer to the workspace
	AgentsDid []string
	LeavesOut []string // the ids of connections whose member list doesn't name a new agent
	// AgentRules is the answer to which rules about roles hold for one.
	AgentRules       []gen.AgentRule
	HandoverWarnings []string

	// What the routes received, in order.
	Patches     []gen.TeamUserPatch
	Granted     []string // "usr_… role"
	Taken       []string // "usr_… role"
	Removed     []string
	Uninvited   []string
	Unlinked    []string
	Left        []string
	Drafts      *gen.ConnectionDrafts // what RemoveUser and LeaveWorkspace answer of the drafts
	Leaving     *gen.MemberLeaving    // what GetUserLeaving answers; nil: 404, as of a gateway without it
	IdpInputs   []gen.IdentityProviderInput
	IdpIfMatch  []string
	IdpRemoved  []string
	ConfirmPuts []gen.ConfirmationSettings
	TeamPuts    []gen.TeamSettings
	PolicyPuts  []gen.PersonalPolicy
	PolicyMatch []string
	Cancelled   []string
	// SteppedUp counts the requests that carried a valid step-up, by route template.
	SteppedUp map[string]int
}

func teamProblem(code string, status int, detail string) gen.Problem {
	return Prob(code, status, detail)
}

// stepped checks a step-up for the route (always required unless need is false) and counts it. g.mu is not held.
func (g *Gateway) stepped(header *string, need bool, r kelso.StepUpRequest) bool {
	if header == nil && !need {
		return true
	}
	if !g.checkStepUp(header, r) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Team.SteppedUp == nil {
		g.Team.SteppedUp = map[string]int{}
	}
	g.Team.SteppedUp[r.Route]++
	return true
}

// heldApproval records a pending approval for a held change and returns it. g.mu is held.
func (g *Gateway) heldApproval(op, summary string) gen.Approval {
	g.n++
	id := fmt.Sprintf("apr_%026d", g.n)
	if g.Approvals == nil {
		g.Approvals = map[string]*gen.Approval{}
	}
	a := gen.Approval{Id: id, Status: gen.ApprovalStatusPending, Op: op, Summary: summary, CreatedAt: g.now(), ExpiresAt: g.now().Add(24 * time.Hour)}
	g.Approvals[id] = &a
	return a
}

func (g *Gateway) userAt(id string) int {
	return slices.IndexFunc(g.Team.Users, func(u gen.TeamUser) bool { return u.Id == id })
}

// ListUsers pages through Team.Users, two a page.
func (g *Gateway) ListUsers(_ context.Context, req gen.ListUsersRequestObject) (gen.ListUsersResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	start := 0
	if req.Params.Cursor != nil {
		start, _ = strconv.Atoi(*req.Params.Cursor)
	}
	end := min(start+2, len(g.Team.Users))
	out := gen.ListUsers200JSONResponse{Items: append([]gen.TeamUser{}, g.Team.Users[min(start, end):end]...), Complete: end == len(g.Team.Users)}
	if !out.Complete {
		next := strconv.Itoa(end)
		out.Next = &next
	}
	return out, nil
}

// GetUser answers one of Team.Users.
func (g *Gateway) GetUser(_ context.Context, req gen.GetUserRequestObject) (gen.GetUserResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if i := g.userAt(req.User); i >= 0 {
		return gen.GetUser200JSONResponse(g.Team.Users[i]), nil
	}
	return gen.GetUserdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
}

// GetUserLeaving answers Team.Leaving.
func (g *Gateway) GetUserLeaving(_ context.Context, _ gen.GetUserLeavingRequestObject) (gen.GetUserLeavingResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Team.Leaving == nil {
		return gen.GetUserLeavingdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	return gen.GetUserLeaving200JSONResponse(*g.Team.Leaving), nil
}

// UpdateUser changes a user's status after a step-up; held with Team.Hold.
func (g *Gateway) UpdateUser(_ context.Context, req gen.UpdateUserRequestObject) (gen.UpdateUserResponseObject, error) {
	if req.Body == nil || !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "PATCH", Route: "/v1/admin/users/{user}",
		Params: map[string]string{"user": req.User}, Body: bodyMap(req.Body)}) {
		return gen.UpdateUserdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.userAt(req.User)
	if i < 0 {
		return gen.UpdateUserdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Team.Patches = append(g.Team.Patches, *req.Body)
	if g.Team.Hold {
		return gen.UpdateUser202JSONResponse(g.heldApproval("kelso.team.member@1", "Change user "+req.User)), nil
	}
	if req.Body.Status != nil {
		g.Team.Users[i].Status = gen.TeamUserStatus(*req.Body.Status)
	}
	return gen.UpdateUser200JSONResponse(g.Team.Users[i]), nil
}

// RemoveUser removes a member after a step-up; held with Team.Hold, refused with Team.LastOwner.
func (g *Gateway) RemoveUser(_ context.Context, req gen.RemoveUserRequestObject) (gen.RemoveUserResponseObject, error) {
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "DELETE", Route: "/v1/admin/users/{user}",
		Params: map[string]string{"user": req.User}}) {
		return gen.RemoveUserdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.userAt(req.User) < 0 {
		return gen.RemoveUserdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	if g.Team.LastOwner {
		return gen.RemoveUserdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("last_owner", 409, ""), StatusCode: 409}, nil
	}
	if g.Team.Hold {
		return gen.RemoveUser202JSONResponse(g.heldApproval("kelso.team.member@1", "Remove user "+req.User)), nil
	}
	g.Team.Removed = append(g.Team.Removed, req.User)
	return gen.RemoveUser200JSONResponse{Drafts: g.Team.Drafts}, nil
}

// GrantUserRole gives a role after a step-up; held with Team.Hold.
func (g *Gateway) GrantUserRole(_ context.Context, req gen.GrantUserRoleRequestObject) (gen.GrantUserRoleResponseObject, error) {
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "PUT", Route: "/v1/admin/users/{user}/roles/{role}",
		Params: map[string]string{"user": req.User, "role": req.Role}}) {
		return gen.GrantUserRoledefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Team.Hold {
		return gen.GrantUserRole202JSONResponse(g.heldApproval("kelso.team.member@1", "Give "+req.User+" the role "+req.Role)), nil
	}
	g.Team.Granted = append(g.Team.Granted, req.User+" "+req.Role)
	return gen.GrantUserRole204Response{}, nil
}

// RevokeUserRole takes a role after a step-up; held with Team.Hold.
func (g *Gateway) RevokeUserRole(_ context.Context, req gen.RevokeUserRoleRequestObject) (gen.RevokeUserRoleResponseObject, error) {
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "DELETE", Route: "/v1/admin/users/{user}/roles/{role}",
		Params: map[string]string{"user": req.User, "role": req.Role}}) {
		return gen.RevokeUserRoledefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Team.Hold {
		return gen.RevokeUserRole202JSONResponse(g.heldApproval("kelso.team.member@1", "Take the role "+req.Role+" from "+req.User)), nil
	}
	g.Team.Taken = append(g.Team.Taken, req.User+" "+req.Role)
	return gen.RevokeUserRole204Response{}, nil
}

// ListInvites answers Team.Invites, without their tokens.
func (g *Gateway) ListInvites(_ context.Context, _ gen.ListInvitesRequestObject) (gen.ListInvitesResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListInvites200JSONResponse{Items: append([]gen.Invite{}, g.Team.Invites...)}, nil
}

// CreateInvite creates an invite after a step-up; its token and URL are only in this answer.
func (g *Gateway) CreateInvite(_ context.Context, req gen.CreateInviteRequestObject) (gen.CreateInviteResponseObject, error) {
	if req.Body == nil || !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/invites", Body: bodyMap(req.Body)}) {
		return gen.CreateInvitedefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	if req.Body.Role == "owner" {
		return gen.CreateInvitedefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, "role"), StatusCode: 400}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	ttl := 7 * 24 * time.Hour
	if req.Body.Ttl != nil {
		ttl = time.Duration(*req.Body.Ttl) * time.Second
	}
	now := g.now()
	inv := gen.Invite{Id: fmt.Sprintf("inv_%026d", g.n), Role: req.Body.Role, CreatedBy: "usr_owner", CreatedAt: now, ExpiresAt: now.Add(ttl)}
	g.Team.Invites = append(g.Team.Invites, inv)
	token := fmt.Sprintf("kelso_inv_%s_secret%d", inv.Id, g.n)
	link := g.URL() + "/invite#" + token
	inv.Token, inv.Url = &token, &link
	return gen.CreateInvite201JSONResponse(inv), nil
}

// RevokeInvite revokes an open invite.
func (g *Gateway) RevokeInvite(_ context.Context, req gen.RevokeInviteRequestObject) (gen.RevokeInviteResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.Team.Invites, func(v gen.Invite) bool { return v.Id == req.Invite })
	if i < 0 {
		return gen.RevokeInvitedefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	now := g.now()
	g.Team.Invites[i].RevokedAt = &now
	g.Team.Uninvited = append(g.Team.Uninvited, req.Invite)
	return gen.RevokeInvite204Response{}, nil
}

// notConnectionID reports whether v isn't a connection id; the member and personal policy routes answer not_found.
func notConnectionID(v string) bool { return !strings.HasPrefix(v, "con_") }

// GetConnectionMembers answers Team.Members (everyone when unset).
func (g *Gateway) GetConnectionMembers(_ context.Context, req gen.GetConnectionMembersRequestObject) (gen.GetConnectionMembersResponseObject, error) {
	if notConnectionID(req.Connection) {
		return gen.GetConnectionMembersdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if m, ok := g.Team.Members[req.Connection]; ok {
		return gen.GetConnectionMembers200JSONResponse(m), nil
	}
	return gen.GetConnectionMembers200JSONResponse{Everyone: true, Users: []string{}}, nil
}

// PutConnectionMembers sets the members; a widening (everyone, or a user not listed before) needs a step-up.
func (g *Gateway) PutConnectionMembers(_ context.Context, req gen.PutConnectionMembersRequestObject) (gen.PutConnectionMembersResponseObject, error) {
	if notConnectionID(req.Connection) {
		return gen.PutConnectionMembersdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	if req.Body == nil {
		return gen.PutConnectionMembersdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	g.mu.Lock()
	old, ok := g.Team.Members[req.Connection]
	g.mu.Unlock()
	if !ok {
		old = gen.ConnectionMembers{Everyone: true}
	}
	widens := req.Body.Everyone && !old.Everyone
	for _, u := range req.Body.Users {
		widens = widens || (!old.Everyone && !slices.Contains(old.Users, u))
	}
	if req.Body.Agents != nil {
		for _, a := range *req.Body.Agents {
			widens = widens || (!old.Everyone && (old.Agents == nil || !slices.Contains(*old.Agents, a)))
		}
	}
	if !g.stepped(req.Params.KelsoStepUp, widens, kelso.StepUpRequest{Method: "PUT", Route: "/v1/admin/connections/{connection}/members",
		Params: map[string]string{"connection": req.Connection}, Body: bodyMap(req.Body)}) {
		return gen.PutConnectionMembersdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Team.Members == nil {
		g.Team.Members = map[string]gen.ConnectionMembers{}
	}
	if req.Body.Agents == nil && !req.Body.Everyone {
		req.Body.Agents = old.Agents
	}
	g.Team.Members[req.Connection] = *req.Body
	return gen.PutConnectionMembers200JSONResponse(*req.Body), nil
}

// GetPersonalPolicy answers the owner's entry; personal_connection when there is none (an admin asking).
func (g *Gateway) GetPersonalPolicy(_ context.Context, req gen.GetPersonalPolicyRequestObject) (gen.GetPersonalPolicyResponseObject, error) {
	if notConnectionID(req.Connection) {
		return gen.GetPersonalPolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.Team.Personal[req.Connection]
	if !ok {
		return gen.GetPersonalPolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("personal_connection", 403, ""), StatusCode: 403}, nil
	}
	return gen.GetPersonalPolicy200JSONResponse(p), nil
}

// PutPersonalPolicy replaces the owner's entry under If-Match (its etag); a widening (PersonalWidens) needs a step-up.
func (g *Gateway) PutPersonalPolicy(_ context.Context, req gen.PutPersonalPolicyRequestObject) (gen.PutPersonalPolicyResponseObject, error) {
	if notConnectionID(req.Connection) {
		return gen.PutPersonalPolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.mu.Lock()
	old, ok := g.Team.Personal[req.Connection]
	widens := g.Team.PersonalWidens
	g.mu.Unlock()
	if !ok || req.Body == nil {
		return gen.PutPersonalPolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("personal_connection", 403, ""), StatusCode: 403}, nil
	}
	match := ""
	if req.Params.IfMatch != nil {
		match = *req.Params.IfMatch
	}
	if old.Etag != nil && match != *old.Etag {
		return gen.PutPersonalPolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("conflict", 409, "the entry changed"), StatusCode: 409}, nil
	}
	if !g.stepped(req.Params.KelsoStepUp, widens, kelso.StepUpRequest{Method: "PUT", Route: "/v1/connections/{connection}/policy",
		Params: map[string]string{"connection": req.Connection}, Body: bodyMap(req.Body), ExpectedVersion: match}) {
		return gen.PutPersonalPolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	next := *req.Body
	n, _ := strconv.Unquote(match)
	v, _ := strconv.Atoi(n)
	etag := strconv.Quote(strconv.Itoa(v + 1))
	next.Etag = &etag
	g.Team.Personal[req.Connection] = next
	g.Team.PolicyPuts, g.Team.PolicyMatch = append(g.Team.PolicyPuts, *req.Body), append(g.Team.PolicyMatch, match)
	return gen.PutPersonalPolicy200JSONResponse(next), nil
}

// FollowWorkspacePolicy drops what the connection keeps, with a step-up when it keeps something.
func (g *Gateway) FollowWorkspacePolicy(_ context.Context, req gen.FollowWorkspacePolicyRequestObject) (gen.FollowWorkspacePolicyResponseObject, error) {
	g.mu.Lock()
	p, ok := g.Team.Personal[req.Connection]
	g.mu.Unlock()
	if !ok {
		return gen.FollowWorkspacePolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("personal_connection", 403, ""), StatusCode: 403}, nil
	}
	if !g.stepped(req.Params.KelsoStepUp, p.Kept != nil, kelso.StepUpRequest{Method: "POST", Route: "/v1/connections/{connection}/policy/follow",
		Params: map[string]string{"connection": req.Connection}}) {
		return gen.FollowWorkspacePolicydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p.Kept = nil
	g.Team.Personal[req.Connection] = p
	g.Team.Followed = append(g.Team.Followed, req.Connection)
	return gen.FollowWorkspacePolicy200JSONResponse(p), nil
}

// ListIdentities answers Team.Links.
func (g *Gateway) ListIdentities(_ context.Context, _ gen.ListIdentitiesRequestObject) (gen.ListIdentitiesResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListIdentities200JSONResponse{Items: append([]gen.LinkedIdentity{}, g.Team.Links...)}, nil
}

// UnlinkIdentity removes a link after a step-up.
func (g *Gateway) UnlinkIdentity(_ context.Context, req gen.UnlinkIdentityRequestObject) (gen.UnlinkIdentityResponseObject, error) {
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "DELETE", Route: "/v1/me/identities/{identity}",
		Params: map[string]string{"identity": req.Identity}}) {
		return gen.UnlinkIdentitydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.Team.Links, func(l gen.LinkedIdentity) bool { return l.Id == req.Identity })
	if i < 0 {
		return gen.UnlinkIdentitydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Team.Links = slices.Delete(g.Team.Links, i, i+1)
	g.Team.Unlinked = append(g.Team.Unlinked, req.Identity)
	return gen.UnlinkIdentity204Response{}, nil
}

// LeaveWorkspace leaves after a step-up; last_owner with Team.LastOwner.
func (g *Gateway) LeaveWorkspace(_ context.Context, req gen.LeaveWorkspaceRequestObject) (gen.LeaveWorkspaceResponseObject, error) {
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "POST", Route: "/v1/me/memberships/{workspace}/leave",
		Params: map[string]string{"workspace": req.Workspace}}) {
		return gen.LeaveWorkspacedefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if req.Workspace != Workspace {
		return gen.LeaveWorkspacedefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_a_member", 403, ""), StatusCode: 403}, nil
	}
	if g.Team.LastOwner {
		return gen.LeaveWorkspacedefaultApplicationProblemPlusJSONResponse{Body: teamProblem("last_owner", 409, ""), StatusCode: 409}, nil
	}
	g.Team.Left = append(g.Team.Left, req.Workspace)
	return gen.LeaveWorkspace200JSONResponse{Drafts: g.Team.Drafts}, nil
}

func (g *Gateway) providerAt(id string) int {
	return slices.IndexFunc(g.Team.Providers, func(p gen.IdentityProvider) bool { return p.Id == id })
}

func providerETag(p gen.IdentityProvider) string {
	raw, _ := json.Marshal(p)
	return fmt.Sprintf(`"%x"`, len(raw)*31+len(p.ClientId))
}

// ListIdentityProviders answers Team.Providers.
func (g *Gateway) ListIdentityProviders(_ context.Context, _ gen.ListIdentityProvidersRequestObject) (gen.ListIdentityProvidersResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListIdentityProviders200JSONResponse{Items: append([]gen.IdentityProvider{}, g.Team.Providers...)}, nil
}

// GetIdentityProvider answers one provider with its ETag.
func (g *Gateway) GetIdentityProvider(_ context.Context, req gen.GetIdentityProviderRequestObject) (gen.GetIdentityProviderResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.providerAt(req.Idp)
	if i < 0 {
		return gen.GetIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	p := g.Team.Providers[i]
	return gen.GetIdentityProvider200JSONResponse{Body: p, Headers: gen.GetIdentityProvider200ResponseHeaders{ETag: ptr(providerETag(p))}}, nil
}

func providerFrom(id string, in gen.IdentityProviderInput, created time.Time) gen.IdentityProvider {
	set := in.ClientSecret != nil
	return gen.IdentityProvider{Id: id, DisplayName: in.DisplayName, Issuer: in.Issuer, ClientId: in.ClientId,
		ClientAuth: gen.IdentityProviderClientAuth(in.ClientAuth), ClientSecretSet: &set, AcrValues: in.AcrValues,
		AcrAny: in.AcrAny, AmrAny: in.AmrAny, SkewSeconds: in.SkewSeconds, AllowPrivateNetwork: in.AllowPrivateNetwork,
		SigninPromptLogin: in.SigninPromptLogin, RecheckIntervalSeconds: in.RecheckIntervalSeconds,
		OfflineAccess: in.OfflineAccess, ReauthIntervalSeconds: in.ReauthIntervalSeconds,
		AllowedHosts: []string{"idp.example"}, CreatedAt: created}
}

// CreateIdentityProvider adds the provider after a step-up; held with Team.Hold (a held one carries no secret).
func (g *Gateway) CreateIdentityProvider(_ context.Context, req gen.CreateIdentityProviderRequestObject) (gen.CreateIdentityProviderResponseObject, error) {
	if req.Body == nil || !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/identity-providers", Body: bodyMap(req.Body)}) {
		return gen.CreateIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Team.IdpInputs = append(g.Team.IdpInputs, *req.Body)
	if g.Team.EchoSecret && req.Body.ClientSecret != nil {
		p := teamProblem("invalid_input", 400, "client_secret "+*req.Body.ClientSecret+" is not accepted")
		p.Title = "bad client_secret " + *req.Body.ClientSecret
		return gen.CreateIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: 400}, nil
	}
	if g.Team.Hold {
		if req.Body.ClientSecret != nil {
			return gen.CreateIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, "client_secret"), StatusCode: 400}, nil
		}
		return gen.CreateIdentityProvider202JSONResponse(g.heldApproval("kelso.settings.idp@1", "Add an identity provider")), nil
	}
	g.n++
	p := providerFrom(fmt.Sprintf("idp_%026d", g.n), *req.Body, g.now())
	g.Team.Providers = append(g.Team.Providers, p)
	return gen.CreateIdentityProvider201JSONResponse{Body: p, Headers: gen.CreateIdentityProvider201ResponseHeaders{ETag: ptr(providerETag(p))}}, nil
}

// UpdateIdentityProvider replaces a provider under If-Match after a step-up; held with Team.Hold.
func (g *Gateway) UpdateIdentityProvider(_ context.Context, req gen.UpdateIdentityProviderRequestObject) (gen.UpdateIdentityProviderResponseObject, error) {
	match := ""
	if req.Params.IfMatch != nil {
		match = *req.Params.IfMatch
	}
	if req.Body == nil || !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "PUT", Route: "/v1/admin/identity-providers/{idp}",
		Params: map[string]string{"idp": req.Idp}, Body: bodyMap(req.Body), ExpectedVersion: match}) {
		return gen.UpdateIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.providerAt(req.Idp)
	if i < 0 {
		return gen.UpdateIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	if match != providerETag(g.Team.Providers[i]) {
		return gen.UpdateIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("conflict", 409, "the provider changed"), StatusCode: 409}, nil
	}
	g.Team.IdpInputs, g.Team.IdpIfMatch = append(g.Team.IdpInputs, *req.Body), append(g.Team.IdpIfMatch, match)
	if g.Team.Hold {
		return gen.UpdateIdentityProvider202JSONResponse(g.heldApproval("kelso.settings.idp@1", "Change identity provider "+req.Idp)), nil
	}
	p := providerFrom(req.Idp, *req.Body, g.Team.Providers[i].CreatedAt)
	if req.Body.ClientSecret == nil {
		p.ClientSecretSet = g.Team.Providers[i].ClientSecretSet
	}
	g.Team.Providers[i] = p
	return gen.UpdateIdentityProvider200JSONResponse{Body: p, Headers: gen.UpdateIdentityProvider200ResponseHeaders{ETag: ptr(providerETag(p))}}, nil
}

// DeleteIdentityProvider removes a provider after a step-up.
func (g *Gateway) DeleteIdentityProvider(_ context.Context, req gen.DeleteIdentityProviderRequestObject) (gen.DeleteIdentityProviderResponseObject, error) {
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "DELETE", Route: "/v1/admin/identity-providers/{idp}",
		Params: map[string]string{"idp": req.Idp}}) {
		return gen.DeleteIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := g.providerAt(req.Idp)
	if i < 0 {
		return gen.DeleteIdentityProviderdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Team.Providers = slices.Delete(g.Team.Providers, i, i+1)
	g.Team.IdpRemoved = append(g.Team.IdpRemoved, req.Idp)
	return gen.DeleteIdentityProvider204Response{}, nil
}

// GetConfirmationSettings answers Team.Confirm (passkey when unset).
func (g *Gateway) GetConfirmationSettings(_ context.Context, _ gen.GetConfirmationSettingsRequestObject) (gen.GetConfirmationSettingsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.confirmSettings()
	etag := confirmETag(c)
	if g.Team.ConfirmChangedAfterRead {
		// Another owner's change (or the host command) lands between this read and the caller's PUT.
		on := !*c.FloorPasskey
		g.Team.Confirm.FloorPasskey = &on
	}
	return gen.GetConfirmationSettings200JSONResponse{Body: c, Headers: gen.GetConfirmationSettings200ResponseHeaders{ETag: &etag}}, nil
}

// confirmETag is the ETag of confirmation settings c: their content.
func confirmETag(c gen.ConfirmationSettings) string {
	return fmt.Sprintf(`"%s-%t-%t"`, c.Method, *c.FloorPasskey, *c.AllowPasswordOnly)
}

// confirmSettings is Team.Confirm with its defaults. g.mu is held.
func (g *Gateway) confirmSettings() gen.ConfirmationSettings {
	c := g.Team.Confirm
	if c.Method == "" {
		c.Method = gen.ConfirmSettingPerPerson
	}
	f := false
	if c.FloorPasskey == nil {
		c.FloorPasskey = &f
	}
	if c.AllowPasswordOnly == nil {
		c.AllowPasswordOnly = &f
	}
	return c
}

// PutConfirmationSettings is always held for a second owner or admin after a step-up, as the gateway does; both
// booleans are required.
func (g *Gateway) PutConfirmationSettings(_ context.Context, req gen.PutConfirmationSettingsRequestObject) (gen.PutConfirmationSettingsResponseObject, error) {
	if req.Body == nil || req.Body.FloorPasskey == nil || req.Body.AllowPasswordOnly == nil {
		return gen.PutConfirmationSettingsdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, "floor_passkey and allow_password_only are required"), StatusCode: 400}, nil
	}
	match := ""
	if req.Params.IfMatch != nil {
		match = *req.Params.IfMatch
	}
	if !g.stepped(req.Params.KelsoStepUp, true, kelso.StepUpRequest{Method: "PUT", Route: "/v1/admin/settings/confirmations",
		Body: bodyMap(req.Body), ExpectedVersion: match}) {
		return gen.PutConfirmationSettingsdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if match != "" && match != confirmETag(g.confirmSettings()) {
		return gen.PutConfirmationSettingsdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("conflict", 409, "the confirmation settings changed; reload them"), StatusCode: 409}, nil
	}
	g.Team.ConfirmPuts = append(g.Team.ConfirmPuts, *req.Body)
	return gen.PutConfirmationSettings202JSONResponse(g.heldApproval("kelso.settings.confirmations@1", "Change how confirmations work")), nil
}

// GetTeamSettings answers Team.Team: the rule off and invites open 7 days when unset.
func (g *Gateway) GetTeamSettings(_ context.Context, _ gen.GetTeamSettingsRequestObject) (gen.GetTeamSettingsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.GetTeamSettings200JSONResponse(g.teamSettings()), nil
}

// inviteTTLDefault is the gateway's invite lifetime when the workspace sets none (7 days).
const inviteTTLDefault = 7 * 24 * 3600

// teamSettings is Team.Team with its defaults. g.mu is held.
func (g *Gateway) teamSettings() gen.TeamSettings {
	t := g.Team.Team
	if t.TwoPerson == nil {
		off := gen.TeamSettingsTwoPersonOff
		t.TwoPerson = &off
	}
	if t.InviteTtl == nil {
		d := int32(inviteTTLDefault)
		t.InviteTtl = &d
	}
	def := inviteTTLDefault
	t.InviteTtlDefault = &def
	return t
}

// PutTeamSettings sets one setting, as the gateway does: turning the rule on or shortening the invite lifetime at
// once; turning it off or lengthening the lifetime needs a step-up and is held while the rule holds.
func (g *Gateway) PutTeamSettings(_ context.Context, req gen.PutTeamSettingsRequestObject) (gen.PutTeamSettingsResponseObject, error) {
	if req.Body == nil || (req.Body.TwoPerson == nil) == (req.Body.InviteTtl == nil) {
		return gen.PutTeamSettingsdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, "set one of two_person and invite_ttl"), StatusCode: 400}, nil
	}
	g.mu.Lock()
	cur := g.teamSettings()
	g.mu.Unlock()
	widens := (req.Body.TwoPerson != nil && *req.Body.TwoPerson == gen.TeamSettingsTwoPersonOff) ||
		(req.Body.InviteTtl != nil && *req.Body.InviteTtl > *cur.InviteTtl)
	match := ""
	if req.Params.IfMatch != nil {
		match = *req.Params.IfMatch
	}
	if !g.stepped(req.Params.KelsoStepUp, widens, kelso.StepUpRequest{Method: "PUT", Route: "/v1/admin/settings/team", Body: bodyMap(req.Body), ExpectedVersion: match}) {
		return gen.PutTeamSettingsdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Team.TeamPuts = append(g.Team.TeamPuts, *req.Body)
	if widens && *cur.TwoPerson == gen.TeamSettingsTwoPersonOn {
		return gen.PutTeamSettings202JSONResponse(g.heldApproval("kelso.settings.team@1", "Change the team settings")), nil
	}
	if req.Body.TwoPerson != nil {
		g.Team.Team.TwoPerson, g.Team.Team.TwoPersonUndecided = req.Body.TwoPerson, nil
	} else {
		g.Team.Team.InviteTtl = req.Body.InviteTtl
	}
	return gen.PutTeamSettings200JSONResponse(g.teamSettings()), nil
}

// CancelApproval cancels a pending approval: only a pending one, as the gateway does.
func (g *Gateway) CancelApproval(_ context.Context, req gen.CancelApprovalRequestObject) (gen.CancelApprovalResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.Approvals[req.Approval]
	if a == nil {
		return gen.CancelApprovaldefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	if a.Status != gen.ApprovalStatusPending {
		return gen.CancelApprovaldefaultApplicationProblemPlusJSONResponse{Body: teamProblem("conflict", 409, "the approval is "+string(a.Status)), StatusCode: 409}, nil
	}
	a.Status = gen.ApprovalStatusCancelled
	g.Team.Cancelled = append(g.Team.Cancelled, req.Approval)
	return gen.CancelApproval200JSONResponse(*a), nil
}

// bodyMap is a request body as the step-up hash sees it: its JSON object.
func bodyMap(v any) map[string]any {
	raw, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

// CreateConfirmation creates an upstream step-up challenge bound to the request's hash (UpstreamStepUp); the
// gateway recomputes the hash from the request, and so does the fake.
func (g *Gateway) CreateConfirmation(ctx context.Context, req gen.CreateConfirmationRequestObject) (gen.CreateConfirmationResponseObject, error) {
	if req.Body == nil || req.Body.Purpose != gen.ConfirmRequestPurposeStepUp || req.Body.Request == nil {
		return gen.CreateConfirmationdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	if !g.UpstreamStepUp {
		return gen.CreateConfirmationdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("confirmation_method_mismatch", 409, ""), StatusCode: 409}, nil
	}
	r := req.Body.Request
	sr := kelso.StepUpRequest{Workspace: r.Workspace, Method: string(r.Method), Route: r.Route, Body: r.Body}
	if r.Params != nil {
		sr.Params = *r.Params
	}
	if r.ExpectedVersion != nil {
		sr.ExpectedVersion = *r.ExpectedVersion
	}
	if h, err := kelso.StepUpRequestHash(sr); err != nil || h != req.Body.Reference || r.Workspace != Workspace {
		return gen.CreateConfirmationdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("invalid_input", 400, "reference must be the request hash"), StatusCode: 400}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	id := fmt.Sprintf("cch_%026d", g.n)
	g.stepups[id] = &stepUp{hash: req.Body.Reference, family: familyOf(ctx)}
	g.StepUpRequests = append(g.StepUpRequests, *r)
	out := gen.CreateConfirmation200JSONResponse{ChallengeId: id, Method: gen.ConfirmMethodUpstream, ExpiresAt: g.now().Add(5 * time.Minute),
		Begin: &gen.UpstreamBeginRequest{Purpose: gen.UpstreamBeginRequestPurposeConfirm, ChallengeId: &id}}
	if g.ConfirmFloor {
		out.Floor = &g.ConfirmFloor
	}
	return out, nil
}

// GetConfirmation answers the next of ConfirmStatuses; confirmed marks the step-up usable once.
func (g *Gateway) GetConfirmation(ctx context.Context, req gen.GetConfirmationRequestObject) (gen.GetConfirmationResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.stepups[req.ChallengeId]
	if s == nil || s.family != familyOf(ctx) {
		return gen.GetConfirmationdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("not_found", 404, ""), StatusCode: 404}, nil
	}
	status := "confirmed"
	if n := len(g.ConfirmStatuses); n > 0 {
		status = g.ConfirmStatuses[min(s.polls, n-1)]
	}
	s.polls++
	if status == "confirmed" {
		s.completed = true
	}
	return gen.GetConfirmation200JSONResponse{ChallengeId: req.ChallengeId, Status: gen.ConfirmStatusStatus(status),
		Method: gen.ConfirmMethodUpstream, ExpiresAt: g.now().Add(5 * time.Minute)}, nil
}

func ptr[T any](v T) *T { return &v }
