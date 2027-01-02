package app

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// The workspace's users (29 Membership): list and show them, disable, enable and remove a member
// (the leave procedure), give and take roles. Every change is a passkey step-up (or the provider's, in the upstream
// method); while the two-person rule holds, a change to another owner or admin is held for a second owner or admin
// (kelso.team.member@1) and the command exits 5 with the approval.

var teamUserColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "display_name"}, {Header: "STATUS", Path: "status"},
	{Header: "ROLES", Path: "roles"}, {Header: "ACCOUNT", Path: "account"}, {Header: "CREATED", Path: "created_at"},
	{Header: "LEFT", Path: "left_at"},
}

var noBrowser = argv.Flag{Name: "no-browser", Kind: argv.Bool, Help: "print the confirmation link instead of opening a browser"}

func init() {
	userArg := argv.Spec{Args: []argv.Arg{{Name: "user", Required: true}}, Flags: []argv.Flag{noBrowser}}
	roleArgs := argv.Spec{Args: []argv.Arg{{Name: "user", Required: true}, {Name: "role", Required: true}}, Flags: []argv.Flag{noBrowser}}
	register(&command{
		name:     "team list",
		summary:  "List the workspace's users: roles, status, and the account each membership is on",
		examples: []string{"kelso team list", "kelso team list --json --fields id,display_name,roles"},
		run:      runTeamList,
	})
	register(&command{
		name:     "team show",
		summary:  "Show one user of the workspace",
		examples: []string{"kelso team show usr_…", "kelso team show usr_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "user", Required: true}}},
		run:      runTeamShow,
	})
	register(&command{
		name: "team leaving",
		summary: "Show what removing or disabling a member stops, and which shared connections go on with an account that " +
			"may be theirs; changes nothing",
		examples: []string{"kelso team leaving usr_…", "kelso team leaving usr_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "user", Required: true}}},
		run:      runTeamLeaving,
	})
	register(&command{
		name: "team disable",
		summary: "Disable a user (step-up): their tokens and sessions stop working until enabled; held for a second " +
			"owner or admin when it disables another owner or admin under the two-person rule",
		examples: []string{"kelso team disable usr_…", "kelso team disable usr_… --no-browser"},
		spec:     userArg,
		run: func(ctx context.Context, inv *invocation) error {
			return runTeamStatus(ctx, inv, api.TeamUserPatchStatusDisabled)
		},
	})
	register(&command{
		name:     "team enable",
		summary:  "Enable a disabled user again (step-up); held under the two-person rule when it restores an owner or admin",
		examples: []string{"kelso team enable usr_…", "kelso team enable usr_… --json"},
		spec:     userArg,
		run: func(ctx context.Context, inv *invocation) error {
			return runTeamStatus(ctx, inv, api.TeamUserPatchStatusActive)
		},
	})
	register(&command{
		name: "team remove",
		summary: "Remove a member (step-up): revokes their tokens, sessions and devices and disables their personal " +
			"connections; the last owner can't be removed",
		examples: []string{"kelso team remove usr_…", "kelso team remove usr_… --no-browser"},
		spec:     userArg,
		run:      runTeamRemove,
	})
	register(&command{
		name:     "team role add",
		summary:  "Give a user a role (step-up; held for a second owner or admin while the two-person rule holds)",
		examples: []string{"kelso team role add usr_… approver", "kelso team role add usr_… admin"},
		spec:     roleArgs,
		run:      func(ctx context.Context, inv *invocation) error { return runTeamRole(ctx, inv, true) },
	})
	register(&command{
		name:     "team role remove",
		summary:  "Take a role from a user (step-up; the last owner keeps theirs)",
		examples: []string{"kelso team role remove usr_… approver", "kelso team role remove usr_… admin --no-browser"},
		spec:     roleArgs,
		run:      func(ctx context.Context, inv *invocation) error { return runTeamRole(ctx, inv, false) },
	})
}

func runTeamList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListUsersParams{}
	all := []api.TeamUser{}
	for {
		r, err := s.admin().ListUsersWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > maxListed {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return inv.print(all, teamUserColumns)
}

func runTeamShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetUserWithResponse(ctx, inv.str("user"))
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, teamUserColumns)
}

func runTeamLeaving(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetUserLeavingWithResponse(ctx, inv.str("user"))
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	inv.noteShared(r.JSON200)
	return inv.print(r.JSON200, nil)
}

// warnShared names the shared connections that go on with the member's account, before the confirmation. Without the answer the
// command goes on: it is information, and the gateway decides about the change itself.
func (inv *invocation) warnShared(ctx context.Context, s *session, user string) {
	r, err := s.admin().GetUserLeavingWithResponse(ctx, user)
	if err := check(r, err, http.StatusOK); err != nil {
		inv.note("Which shared connections use an account of %s couldn't be read; kelso team leaving %s asks again.", user, user)
		return
	}
	inv.noteShared(r.JSON200)
}

func (inv *invocation) noteShared(l *api.MemberLeaving) {
	ends := []string{}
	for _, a := range l.Agents {
		ends = append(ends, output.Clean(a.Name))
		if a.Offered != nil && *a.Offered {
			inv.note("Their agent %s is offered to the workspace, and the offer ends with this. If it is to go on, accept it before: "+
				"kelso team agent accept %s", output.Clean(a.Name), a.Id)
		}
	}
	if len(ends) > 0 {
		inv.note("Removing this member ends their agents (%s). One that others rely on goes on only if they hand it over before, with "+
			"`kelso agent offer`; nobody else can.", strings.Join(ends, ", "))
	}
	if l.AskedAbout != nil {
		names := []string{}
		for _, a := range *l.AskedAbout {
			names = append(names, output.Clean(a.Name))
		}
		inv.note("They are the person to ask about these agents of the workspace, which go on: %s. To name somebody else: "+
			"kelso team agent responsible <agent> <person>", strings.Join(names, ", "))
	}
	for _, c := range l.SharedTheirs {
		account := ""
		if c.AccountLabel != nil {
			account = " (" + *c.AccountLabel + ")"
		}
		if c.Reason != nil && *c.Reason == api.SameAccount {
			inv.note("The shared connection %s goes on with this member's account at %s%s. To use another account, connect it as a "+
				"new connection, then run: kelso connections disable %s", c.Label, c.Connector, account, c.Id)
			continue
		}
		inv.note("This member signed in the shared connection %s at %s%s, and it goes on. If the account is their own, connect another "+
			"one as a new connection, then run: kelso connections disable %s. A team's or bot's account can stay.", c.Label, c.Connector, account, c.Id)
	}
	if n := len(l.SharedUnknown); n > 0 {
		inv.note("Of %d other shared connections kelso doesn't know who signed them in; kelso team leaving %s --json names them.",
			n, inv.str("user"))
	}
}

func runTeamStatus(ctx context.Context, inv *invocation, status api.TeamUserPatchStatus) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	user := inv.str("user")
	body := api.TeamUserPatch{Status: &status}
	verb := "Disable"
	if status == api.TeamUserPatchStatusActive {
		verb = "Enable"
	}
	if status == api.TeamUserPatchStatusDisabled {
		inv.warnShared(ctx, s, user)
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPatch, "/v1/admin/users/{user}", map[string]string{"user": user}, body, verb+" user "+user)
	if err != nil {
		return err
	}
	r, err := s.admin().UpdateUserWithResponse(ctx, user, &api.UpdateUserParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return err
	}
	if r.JSON202 != nil {
		return inv.heldChange(r.JSON202)
	}
	return inv.print(r.JSON200, teamUserColumns)
}

func runTeamRemove(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	user := inv.str("user")
	inv.warnShared(ctx, s, user)
	hdr, err := inv.stepUp(ctx, s, http.MethodDelete, "/v1/admin/users/{user}", map[string]string{"user": user}, nil,
		"Remove user "+user+" from the workspace")
	if err != nil {
		return err
	}
	r, err := s.admin().RemoveUserWithResponse(ctx, user, &api.RemoveUserParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return err
	}
	if r.JSON202 != nil {
		return inv.heldChange(r.JSON202)
	}
	inv.note("Removed %s: their tokens, sessions and devices are revoked and their personal connections disabled. "+
		"Revoke the credentials they gave those services there too (`kelso connections list` names them).", user)
	inv.noteDrafts(r.JSON200.Drafts)
	return inv.print(ended("removed", user, r.JSON200.Drafts), nil)
}

// ended is the JSON a membership's end prints.
func ended(what, id string, d *api.ConnectionDrafts) map[string]any {
	out := map[string]any{what: id}
	if d != nil {
		out["drafts"] = d
	}
	return out
}

func runTeamRole(ctx context.Context, inv *invocation, give bool) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	user, role := inv.str("user"), inv.str("role")
	params := map[string]string{"user": user, "role": role}
	const route = "/v1/admin/users/{user}/roles/{role}"
	var held *api.Approval
	if give {
		hdr, err := inv.stepUp(ctx, s, http.MethodPut, route, params, nil, "Give "+user+" the role "+role)
		if err != nil {
			return err
		}
		r, err := s.admin().GrantUserRoleWithResponse(ctx, user, role, &api.GrantUserRoleParams{KelsoStepUp: &hdr})
		if err := check(r, err, http.StatusNoContent, http.StatusAccepted); err != nil {
			return err
		}
		held = r.JSON202
	} else {
		hdr, err := inv.stepUp(ctx, s, http.MethodDelete, route, params, nil, "Take the role "+role+" from "+user)
		if err != nil {
			return err
		}
		r, err := s.admin().RevokeUserRoleWithResponse(ctx, user, role, &api.RevokeUserRoleParams{KelsoStepUp: &hdr})
		if err := check(r, err, http.StatusNoContent, http.StatusAccepted); err != nil {
			return err
		}
		held = r.JSON202
	}
	if held != nil {
		return inv.heldChange(held)
	}
	if give {
		inv.note("Gave %s the role %s.", user, role)
	} else {
		inv.note("Took the role %s from %s; tokens already issued narrow at their next use.", role, user)
	}
	return inv.print(map[string]any{"user": user, "role": role, "granted": give}, nil)
}

// heldChange handles a 202 of an admin change that waits for another owner or admin (the two-person rule, or the
// confirmation and provider settings that are always held): it prints the approval and exits 5, as a held call does.
func (inv *invocation) heldChange(a *api.Approval) error {
	if err := inv.print(a, nil); err != nil {
		return err
	}
	inv.note("held for approval %s %s: another owner or admin decides it in kelso (kelso approvals approve %s); "+
		"nothing changes until then. Follow it: kelso approvals wait %s",
		a.Id, strconv.Quote(output.Clean(a.Summary)), a.Id, a.Id)
	return exitStatus(clierr.ExitApprovalPending)
}

// stepUpIfAsked sends a change whose route asks for a step-up only when the change widens: first without one, and on
// step_up_required again with a step-up bound to the same request (and If-Match, when ifMatch is set).
func (inv *invocation) stepUpIfAsked(ctx context.Context, s *session, method, route string, params map[string]string, body any,
	ifMatch, summary string, send func(hdr *string) error) error {
	err := send(nil)
	var p *kelso.Problem
	if err == nil || inv.proposing() || !errors.As(err, &p) || p.Code != "step_up_required" {
		return err
	}
	hdr, err := inv.stepUpIfMatch(ctx, s, method, route, params, body, ifMatch, summary)
	if err != nil {
		return err
	}
	return send(&hdr)
}
