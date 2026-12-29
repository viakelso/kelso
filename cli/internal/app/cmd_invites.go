package app

import (
	"context"
	"net/http"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Invitations (29 Invitations): an owner or admin invites someone with a role (never owner); the token is shown
// once, in the answer that creates it, and is a bearer link: kelso sends no mail, the admin passes the link on.

var inviteColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "ROLE", Path: "role"}, {Header: "BY", Path: "created_by"},
	{Header: "CREATED", Path: "created_at"}, {Header: "EXPIRES", Path: "expires_at"},
	{Header: "ACCEPTED", Path: "accepted_at"}, {Header: "REVOKED", Path: "revoked_at"},
}

func init() {
	register(&command{
		name:     "team invites",
		summary:  "List open and recent invitations (their tokens are never shown again)",
		examples: []string{"kelso team invites", "kelso team invites --json"},
		run:      runTeamInvites,
	})
	register(&command{
		name: "team invite",
		summary: "Invite someone with a role (step-up): prints the invite link once; it is a bearer link that works " +
			"once, until it expires",
		examples: []string{"kelso team invite --role member", "kelso team invite --role admin --ttl 48h --json"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "role", Kind: argv.String, Required: true, Help: "the role the invite gives (member, approver, auditor, admin; never owner)"},
			{Name: "ttl", Kind: argv.String, Help: "how long the invite is open (Go duration; default: the workspace's invite lifetime)"},
			noBrowser,
		}},
		run: runTeamInvite,
	})
	register(&command{
		name:     "team uninvite",
		summary:  "Revoke an open invitation",
		examples: []string{"kelso team uninvite inv_…", "kelso team uninvite inv_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "invite", Required: true}}},
		run:      runTeamUninvite,
	})
}

func runTeamInvites(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().ListInvitesWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200.Items, inviteColumns)
}

func runTeamInvite(ctx context.Context, inv *invocation) error {
	body := api.InviteCreate{Role: inv.str("role")}
	if v := inv.str("ttl"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			return clierr.Usage("--ttl takes a Go duration of at least 1m (48h, 90m)")
		}
		body.Ttl = ptrTo(int(d / time.Second))
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/invites", nil, body, "Invite someone as "+body.Role)
	if err != nil {
		return err
	}
	key := newIdempotencyKey()
	r, err := s.admin().CreateInviteWithResponse(ctx, &api.CreateInviteParams{KelsoStepUp: &hdr, IdempotencyKey: &key}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	in := r.JSON201
	inv.note("Invite %s (%s) is open until %s. The link is a bearer link: anyone who has it can join once, so send "+
		"it over a channel you trust. It isn't shown again; `kelso team uninvite %s` revokes it.",
		in.Id, in.Role, in.ExpiresAt.Local().Format(time.RFC1123), in.Id)
	return inv.print(in, []output.Column{{Header: "ID", Path: "id"}, {Header: "ROLE", Path: "role"},
		{Header: "EXPIRES", Path: "expires_at"}, {Header: "LINK", Path: "url"}})
}

func runTeamUninvite(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("invite")
	r, err := s.admin().RevokeInviteWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	inv.note("Revoked invite %s.", id)
	return inv.print(map[string]any{"revoked": id}, nil)
}
