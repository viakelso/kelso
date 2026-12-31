package app

import (
	"context"
	"net/http"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/output"
)

// Signed-in devices and agents (22 Screens: Devices): the CLIs approved with `kelso login` and the agents under
// them or under the web session, with what each may do and when it was last used. Listing and signing out are
// account management: the gateway answers a web session or the top level (`kelso login --admin`), so these run
// with the top-level token.

var deviceColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "KIND", Path: "kind"}, {Header: "NAME", Path: "name"}, {Header: "LEVEL", Path: "level"},
	{Header: "LAST USED", Path: "last_used_at"}, {Header: "FROM", Path: "last_address"}, {Header: "ENDS", Path: "expires_at"},
	{Header: "STOPPED", Path: "stopped"},
	{Header: "SCOPES", Path: "scopes"},
}

func init() {
	register(&command{
		name:     "devices list",
		summary:  "List your signed-in CLIs and agents with their scopes and last use (needs kelso login --admin)",
		examples: []string{"kelso devices list", "kelso devices list --json"},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			r, err := s.admin().ListSignedInDevicesWithResponse(ctx)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			return inv.print(r.JSON200.Items, deviceColumns)
		},
	})
	register(&command{
		name:     "devices revoke",
		summary:  "Sign out a CLI (with its agents) or remove an agent; its tokens stop working at once",
		examples: []string{"kelso devices revoke dev_…", "kelso devices revoke agt_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "principal", Required: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			id := inv.str("principal")
			r, err := s.admin().RevokeSignedInDeviceWithResponse(ctx, id)
			if err := check(r, err, http.StatusNoContent); err != nil {
				return err
			}
			inv.note("Signed out %s; its tokens are revoked.", output.Clean(id))
			return inv.print(map[string]any{"revoked": id}, nil)
		},
	})
}
