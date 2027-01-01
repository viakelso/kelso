package app

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Signed-in devices and agents (22 Screens: Devices): the CLIs approved with `kelso login` and the agents under
// them or under the web session, with what each may do and when it was last used. Listing and signing out are
// account management: the gateway answers a web session or the top level (`kelso login --admin`), so these run
// with the top-level token.

var deviceColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "KIND", Path: "kind"}, {Header: "NAME", Path: "name"}, {Header: "LEVEL", Path: "level"},
	{Header: "LAST USED", Path: "last_used_at"}, {Header: "FROM", Path: "last_address"}, {Header: "ENDS", Path: "expires_at"},
	{Header: "STOPPED", Path: "stopped"},
	{Header: "SCOPES", Path: "scopes"}, {Header: "CONNECTIONS", Path: "reaches", Whole: true}, // cut, a limit would be missing
}

// reaches names the connections that a device or agent can use, with its limits there.
func reaches(d api.SignedInDevice) string {
	if d.Connections == nil {
		return "all, later ones too"
	}
	if len(*d.Connections) == 0 {
		return "none"
	}
	var labels map[string]string
	var may api.ConnectionRights
	if d.ConnectionLabels != nil {
		labels = *d.ConnectionLabels
	}
	if d.May != nil {
		may = *d.May
	}
	out := make([]string, 0, len(*d.Connections))
	for _, id := range *d.Connections {
		name := labels[id]
		if name == "" {
			name = id
		}
		out = append(out, sayLimit(name, may[id]))
	}
	return strings.Join(out, ", ")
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
			for _, d := range r.JSON200.Items {
				if d.LimitsUnreadable != nil && *d.LimitsUnreadable {
					inv.note("%s (%s): the gateway doesn't know the limits stored for a login of it, and refuses that login until the gateway is updated.",
						output.Clean(d.Name), output.Clean(d.Id))
				}
			}
			if inv.mode == output.JSON {
				return inv.print(r.JSON200.Items, nil)
			}
			type row struct {
				api.SignedInDevice
				Reaches string `json:"reaches"`
			}
			rows := make([]row, 0, len(r.JSON200.Items))
			for _, d := range r.JSON200.Items {
				rows = append(rows, row{d, reaches(d)})
			}
			return inv.print(rows, deviceColumns)
		},
	})
	register(&command{
		name:    "devices keep",
		summary: "Keep a CLI, an agent or an app signed in that would soon end for lack of use (needs kelso login --admin)",
		examples: []string{"kelso devices keep agt_…", "kelso devices keep agt_… --until-ended",
			"kelso devices keep agt_… --without-end", "kelso devices keep app_… --while-used --json"},
		spec: argv.Spec{Args: []argv.Arg{{Name: "holder", Required: true}}, Flags: []argv.Flag{
			{Name: "until-ended", Kind: argv.Bool, Help: "until you end it, used or not: for an agent that works rarely; takes a confirmation"},
			{Name: "while-used", Kind: argv.Bool, Help: "take --until-ended back: it ends again when it isn't used"},
			{Name: "without-end", Kind: argv.Bool, Help: "take the chosen end off an agent's login; takes a confirmation"},
		}},
		run: runDevicesKeep,
	})
	register(&command{
		name: "devices without-agent",
		summary: "State that no AI agent or model is behind a signed-in CLI, for services that let agents in by another way " +
			"(needs kelso login --admin; takes a confirmation; kelso can't check it; it lasts for this one sign-in)",
		examples: []string{"kelso devices without-agent dev_…", "kelso devices without-agent dev_… --off"},
		spec: argv.Spec{Args: []argv.Arg{{Name: "device", Required: true}}, Flags: []argv.Flag{
			{Name: "off", Kind: argv.Bool, Help: "take it back: what it does counts as an agent's again"},
		}},
		run: runDevicesWithoutAgent,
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

func runDevicesWithoutAgent(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, stated := inv.str("device"), !inv.flag("off")
	if stated {
		hdr, err := inv.stepUp(ctx, s, http.MethodPut, "/v1/me/devices/{principal}/without_agent", map[string]string{"principal": id}, nil,
			"State that no AI agent or model is behind "+id)
		if err != nil {
			return err
		}
		r, err := s.admin().StateDeviceWithoutAgentWithResponse(ctx, id, &api.StateDeviceWithoutAgentParams{KelsoStepUp: &hdr})
		if err := check(r, err, http.StatusNoContent); err != nil {
			return err
		}
		inv.note("Stated: no AI agent or model is behind %s. Sign agents in with a login of their own (kelso agent token).", output.Clean(id))
	} else {
		r, err := s.admin().WithdrawDeviceWithoutAgentWithResponse(ctx, id)
		if err := check(r, err, http.StatusNoContent); err != nil {
			return err
		}
		inv.note("Taken back: what %s does counts as an agent's.", output.Clean(id))
	}
	return inv.print(map[string]any{"device": id, "without_agent": stated}, nil)
}

func runDevicesKeep(ctx context.Context, inv *invocation) error {
	untilEnded, whileUsed, withoutEnd := inv.flag("until_ended"), inv.flag("while_used"), inv.flag("without_end")
	if untilEnded && whileUsed || withoutEnd && (untilEnded || whileUsed) {
		return clierr.Usage("give one of --until-ended, --while-used and --without-end")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("holder")
	var end *api.AccessEnd
	switch {
	case untilEnded:
		hdr, err := inv.stepUp(ctx, s, http.MethodPut, "/v1/me/accesses/{holder}/until_ended", map[string]string{"holder": id}, nil,
			"Keep the access of "+id+" until you end it")
		if err != nil {
			return err
		}
		r, err := s.admin().KeepAccessUntilEndedWithResponse(ctx, id, &api.KeepAccessUntilEndedParams{KelsoStepUp: &hdr})
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		end = r.JSON200
	case withoutEnd:
		hdr, err := inv.stepUp(ctx, s, http.MethodDelete, "/v1/me/accesses/{holder}/chosen_end", map[string]string{"holder": id}, nil,
			"Take the chosen end off the login of "+id)
		if err != nil {
			return err
		}
		r, err := s.admin().RemoveChosenEndWithResponse(ctx, id, &api.RemoveChosenEndParams{KelsoStepUp: &hdr})
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		end = r.JSON200
	case whileUsed:
		r, err := s.admin().KeepAccessWhileUsedWithResponse(ctx, id)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		end = r.JSON200
	default:
		r, err := s.admin().KeepAccessWithResponse(ctx, id)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		end = r.JSON200
	}
	inv.note("%s %s.", output.Clean(id), accessEndText(*end))
	return inv.print(map[string]any{"holder": id, "access": end}, nil)
}

func byWorkspace(e api.AccessEnd) bool {
	return e.LimitedBy != nil && *e.LimitedBy == api.AccessEndLimitedByWorkspace
}

// longTime says a time of a day or more.
func longTime(seconds int64) string {
	switch {
	case seconds == 86400:
		return "1 day"
	case seconds%86400 == 0:
		return fmt.Sprintf("%d days", seconds/86400)
	}
	return fmt.Sprintf("%d hours", seconds/3600)
}

// accessEndText says when an access ends.
func accessEndText(e api.AccessEnd) string {
	switch {
	case e.EndsAt == nil:
		return "stays signed in until you end it"
	case e.UnlessUsed && byWorkspace(e) && e.IdleLimitS != nil:
		return "ends at " + e.EndsAt.UTC().Format(time.RFC3339) + " unless it is used before: your workspace ends an access after " +
			longTime(*e.IdleLimitS) + " without use"
	case e.UnlessUsed:
		return "ends at " + e.EndsAt.UTC().Format(time.RFC3339) + " unless it is used before"
	}
	return "ends at " + e.EndsAt.UTC().Format(time.RFC3339) + ", used or not"
}
