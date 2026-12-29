package app

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// The workspace's settings: its connection settings (14 Shared and personal connections) and its limits
// (23 Watches, Limits; The queue, Limits across subscriptions; 08 rule 4, the approval limits, whose raise waits for
// a second owner or admin while the two-person rule holds).

var workspaceSettingsColumns = []output.Column{{Header: "SHARED PERSON ACCOUNTS", Path: "shared_person_accounts"}}

var workspaceLimitColumns = []output.Column{{Header: "LIMIT", Path: "setting"}, {Header: "VALUE", Path: "value"},
	{Header: "DEFAULT", Path: "default"}, {Header: "USED", Path: "used"}, {Header: "STATE", Path: "state"}}

// limitFlags are the limit settings `workspace set` changes, by flag name.
var limitFlags = []string{"watches-per-principal", "watches-per-workspace", "subscriptions-per-principal",
	"subscriptions-per-workspace", "pending-approvals-per-principal", "joiners-per-approval"}

func init() {
	register(&command{
		name:     "workspace settings",
		summary:  "Show the workspace's settings: connection settings, and limits with their defaults and use",
		examples: []string{"kelso workspace settings", "kelso workspace settings --json"},
		run:      runWorkspaceSettings,
	})
	flags := []argv.Flag{
		{Name: "shared-person-accounts", Kind: argv.String, Values: []string{"true", "false"},
			Help: "true lets a shared connection hold a person's token (a Slack or Mattermost user token): it reads " +
				"their direct messages and posts as them for everyone the connection is shared with"},
	}
	for _, f := range limitFlags {
		flags = append(flags, argv.Flag{Name: f, Kind: argv.Int,
			Help: "the most " + strings.ReplaceAll(f, "-", " ") + " (0 puts the default back)"})
	}
	flags = append(flags, argv.Flag{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"})
	register(&command{
		name: "workspace set",
		summary: "Change the workspace's settings (passkey step-up): whether a shared connection may hold a " +
			"person's token, and the limits of watches, subscriptions and approvals (raising an approval limit waits " +
			"for a second owner or admin while the two-person rule holds)",
		examples: []string{
			"kelso workspace set --shared-person-accounts false",
			"kelso workspace set --shared-person-accounts true --no-browser",
			"kelso workspace set --watches-per-principal 1000",
			"kelso workspace set --watches-per-principal 0",
			"kelso workspace set --pending-approvals-per-principal 40",
		},
		spec: argv.Spec{Flags: flags},
		run:  runWorkspaceSet,
	})
}

func runWorkspaceSettings(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetWorkspaceSettingsWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.printWorkspaceSettings(r.JSON200)
}

// printWorkspaceSettings prints the settings: as they are in JSON, else the connection settings and then a table of
// the limits, each marked near (four fifths) or at its value.
func (inv *invocation) printWorkspaceSettings(ws *api.WorkspaceSettings) error {
	if inv.mode == output.JSON || ws == nil || ws.Limits == nil || len(inv.fields) > 0 {
		return inv.print(ws, workspaceSettingsColumns)
	}
	if err := inv.print(map[string]any{"shared_person_accounts": ws.SharedPersonAccounts}, workspaceSettingsColumns); err != nil {
		return err
	}
	rows := make([]map[string]any, 0, len(*ws.Limits))
	for _, l := range *ws.Limits {
		state := "ok"
		switch {
		case l.Used >= l.Value:
			state = "at limit"
		case l.Used >= l.NearAt:
			state = "near"
		}
		rows = append(rows, map[string]any{"setting": string(l.Setting), "value": l.Value, "default": l.Default,
			"used": l.Used, "state": state})
	}
	return inv.print(rows, workspaceLimitColumns)
}

func runWorkspaceSet(ctx context.Context, inv *invocation) error {
	var body api.WorkspaceSettingsUpdate
	var lines []string
	switch inv.str("shared_person_accounts") {
	case "true":
		body.SharedPersonAccounts = ptrTo(true)
		lines = append(lines, "Allow shared connections to hold a person's token")
	case "false":
		body.SharedPersonAccounts = ptrTo(false)
		lines = append(lines, "Refuse shared connections that hold a person's token")
	case "":
	default:
		return clierr.Usage("--shared-person-accounts takes true or false")
	}
	var lim api.WorkspaceLimitsUpdate
	dst := map[string]**int{"watches-per-principal": &lim.WatchesPerPrincipal, "watches-per-workspace": &lim.WatchesPerWorkspace,
		"subscriptions-per-principal": &lim.SubscriptionsPerPrincipal, "subscriptions-per-workspace": &lim.SubscriptionsPerWorkspace,
		"pending-approvals-per-principal": &lim.PendingApprovalsPerPrincipal, "joiners-per-approval": &lim.JoinersPerApproval}
	for _, f := range limitFlags {
		n, ok := inv.intFlag(strings.ReplaceAll(f, "-", "_"))
		if !ok {
			continue
		}
		if n < 0 || n > 1_000_000 {
			return clierr.Usage("--" + f + " takes 0 (the default) to 1000000")
		}
		*dst[f] = ptrTo(n)
		if n == 0 {
			lines = append(lines, "Put "+strings.ReplaceAll(f, "-", " ")+" back to its default")
		} else {
			lines = append(lines, fmt.Sprintf("Set %s to %d", strings.ReplaceAll(f, "-", " "), n))
		}
	}
	if lim != (api.WorkspaceLimitsUpdate{}) {
		body.Limits = &lim
	}
	if len(lines) == 0 {
		return clierr.Usage("name a setting to change: --shared-person-accounts or a limit (--watches-per-principal …)")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/workspace-settings", nil, body, strings.Join(lines, "; "))
	if err != nil {
		return err
	}
	r, err := s.admin().UpdateWorkspaceSettingsWithResponse(ctx, &api.UpdateWorkspaceSettingsParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return err
	}
	if a := r.JSON202; a != nil {
		return inv.heldChange(a)
	}
	return inv.printWorkspaceSettings(r.JSON200)
}

func ptrTo[T any](v T) *T { return &v }
