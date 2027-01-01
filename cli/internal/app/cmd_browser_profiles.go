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

func init() {
	register(&command{name: "browser profiles list", summary: "List your browser profiles and their deletion status", examples: []string{"kelso browser profiles list", "kelso --json browser profiles list"}, run: runBrowserProfiles})
	register(&command{name: "browser profiles create", summary: "Make a browser profile; all public sites and your existing connection permissions apply", spec: argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}, Flags: []argv.Flag{
		{Name: "worker", Kind: argv.String, Help: "worker name or id; automatic if only one is available"},
		{Name: "shared", Kind: argv.Bool, Help: "make a shared profile (owner or admin)"},
		{Name: "no-browser", Kind: argv.Bool, Help: "paste a passkey code instead of opening the browser"},
	}}, examples: []string{"kelso browser profiles create personal", "kelso browser profiles create team --shared --worker office"}, run: runBrowserProfileCreate})
	register(&command{name: "browser profiles uncertain", summary: "Review only uncertain runs, without a personal profile's settings", spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}}, examples: []string{"kelso browser profiles uncertain personal", "kelso --json browser profiles uncertain con_example"}, run: runBrowserProfileUncertain})
	register(&command{name: "browser profiles show", summary: "Show a profile's settings, uncertainty and data deletion status", spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}}, examples: []string{"kelso browser profiles show personal", "kelso --json browser profiles show con_example"}, run: runBrowserProfileShow})
	for _, action := range []string{"pause", "resume", "delete", "release", "dismiss"} {
		flags := []argv.Flag{{Name: "no-browser", Kind: argv.Bool, Help: "paste a passkey code instead of opening the browser"}}
		if action == "release" {
			flags = append(flags, argv.Flag{Name: "run", Kind: argv.String, Help: "the uncertain run shown by profiles uncertain"}, argv.Flag{Name: "accept-risk", Kind: argv.Bool, Help: "accept that the old browser may run and overwrite or mix the profile's state"})
		}
		examples := []string{"kelso browser profiles " + action + " personal", "kelso --json browser profiles " + action + " con_example"}
		if action == "release" {
			examples = []string{"kelso browser profiles release personal --run brr_example --accept-risk", "kelso browser profiles release con_example --run brr_example --accept-risk --no-browser"}
		}
		register(&command{name: "browser profiles " + action, examples: examples, summary: map[string]string{"pause": "Pause the profile and end its sessions", "resume": "Resume the profile (passkey step-up)", "delete": "Remove access and ask its worker to delete cookies and site storage; report what is unconfirmed", "release": "Release a provider profile after a warning; the old browser may still run", "dismiss": "Put a removed profile away from the list; data deletion stays unconfirmed"}[action], spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}, Flags: flags}, run: func(ctx context.Context, inv *invocation) error { return changeBrowserProfile(ctx, inv, action) }})
	}
	register(&command{name: "browser profiles set", summary: "Rename a profile or choose its sites for the next session; widening asks for a passkey", spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}, Flags: []argv.Flag{
		{Name: "name", Kind: argv.String, Help: "new profile name"}, {Name: "hosts", Kind: argv.String, Help: "comma-separated host patterns, or * for all public sites"}, {Name: "no-browser", Kind: argv.Bool, Help: "paste a passkey code instead of opening the browser"},
	}}, examples: []string{"kelso browser profiles set personal --name shopping", "kelso browser profiles set personal --hosts shop.example,bank.example"}, run: func(ctx context.Context, inv *invocation) error { return changeBrowserProfile(ctx, inv, "set") }})
}

var browserProfileColumns = []output.Column{{Header: "NAME", Path: "label"}, {Header: "ID", Path: "id"}, {Header: "STATUS", Path: "status"}, {Header: "WORKER", Path: "worker_name", Else: "worker"}, {Header: "DELETION REQUESTED", Path: "deletion_requested_at"}, {Header: "DATA DELETED", Path: "deleted_at"}}

func runBrowserProfiles(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().ListBrowserProfilesWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, browserProfileColumns)
	}
	return inv.print(r.JSON200.Items, browserProfileColumns)
}
func runBrowserProfileShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetBrowserProfileWithResponse(ctx, inv.str("profile"))
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, nil)
}
func runBrowserProfileCreate(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.BrowserProfileCreate{Label: inv.str("name"), Shared: new(inv.flag("shared"))}
	workers, err := s.admin().ListBrowserProfilesWithResponse(ctx)
	if err := check(workers, err, http.StatusOK); err != nil {
		return err
	}
	var choices []api.BrowserProfileWorker
	for _, worker := range workers.JSON200.Workers {
		if !*body.Shared || worker.Scope == "shared" {
			choices = append(choices, worker)
		}
	}
	if len(choices) == 0 {
		return clierr.New("not_found", clierr.ExitNotFound, "no browser worker is available for this profile", "set up a worker with kelso browser setup")
	}
	if inv.str("worker") == "" && len(choices) > 1 {
		var names []string
		for _, worker := range choices {
			names = append(names, worker.Name+" ("+worker.Id+")")
		}
		return clierr.Usage("choose --worker: " + strings.Join(names, ", "))
	}

	selected := choices[0]
	if named := inv.str("worker"); named != "" {
		found := false
		for _, worker := range choices {
			if worker.Id == named || worker.Name == named {
				selected = worker
				found = true
				break
			}
		}
		if !found {
			return clierr.New("not_found", clierr.ExitNotFound, "that browser worker is not available for this profile", "list available workers with kelso browser profiles list")
		}
	}
	body.Worker = &selected.Id
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/browser-profiles", nil, body, fmt.Sprintf("Create browser profile %s on worker %s: all public sites; existing connection permissions apply", body.Label, selected.Name))
	if err != nil {
		return err
	}
	r, err := s.admin().CreateBrowserProfileWithResponse(ctx, &api.CreateBrowserProfileParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	inv.note("An empty profile is ready for public browsing. Its cookies and sign-ins stay on worker %s.", r.JSON201.Worker)
	return inv.print(r.JSON201, browserProfileColumns)
}
func changeBrowserProfile(ctx context.Context, inv *invocation, action string) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	if action == "release" {
		return releaseBrowserProfile(ctx, inv, s)
	}
	ref := inv.str("profile")
	gr, err := s.admin().GetBrowserProfileWithResponse(ctx, ref)
	if err := check(gr, err, http.StatusOK); err != nil {
		return err
	}
	v := gr.JSON200
	// Bind a later mutation to the id of the profile the person was shown.
	ref = v.Id
	params := map[string]string{"profile": ref}
	switch action {
	case "delete":

		hdr, err := inv.stepUp(ctx, s, http.MethodDelete, "/v1/browser-profiles/{profile}", params, nil, "Delete browser profile "+v.Label+": remove access and end sessions. Its worker destroys cookies and site storage; deletion stays unconfirmed until it answers. Audit records and reserved names stay. Copies, snapshots and backups may remain. Data at a provider is kept there. This cannot be undone.")
		if err != nil {
			return err
		}
		r, err := s.admin().DeleteBrowserProfileWithResponse(ctx, ref, &api.DeleteBrowserProfileParams{KelsoStepUp: &hdr})
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		if r.JSON200.DeletionRequestedAt != nil && r.JSON200.DeletedAt == nil {
			inv.note("Access is removed. Data deletion is unconfirmed; show this profile again to see the worker's answer, or retry deletion.")
		}
		return inv.print(r.JSON200, browserProfileColumns)

	}
	body := api.UpdateBrowserProfileJSONRequestBody{}
	switch action {
	case "pause":
		body.Paused = new(true)
	case "resume":
		body.Paused = new(false)
	case "dismiss":
		body.Dismiss = new(true)
	case "set":
		if label := inv.str("name"); label != "" {
			body.Label = &label
		}
		if sites := inv.str("hosts"); sites != "" {
			hosts := strings.Split(sites, ",")
			for i := range hosts {
				hosts[i] = strings.TrimSpace(hosts[i])
			}
			body.Hosts = &hosts
		}
		if body.Label == nil && body.Hosts == nil {
			return clierr.Usage("give --name or --hosts")
		}
	}
	r, err := s.admin().UpdateBrowserProfileWithResponse(ctx, ref, &api.UpdateBrowserProfileParams{}, body)
	if e := check(r, err, http.StatusOK); e != nil {
		if clierr.From(e).Code != "step_up_required" {
			return e
		}
		hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/browser-profiles/{profile}/settings", params, body, "Change browser profile "+v.Label)
		if err != nil {
			return err
		}
		r, err = s.admin().UpdateBrowserProfileWithResponse(ctx, ref, &api.UpdateBrowserProfileParams{KelsoStepUp: &hdr}, body)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
	}
	if body.Dismiss != nil {
		inv.note("Put away from the list. The record stays; this does not confirm data deletion.")
	}
	if body.Hosts != nil {
		inv.note("The sites apply to the next session.")
	}
	return inv.print(r.JSON200, browserProfileColumns)
}

func runBrowserProfileUncertain(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetBrowserProfileUncertainWithResponse(ctx, inv.str("profile"))
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, nil)
}

func releaseBrowserProfile(ctx context.Context, inv *invocation, s *session) error {
	if !inv.flag("accept_risk") || inv.str("run") == "" {
		return clierr.Usage("the old browser may still run; two browsers may overwrite or mix the profile's state; use --run from profiles uncertain and --accept-risk")
	}
	ref := inv.str("profile")
	normal, err := s.admin().GetBrowserProfileWithResponse(ctx, ref)
	if e := check(normal, err, http.StatusOK); e == nil {
		ref = normal.JSON200.Id
	} else if clierr.From(e).Code != "not_found" {
		return e
	}
	review, err := s.admin().GetBrowserProfileUncertainWithResponse(ctx, ref)
	if err := check(review, err, http.StatusOK); err != nil {
		return err
	}
	found := false
	for _, run := range review.JSON200.Uncertain {
		if run.Run == inv.str("run") {
			found = true
			break
		}
	}
	if !found {
		return clierr.Usage("that uncertain run was not found; review profiles uncertain again")
	}
	body := api.ReleaseBrowserProfileJSONRequestBody{Run: inv.str("run"), AcceptRisk: true}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/browser-profiles/{profile}/release", map[string]string{"profile": ref}, body, "Release "+ref+": the old browser may still run. Two browsers can overwrite or mix its saved state. Release only if you accept this risk.")
	if err != nil {
		return err
	}
	r, err := s.admin().ReleaseBrowserProfileWithResponse(ctx, ref, &api.ReleaseBrowserProfileParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, nil)
}
