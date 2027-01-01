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
	register(&command{name: "browser profiles list", summary: "List your browser profiles and their deletion status", run: runBrowserProfiles})
	register(&command{name: "browser profiles create", summary: "Make a personal browser profile; all public sites and your existing connection permissions apply", spec: argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}, Flags: []argv.Flag{
		{Name: "worker", Kind: argv.String, Help: "worker name or id; automatic if only one is available"},
		{Name: "shared", Kind: argv.Bool, Help: "make a shared profile (owner or admin)"},
		{Name: "no-browser", Kind: argv.Bool, Help: "paste a passkey code instead of opening the browser"},
	}}, run: runBrowserProfileCreate})
	register(&command{name: "browser profiles show", summary: "Show a profile's settings, uncertainty and data deletion status", spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}}, run: runBrowserProfileShow})
	for _, action := range []string{"pause", "resume", "delete", "release"} {
		flags := []argv.Flag{{Name: "no-browser", Kind: argv.Bool, Help: "paste a passkey code instead of opening the browser"}}
		if action == "delete" {
			flags = append(flags, argv.Flag{Name: "yes", Kind: argv.Bool, Help: "confirm removal and destruction of the worker's cookies and site storage"})
		}
		if action == "release" {
			flags = append(flags, argv.Flag{Name: "run", Kind: argv.String, Help: "the uncertain run shown by profiles show"}, argv.Flag{Name: "accept-risk", Kind: argv.Bool, Help: "accept that the old browser may run and overwrite or mix the profile's state"})
		}
		register(&command{name: "browser profiles " + action, summary: map[string]string{"pause": "Pause the profile and end its sessions", "resume": "Resume the profile (passkey step-up)", "delete": "Remove access and ask its worker to delete cookies and site storage; report what is unconfirmed", "release": "Release a provider profile after a warning; the old browser may still run"}[action], spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}, Flags: flags}, run: func(ctx context.Context, inv *invocation) error { return changeBrowserProfile(ctx, inv, action) }})
	}
	register(&command{name: "browser profiles set", summary: "Rename a profile or choose its sites for the next session; widening asks for a passkey", spec: argv.Spec{Args: []argv.Arg{{Name: "profile", Required: true}}, Flags: []argv.Flag{
		{Name: "name", Kind: argv.String, Help: "new profile name"}, {Name: "hosts", Kind: argv.String, Help: "comma-separated host patterns, or * for all public sites"}, {Name: "no-browser", Kind: argv.Bool, Help: "paste a passkey code instead of opening the browser"},
	}}, run: func(ctx context.Context, inv *invocation) error { return changeBrowserProfile(ctx, inv, "set") }})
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

	if v := inv.str("worker"); v != "" {
		body.Worker = &v
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/browser-profiles", nil, body, fmt.Sprintf("Create browser profile %s: all public sites; existing connection permissions apply", body.Label))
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
		inv.note("This removes access and ends sessions. On its worker, cookies and site storage will be destroyed. Audit records and a deletion marker stay. Copies, snapshots and backups may remain. Data at a provider is kept there.")
		if !inv.flag("yes") {
			if !inv.env.StdinTTY {
				return clierr.Usage("pass --yes to confirm profile deletion")
			}
			inv.note("Delete profile %s? Type yes to continue:", v.Label)
			line, err := readLineContext(ctx, inv.env.Stdin)
			if err != nil {
				return err
			}
			if strings.TrimSpace(line) != "yes" {
				return clierr.Usage("profile deletion was not confirmed")
			}
		}
		hdr, err := inv.stepUp(ctx, s, http.MethodDelete, "/v1/browser-profiles/{profile}", params, nil, "Delete browser profile "+v.Label)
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
	case "release":
		if !inv.flag("accept_risk") || inv.str("run") == "" {
			return clierr.Usage("the old browser may still run; two browsers may overwrite or mix the profile's state; use --run from profiles show and --accept-risk")
		}
		body := api.ReleaseBrowserProfileJSONRequestBody{Run: inv.str("run"), AcceptRisk: true}
		hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/browser-profiles/{profile}/release", params, body, "Release "+v.Label+": the old browser may still run and overwrite its state")
		if err != nil {
			return err
		}
		r, err := s.admin().ReleaseBrowserProfileWithResponse(ctx, ref, &api.ReleaseBrowserProfileParams{KelsoStepUp: &hdr}, body)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		return inv.print(r.JSON200, browserProfileColumns)
	}
	body := api.UpdateBrowserProfileJSONRequestBody{}
	switch action {
	case "pause":
		body.Paused = new(true)
	case "resume":
		body.Paused = new(false)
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
	if body.Hosts != nil {
		inv.note("The sites apply to the next session.")
	}
	return inv.print(r.JSON200, browserProfileColumns)
}
