package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Registered app clients (ADR-0031): an admin registers an app, a user consents to it for some connections, and the
// app then acts for that user with narrow tokens. `kelso apps` is the user's side (the apps they connected, and
// revoking one); `kelso admin apps` is the registration, which needs the top level and, for registering or
// changing, a passkey step-up.

// The values the OpenAPI document allows.
var (
	automationValues = []string{string(api.Interactive), string(api.Automated)}
	taintValues      = []string{string(api.TaintNone), string(api.TaintBase), string(api.TaintHigh)}
	levelValues      = []string{string(api.Standard), string(api.Reviewer), string(api.Top)}
	grantValues      = []string{string(api.AppGrantAuthorizationCode), string(api.AppGrantRefreshToken),
		string(api.AppGrantUrnIetfParamsOauthGrantTypeTokenExchange)}
)

// scopeAgentsMint lets an app mint agents; it needs a mint taint floor (23 Taint).
const scopeAgentsMint = "agents:mint"

func init() {
	appArg := []argv.Arg{{Name: "app", Required: true}}
	register(&command{
		name:     "apps list",
		summary:  "List the apps you connected: the scopes and connections you consented to",
		examples: []string{"kelso apps list", "kelso apps list --json"},
		run:      runMyAppsList,
	})
	register(&command{
		name: "apps revoke",
		summary: "Revoke an app's access for you: its tokens end, and its watches and subscriptions " +
			"are deleted with their queued events",
		examples: []string{"kelso apps revoke app_…", "kelso apps revoke app_… --json"},
		spec:     argv.Spec{Args: appArg},
		run:      runMyAppRevoke,
	})

	registration := []argv.Flag{
		{Name: "automation", Kind: argv.String, Values: automationValues, Help: "interactive: no model reads content " +
			"under the app's own token (people click; agents get their own tokens); automated: a model may. You attest it"},
		{Name: "mint-taint-floor", Kind: argv.String, Values: taintValues, Help: "the lowest taint of an agent the app " +
			"mints; required with the agents:mint scope"},
		{Name: "scopes", Kind: argv.List, Help: "the scopes the app may ask for"},
		{Name: "grants", Kind: argv.List, Values: grantValues, Help: "the OAuth grants the app may use"},
		{Name: "redirect-uris", Kind: argv.List, Help: "the app's exact redirect URIs"},
		{Name: "jwks-url", Kind: argv.String, Help: "an https URL serving the app's public keys"},
		{Name: "jwks", Kind: argv.JSON, Help: "the app's public key set inline, for an app on your own network"},
		{Name: "level", Kind: argv.String, Values: levelValues, Help: "the highest access level of the app's tokens"},
		{Name: "signed-approval-decisions", Kind: argv.String, Values: []string{"on", "off"}, Help: "on: the app may " +
			"approve and reject held calls of the person it acts for with a decision signed by its registered key, after " +
			"its own step-up (docs/design/35-client-approvals.md); give it with the approvals:decide scope, and " +
			"approvals:read_all for every approval the person may decide, not only the app's own requests. Off by " +
			"default; turning it on widens the app"},
		{Name: "approval-max-age", Kind: argv.Int, Help: "seconds a signed decision and its step-up may be old " +
			"(0: the default, 300); raising it widens the app"},
		{Name: "without-agent", Kind: argv.String, Values: []string{"on", "off"}, Help: "on: you state that no AI agent or " +
			"model is behind the app, so a service that lets agents in by another way treats it as an ordinary program. kelso can't " +
			"check it; it stays until an admin takes it back; needs --automation interactive. Off by default; turning it on widens the app"},
		{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
	}
	register(&command{
		name:     "admin apps list",
		summary:  "List registered apps (scope admin:apps)",
		examples: []string{"kelso admin apps list", "kelso admin apps list --json"},
		run:      runAppsList,
	})
	register(&command{
		name: "admin apps add",
		summary: "Register an app that acts for users (admin:apps, passkey step-up); --automation is required and has " +
			"no default",
		examples: []string{
			"kelso admin apps add --name board --automation interactive --scopes events:watch,events:read " +
				"--redirect-uris https://board.example/cb --jwks-url https://board.example/jwks.json",
			"kelso admin apps add --name board --automation interactive --scopes events:read,agents:mint " +
				"--mint-taint-floor base --grants authorization_code,refresh_token,urn:ietf:params:oauth:grant-type:token-exchange " +
				`--redirect-uris https://board.example/cb --jwks '{"keys":[{"kty":"EC","crv":"P-256","x":"…","y":"…"}]}'`,
		},
		spec: argv.Spec{Flags: append([]argv.Flag{
			{Name: "name", Kind: argv.String, Required: true, Help: "the app's name, shown to users when they consent"},
		}, registration...)},
		run: runAppAdd,
	})
	register(&command{
		name:     "admin apps show",
		summary:  "Show one registered app",
		examples: []string{"kelso admin apps show app_…", "kelso admin apps show app_… --json"},
		spec:     argv.Spec{Args: appArg},
		run:      runAppShow,
	})
	register(&command{
		name: "admin apps change",
		summary: "Change an app's registration; a widening asks for a passkey step-up (interactive from automated, a " +
			"lower floor, more scopes, grants or redirect URIs, new keys, client approvals or without-agent on, or a longer max age), a " +
			"narrowing doesn't",
		examples: []string{
			"kelso admin apps change app_… --mint-taint-floor high",
			"kelso admin apps change app_… --scopes events:read --status active",
			"kelso admin apps change app_… --signed-approval-decisions on --scopes ops:write,approvals:wait,approvals:decide,approvals:read_all",
		},
		spec: argv.Spec{Args: appArg, Flags: append([]argv.Flag{
			{Name: "name", Kind: argv.String, Help: "the app's name"},
			{Name: "status", Kind: argv.String, Values: []string{"active", "disabled"}, Help: "enable or disable the app"},
		}, registration...)},
		run: runAppChange,
	})
	register(&command{
		name:     "admin apps disable",
		summary:  "Disable an app: every token of it ends, and its watches and subscriptions are deleted",
		examples: []string{"kelso admin apps disable app_…", "kelso admin apps disable app_… --json"},
		spec:     argv.Spec{Args: appArg},
		run:      runAppDisable,
	})
}

var appColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "STATUS", Path: "status"},
	{Header: "AUTOMATION", Path: "automation"}, {Header: "FLOOR", Path: "mint_taint_floor"},
	{Header: "SCOPES", Path: "scopes"}, {Header: "CHANGED BY", Path: "changed_by"},
}

var connectedAppColumns = []output.Column{
	{Header: "APP", Path: "app"}, {Header: "NAME", Path: "name"}, {Header: "SCOPES", Path: "scopes"},
	{Header: "CONNECTIONS", Path: "connections"}, {Header: "RULES", Path: "rules"},
	{Header: "SINCE", Path: "consented_at"},
}

// clientApprovalFlags reads --signed-approval-decisions and --approval-max-age (35 Client approvals); nil when not
// given.
func (inv *invocation) clientApprovalFlags() (*bool, *int) {
	signed := inv.onOff("signed_approval_decisions")
	var age *int
	if v, ok := inv.intFlag("approval_max_age"); ok {
		age = &v
	}
	return signed, age
}

// onOff reads a flag with the values on and off; nil when not given.
func (inv *invocation) onOff(name string) *bool {
	v := inv.str(name)
	if v == "" {
		return nil
	}
	on := v == "on"
	return &on
}

func (inv *invocation) appArg() (string, error) {
	id := inv.str("app")
	return id, checkID(appID, id, "app", "app_")
}

func runMyAppsList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().ListMyAppsWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200.Items, connectedAppColumns)
}

func runMyAppRevoke(ctx context.Context, inv *invocation) error {
	id, err := inv.appArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().RevokeMyAppWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	return inv.print(map[string]any{"app": id, "revoked": true}, nil)
}

func runAppsList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListAppsParams{}
	all := []api.App{}
	for {
		r, err := s.admin().ListAppsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > maxListed {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return inv.print(all, appColumns)
}

// listFlag returns a list flag and whether it was given.
func (inv *invocation) listFlag(field string) ([]string, bool) {
	v, _ := inv.res.Values[field].([]string)
	return v, inv.res.Set[field]
}

// checkJWKSURL refuses a --jwks-url that isn't an absolute https URL (the gateway checks it again).
func checkJWKSURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return clierr.Usage("--jwks-url takes an https URL, like https://app.example/jwks.json")
	}
	return nil
}

// jwksFlag returns --jwks as an object.
func (inv *invocation) jwksFlag() (*api.JSONObject, error) {
	if !inv.res.Set["jwks"] {
		return nil, nil
	}
	m, ok := inv.res.Values["jwks"].(map[string]any)
	if !ok {
		return nil, clierr.Usage("--jwks takes a JSON key set object")
	}
	o := api.JSONObject(m)
	return &o, nil
}

func grantsOf(v []string) []api.AppGrant {
	out := make([]api.AppGrant, len(v))
	for i, g := range v {
		out[i] = api.AppGrant(g)
	}
	return out
}

// floorHint explains the mint taint floor where it is required (23 Taint: granting agents:mint asks for it).
const floorHint = "an app with agents:mint needs --mint-taint-floor: an agent it mints starts at least at that taint, " +
	"whatever it was handed (none, base or high)"

func runAppAdd(ctx context.Context, inv *invocation) error {
	body := api.AppRegistration{Name: inv.str("name"), Automation: api.AppAutomation(inv.str("automation"))}
	if body.Automation == "" {
		return clierr.Usage("--automation is required: interactive (no model reads content under the app's token) or automated")
	}
	scopes, _ := inv.listFlag("scopes")
	if len(scopes) == 0 {
		return clierr.Usage("--scopes is required")
	}
	body.Scopes = scopes
	uris, _ := inv.listFlag("redirect_uris")
	if len(uris) == 0 {
		return clierr.Usage("--redirect-uris is required")
	}
	body.RedirectUris = uris
	grants, ok := inv.listFlag("grants")
	if !ok {
		grants = []string{string(api.AppGrantAuthorizationCode), string(api.AppGrantRefreshToken)}
	}
	body.Grants = grantsOf(grants)
	if f := inv.str("mint_taint_floor"); f != "" {
		t := api.Taint(f)
		body.MintTaintFloor = &t
	}
	if slices.Contains(scopes, scopeAgentsMint) && body.MintTaintFloor == nil {
		return clierr.Usage(floorHint)
	}
	if u := inv.str("jwks_url"); u != "" {
		if err := checkJWKSURL(u); err != nil {
			return err
		}
		body.JwksUrl = &u
	}
	jwks, err := inv.jwksFlag()
	if err != nil {
		return err
	}
	body.Jwks = jwks
	if (body.Jwks == nil) == (body.JwksUrl == nil) {
		return clierr.Usage("give the app's keys with exactly one of --jwks-url and --jwks")
	}
	if l := inv.str("level"); l != "" {
		lv := api.Level(l)
		body.Level = &lv
	}
	body.SignedApprovalDecisions, body.ApprovalMaxAge = inv.clientApprovalFlags()
	body.WithoutAgent = inv.onOff("without_agent")
	s, err := inv.open()
	if err != nil {
		return err
	}
	floor := "none set"
	if body.MintTaintFloor != nil {
		floor = string(*body.MintTaintFloor)
	}
	summary := fmt.Sprintf("Register app %q (%s, mint taint floor %s, scopes %s)", body.Name, body.Automation, floor,
		strings.Join(scopes, " "))
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/apps", nil, body, summary)
	if err != nil {
		return err
	}
	key := newIdempotencyKey()
	r, err := s.admin().RegisterAppWithResponse(ctx, &api.RegisterAppParams{IdempotencyKey: &key, KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	return inv.print(r.JSON201, appColumns)
}

func runAppShow(ctx context.Context, inv *invocation) error {
	id, err := inv.appArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetAppWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, appColumns)
}

func runAppChange(ctx context.Context, inv *invocation) error {
	id, err := inv.appArg()
	if err != nil {
		return err
	}
	var body api.AppPatch
	changed := false
	if inv.res.Set["name"] {
		n := inv.str("name")
		body.Name, changed = &n, true
	}
	if v := inv.str("automation"); v != "" {
		a := api.AppAutomation(v)
		body.Automation, changed = &a, true
	}
	if v := inv.str("mint_taint_floor"); v != "" {
		t := api.Taint(v)
		body.MintTaintFloor, changed = &t, true
	}
	if v, ok := inv.listFlag("scopes"); ok {
		body.Scopes, changed = &v, true
	}
	if v, ok := inv.listFlag("grants"); ok {
		g := grantsOf(v)
		body.Grants, changed = &g, true
	}
	if v, ok := inv.listFlag("redirect_uris"); ok {
		body.RedirectUris, changed = &v, true
	}
	if v := inv.str("jwks_url"); v != "" {
		if err := checkJWKSURL(v); err != nil {
			return err
		}
		body.JwksUrl, changed = &v, true
	}
	if body.Jwks, err = inv.jwksFlag(); err != nil {
		return err
	}
	if body.Jwks != nil && body.JwksUrl != nil {
		return clierr.Usage("give the app's keys with one of --jwks-url and --jwks, not both")
	}
	changed = changed || body.Jwks != nil
	if v := inv.str("level"); v != "" {
		lv := api.Level(v)
		body.Level, changed = &lv, true
	}
	if v := inv.str("status"); v != "" {
		st := api.AppPatchStatus(v)
		body.Status, changed = &st, true
	}
	body.SignedApprovalDecisions, body.ApprovalMaxAge = inv.clientApprovalFlags()
	body.WithoutAgent = inv.onOff("without_agent")
	changed = changed || body.WithoutAgent != nil || body.SignedApprovalDecisions != nil || body.ApprovalMaxAge != nil
	if !changed {
		return clierr.Usage("nothing to change: give at least one flag")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	cur, err := s.admin().GetAppWithResponse(ctx, id)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	if body.Scopes != nil && slices.Contains(*body.Scopes, scopeAgentsMint) && !slices.Contains(cur.JSON200.Scopes, scopeAgentsMint) &&
		body.MintTaintFloor == nil {
		return clierr.Usage(floorHint)
	}
	etag := cur.HTTPResponse.Header.Get("ETag")
	// The gateway asks for a step-up when the change widens the app (the step_up_required detail says how, and the
	// passkey page lists each item it adds); a narrowing (the setting off, scopes dropped) goes without.
	var out *api.App
	err = inv.stepUpIfAsked(ctx, s, http.MethodPatch, "/v1/admin/apps/{app}", map[string]string{"app": id}, body, etag,
		fmt.Sprintf("Change app %s (%q)", id, cur.JSON200.Name), func(hdr *string) error {
			params := &api.UpdateAppParams{KelsoStepUp: hdr}
			if etag != "" {
				params.IfMatch = &etag
			}
			r, err := s.admin().UpdateAppWithResponse(ctx, id, params, body)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			out = r.JSON200
			return nil
		})
	if err != nil {
		return err
	}
	return inv.print(out, appColumns)
}

func runAppDisable(ctx context.Context, inv *invocation) error {
	id, err := inv.appArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().DisableAppWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	return inv.print(map[string]any{"app": id, "disabled": true}, nil)
}
