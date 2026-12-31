package app

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// The confirmation settings (ADR-0027: passkey or upstream, the floor passkey, password-only sign-ins) and the team
// settings (the two-person rule). A change to the confirmation settings through the API is always held for a second
// owner or admin (kelso.settings.confirmations@1); turning the two-person rule off is held while it holds. Both exit 5
// with the approval.

var confirmSettingsColumns = []output.Column{{Header: "METHOD", Path: "method"}, {Header: "FLOOR PASSKEY", Path: "floor_passkey"},
	{Header: "PASSWORD ONLY", Path: "allow_password_only"}}

var teamSettingsColumns = []output.Column{{Header: "TWO-PERSON RULE", Path: "two_person"},
	{Header: "INVITE LIFETIME (S)", Path: "invite_ttl"}}

func init() {
	onOff := []string{"on", "off"}
	register(&command{
		name:     "settings confirmations show",
		summary:  "Show how the workspace confirms step-ups and approvals: passkey, its identity provider, or per person",
		examples: []string{"kelso settings confirmations show", "kelso settings confirmations show --json"},
		run:      runConfirmSettingsShow,
	})
	register(&command{
		name: "settings confirmations set",
		summary: "Change how confirmations work (step-up; always held for a second owner or admin, exit 5; with one " +
			"owner or admin, `kelso-gateway admin confirmations set` on the host). Settings not named keep their values",
		examples: []string{
			"kelso settings confirmations set --method upstream --floor-passkey on",
			"kelso settings confirmations set --method passkey",
			"kelso settings confirmations set --method per_person",
			"kelso settings confirmations set --allow-password-only on --acknowledge",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "method", Kind: argv.String, Values: []string{"passkey", "upstream", "per_person"},
				Help: "confirm with a passkey, at the identity provider, or per person (a passkey from anyone who has one, the provider from anyone without; each confirmation there proves acr_any/amr_any itself)"},
			{Name: "floor-passkey", Kind: argv.String, Values: onOff, Help: "floor actions confirmed at the identity provider need a passkey too"},
			{Name: "allow-password-only", Kind: argv.String, Values: onOff,
				Help: "accept a provider sign-in by password alone (needs --acknowledge: anyone with the password then confirms)"},
			{Name: "acknowledge", Kind: argv.Bool, Help: "acknowledge what --allow-password-only on costs"},
			noBrowser,
		}},
		run: runConfirmSettingsSet,
	})
	register(&command{
		name: "settings team show",
		summary: "Show the team settings: whether widening changes need a second owner or admin (the two-person rule), " +
			"and how long a new invite may stay open",
		examples: []string{"kelso settings team show", "kelso settings team show --json"},
		run:      runTeamSettingsShow,
	})
	register(&command{
		name: "settings team set",
		summary: "Change one team setting: the two-person rule, or the invite lifetime. Turning the rule off, or letting " +
			"invites stay open longer, is a step-up, held for a second owner or admin while the rule holds (exit 5)",
		examples: []string{"kelso settings team set --two-person on", "kelso settings team set --two-person off",
			"kelso settings team set --invite-ttl 72h"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "two-person", Kind: argv.String, Values: onOff, Help: "widening changes need a second owner or admin"},
			{Name: "invite-ttl", Kind: argv.String, Help: "how long a new invite may stay open (Go duration of at least 1m: 72h)"},
			noBrowser,
		}},
		run: runTeamSettingsSet,
	})
}

func runConfirmSettingsShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetConfirmationSettingsWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, confirmSettingsColumns)
}

func runConfirmSettingsSet(ctx context.Context, inv *invocation) error {
	method, floor, pwd := inv.str("method"), inv.str("floor_passkey"), inv.str("allow_password_only")
	if method == "" && floor == "" && pwd == "" {
		return clierr.Usage("name a setting to change: --method, --floor-passkey or --allow-password-only")
	}
	if pwd == "on" && !inv.flag("acknowledge") {
		return clierr.Usage("--allow-password-only on needs --acknowledge: a provider sign-in by password alone then confirms step-ups and approvals")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	// The PUT replaces every setting, and the gateway requires both booleans so that nothing is turned off by
	// omission: the ones not named are sent as they are now.
	cur, err := s.admin().GetConfirmationSettingsWithResponse(ctx)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	body := api.ConfirmationSettings{Method: cur.JSON200.Method, FloorPasskey: ptrTo(false), AllowPasswordOnly: ptrTo(false)}
	if cur.JSON200.FloorPasskey != nil {
		body.FloorPasskey = cur.JSON200.FloorPasskey
	}
	if cur.JSON200.AllowPasswordOnly != nil {
		body.AllowPasswordOnly = cur.JSON200.AllowPasswordOnly
	}
	var lines []string
	if method != "" {
		body.Method = api.ConfirmSetting(method)
		lines = append(lines, "confirm with "+map[string]string{"passkey": "a passkey", "upstream": "the identity provider",
			"per_person": "a passkey, or the provider for people without one"}[method])
	}
	if floor != "" {
		body.FloorPasskey = ptrTo(floor == "on")
		lines = append(lines, "floor passkey "+floor)
	}
	if pwd != "" {
		body.AllowPasswordOnly = ptrTo(pwd == "on")
		lines = append(lines, "password-only sign-ins "+pwd)
	}
	if inv.flag("acknowledge") {
		body.Acknowledged = ptrTo(true)
	}
	// The change is made over the settings just read: If-Match, which the step-up binds as expected_version, makes
	// one over settings that changed meanwhile a conflict.
	etag := cur.HTTPResponse.Header.Get("ETag")
	if etag == "" {
		return clierr.New("internal", clierr.ExitOther, "the gateway sent the confirmation settings without an ETag", "")
	}
	hdr, err := inv.stepUpIfMatch(ctx, s, http.MethodPut, "/v1/admin/settings/confirmations", nil, body, etag,
		"Change how confirmations work: "+strings.Join(lines, "; "))
	if err != nil {
		return err
	}
	r, err := s.admin().PutConfirmationSettingsWithResponse(ctx, &api.PutConfirmationSettingsParams{KelsoStepUp: &hdr, IfMatch: &etag}, body)
	if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
		return err
	}
	if r.JSON202 != nil {
		return inv.heldChange(r.JSON202)
	}
	return inv.print(r.JSON200, confirmSettingsColumns)
}

func runTeamSettingsShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetTeamSettingsWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if u := r.JSON200.TwoPersonUndecided; u != nil && *u {
		inv.note("The workspace has more than one owner or admin, and nobody has chosen whether a change that gives more " +
			"power needs a second one: kelso settings team set --two-person on, or off")
	}
	return inv.print(r.JSON200, teamSettingsColumns)
}

func runTeamSettingsSet(ctx context.Context, inv *invocation) error {
	// A PUT sets one setting (the gateway refuses both or neither).
	var body api.TeamSettings
	var shown string
	two, ttl := inv.str("two_person"), inv.str("invite_ttl")
	switch {
	case (two == "") == (ttl == ""):
		return clierr.Usage("give one of --two-person and --invite-ttl")
	case two != "":
		body.TwoPerson = ptrTo(api.TeamSettingsTwoPerson(two))
		shown = "Turn the two-person rule " + two
	default:
		d, err := time.ParseDuration(ttl)
		secs := int64(d / time.Second)
		if err != nil || d < time.Minute || secs > math.MaxInt32 { // the API's int32 seconds
			return clierr.Usage("--invite-ttl takes a Go duration of at least 1m (72h, 90m)")
		}
		body.InviteTtl = ptrTo(int32(secs)) //nolint:gosec // G115: at most MaxInt32, checked above
		shown = "Let new invites stay open up to " + d.String()
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	var out *api.TeamSettings
	var held *api.Approval
	err = inv.stepUpIfAsked(ctx, s, http.MethodPut, "/v1/admin/settings/team", nil, body, "",
		shown, func(hdr *string) error {
			r, err := s.admin().PutTeamSettingsWithResponse(ctx, &api.PutTeamSettingsParams{KelsoStepUp: hdr}, body)
			if err := check(r, err, http.StatusOK, http.StatusAccepted); err != nil {
				return err
			}
			out, held = r.JSON200, r.JSON202
			return nil
		})
	if err != nil {
		return err
	}
	if held != nil {
		return inv.heldChange(held)
	}
	return inv.print(out, teamSettingsColumns)
}
