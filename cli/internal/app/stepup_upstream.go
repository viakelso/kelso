package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// stepUpUpstream is the step-up of a workspace that confirms through its identity provider (ADR-0027 §2.6): the
// CLI creates a confirmation challenge bound to the request's hash, hands it to the browser (the same page as a
// passkey hand-off, <base>/step-up/{id}, where the user's own web session starts the round trip at the provider),
// polls GET /v1/confirm/{id}, and once it is confirmed returns the upstream form of the Kelso-Step-Up header,
// {challenge_id, method: "upstream"}, which the gateway spends against the request's hash. A floor action (the floor
// passkey on) needs the user's passkey too, on the same page after the provider.
func (inv *invocation) stepUpUpstream(ctx context.Context, s *session, hash string, sreq api.StepUpRequest, shown string) (string, error) {
	r, err := s.admin().CreateConfirmationWithResponse(ctx, api.CreateConfirmationJSONRequestBody{
		Purpose: api.ConfirmRequestPurposeStepUp, Reference: hash, Request: &sreq})
	if err := check(r, err, http.StatusOK); err != nil {
		return "", err
	}
	ch := r.JSON200
	floor := ch.Floor != nil && *ch.Floor
	link := s.client.BaseURL() + "/step-up/" + url.PathEscape(ch.ChallengeId)
	then := ""
	if floor {
		then = ", then your passkey on the same page"
	}
	inv.note("Confirm at your identity provider%s: %s\n  %s", then, output.Clean(shown), link)
	if inv.env.StdoutTTY || inv.env.StdinTTY {
		inv.qr(link)
	}
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(link)
	}
	deadline := ch.ExpiresAt
	if deadline.IsZero() {
		deadline = inv.env.Now().Add(5 * time.Minute)
	}
	halfway := false
	for {
		if err := inv.env.Sleep(ctx, 2*time.Second); err != nil {
			return "", err
		}
		st, err := s.admin().GetConfirmationWithResponse(ctx, ch.ChallengeId)
		if err := check(st, err, http.StatusOK); err != nil {
			var p *kelso.Problem
			if errors.As(err, &p) && p.Code == "not_found" && !s.client.HasTopLevel(ctx, kelso.ResourceAPI) {
				return "", clierr.New("step_up_required", clierr.ExitDenied, "the top-level sign-in expired before the step-up finished",
					"run kelso login --admin again, then retry")
			}
			return "", err
		}
		if st.JSON200.ChallengeId != ch.ChallengeId {
			return "", kelso.ErrStepUpMismatch
		}
		switch st.JSON200.Status {
		case api.ConfirmStatusStatusConfirmed:
			raw, err := json.Marshal(api.StepUpUpstreamAssertion{ChallengeId: ch.ChallengeId, Method: api.StepUpUpstreamAssertionMethodUpstream})
			if err != nil {
				return "", err
			}
			return base64.RawURLEncoding.EncodeToString(raw), nil
		case api.ConfirmStatusStatusUpstreamOk:
			if !halfway {
				halfway = true
				inv.note("Confirmed at your identity provider; now confirm with your passkey on the same page.")
			}
		case api.ConfirmStatusStatusDenied:
			return "", clierr.New("step_up_denied", clierr.ExitDenied, "the confirmation was denied in the browser; nothing was changed",
				"if you didn't run this command, sign out the device that did (kelso devices list, kelso devices revoke) and tell your administrator")
		case api.ConfirmStatusStatusExpired:
			return "", clierr.New("step_up_required", clierr.ExitDenied, "the confirmation expired", "run the command again")
		}
		if !inv.env.Now().Before(deadline) {
			return "", clierr.New("step_up_required", clierr.ExitDenied, "the confirmation was not completed", "run the command again")
		}
	}
}
