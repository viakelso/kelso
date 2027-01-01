package app

import (
	"context"
	"io"
	"maps"
	"net/http"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/sdk/go/api"
)

// browserSetupLogin carries the installer's public gateway details through the ordinary login flow.
func (inv *invocation) browserSetupLogin(ctx context.Context) error {
	if inv.str("gateway") == "" {
		if inv.str("gateway_identity") != "" || inv.flag("tls_binding_only") {
			return clierr.Usage("--gateway-identity and --tls-binding-only need --gateway on browser setup")
		}
		return nil
	}
	login := *inv
	login.env.Stdout = io.Discard
	result := *inv.res
	result.Values, result.Set = maps.Clone(inv.res.Values), maps.Clone(inv.res.Set)
	result.Values["admin"], result.Set["admin"] = true, true
	result.Values["remote"], result.Set["remote"] = inv.flag("no_browser"), true
	login.res = &result
	target, err := login.loginTarget(ctx)
	if err != nil {
		return err
	}
	if err := runLogin(ctx, &login); err != nil {
		return err
	}
	if target.name != "" && (target.cfg.File.Profile[target.name] == nil || target.cfg.File.Profile[target.name].Gateway == "") {
		if err := login.afterLogin(target, login.sess.cfg.Gateway); err != nil {
			return err
		}
	}
	inv.resolved = nil
	// Reopen with the saved identity policy, including the transport used to check the join token.
	inv.sess = nil
	return nil
}

func (inv *invocation) waitForSignIn(ctx context.Context, s *session, host *api.BrowserHost) error {
	if host == nil || inv.flag("interrupt_sign_in") {
		return nil
	}
	said := false
	for {
		r, err := s.admin().GetBrowserHostWithResponse(ctx, host.Id)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		if r.JSON200.PersonSignIns == nil {
			return clierr.New("sign_in_count_unknown", clierr.ExitOther,
				"the gateway does not report current sign-ins; the worker keeps running: update the gateway first",
				"or use --interrupt-sign-in to update while a person may be signing in")
		}
		if *r.JSON200.PersonSignIns == 0 {
			return nil
		}
		if !said {
			inv.note("Waiting for a person to finish signing in and for the worker to confirm saving; Ctrl-C leaves the worker running. Use --interrupt-sign-in to end it instead.")
			said = true
		}
		if err := inv.env.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}
