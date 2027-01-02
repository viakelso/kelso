package app

import (
	"context"
	"io"
	"maps"
	"net/http"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/gwtrust"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// browserSetupLogin signs the person in for setup, through the ordinary login flows: this machine as a device when it isn't
// one yet, then, with the installer's public gateway details, the top level. The gateway gives the top level only to a
// signed-in device, and says so only after the browser step.
func (inv *invocation) browserSetupLogin(ctx context.Context) error {
	if inv.str("gateway") == "" {
		if inv.str("gateway_identity") != "" || inv.flag("tls_binding_only") {
			return clierr.Usage("--gateway-identity and --tls-binding-only need --gateway on browser setup")
		}
		if !inv.env.StdinTTY {
			return nil // topLevel names the command
		}
		s, err := inv.open()
		if err != nil || s.client.HasTopLevel(ctx, kelso.ResourceAPI) || !signedOut(ctx, s) {
			return err
		}
		if err := inv.setupDeviceLogin(ctx); err != nil {
			return err
		}
		inv.resolved, inv.sess = nil, nil
		return nil
	}
	target, err := inv.setupLogin(false).loginTarget(ctx)
	if err != nil {
		return err
	}
	if inv.needsDeviceLogin(ctx, target) {
		if err := inv.setupDeviceLogin(ctx); err != nil {
			return err
		}
	}
	login := inv.setupLogin(true)
	if target, err = login.loginTarget(ctx); err != nil {
		return err
	}
	if err := runLogin(ctx, login); err != nil {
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

// setupLogin is this run as `kelso login`, or as `kelso login --admin` when top is set.
func (inv *invocation) setupLogin(top bool) *invocation {
	login := *inv
	login.env.Stdout = io.Discard
	result := *inv.res
	result.Values, result.Set = maps.Clone(inv.res.Values), maps.Clone(inv.res.Set)
	result.Values["admin"], result.Set["admin"] = top, true
	result.Values["remote"], result.Set["remote"] = top && inv.pastesCode(), true
	login.res = &result
	return &login
}

func (inv *invocation) setupDeviceLogin(ctx context.Context) error {
	login := inv.setupLogin(false)
	login.loginNote = "This machine isn't signed in to kelso. Setup asks for two confirmations in the browser: one for this machine, then one for the top-level sign-in."
	return runLogin(ctx, login)
}

// pastesCode reports whether the top-level sign-in of setup takes a pasted code: a browser on another machine, as over
// ssh, can't come back to this one.
func (inv *invocation) pastesCode() bool {
	return inv.flag("no_browser") ||
		inv.env.StdinTTY && (inv.env.Getenv("SSH_CONNECTION") != "" || inv.env.Getenv("SSH_TTY") != "")
}

// needsDeviceLogin reports whether target has no working sign-in at the gateway that the command names. What else is
// wrong, the login that follows says.
func (inv *invocation) needsDeviceLogin(ctx context.Context, target *loginTarget) bool {
	s, err := inv.openStoreWith(target.store, nil, nil)
	if err != nil {
		return slices.Contains([]string{"unauthenticated", "no_gateway_pin"}, clierr.From(err).Code)
	}
	return canonicalGateway(s.cfg.Gateway) != canonicalGateway(trimBase(inv.str("gateway"))) || signedOut(ctx, s)
}

// signedOut asks the gateway whether this device's sign-in still works. Another gateway at the same address knows none of
// its devices.
func signedOut(ctx context.Context, s *session) bool {
	r, err := s.api().GetMeWithResponse(ctx)
	if err = check(r, err, http.StatusOK); err == nil {
		return false
	}
	return slices.Contains([]string{"unauthenticated", string(problem.ReauthRequired), "invalid_grant", gwtrust.CodeIdentityChanged}, clierr.From(err).Code)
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
