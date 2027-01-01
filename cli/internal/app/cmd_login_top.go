package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// topLoginTimeout bounds the wait for the browser to come back.
const topLoginTimeout = 5 * time.Minute

// loginTop is `kelso login --admin`: the authorization code flow with PKCE at the top level (05 Access levels). The
// browser signs in to the gateway's web UI with a fresh passkey and comes back to a loopback listener (RFC 8252);
// the code is redeemed with the device's DPoP key and bound to it (dpop_jkt). The top access token is kept beside the
// device's and used only by the commands that need it (admin areas, deciding approvals): every other call, agent
// tokens and MCP keep running as the device. It asks for topScope; admin:audit only with --audit.
//
// The admin session lasts 15 minutes unless --ttl asks for longer; the consent page preselects that length (with
// --remote too) and the user may change it there, within the gateway's cap. A longer session's 15-minute access tokens are refreshed with
// the device's key until it ends.
//
// With --remote the browser may run on another machine (the CLI over SSH, 05 Access levels): the browser comes back
// to the gateway's own page (tokens.CopyCodePath), which shows the code and the state as one line for the user to
// paste here. The code is still bound to this device's DPoP key and PKCE verifier, so it is useless to anyone who
// sees it, and the consent still shows only for a request from one of the user's signed-in devices.
func (inv *invocation) loginTop(ctx context.Context, st config.Store, cfg *config.Config, ks config.Keystore, c *kelso.Client, disc *discovery) error {
	scope := inv.str("scope")
	if scope == "" {
		var err error
		if scope, err = topScope(); err != nil {
			return err
		}
	}
	if inv.flag("audit") && !slices.Contains(strings.Fields(scope), auditScope) {
		scope += " " + auditScope
	}
	ttl, err := adminTTL(inv.str("ttl"))
	if err != nil {
		return err
	}
	var (
		flow *kelso.CodeFlow
		cb   url.Values
	)
	if inv.flag("remote") {
		flow, cb, err = inv.topByPaste(ctx, c, scope, ttl)
	} else {
		flow, cb, err = inv.topByLoopback(ctx, c, scope, ttl)
	}
	if err != nil {
		return err
	}
	if err := c.FinishCodeFlow(ctx, flow, cb); err != nil {
		var oe *kelso.OAuthError
		switch {
		case errors.Is(err, kelso.ErrCodeFlowMismatch):
			if inv.flag("remote") {
				return clierr.New("gateway_mismatch", clierr.ExitDenied, "the pasted line answers another request", "paste the line the browser shows for this request; run `"+inv.topCommand(true)+"` again")
			}
			return clierr.New("gateway_mismatch", clierr.ExitDenied, "the browser came back with an answer for another request", "do not sign in; run `"+inv.topCommand(false)+"` again")
		case errors.As(err, &oe) && oe.Code == "access_denied":
			return clierr.New("access_denied", clierr.ExitDenied, "the top-level sign-in was refused", "")
		case errors.As(err, &oe) && oe.Code == "invalid_grant" && inv.flag("remote"):
			return clierr.New("expired", clierr.ExitRetry, "the code expired or was used already (it lasts a minute after the passkey confirmation)", "run `"+inv.topCommand(true)+"` again and paste the line soon after confirming")
		}
		return err
	}
	if err := st.Save(cfg); err != nil {
		return err
	}
	inv.sess = &session{store: st, cfg: cfg, tokens: st.Tokens(), ks: ks, client: c}
	r, err := c.AdminAPI().GetMeWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if err := inv.pinAfterLogin(ctx, st, cfg, disc, r.JSON200.Workspace); err != nil {
		return err
	}
	ends := "it lasts at most 15 minutes"
	granted := 15 * time.Minute
	if e := r.JSON200.SessionExpiresAt; e != nil {
		granted = e.Sub(inv.env.Now()).Round(time.Minute)
		ends = "it ends at " + e.Local().Format("15:04 MST") + " (in " + granted.String() + ")"
	}
	inv.note("Signed in to %s at the top level as %s; %s", cfg.Gateway, output.Clean(r.JSON200.Principal), ends)
	if why := shorterSession(ttl, granted, r.JSON200.SessionExpiresAt != nil); why != "" {
		inv.note("%s", why)
	}
	return inv.print(r.JSON200, nil)
}

// topCommand names the command that signs in at the top level, for what a person runs again: with remote, its form for a
// browser on another machine.
func (inv *invocation) topCommand(remote bool) string {
	name, paste := "kelso login --admin", " --remote"
	if inv.cmd != nil && inv.cmd.name == "browser setup" {
		name, paste = "kelso browser setup", " --no-browser"
	}
	if remote {
		return name + paste
	}
	return name
}

// shorterSession says why an admin session is shorter than --ttl asked for, or "" when it isn't: the length is the
// one chosen on the consent page, within the gateway's cap, and a gateway that gives no session end offers 15
// minutes only.
func shorterSession(asked, granted time.Duration, long bool) string {
	if asked == 0 || granted+time.Minute >= asked {
		return ""
	}
	why := "the length chosen on the consent page (it may not exceed the gateway's cap)"
	if !long {
		why = "this gateway offers admin sessions of 15 minutes only"
	}
	return "You asked for " + asked.String() + "; the session lasts " + granted.String() + ": " + why + "."
}

// adminTTL reads --ttl: a duration from a minute to a day (the gateway's cap is at most 24h, by default 8h), whole
// seconds; 0 when not given.
func adminTTL(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute || d > 24*time.Hour || d%time.Second != 0 {
		return 0, clierr.Usage("--ttl takes a duration from 1m to 24h, like 1h or 8h")
	}
	return d, nil
}

// askTTL adds the session length to the authorization request (kelso_ttl, seconds).
func askTTL(flow *kelso.CodeFlow, ttl time.Duration) {
	if ttl > 0 {
		flow.AddParam("kelso_ttl", strconv.Itoa(int(ttl/time.Second)))
	}
}

// topByLoopback runs the browser part of the top-level login with a loopback listener (RFC 8252).
func (inv *invocation) topByLoopback(ctx context.Context, c *kelso.Client, scope string, ttl time.Duration) (*kelso.CodeFlow, url.Values, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, clierr.New("unavailable", clierr.ExitOther, "cannot listen on a loopback port for the browser", "use `"+inv.topCommand(true)+"` and paste the code")
	}
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	flow, err := c.StartCodeFlow(redirect, kelso.ResourceAPI, scope, kelso.LevelTop)
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	askTTL(flow, ttl)
	got := make(chan url.Values, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		// Answer the browser first: the listener closes as soon as the answer is handed on.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(doneText))) // complete once flushed, not chunked
		_, _ = w.Write([]byte(doneText))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case got <- r.URL.Query():
		default: // only the first answer counts
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	inv.note("To sign in at the top level, confirm with your passkey in the browser:\n  %s", output.Clean(flow.URL))
	if inv.env.Getenv("SSH_CONNECTION") != "" || inv.env.Getenv("SSH_TTY") != "" {
		inv.note("This looks like an SSH session: a browser on another machine cannot reach this machine's loopback port. Press Ctrl-C and run `%s` to paste the code instead.", inv.topCommand(true))
	}
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(flow.URL)
	}
	wctx, cancel := context.WithTimeout(ctx, topLoginTimeout)
	defer cancel()
	select {
	case cb := <-got:
		return flow, cb, nil
	case <-wctx.Done():
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, clierr.New("timeout", clierr.ExitRetry, "the browser did not come back", "run `"+inv.topCommand(false)+"` again, or `"+inv.topCommand(true)+"` when the browser is on another machine")
	}
}

// topByPaste runs the browser part of the top-level login with the gateway's copy-the-code page: the user opens the
// URL on any machine, confirms with a passkey and pastes the line the page shows, `<code>.<state>`.
func (inv *invocation) topByPaste(ctx context.Context, c *kelso.Client, scope string, ttl time.Duration) (*kelso.CodeFlow, url.Values, error) {
	flow, err := c.StartCodeFlow(c.BaseURL()+copyCodePath, kelso.ResourceAPI, scope, kelso.LevelTop)
	if err != nil {
		return nil, nil, err
	}
	askTTL(flow, ttl)
	// The gateway takes the copy-the-code redirect only for a request this device started, as itself, minutes ago:
	// the ticket records that, and where from, for the consent page (05 Access levels).
	r, err := c.API().StartRemoteSignInWithResponse(ctx, api.StartRemoteSignInJSONRequestBody{CodeChallenge: flow.Challenge()})
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, nil, err
	}
	flow.AddParam("kelso_ticket", r.JSON200.Ticket)
	inv.note("To sign in at the top level, open this URL in a browser on any machine within 10 minutes, confirm with your passkey, and paste the line the page shows:\n  %s", output.Clean(flow.URL))
	inv.note("The consent page must show the check %s. If it shows another, or you did not just run this command yourself, deny it.", output.Clean(r.JSON200.Check))
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(flow.URL) // a browser here, if there is one; the line pasted is the same
	}
	wctx, cancel := context.WithTimeout(ctx, topLoginTimeout)
	defer cancel()
	if inv.env.StdinTTY {
		_, _ = fmt.Fprint(inv.env.Stderr, "Code: ")
	}
	line, err := readLineContext(wctx, inv.env.Stdin)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, clierr.New("timeout", clierr.ExitRetry, "no code was pasted", "run `"+inv.topCommand(true)+"` again")
	}
	// The state is base64url, so the last dot separates it from the code.
	line = strings.TrimSpace(line)
	dot := strings.LastIndexByte(line, '.')
	code, state := line[:max(dot, 0)], line[dot+1:]
	if dot < 0 || code == "" || state == "" {
		return nil, nil, clierr.New("usage", clierr.ExitUsage, "that is not the line the browser shows", "paste the whole line, code.state; run `"+inv.topCommand(true)+"` again")
	}
	// iss is this gateway by construction: the page that showed the line is on its origin, checks iss against it,
	// and the code can be redeemed only here (RFC 9207's mix-up defence is the page's check, not FinishCodeFlow's).
	return flow, url.Values{"code": {code}, "state": {state}, "iss": {c.BaseURL()}}, nil
}

// doneText is the loopback listener's answer to the browser.
const doneText = "kelso: you can close this window and return to the terminal.\n"

// copyCodePath is the gateway's copy-the-code page (tokens.CopyCodePath in the gateway).
const copyCodePath = "/cli/code"
