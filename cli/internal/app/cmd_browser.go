package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Browsers for an agent (docs/design/38-browser-sessions.md, Opening).

// browserVars hold the browser's address for the command that `kelso browser open` runs. Playwright's MCP server reads the
// second one.
var browserVars = []string{"KELSO_BROWSER_URL", "PLAYWRIGHT_MCP_CDP_ENDPOINT"}

const (
	browserPoll = 2 * time.Second
	// browserStop is how long the command may take to stop, and how long the end of its session may take.
	browserStop = 10 * time.Second
)

func init() {
	register(&command{
		name:  "browser open",
		usage: "[profile] [flags] [-- command [args...]]",
		summary: "Open a browser profile, run a command with the browser's address in " + browserVars[0] + ", and close the browser " +
			"when it ends. Waits for a person's approval and for its turn. Without a command, prints its private address; close it with kelso browser close",
		examples: []string{
			`kelso browser open shop --purpose "check the invoices" -- node invoices.js`,
			`kelso browser open --purpose "check the invoices" --length 1h -- npx @playwright/mcp`,
			`kelso browser open shop --purpose "check the invoices" --json`,
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "profile"}, {Name: "command", Variadic: true}}, Flags: []argv.Flag{
			{Name: "purpose", Kind: argv.String, Required: true, Help: "what the browser is for; a person who is asked reads it"},
			{Name: "start-url", Kind: argv.String, Help: "the page to start with (default: a blank one)"},
			{Name: "length", Kind: argv.String, Help: "how long you may use it, 1m to 4h (default 30m)"},
			{Name: "timeout", Kind: argv.String, Help: "how long to wait for it (default 10m); exit 5 when it isn't ready by then"},
		}},
		run: runBrowserOpen,
	})
	register(&command{
		name:     "browser close",
		summary:  "End a browser session that you opened without a command, or take back the request for one",
		examples: []string{"kelso browser close brs_…", "kelso browser close brs_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "session", Required: true}}},
		run:      runBrowserClose,
	})
}

// openBrowser is what `kelso browser open` prints without a command. Leaving the command out asks for the address.
type openBrowser struct {
	Session string    `json:"session"`
	Profile string    `json:"profile"`
	EndsBy  *api.Time `json:"ends_by,omitempty"`
	URL     string    `json:"url"`
}

var openBrowserColumns = []output.Column{{Header: "SESSION", Path: "session"}, {Header: "PROFILE", Path: "profile"},
	{Header: "ENDS BY", Path: "ends_by"}, {Header: "URL", Path: "url"}}

// browserCommand is the profile and the command of `browser open`: what stands behind "--" is the command.
func (inv *invocation) browserCommand() (profile string, command []string, err error) {
	profile = inv.str("profile")
	command, _ = inv.res.Args["command"].([]string)
	i := slices.Index(inv.env.Args, "--")
	if i < 0 {
		if len(command) > 0 {
			return "", nil, clierr.Usage("write -- before the command to run")
		}
		return profile, nil, nil
	}
	behind := inv.env.Args[i+1:]
	switch before := len(command) + 1 - len(behind); {
	case len(behind) == 0:
		return "", nil, clierr.Usage("no command stands behind --")
	case before == 0: // the profile was left out, and the command's first word took its place
		profile = ""
	case before > 1:
		return "", nil, clierr.Usage("one profile at most stands before --")
	}
	return profile, behind, nil
}

func runBrowserOpen(ctx context.Context, inv *invocation) error {
	profile, command, err := inv.browserCommand()
	if err != nil {
		return err
	}
	if len(command) == 0 {
		if out, ok := inv.env.Stdout.(*os.File); ok {
			info, err := out.Stat()
			if err != nil {
				return clierr.Usage("cannot check the browser address output")
			}
			if info.Mode().IsRegular() && info.Mode().Perm()&0077 != 0 {
				return clierr.New("usage", clierr.ExitUsage, "the browser address needs a private file (mode 0600), a pipe or a terminal",
					"make the output file private with chmod 600, or run a command after -- to pass the address through its environment")
			}
		}
	}
	if len(command) > 0 { // before anybody is asked
		if _, err := exec.LookPath(command[0]); err != nil {
			return clierr.Usage("can't run " + command[0] + ": " + err.Error())
		}
	}
	limit, err := inv.timeout(10 * time.Minute)
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.OpenBrowserSessionJSONRequestBody{Purpose: inv.str("purpose")}
	for field, v := range map[**string]string{&body.Profile: profile, &body.StartUrl: inv.str("start-url"), &body.Length: inv.str("length")} {
		if v != "" {
			*field = &v
		}
	}
	r, err := s.api().OpenBrowserSessionWithResponse(ctx, body)
	if err := check(r, err, http.StatusOK); err != nil {
		e := clierr.From(err)
		if e.Code == string(problem.NotFound) && e.Detail == "browser profile" {
			e.Hint = "ask your user to set up a browser worker and a profile, or give this login access to an existing profile"
		} else if e.Code == string(problem.Conflict) && e.Detail == "the browser profile is off" {
			e.Hint = "ask your user to resume the browser profile and its worker before trying again"
		}
		return e
	}
	b, address, err := inv.awaitBrowser(ctx, s, *r.JSON200, limit)
	if err != nil {
		if ctx.Err() != nil {
			inv.leaveBrowser(ctx, s, r.JSON200.Id)
		}
		return err
	}
	inv.secrets = append(inv.secrets, address)
	if len(command) == 0 {
		inv.note("whoever has this address drives the browser: don't pass it on or write it down. A proxy in front of kelso logs it. "+
			"When you are done: kelso browser close %s", b.Id)
		if err := output.Write(inv.env.Stdout, inv.mode, openBrowser{Session: b.Id, Profile: b.Profile, EndsBy: b.EndsBy, URL: address}, openBrowserColumns, inv.fields); err != nil {
			inv.leaveBrowser(ctx, s, b.Id)
			return err
		}
		return nil
	}
	defer inv.leaveBrowser(ctx, s, b.Id)
	return inv.runWithBrowser(ctx, command, address)
}

// awaitBrowser waits until the agent can connect, and returns the address. It says on stderr what it waits for.
func (inv *invocation) awaitBrowser(ctx context.Context, s *session, b api.BrowserSession, limit time.Duration) (api.BrowserSession, string, error) {
	until, said := inv.env.Now().Add(limit), ""
	for {
		switch b.State {
		case api.BrowserSessionStateEnding, api.BrowserSessionStateEnded:
			return b, "", browserEnded(b)
		case api.BrowserSessionStateReady, api.BrowserSessionStateActive:
			r, err := s.api().GetBrowserSessionAddressWithResponse(ctx, b.Id)
			err = check(r, err, http.StatusOK)
			if err == nil {
				return b, r.JSON200.Url, nil
			}
			if e := clierr.From(err); e.Code != string(problem.Conflict) && e.Exit != clierr.ExitRetry { // it has changed just now
				return b, "", err
			}
		default:
			why := waitsFor(b)
			if b.State == api.BrowserSessionStateAsked && b.Approval != nil {
				why = "waiting for your user's decision: " + s.client.BaseURL() + "/approve/" + url.PathEscape(*b.Approval)
			}
			if why != said {
				inv.note("browser %s (%s): %s", b.Profile, b.Id, why)
				said = why
			}
		}
		if !inv.env.Now().Before(until) {
			inv.note("the browser isn't ready yet. The request stays: run the same command again to go on waiting, or take it back: kelso browser close %s", b.Id)
			return b, "", exitStatus(clierr.ExitApprovalPending)
		}
		if err := inv.env.Sleep(ctx, browserPoll); err != nil {
			return b, "", err
		}
		r, err := s.api().GetBrowserSessionWithResponse(ctx, b.Id)
		if err := check(r, err, http.StatusOK); err != nil {
			if ctx.Err() == nil && clierr.From(err).Exit == clierr.ExitRetry {
				continue
			}
			return b, "", err
		}
		b = *r.JSON200
	}
}

func waitsFor(b api.BrowserSession) string {
	switch {
	case b.State == api.BrowserSessionStateAsked:
		return "waiting for your user's decision"
	case b.State == api.BrowserSessionStatePerson:
		return "waiting until the person who uses it gives it back"
	case b.WaitsFor != nil:
		return "waiting: " + *b.WaitsFor
	}
	return "waiting for its turn and for the browser to start; if it stays here, ask your user to check its worker"
}

// browserEnded is the error for a session that ended before its agent had it.
func browserEnded(b api.BrowserSession) error {
	reason := ""
	if b.EndReason != nil {
		reason = *b.EndReason
	}
	exit := clierr.ExitOther
	if strings.HasPrefix(reason, "approval_") || slices.Contains([]string{"access_ended", "policy", "profile_off", "host_off", "provider_off", "workspace_closed"}, reason) {
		exit = clierr.ExitDenied
	}
	e := clierr.New("browser_ended", exit, "the browser session ended before you could use it", "")
	e.Reason = reason
	e.Detail = strings.ReplaceAll(reason, "_", " ")
	return e
}

// runWithBrowser runs the command. Its exit code is the result.
func (inv *invocation) runWithBrowser(ctx context.Context, command []string, url string) error {
	cmd := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // G204: the caller's own command
	log := &browserLog{out: inv.env.Stderr, secret: []byte(url)}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inv.env.Stdin, inv.env.Stdout, log
	if inv.env.Environ != nil {
		cmd.Env = slices.DeleteFunc(slices.Clone(inv.env.Environ()), func(kv string) bool {
			name, _, _ := strings.Cut(kv, "=")
			return slices.Contains(browserVars, name)
		})
	}
	for _, name := range browserVars {
		cmd.Env = append(cmd.Env, name+"="+url)
	}
	cmd.Cancel = func() error { // it may want to tidy up, too
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = browserStop
	err := cmd.Run()
	if flush := log.flush(); err == nil {
		err = flush
	}
	var ex *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ex) && ex.ExitCode() > 0:
		return exitStatus(ex.ExitCode())
	}
	return clierr.New("command_failed", clierr.ExitOther, "the command "+command[0]+" did not end by itself: "+err.Error(), "")
}

// browserLog keeps an endpoint out of a command's diagnostics, even when it arrives in separate writes.
// A possible prefix stays buffered so that a later write cannot complete a secret already partly logged.
type browserLog struct {
	out             io.Writer
	secret, pending []byte
}

func (w *browserLog) Write(p []byte) (int, error) {
	if w.out == nil {
		return len(p), nil
	}
	if len(w.secret) == 0 {
		return w.out.Write(p)
	}
	data := append(w.pending, p...)
	w.pending = nil
	for len(data) > 0 {
		if at := bytes.Index(data, w.secret); at >= 0 {
			if _, err := w.out.Write(data[:at]); err != nil {
				return 0, err
			}
			if _, err := io.WriteString(w.out, "***"); err != nil {
				return 0, err
			}
			data = data[at+len(w.secret):]
			continue
		}
		keep := min(len(data), len(w.secret)-1)
		for keep > 0 && !bytes.Equal(data[len(data)-keep:], w.secret[:keep]) {
			keep--
		}
		if _, err := w.out.Write(data[:len(data)-keep]); err != nil {
			return 0, err
		}
		w.pending = append(w.pending, data[len(data)-keep:]...)
		break
	}
	return len(p), nil
}

func (w *browserLog) flush() error {
	if len(w.pending) == 0 {
		return nil
	}
	w.pending = nil
	_, err := io.WriteString(w.out, "***")
	return err
}

// leaveBrowser ends the session once its command has ended, also after Ctrl-C. A person who has taken over keeps the browser.
func (inv *invocation) leaveBrowser(ctx context.Context, s *session, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), browserStop)
	defer cancel()
	if r, err := s.api().GetBrowserSessionWithResponse(ctx, id); check(r, err, http.StatusOK) == nil {
		switch b := r.JSON200; b.State {
		case api.BrowserSessionStatePerson:
			inv.note("a person took over the browser, so it stays open. Run the same command again: it goes on once they give it back")
			return
		case api.BrowserSessionStateEnding, api.BrowserSessionStateEnded:
			why := ""
			if b.EndReason != nil {
				why = ": " + strings.ReplaceAll(*b.EndReason, "_", " ")
			}
			inv.note("the browser session ended before the command did%s", why)
			return
		}
	}
	r, err := s.api().CloseBrowserSessionWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		inv.note("the browser session may still be open (%v): kelso browser close %s", err, id)
	}
}

func runBrowserClose(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().CloseBrowserSessionWithResponse(ctx, inv.str("session"))
	return check(r, err, http.StatusNoContent)
}
