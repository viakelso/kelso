package app

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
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
	browserStop  = 10 * time.Second
	browserDrain = 100 * time.Millisecond
)

func init() {
	register(&command{
		name:  "browser open",
		usage: "[profile] [flags] [-- command [args...]]",
		summary: "Open a browser profile, run a command with the browser's address in " + browserVars[0] + ", and close the browser " +
			"when it ends. Waits for a person's approval and for its turn. Without a command, prints its private address; close it with kelso browser close" + browserPlatformHelp,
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
			if info.Mode().IsRegular() {
				warning, err := browserOutputPermissions(info.Mode(), runtime.GOOS)
				if err != nil {
					return err
				}
				if warning != "" {
					inv.note("%s", warning)
				}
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
	unlock, err := inv.lockBrowser(s, profile)
	if err != nil {
		return err
	}
	defer unlock()
	if len(command) > 0 {
		inv.env.Stderr = browserDiagnostics{ctx: ctx, out: inv.env.Stderr, mu: new(sync.Mutex)}
	}
	r, err := s.api().OpenBrowserSessionWithResponse(ctx, body)
	if err := check(r, err, http.StatusOK); err != nil {
		e := clierr.From(err)
		if e.Code == string(problem.NotFound) && e.Detail == "browser profile" {
			e.Hint = "ask your user for an accessible browser profile, or have them make one with kelso browser profiles create NAME; kelso browser setup installs a worker when they need one"
		} else if hint := browserOff[e.Detail]; e.Code == string(problem.Conflict) && hint != "" {
			e.Hint = hint
		}
		return e
	}
	unlockSession, err := inv.browserLock(s, "session:"+r.JSON200.Id)
	if err != nil {
		return err
	}
	defer unlockSession()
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
		if s.needsRelay(address) {
			inv.note("a tool may not know this gateway's certificate and refuse it. Run the tool as a command behind -- instead: there kelso checks the gateway for it.")
		}
		if err := output.Write(inv.env.Stdout, inv.mode, openBrowser{Session: b.Id, Profile: b.Profile, EndsBy: b.EndsBy, URL: address}, openBrowserColumns, inv.fields); err != nil {
			inv.leaveBrowser(ctx, s, b.Id)
			return err
		}
		return nil
	}
	after := []func(){func() { inv.leaveBrowser(ctx, s, b.Id) }}
	if s.needsRelay(address) {
		tool, stop, err := browserRelay(ctx, s.trust, address)
		if err != nil {
			inv.leaveBrowser(ctx, s, b.Id)
			return err
		}
		inv.secrets = append(inv.secrets, tool)
		address, after = tool, append([]func(){stop}, after...)
		if environ := inv.env.Environ; environ != nil {
			inv.env.Environ = func() []string { return withoutProxy(environ(), runtime.GOOS) }
		}
	}
	return inv.runWithBrowser(ctx, command, address, after...)
}

// browserOff is the remedy for each text with which the gateway refuses a profile that is off (offText in
// gateway/internal/browsers). Resuming the profile doesn't help when its worker is paused.
var browserOff = map[string]string{
	"the browser profile is off":                      "this browser profile is paused; ask its manager to resume it with kelso browser profiles resume NAME",
	"the browser profile's worker is paused":          "the profile itself is ready, but the worker it runs on is paused; ask the worker's owner or a workspace owner or admin to choose Resume on the Browser profiles page in kelso",
	"the browser profile's worker waits for approval": "the worker that this profile runs on waits until a person approves it in kelso; ask the worker's owner or a workspace owner or admin",
	"the browser profile's worker was withdrawn":      "this profile can't be opened any more, because its worker was withdrawn in kelso; ask your user to make a new profile on an active worker with kelso browser profiles create NAME, and to sign in there",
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
	return "waiting for its turn and for the browser to start. Its worker may be busy with other browsers; if it stays here, ask your user to check the worker"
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
	e.Detail = endText(reason)
	if browserOffReason[reason] != "" { // a new request is refused with whichever of the two it is, and who can end it
		e.Hint = "run the same command again to hear whether it can be opened, and who can change that"
	}
	return e
}

// browserOffReason is what the end reasons mean whose words alone don't say it.
var browserOffReason = map[string]string{
	"host_off":    "its worker was paused or withdrawn",
	"profile_off": "the profile was paused or removed",
}

func endText(reason string) string {
	return cmp.Or(browserOffReason[reason], strings.ReplaceAll(reason, "_", " "))
}

// runWithBrowser runs the command. Its exit code is the result.
func (inv *invocation) runWithBrowser(ctx context.Context, command []string, url string, after ...func()) error {

	cmd := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // G204: the caller's own command
	diagnostics, child, err := os.Pipe()
	if err != nil {
		for _, fn := range after {
			fn()
		}
		return err
	}
	defer diagnostics.Close()
	defer child.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inv.env.Stdin, inv.env.Stdout, child
	if inv.env.Environ != nil {
		cmd.Env = slices.DeleteFunc(slices.Clone(inv.env.Environ()), func(kv string) bool { name, _, _ := strings.Cut(kv, "="); return slices.Contains(browserVars, name) })
	}
	for _, name := range browserVars {
		cmd.Env = append(cmd.Env, name+"="+url)
	}
	stop := browserProcess(cmd, browserHasTerminal())
	cmd.WaitDelay = browserStop

	out := inv.env.Stderr
	if _, ok := out.(browserDiagnostics); !ok {
		out = browserDiagnostics{ctx: ctx, out: out, mu: new(sync.Mutex)}
	}
	log := browserLog{out: out, secret: []byte(url)}
	started := time.Now()
	var reading atomic.Int64
	var pipeClosed atomic.Bool
	copied := make(chan error, 1)
	go func() {
		defer diagnostics.Close()
		buf := make([]byte, 32<<10)
		for {
			reading.Store(int64(time.Since(started)) + 1)
			n, err := diagnostics.Read(buf)
			reading.Store(0)
			if n > 0 {
				if _, e := log.Write(buf[:n]); e != nil {
					copied <- e
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) || pipeClosed.Load() && errors.Is(err, os.ErrClosed) {
					err = log.flush()
				}
				copied <- err
				return
			}
		}
	}()
	err = cmd.Start()
	_ = child.Close()
	if err == nil {
		err = cmd.Wait()
	}
	// The browser closes as soon as the command ends, before descendants or a slow diagnostic reader finish.
	for _, fn := range after {
		fn()
	}
	if ctx.Err() != nil {
		stop()
	}

	var outputErr error
	idle := time.NewTicker(browserDrain)
	defer idle.Stop()
drain:
	for {
		select {
		case outputErr = <-copied:
			break drain
		case <-idle.C:
			since := reading.Load()
			// A slow destination is never a silent pipe: its write has no idle deadline.
			if ctx.Err() != nil || since > 0 && time.Since(started)-time.Duration(since-1) >= browserDrain {
				pipeClosed.Store(true)
				_ = diagnostics.Close()
				outputErr = <-copied
				break drain
			}
		}
	}
	if outputErr != nil {
		_, _ = io.WriteString(out, "command diagnostics may be incomplete: the output could not be written\n")
	}
	var ex *exec.ExitError
	switch {
	case err == nil:
		if outputErr != nil {
			return clierr.New("output_failed", clierr.ExitOther, "the command's diagnostics could not be delivered completely", "")
		}
		return nil
	case errors.As(err, &ex) && ex.ExitCode() > 0:
		return exitStatus(ex.ExitCode())
	}
	return clierr.New("command_failed", clierr.ExitOther, "the command "+command[0]+" did not end by itself: "+err.Error(), "")
}

// Diagnostics keep normal backpressure. Once cancelled, an abandoned destination cannot hold the wrapper open.
type browserDiagnostics struct {
	ctx context.Context
	out io.Writer
	mu  *sync.Mutex
}

func (w browserDiagnostics) Write(p []byte) (int, error) {
	if w.out == nil {
		return len(p), nil
	}
	done := make(chan error, 1)
	data := bytes.Clone(p)
	go func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		n, err := w.out.Write(data)
		if n != len(data) && err == nil {
			err = io.ErrShortWrite
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return 0, err
		}
		return len(p), nil
	case <-w.ctx.Done():
		select {
		case err := <-done:
			if err != nil {
				return 0, err
			}
			return len(p), nil
		case <-time.After(browserDrain):
			return 0, io.ErrClosedPipe
		}
	}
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
	pending := w.pending
	w.pending = nil
	public := 0
	if u, err := url.Parse(string(w.secret)); err == nil {
		public = len(u.Scheme) + 3
		if strings.HasPrefix(string(w.secret), u.Scheme+"://"+u.Host) {
			public += len(u.Host)
		}
	}
	if len(pending) <= public {
		_, err := w.out.Write(pending)
		return err
	}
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
				why = ": " + endText(*b.EndReason)
			}
			inv.note("the browser session ended before the command did%s", why)
			return
		}
	}
	r, err := s.api().CloseBrowserSessionWithResponse(ctx, id, &api.CloseBrowserSessionParams{OnlyWithoutPerson: new(true)})
	if err := check(r, err, http.StatusNoContent); err != nil {
		if slices.Contains([]string{"unauthenticated", "session_ended"}, clierr.From(err).Code) { // a close command would be refused too
			inv.note("this login has ended, so the command lost its browser: kelso closes the browsers of a login that has ended")
			return
		}
		inv.note("the browser session may still be open (%v): kelso browser close %s", err, id)
	}
}

func runBrowserClose(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().CloseBrowserSessionWithResponse(ctx, inv.str("session"), nil)
	return check(r, err, http.StatusNoContent)
}

// lockBrowser keeps one live wrapper responsible for an identical local request. Only hashes go into filenames.
func (inv *invocation) lockBrowser(s *session, profile string) (func(), error) {
	return inv.browserLock(s, profile+"\x00"+inv.str("purpose"))
}
func (inv *invocation) browserLock(s *session, key string) (func(), error) {
	meta, err := s.store.LoadMeta()
	if err != nil {
		return nil, err
	}
	if meta != nil {
		key = meta.LoginID + "\x00" + key
	}
	sum := sha256.Sum256([]byte(key))
	ctx, cancel := context.WithCancel(inv.ctx)
	cancel()
	unlock, err := config.Lock(ctx, filepath.Join(s.store.Dir, "browser-"+hex.EncodeToString(sum[:])+".lock"))
	if errors.Is(err, context.Canceled) {
		return nil, clierr.New("browser_running", clierr.ExitRetry, "this browser request is already running here", "use another purpose to ask for a session of its own; an identical retry can resume once this wrapper has ended")
	}
	return unlock, err
}

func browserOutputPermissions(mode os.FileMode, platform string) (string, error) {
	if platform == "windows" {
		return "whoever can read the output file can use the browser; this CLI cannot verify its Windows access rights", nil
	}
	if mode.Perm()&0077 != 0 {
		return "", clierr.New("usage", clierr.ExitUsage, "the browser address needs a private file (mode 0600), a pipe or a terminal",
			"make the output file private with chmod 600, or run a command after -- to pass the address through its environment")
	}
	return "", nil
}
