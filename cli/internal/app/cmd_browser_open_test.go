package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
)

const shopSession = "brs_aaaaaaaaaaaaaaaaaaaaaaaaaa"

func shop(state gen.BrowserSessionState) gen.BrowserSession {
	return gen.BrowserSession{Id: shopSession, Profile: "shop", State: state, LengthS: 1800}
}

func browserHarness(t *testing.T, states ...gen.BrowserSession) *harness {
	t.Helper()
	h := newHarness(t)
	h.environ = os.Environ
	h.login()
	h.g.Browser.Answers, h.g.Browser.URL = states, "wss://kelso.example/v1/browser-sessions/x/cdp?token="+canary.New("browser")
	return h
}

// The command gets the address in its environment and nowhere else, and the browser doesn't outlive it. Its exit code is the
// answer: an agent would otherwise take a failed script for a success.
func TestBrowserOpenRunsACommand(t *testing.T) {
	asked := shop(gen.BrowserSessionStateAsked)
	asked.Approval = new("apr_one")
	h := browserHarness(t, asked, asked, shop(gen.BrowserSessionStateWaiting), shop(gen.BrowserSessionStateReady))
	h.g.Browser.NotYet = 1 // it can change between the two requests
	h.environ = func() []string { return append(os.Environ(), "KELSO_BROWSER_URL=an older one") }
	r := h.runIn("typed", "browser", "open", "shop", "--purpose", "check the invoices", "--length", "1h", "--",
		"sh", "-c", `[ -n "$KELSO_BROWSER_URL" ] && [ "$PLAYWRIGHT_MCP_CDP_ENDPOINT" = "$KELSO_BROWSER_URL" ] && echo "same $(cat)"; exit 7`)
	if r.code != 7 || r.out != "same typed\n" {
		t.Errorf("exit %d, %q, %s", r.code, r.out, r.err)
	}
	golden(t, "browser-open-wait", []byte(strings.ReplaceAll(r.err, h.g.URL(), "https://kelso.example")))
	canary.AssertAbsent(t, "command output", []byte(r.out+r.err))
	root, err := os.OpenRoot(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := root.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte(h.g.Browser.URL)) {
			t.Error("stored the browser address")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(r.err, "apr_one") != 1 || !strings.Contains(r.err, "/approve/apr_one") || !strings.Contains(r.err, "its turn") {
		t.Errorf("it says: %s", r.err)
	}
	b := h.g.Browser
	if len(b.Closed) != 1 || b.Closed[0] != shopSession {
		t.Errorf("closed: %v", b.Closed)
	}
	if a := b.Asked; len(a) != 1 || *a[0].Profile != "shop" || a[0].Purpose != "check the invoices" || *a[0].Length != "1h" || a[0].StartUrl != nil {
		t.Errorf("asked for %+v", a)
	}
}

// Without the profile's name the command's first word is not taken for one.
func TestBrowserOpenWithoutAProfile(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	if r := h.run("browser", "open", "--purpose", "look", "--", "echo", "--purpose", "mine"); r.code != 0 || r.out != "--purpose mine\n" {
		t.Errorf("exit %d, %q, %s", r.code, r.out, r.err)
	}
	if a := h.g.Browser.Asked; len(a) != 1 || a[0].Profile != nil || a[0].Purpose != "look" {
		t.Errorf("asked for %+v", a)
	}
}

// Nobody is asked for a browser that no command could use.
func TestBrowserOpenRefusesBeforeItAsks(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	for name, args := range map[string][]string{
		"no such command":        {"shop", "--purpose", "look", "--", "no-such-command-here"},
		"nothing behind it":      {"shop", "--purpose", "look", "--"},
		"a command without --":   {"shop", "echo", "--purpose", "look"},
		"two profiles":           {"shop", "bank", "--purpose", "look", "--", "echo"},
		"no purpose":             {"shop", "--", "echo"},
		"a timeout that is none": {"shop", "--purpose", "look", "--timeout", "soon", "--", "echo"},
	} {
		if r := h.run(append([]string{"browser", "open"}, args...)...); r.code != clierr.ExitUsage {
			t.Errorf("%s: exit %d, %s", name, r.code, r.err)
		}
	}
	if b := h.g.Browser; len(b.Asked)+b.Addresses+len(b.Closed) != 0 {
		t.Errorf("the gateway was asked: %+v", b)
	}
}

// Without a command the address is the result, and the browser stays until it is closed.
func TestBrowserOpenPrintsTheAddress(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	h.g.Browser.URL = "wss://kelso.example/x"
	r := h.run("browser", "open", "shop", "--purpose", "look")
	if m := r.json(t); r.code != 0 || m["session"] != shopSession || m["profile"] != "shop" || m["url"] != h.g.Browser.URL ||
		!strings.Contains(r.err, "kelso browser close "+shopSession) {
		t.Errorf("exit %d, %s, %s", r.code, r.out, r.err)
	}
	if len(h.g.Browser.Closed) != 0 {
		t.Error("it is closed at once")
	}
	if r := h.run("browser", "close", shopSession); r.code != 0 || len(h.g.Browser.Closed) != 1 {
		t.Errorf("close: exit %d, %s, %v", r.code, r.err, h.g.Browser.Closed)
	}
}

// Nothing runs without a browser. A request that still waits stays, or a person's yes would come to nothing.
func TestBrowserOpenWithoutABrowser(t *testing.T) {
	ended := func(reason string) gen.BrowserSession {
		b := shop(gen.BrowserSessionStateEnded)
		b.EndReason = &reason
		return b
	}
	for name, c := range map[string]struct {
		state gen.BrowserSession
		exit  int
		says  string
	}{
		"nobody has decided":     {shop(gen.BrowserSessionStateAsked), clierr.ExitApprovalPending, "waiting for your user's decision"},
		"a person has it":        {shop(gen.BrowserSessionStatePerson), clierr.ExitApprovalPending, "gives it back"},
		"the approval is denied": {ended("approval_denied"), clierr.ExitDenied, "approval denied"},
		"it broke down":          {ended("browser_failed"), clierr.ExitOther, "browser failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := browserHarness(t, shop(gen.BrowserSessionStateWaiting), c.state)
			h.clock = &fakeClock{now: time.Now()}
			r := h.run("browser", "open", "shop", "--purpose", "look", "--timeout", "10s", "--", "echo", "it ran")
			if r.code != c.exit || r.out != "" || !strings.Contains(r.err, c.says) {
				t.Errorf("exit %d, %q, %s", r.code, r.out, r.err)
			}
			if c.exit == clierr.ExitApprovalPending && !strings.Contains(r.err, "run the same command again") {
				t.Error("no way to resume the request was given")
			}
			if b := h.g.Browser; b.Addresses+len(b.Closed) != 0 {
				t.Errorf("%d addresses, closed: %v", b.Addresses, b.Closed)
			}
		})
	}
}

// A person who took over keeps the browser when the agent's command ends, and an agent whose session ended hears why.
func TestBrowserOpenAfterTheCommand(t *testing.T) {
	over := shop(gen.BrowserSessionStateEnded)
	over.EndReason = new("time_up")
	for says, state := range map[string]gen.BrowserSession{"a person took over": shop(gen.BrowserSessionStatePerson), "time up": over} {
		h := browserHarness(t, shop(gen.BrowserSessionStateReady), state)
		if r := h.run("browser", "open", "shop", "--purpose", "look", "--", "true"); r.code != 0 || !strings.Contains(r.err, says) {
			t.Errorf("%s: exit %d, %s", says, r.code, r.err)
		}
		if len(h.g.Browser.Closed) != 0 {
			t.Errorf("%s: closed", says)
		}
	}
}

// Ctrl-C stops the command and ends the session as well, or the next agent waits for a browser that nobody uses.
func TestBrowserOpenInterrupted(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	ctx, cancel := context.WithCancel(t.Context())
	env, out := h.env(), &started{cancel: cancel}
	code := Run(ctx, Env{Args: []string{"browser", "open", "--purpose", "look", "--", "sh", "-c", "echo up; exec sleep 60"}, Stdout: out, Stderr: out,
		Getenv: func(k string) string { return env[k] }, Environ: os.Environ, HTTPClient: h.httpClient()})
	if code == 0 || len(h.g.Browser.Closed) != 1 {
		t.Errorf("exit %d, closed: %v", code, h.g.Browser.Closed)
	}
}

// started cancels once the command says something.
type started struct{ cancel context.CancelFunc }

func (s *started) Write(p []byte) (int, error) { s.cancel(); return len(p), nil }

// Redirecting an address to a shared file must refuse before creating a browser or asking a person.
func TestBrowserAddressNeedsPrivateOutput(t *testing.T) {
	for _, mode := range []os.FileMode{0600, 0644} {
		t.Run(mode.String(), func(t *testing.T) {
			h := browserHarness(t, shop(gen.BrowserSessionStateReady))
			path := filepath.Join(t.TempDir(), "address")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, mode)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
			if err := f.Chmod(mode); err != nil {
				t.Fatal(err)
			}
			h.stdout = f
			r := h.run("browser", "open", "--purpose", "look")
			if mode == 0644 && runtime.GOOS != "windows" {
				if r.code != clierr.ExitUsage || len(h.g.Browser.Asked) != 0 || !strings.Contains(r.err, "private file") {
					t.Errorf("exit %d, %s", r.code, r.err)
				}
				golden(t, "browser-open-shared-output", []byte(r.err))
				if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
					t.Error("wrote a browser address to shared output")
				}
			} else if r.code != 0 {
				t.Errorf("private output: exit %d, %s", r.code, r.err)
			}
		})
	}
}

// Interrupting the wait must withdraw its request too, including a request whose approval has not been decided.
func TestBrowserOpenInterruptedWhileWaiting(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateAsked))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	env, out := h.env(), &bytes.Buffer{}
	code := Run(ctx, Env{Args: []string{"browser", "open", "--purpose", "look", "--", "true"}, Stdout: out, Stderr: out,
		Getenv: func(k string) string { return env[k] }, Environ: os.Environ, HTTPClient: h.httpClient(),
		Sleep: func(context.Context, time.Duration) error { cancel(); return ctx.Err() }})
	if code == 0 || len(h.g.Browser.Closed) != 1 || h.g.Browser.Addresses != 0 {
		t.Errorf("exit %d, closed %v, addresses %d", code, h.g.Browser.Closed, h.g.Browser.Addresses)
	}
	canary.AssertAbsent(t, "interrupted command output", out.Bytes())
}

// A missing profile, a paused profile and a paused or withdrawn worker tell a new caller what their user needs to do, without sending a command.
func TestBrowserOpenExplainsUnavailableProfiles(t *testing.T) {
	for _, c := range []struct {
		name, code   string
		status       int
		detail, hint string
	}{
		{"not_found", "not_found", 404, "browser profile", "kelso browser profiles create"},
		{"conflict", "conflict", 409, "the browser profile is off", "kelso browser profiles resume"},
		{"worker-paused", "conflict", 409, "the browser profile's worker is paused", "choose Resume on the Browser profiles page"},
		{"worker-withdrawn", "conflict", 409, "the browser profile's worker was withdrawn", "make a new profile on an active worker"},
		{"worker-pending", "conflict", 409, "the browser profile's worker waits for approval", "until a person approves it"},
		{"invalid_input", "invalid_input", 400, "name one of the browser profiles: bank, shop", "bank, shop"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := browserHarness(t, shop(gen.BrowserSessionStateReady))
			h.g.Browser.OpenProblem = &gen.Problem{Code: gen.ErrorCode(c.code), Status: c.status, Title: c.code, Detail: &c.detail}
			r := h.run("browser", "open", "--purpose", "look", "--", "true")
			if r.code == 0 || !strings.Contains(r.err, c.hint) || r.out != "" {
				t.Errorf("exit %d, %s", r.code, r.err)
			}
			golden(t, "browser-open-"+c.name, []byte(r.err))
			if h.g.Browser.Addresses != 0 || len(h.g.Browser.Closed) != 0 {
				t.Error("used a browser after its opening was refused")
			}
		})
	}
}

// A tool's diagnostics must not turn its endpoint into a logged credential, including across write boundaries.
func TestBrowserCommandMasksEndpointInDiagnostics(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	r := h.run("browser", "open", "--purpose", "look", "--", "sh", "-c", `printf 'connecting to %s\n' "$KELSO_BROWSER_URL" >&2; echo done`)
	if r.code != 0 || r.out != "done\n" || !strings.Contains(r.err, "connecting to ***") {
		t.Errorf("exit %d, output %q", r.code, r.out)
	}
	canary.AssertAbsent(t, "child diagnostics", []byte(r.err))
	secret := []byte(h.g.Browser.URL)
	for split := 0; split <= len(secret); split++ {
		var out bytes.Buffer
		w := &browserLog{out: &out, secret: secret}
		if _, err := w.Write(secret[:split]); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(append(bytes.Clone(secret[split:]), '\n')); err != nil {
			t.Fatal(err)
		}
		if err := w.flush(); err != nil {
			t.Fatal(err)
		}
		if out.String() != "***\n" {
			t.Fatalf("split %d: endpoint was not masked", split)
		}
	}
}

// Requested private output must preserve the capability, even when its token looks like a JWT.
func TestBrowserPrintedEndpointKeepsItsToken(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	h.g.Browser.URL = "wss://kelso.example/x?token=eyJ" + canary.New("header") + "." + canary.New("payload") + "." + canary.New("signature")
	out, err := os.CreateTemp(t.TempDir(), "endpoint")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	h.stdout = out
	r := h.run("browser", "open", "--purpose", "look")
	if r.code != 0 {
		t.Fatalf("exit %d, %s", r.code, r.err)
	}
	data, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["url"] != h.g.Browser.URL {
		t.Error("changed the requested endpoint")
	}
	canary.AssertAbsent(t, "diagnostics", []byte(r.err))
}

// A failed result write leaves nobody with the address, so it must not leave the browser open.
func TestBrowserOpenClosesWhenAddressOutputFails(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	h.stdout = writer(func([]byte) (int, error) { return 0, errors.New("output closed") })
	r := h.run("browser", "open", "--purpose", "look")
	if r.code == 0 || len(h.g.Browser.Closed) != 1 {
		t.Errorf("exit %d, closed %v", r.code, h.g.Browser.Closed)
	}
	canary.AssertAbsent(t, "output failure", []byte(r.err))
}

// The command is optional and its flags follow --, so a new caller must not be told it is a required argument.
func TestBrowserOpenHelp(t *testing.T) {
	h := newHarness(t)
	r := h.run("browser", "open", "--help")
	if r.code != 0 {
		t.Fatal(r.err)
	}
	if runtime.GOOS == "windows" && !strings.Contains(r.out, browserPlatformHelp) {
		t.Error("Windows cancellation limitation is missing")
	}
	golden(t, "browser-open-help", []byte(strings.ReplaceAll(r.out, browserPlatformHelp, "")))
}

// EOF must preserve a harmless prefix of the public URL; complete endpoints still mask across every split.
func TestBrowserLogKeepsPublicFinalBytes(t *testing.T) {
	for _, tail := range []string{"show", "wss://", "wss://kelso.example"} {
		var out bytes.Buffer
		w := &browserLog{out: &out, secret: []byte("wss://kelso.example/path?token=" + canary.New("partial"))}
		want := append([]byte{0, 255}, []byte(tail)...)
		if _, err := w.Write(want); err != nil {
			t.Fatal(err)
		}
		if err := w.flush(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("public tail %q changed", tail)
		}
	}
}

// A fresh person takeover after the cleanup read is protected by the conditional close at the gateway.
func TestBrowserCleanupMakesItsCloseConditional(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady), shop(gen.BrowserSessionStateActive))
	h.g.Browser.PersonAtClose = true
	r := h.run("browser", "open", "shop", "--purpose", "look", "--", "true")
	if r.code != 0 || len(h.g.Browser.Closed) != 0 || len(h.g.Browser.Conditional) != 1 || !h.g.Browser.Conditional[0] {
		t.Fatalf("exit %d, closed %v, conditional %v", r.code, h.g.Browser.Closed, h.g.Browser.Conditional)
	}
	if r := h.run("browser", "close", shopSession); r.code != 0 || len(h.g.Browser.Closed) != 1 {
		t.Fatal("manual close was made conditional too")
	}
}

// Another live wrapper with the same login, profile and purpose must reach neither opening nor cleanup.
func TestBrowserConcurrentRetryDoesNotCloseRunningCommand(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	began := make(chan struct{}, 1)
	env := h.env()
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, Env{Args: []string{"browser", "open", "shop", "--purpose", "look", "--", "sh", "-c", "echo started; exec sleep 60"},
			Stdout: writer(func(p []byte) (int, error) {
				select {
				case began <- struct{}{}:
				default:
				}
				return len(p), nil
			}), Stderr: io.Discard,
			Getenv: func(k string) string { return env[k] }, Environ: os.Environ, HTTPClient: h.httpClient()})
	}()
	select {
	case <-began:
	case <-time.After(5 * time.Second):
		t.Fatal("first command never started")
	}
	second := h.run("browser", "open", "shop", "--purpose", "look", "--", "true")
	if second.code != clierr.ExitRetry || !strings.Contains(second.err, "already running here") {
		t.Errorf("second: %d %s", second.code, second.err)
	}
	if len(h.g.Browser.Asked) != 1 || len(h.g.Browser.Closed) != 0 || h.g.Browser.Addresses != 1 {
		t.Error("second wrapper touched the first session")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("first wrapper did not end")
	}
	if r := h.run("browser", "open", "shop", "--purpose", "look", "--", "true"); r.code != 0 {
		t.Errorf("released lock did not allow retry: %s", r.err)
	}
}

// A command blocked on a real stdout pipe is stopped by cancellation; unread diagnostics cannot delay session cleanup.
func TestBrowserCancellationDoesNotWaitForOutputReader(t *testing.T) {
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			h := browserHarness(t, shop(gen.BrowserSessionStateReady))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pipe, out, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			defer out.Close()
			stderr := io.Writer(io.Discard)
			entered, release := make(chan struct{}), make(chan struct{})
			if stream == "stderr" {
				stderr = writer(func(p []byte) (int, error) { <-release; return len(p), nil })
			}
			inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: out, Stderr: browserDiagnostics{ctx: ctx, out: stderr, mu: new(sync.Mutex)}, Environ: os.Environ}}
			closed := make(chan struct{})
			done := make(chan error, 1)
			script := "exec yes output"
			if stream == "stderr" {
				script = "echo output >&2; echo ready; exec sleep 60"
				inv.env.Stdout = writer(func(p []byte) (int, error) { close(entered); return len(p), nil })
			}
			go func() {
				done <- inv.runWithBrowser(ctx, []string{"sh", "-c", script}, h.g.Browser.URL, func() { close(closed) })
			}()
			if stream == "stderr" {
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					close(release)
					t.Fatal("no diagnostics")
				}
			} else {
				buf := make([]byte, 1)
				if _, err := pipe.Read(buf); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				close(release)
				t.Fatal("unread output held up session cleanup")
			}
			select {
			case err := <-done:
				if err == nil {
					t.Error("cancelled command succeeded")
				}
			case <-time.After(15 * time.Second):
				close(release)
				t.Fatal("unread output held up cancellation")
			}
			close(release)
		})
	}
}

// Windows mode bits cannot express a private DACL: allow the file with the warning, while keeping POSIX checks.
func TestBrowserOutputPermissionsOnWindows(t *testing.T) {
	for _, mode := range []os.FileMode{0444, 0666} {
		warning, err := browserOutputPermissions(mode, "windows")
		if err != nil || !strings.Contains(warning, "whoever can read") || strings.Contains(warning, "chmod") {
			t.Fatalf("warning %q, err %v", warning, err)
		}
	}
	if _, err := browserOutputPermissions(0644, "linux"); err == nil {
		t.Fatal("POSIX shared output allowed")
	}
	if warning, err := browserOutputPermissions(0600, "linux"); err != nil || warning != "" {
		t.Fatalf("private POSIX output: %q, %v", warning, err)
	}
}

// A kernel lock left behind by an exited wrapper is free even though its state file remains.
func TestBrowserLockReleasedWhenProcessExits(t *testing.T) {
	const key = "KELSO_BROWSER_LOCK_TEST_DIR"
	if dir := os.Getenv(key); dir != "" {
		inv := &invocation{ctx: context.Background()}
		if _, err := inv.browserLock(&session{store: config.Store{Dir: dir}}, "same-request"); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBrowserLockReleasedWhenProcessExits$") //nolint:gosec // the current test binary
	cmd.Env = append(os.Environ(), key+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v %s", err, out)
	}
	inv := &invocation{ctx: t.Context()}
	unlock, err := inv.browserLock(&session{store: config.Store{Dir: dir}}, "same-request")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

// A failed child output write is reported after cleanup, without replacing an explicit positive child exit code.
func TestBrowserChildOutputFailureStillCloses(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	h.stdout = writer(func([]byte) (int, error) { return 0, errors.New("output closed") })
	r := h.run("browser", "open", "shop", "--purpose", "look", "--", "echo", "result")
	if r.code == 0 || len(h.g.Browser.Closed) != 1 {
		t.Fatalf("exit %d, closed %v", r.code, h.g.Browser.Closed)
	}
}

// A provider may put a capability before a parameter named token; only its scheme and host are public.
func TestBrowserLogMasksEveryPrivateAddressPrefix(t *testing.T) {
	for _, tc := range []struct{ secret, public string }{
		{"wss://provider.example/cdp?key=" + canary.New("early-key") + "&token=" + canary.New("late-key"), "wss://provider.example"},
		{"wss://kelso.example/v1/browser-sessions/id/agent?token=" + canary.New("own-key"), "wss://kelso.example"},
		{"wss://" + canary.New("userinfo") + "@provider.example/private", "wss://"},
	} {
		secret, public := tc.secret, len(tc.public)
		for n := public + 1; n < len(secret); n++ {
			var out bytes.Buffer
			log := &browserLog{out: &out, secret: []byte(secret)}
			if _, err := log.Write([]byte(secret[:n])); err != nil {
				t.Fatal(err)
			}
			if err := log.flush(); err != nil {
				t.Fatal(err)
			}
			if out.String() != "***" {
				t.Fatalf("private address prefix of length %d was not masked", n)
			}
		}
	}
}

// A Node command reaches a gateway with a self-signed certificate: it gets exactly the certificate that the CLI verified, in
// a file that is gone afterwards. What the person set themselves stays, and no other gateway's certificate is handed on.
func TestBrowserOpenHandsOnASelfSignedCertificate(t *testing.T) {
	const show = `printf '%s\n' "${NODE_EXTRA_CA_CERTS-unset}"; [ -z "${NODE_EXTRA_CA_CERTS-}" ] || cat "$NODE_EXTRA_CA_CERTS" 2>/dev/null; exit 0`
	for name, c := range map[string]struct {
		self, ca, elsewhere bool
		set                 []string
		want                string // "" for the certificate
		says                string
	}{
		"self-signed":              {self: true, says: "for this run only"},
		"one that may sign others": {self: true, ca: true, want: "unset\n", says: "you can set NODE_EXTRA_CA_CERTS to a copy of the gateway's certificate file"},
		"set by the person":        {self: true, set: []string{"NODE_EXTRA_CA_CERTS=/nonexistent/mine.pem"}, want: "/nonexistent/mine.pem\n"},
		"set to nothing":           {self: true, set: []string{"NODE_EXTRA_CA_CERTS="}, want: "\n"},
		"from a private CA":        {want: "unset\n", says: "set NODE_EXTRA_CA_CERTS to the file of that CA"},
		"an address elsewhere":     {self: true, elsewhere: true, want: "unset\n"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			var cert []byte
			if c.self {
				cert = h.g.SelfSign(c.ca)
			}
			h.client = &http.Client{}
			h.environ = func() []string {
				return append(slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "NODE_EXTRA_CA_CERTS=") }), c.set...)
			}
			if r := h.run("login", "--gateway", h.g.URL(), "--tls-binding-only", "--gateway-identity", h.g.Fingerprint()); r.code != 0 {
				t.Fatalf("login: %s", r.err)
			}
			h.g.Browser.Answers = []gen.BrowserSession{shop(gen.BrowserSessionStateReady)}
			h.g.Browser.URL = strings.Replace(h.g.URL(), "https://", "wss://", 1) + "/v1/browser-sessions/x/cdp?token=" + canary.New("browser")
			if c.elsewhere {
				h.g.Browser.URL = "wss://elsewhere.example/cdp?token=" + canary.New("browser")
			}
			r := h.run("browser", "open", "shop", "--purpose", "look", "--", "sh", "-c", show)
			if r.code != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
			if c.want != "" {
				if r.out != c.want {
					t.Errorf("the command got %q, want %q", r.out, c.want)
				}
			} else {
				file, got, _ := strings.Cut(r.out, "\n")
				if got != string(cert) {
					t.Errorf("the command got %q", r.out)
				}
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					t.Errorf("%s stays: %v", file, err)
				}
			}
			if !strings.Contains(r.err, c.says) || c.says == "" && strings.Contains(r.err, "NODE_EXTRA_CA_CERTS") {
				t.Errorf("it says: %s", r.err)
			}
		})
	}
}
