package e2e

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// cliUser is one person's kelso CLI: a private config directory with a file keystore for its DPoP key.
type cliUser struct {
	w   *world
	dir string
}

func (w *world) newCLI(name string) *cliUser {
	dir := filepath.Join(w.dir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		w.t.Fatal(err)
	}
	return &cliUser{w: w, dir: dir}
}

func (c *cliUser) env() []string {
	return append(c.w.baseEnv(c.dir), "KELSO_CONFIG_DIR="+filepath.Join(c.dir, "config"), "KELSO_KEYSTORE=file")
}

// run runs a kelso command and returns stdout, stderr and the error.
func (c *cliUser) run(stdin string, args ...string) (string, string, error) {
	c.w.t.Helper()
	return c.w.run("kelso "+strings.Join(args, " "), c.env(), stdin, bins.cli, args...)
}

// must runs a kelso command and fails the test unless it exits 0.
func (c *cliUser) must(stdin string, args ...string) string {
	c.w.t.Helper()
	return c.w.mustRun("kelso "+strings.Join(args, " "), c.env(), stdin, bins.cli, args...)
}

var reDeviceCode = regexp.MustCompile(`confirm code (\S+) at (\S+)`)

// login signs the CLI in with the device flow; the owner confirms the code in the browser with a passkey step-up.
// The CLI pins the gateway identity init printed.
func (c *cliUser) login(b *browser, extra ...string) {
	c.w.t.Helper()
	args := append([]string{"login", "--gateway", c.w.origin, "--gateway-identity", c.w.gid, "--no-browser"}, extra...)
	p := c.w.start("kelso login", c.env(), nil, bins.cli, args...)
	code := c.w.waitOutput(p, regexp.MustCompile(`confirm code (\S+) at`), 30*time.Second)
	m := reDeviceCode.FindStringSubmatch(p.Out.String())
	if !strings.HasPrefix(m[2], c.w.origin+"/") {
		c.w.t.Fatalf("device confirmation page %s is not on the gateway origin", m[2])
	}
	var da map[string]any
	b.must(http.StatusOK, request{method: "GET", route: "/v1/device-authorizations/{user_code}",
		params: map[string]string{"user_code": code}}).decode(c.w.t, &da)
	b.must(http.StatusOK, request{method: "POST", route: "/v1/device-authorizations/{user_code}/decision",
		params: map[string]string{"user_code": code}, stepUp: true,
		body: map[string]any{"verdict": "approve", "device_name": "e2e laptop"}})
	select {
	case <-p.Done:
	case <-time.After(60 * time.Second):
		c.w.t.Fatalf("kelso login didn't finish:\n%s", p.Out.String())
	}
	if p.Err != nil {
		c.w.t.Fatalf("kelso login: %v\n%s", p.Err, p.Out.String())
	}
}

var reAuthorizeURL = regexp.MustCompile(`https://\S+/oauth2/authorize\?\S+`)

// loginAdmin runs `kelso login --admin` (extra flags appended) as a person would in the browser: the authorization
// endpoint sends the browser to the web admin's consent page, the page describes the request and allows it with a
// passkey step-up, and the browser follows the redirect back to the CLI's loopback listener. It returns what the
// consent page showed.
func (c *cliUser) loginAdmin(b *browser, extra ...string) map[string]any {
	c.w.t.Helper()
	remote := slices.Contains(extra, "--remote")
	var stdin io.Reader
	var paste *io.PipeWriter
	if remote {
		stdin, paste = io.Pipe()
		c.w.t.Cleanup(func() { _ = paste.Close() }) // a failed step must not leave the process waiting for stdin
	}
	p := c.w.start("kelso login --admin", c.env(), stdin, bins.cli, append([]string{"login", "--admin", "--no-browser"}, extra...)...)
	authz := c.w.waitOutput(p, reAuthorizeURL, 30*time.Second)
	nav := b.get(authz)
	loc, err := url.Parse(nav.header.Get("Location"))
	if nav.status != http.StatusFound || err != nil || loc.Path != "/authorize" || loc.Host != "" {
		c.w.t.Fatalf("/oauth2/authorize: %d, Location %q: want the consent page", nav.status, nav.header.Get("Location"))
	}
	params := map[string]any{}
	for k := range loc.Query() {
		params[k] = loc.Query().Get(k)
	}
	consent := b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/authorize/describe", body: params}).m(c.w.t)
	decision := map[string]any{"verdict": "allow"}
	for k, v := range params {
		decision[k] = v
	}
	var back struct {
		RedirectURI string `json:"redirect_uri"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/authorize/decision", body: decision, stepUp: true,
		summary: "Sign in a client"}).decode(c.w.t, &back)
	if remote {
		// The consent shows the device's remote sign-in: where it started and the check its terminal printed.
		r, _ := consent["remote"].(map[string]any)
		check, _ := r["check"].(string)
		if check == "" || !strings.Contains(p.Out.String(), "must show the check "+check) || r["asked_from"] == nil {
			c.w.t.Fatalf("the consent page's remote sign-in %v doesn't match the terminal:\n%s", consent["remote"], p.Out.String())
		}
		// The browser lands on the gateway's copy-the-code page, which shows `<code>.<state>` to paste (the web
		// admin's Playwright suite covers the page itself).
		u, err := url.Parse(back.RedirectURI)
		if err != nil || u.Scheme+"://"+u.Host != c.w.origin || u.Path != "/cli/code" || u.Query().Get("iss") != c.w.origin {
			c.w.t.Fatalf("the consent page would send the browser to %q, want the copy-the-code page", back.RedirectURI)
		}
		go func() { // the user pastes the line; closing the pipe lets the process's stdin copy end
			_, _ = io.WriteString(paste, u.Query().Get("code")+"."+u.Query().Get("state")+"\n")
			_ = paste.Close()
		}()
	} else {
		if !strings.HasPrefix(back.RedirectURI, "http://127.0.0.1:") {
			c.w.t.Fatalf("the consent page would send the browser to %q", back.RedirectURI)
		}
		res, err := http.Get(back.RedirectURI) // the CLI's loopback listener
		if err != nil {
			c.w.t.Fatalf("the CLI's loopback callback: %v", err)
		}
		_ = res.Body.Close()
	}
	select {
	case <-p.Done:
	case <-time.After(60 * time.Second):
		c.w.t.Fatalf("kelso login --admin didn't finish:\n%s", p.Out.String())
	}
	if p.Err != nil {
		c.w.t.Fatalf("kelso login --admin: %v\n%s", p.Err, p.Out.String())
	}
	return consent
}

var reStepUpLink = regexp.MustCompile(`/step-up/(cch_[a-z0-9]+)`)

// withStepUp runs a kelso command that asks for a passkey step-up: the CLI prints the hand-off link, the owner's
// browser opens it, sees what the CLI asked for and confirms with the passkey, and the CLI finishes the request.
// It returns the command's output (stdout and stderr).
func (c *cliUser) withStepUp(b *browser, stdin string, args ...string) string {
	c.w.t.Helper()
	p := c.w.start("kelso "+strings.Join(args, " "), c.env(), strings.NewReader(stdin), bins.cli, append(args, "--no-browser")...)
	id := c.w.waitOutput(p, reStepUpLink, 30*time.Second)
	if by := b.completeHandOff(id); by["via"] != "cli" {
		c.w.t.Fatalf("the hand-off page shows the step-up as requested by %v, want the CLI", by)
	}
	select {
	case <-p.Done:
	case <-time.After(60 * time.Second):
		c.w.t.Fatalf("kelso %s didn't finish:\n%s", strings.Join(args, " "), p.Out.String())
	}
	if p.Err != nil {
		c.w.t.Fatalf("kelso %s: %v\n%s", strings.Join(args, " "), p.Err, p.Out.String())
	}
	return p.Out.String()
}
