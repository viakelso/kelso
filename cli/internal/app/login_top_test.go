package app

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/oauthscope"
)

// TestLoginAsksForNoSessionOnlyScopes: a device never gets admin:* (but admin:propose, which only proposes) or
// approvals:decide, so the device flow doesn't ask for them.
func TestLoginAsksForNoSessionOnlyScopes(t *testing.T) {
	h := newHarness(t)
	h.login()
	if len(h.g.DeviceScopes) != 1 {
		t.Fatalf("device requests: %v", h.g.DeviceScopes)
	}
	for _, sc := range strings.Fields(h.g.DeviceScopes[0]) {
		if oauthscope.SessionOnly(sc) {
			t.Fatalf("the device flow asks for %s", sc)
		}
	}
}

// follow is a browser that opens the URL and follows the gateway's redirect back to the CLI's loopback listener.
func follow(t *testing.T, h *harness) func(string) {
	return func(u string) {
		resp, err := h.g.Client().Get(u)
		if err != nil {
			t.Errorf("browser: %v", err)
			return
		}
		_ = resp.Body.Close()
	}
}

func loadTokens(t *testing.T, h *harness) (refresh, v1, mcp string) {
	t.Helper()
	tok, err := config.Store{Dir: h.dir}.Tokens().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return tok.Refresh, tok.Access["/v1"].Token, tok.Access["/mcp"].Token
}

// TestLoginAdminTopFlow: --admin runs the code flow with PKCE at the top level through the browser and a loopback
// redirect, bound to the device's key; the top token is kept beside the device's, which ordinary calls keep using.
func TestLoginAdminTopFlow(t *testing.T) {
	h := newHarness(t)
	h.login()
	refresh, v1, _ := loadTokens(t, h)
	h.tty, h.browse = true, follow(t, h)
	h.g.RequireNonce = true
	r := h.run("login", "--admin")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Authorizations) != 1 {
		t.Fatalf("authorizations: %+v", h.g.Authorizations)
	}
	a := h.g.Authorizations[0]
	if a.KelsoLevel == nil || *a.KelsoLevel != "top" || a.Scope == nil || !strings.Contains(*a.Scope, "admin:policy") ||
		!strings.Contains(*a.Scope, "approvals:decide") || !strings.Contains(*a.Scope, "admin:users") ||
		strings.Contains(*a.Scope, "admin:audit") || a.Resource != h.g.URL()+"/v1" ||
		!strings.HasPrefix(a.RedirectUri, "http://127.0.0.1:") || a.State == nil {
		t.Fatalf("authorization request %+v", a)
	}
	if len(h.g.DeviceScopes) != 1 {
		t.Fatal("--admin ran the device flow")
	}
	nr, nv1, _ := loadTokens(t, h)
	tok, _ := config.Store{Dir: h.dir}.Tokens().Load(t.Context())
	if nr != refresh || nv1 != v1 || tok.Top["/v1"].Token == "" || tok.Top["/v1"].Token == v1 {
		t.Fatal("want the top token in its own slot, and the device's tokens kept")
	}
	if a.DpopJkt == nil || *a.DpopJkt == "" {
		t.Fatal("the authorization request is not bound to the device's key")
	}
	if !strings.Contains(r.err, "top level") {
		t.Fatalf("stderr: %s", r.err)
	}
	// Ordinary calls stay the device's; --admin shows the top level (its token bound to the device's key).
	if r := h.run("whoami", "--json"); r.code != 0 || r.json(t)["kind"] != "device" {
		t.Fatalf("whoami: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("whoami", "--admin", "--json"); r.code != 0 || r.json(t)["level"] != "top" {
		t.Fatalf("whoami --admin: %d %s %s", r.code, r.out, r.err)
	}
}

func TestLoginAdminRefused(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty, h.browse = true, follow(t, h)
	h.g.DenyAuthorize = "access_denied"
	r := h.run("login", "--admin")
	if r.code != 4 || !strings.Contains(r.err, "sign-in was refused") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

// TestLoginAdminRefusesAForeignCallback: an answer with another state (a page that raced the real one to the
// loopback port) is refused and redeems nothing.
func TestLoginAdminRefusesAForeignCallback(t *testing.T) {
	h := newHarness(t)
	h.login()
	_, v1, _ := loadTokens(t, h)
	h.tty = true
	h.browse = func(u string) {
		pu, _ := url.Parse(u)
		cb, _ := url.Parse(pu.Query().Get("redirect_uri"))
		cb.RawQuery = url.Values{"code": {"x"}, "state": {"forged"}, "iss": {h.g.URL()}}.Encode()
		resp, err := http.Get(cb.String())
		if err == nil {
			_ = resp.Body.Close()
		}
	}
	r := h.run("login", "--admin")
	if r.code != 4 || !strings.Contains(r.err, "another request") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if _, nv1, _ := loadTokens(t, h); nv1 != v1 {
		t.Fatal("the tokens changed")
	}
}

// TestLoginAdminAudit: admin:audit is asked for only with --audit, and --audit needs --admin.
func TestLoginAdminAudit(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty, h.browse = true, follow(t, h)
	for _, args := range [][]string{{"login", "--admin"}, {"login", "--admin", "--audit"}} {
		if r := h.run(args...); r.code != 0 {
			t.Fatalf("%v: exit %d: %s", args, r.code, r.err)
		}
	}
	if len(h.g.Authorizations) != 2 {
		t.Fatalf("authorizations: %+v", h.g.Authorizations)
	}
	if s := *h.g.Authorizations[0].Scope; strings.Contains(s, "admin:audit") {
		t.Fatalf("--admin alone asked for admin:audit: %s", s)
	}
	if s := *h.g.Authorizations[1].Scope; !strings.Contains(s, "admin:audit") || !strings.Contains(s, "admin:policy") {
		t.Fatalf("--admin --audit asked for %s", s)
	}
	if r := h.run("login", "--audit"); r.code != 2 || !strings.Contains(r.err, "--audit goes with --admin") {
		t.Fatalf("--audit without --admin: exit %d: %s", r.code, r.err)
	}
}

// TestLoginAdminRemote: with --remote the browser comes back to the gateway's copy-the-code page and the user pastes
// `<code>.<state>` into the terminal; the code is redeemed with the device's key like the loopback flow's.
func TestLoginAdminRemote(t *testing.T) {
	h := newHarness(t)
	h.login()
	refresh, v1, _ := loadTokens(t, h)
	pr, pw := io.Pipe()
	h.tty, h.stdin = true, pr
	h.browse = func(u string) {
		c := *h.g.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.Get(u)
		if err != nil {
			t.Errorf("browser: %v", err)
			return
		}
		_ = resp.Body.Close()
		back, _ := url.Parse(resp.Header.Get("Location"))
		q := back.Query()
		if back.Path != "/cli/code" || q.Get("iss") != h.g.URL() {
			t.Errorf("came back to %s", back.Redacted())
		}
		go func() { _, _ = io.WriteString(pw, q.Get("code")+"."+q.Get("state")+"\n") }()
	}
	r := h.run("login", "--admin", "--remote", "--ttl", "3h")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	a := h.g.Authorizations[0]
	if a.RedirectUri != h.g.URL()+"/cli/code" || a.DpopJkt == nil || *a.DpopJkt == "" || a.KelsoLevel == nil || *a.KelsoLevel != "top" {
		t.Fatalf("authorization request %+v", a)
	}
	// --ttl is asked for with --remote too, and the consent page preselects it: no note sends the user
	// to choose it by hand.
	if a.KelsoTtl == nil || *a.KelsoTtl != 3*3600 || strings.Contains(r.err, "default length") {
		t.Fatalf("kelso_ttl %v; stderr: %s", a.KelsoTtl, r.err)
	}
	nr, nv1, _ := loadTokens(t, h)
	tok, _ := config.Store{Dir: h.dir}.Tokens().Load(t.Context())
	if nr != refresh || nv1 != v1 || tok.Top["/v1"].Token == "" {
		t.Fatal("want the top token in its own slot, and the device's tokens kept")
	}
	if !strings.Contains(r.err, "paste the line") || !strings.Contains(r.err, "must show the check ABC-DEF") {
		t.Fatalf("stderr: %s", r.err)
	}
	if len(h.g.RemoteSignIns) != 1 || h.g.RemoteSignIns[0] != a.CodeChallenge || a.KelsoTicket == nil {
		t.Fatalf("the device did not start the remote sign-in: %v %+v", h.g.RemoteSignIns, a)
	}
}

// TestLoginAdminRemoteExpiredCode: a code the gateway no longer takes (it lasts a minute) is explained.
func TestLoginAdminRemoteExpiredCode(t *testing.T) {
	h := newHarness(t)
	h.login()
	pr, pw := io.Pipe()
	h.tty, h.stdin = true, pr
	h.browse = func(u string) {
		pu, _ := url.Parse(u)
		go func() { _, _ = io.WriteString(pw, "expiredcode."+pu.Query().Get("state")+"\n") }()
	}
	r := h.run("login", "--admin", "--remote")
	if r.code != 7 || !strings.Contains(r.err, "the code expired") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

// TestLoginAdminRemoteRefusesAnotherLine: a line for another request (another state) redeems nothing.
func TestLoginAdminRemoteRefusesAnotherLine(t *testing.T) {
	h := newHarness(t)
	h.login()
	_, v1, _ := loadTokens(t, h)
	r := h.runIn("somecode.forgedstate\n", "login", "--admin", "--remote", "--no-browser")
	if r.code != 4 || !strings.Contains(r.err, "answers another request") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if r := h.runIn("no-dot-here\n", "login", "--admin", "--remote", "--no-browser"); r.code != 2 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if r := h.run("login", "--remote"); r.code != 2 || !strings.Contains(r.err, "--remote goes with --admin") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if _, nv1, _ := loadTokens(t, h); nv1 != v1 {
		t.Fatal("tokens changed")
	}
}

// --ttl asks for a longer admin session: the request carries kelso_ttl in seconds, which the consent page preselects.
// It goes with --admin only and takes 1m to 24h.
func TestLoginAdminTTL(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty, h.browse = true, follow(t, h)
	if r := h.run("login", "--admin", "--ttl", "1h"); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if a := h.g.Authorizations[0]; a.KelsoTtl == nil || *a.KelsoTtl != 3600 {
		t.Fatalf("kelso_ttl %v", a.KelsoTtl)
	}
	for _, args := range [][]string{
		{"login", "--admin", "--ttl", "30s"},
		{"login", "--admin", "--ttl", "25h"},
		{"login", "--admin", "--ttl", "an hour"},
		{"login", "--ttl", "1h"},
	} {
		if r := h.run(args...); r.code != 2 || !strings.Contains(r.err, "--ttl") {
			t.Errorf("%v: exit %d %s", args, r.code, r.err)
		}
	}
	if len(h.g.Authorizations) != 1 {
		t.Fatalf("a refused --ttl reached the gateway: %d", len(h.g.Authorizations))
	}
}

// A session shorter than --ttl asked for says why: the consent page's choice, or a gateway without longer
// sessions. --remote is no reason: its consent page preselects --ttl like the loopback one.
func TestShorterSessionSaysWhy(t *testing.T) {
	for _, c := range []struct {
		asked, granted time.Duration
		long           bool
		want           string
	}{
		{time.Hour, time.Hour, true, ""},
		{0, 15 * time.Minute, true, ""},
		{time.Hour, 15 * time.Minute, true, "the length chosen on the consent page"},
		{time.Hour, 15 * time.Minute, false, "15 minutes only"},
	} {
		got := shorterSession(c.asked, c.granted, c.long)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
