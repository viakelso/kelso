package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	kelso "viakelso.com/kelso/sdk/go"
)

// profiles runs the CLI with a home directory and the user config in it (no KELSO_CONFIG_DIR), against one fake
// gateway.
type profiles struct {
	t    *testing.T
	g    *fakegw.Gateway
	home string
	cwd  string
	env  map[string]string
	tty  bool
	// browser, when set, runs as the browser a sign-in opens (stdout then reads as a terminal).
	browser func()
}

func newProfiles(t *testing.T) *profiles {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &profiles{t: t, g: fakegw.Start(t), home: home, cwd: home,
		env: map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "KELSO_KEYSTORE": "file"}}
	return p
}

func (p *profiles) userDir() string { return filepath.Join(p.home, ".config", "kelso") }

// dropDefault removes default_profile from config.toml, as a person may.
func (p *profiles) dropDefault(t *testing.T) {
	t.Helper()
	path := filepath.Join(p.userDir(), "config.toml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "default_profile") {
			keep = append(keep, l)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")), 0o600); err != nil { //nolint:gosec // G703: the test's own temporary config
		t.Fatal(err)
	}
}

func (p *profiles) dir(name string) string { return config.ProfileDir(p.userDir(), name) }

func (p *profiles) runIn(stdin string, args ...string) result {
	p.t.Helper()
	var out, errb bytes.Buffer
	env := map[string]string{"PWD": p.cwd}
	for k, v := range p.env {
		env[k] = v
	}
	var openURL func(string) error
	if p.browser != nil {
		openURL = func(string) error { p.browser(); return nil }
	}
	code := Run(context.Background(), Env{
		Args: args, Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, StdinTTY: p.tty,
		StdoutTTY: p.browser != nil, OpenURL: openURL,
		Getenv: func(k string) string { return env[k] },
		Environ: func() []string {
			var l []string
			for k, v := range env {
				l = append(l, k+"="+v)
			}
			return l
		},
		Getwd:      func() (string, error) { return p.cwd, nil },
		HTTPClient: p.g.Client(),
		Sleep:      func(context.Context, time.Duration) error { return nil },
	})
	r := result{code: code, out: out.String(), err: errb.String()}
	for _, s := range []string{r.out, r.err} {
		if canary.Contains([]byte(s)) {
			p.t.Fatalf("a token reached the output of %v:\n%s", args, s)
		}
	}
	return r
}

func (p *profiles) run(args ...string) result { p.t.Helper(); return p.runIn("", args...) }

// term runs on an interactive terminal.
func (p *profiles) term(stdin string, args ...string) result {
	p.t.Helper()
	p.tty = true
	defer func() { p.tty = false }()
	return p.runIn(stdin, args...)
}

func (p *profiles) ok(r result) result {
	p.t.Helper()
	if r.code != 0 {
		p.t.Fatalf("exit %d\nstdout: %s\nstderr: %s", r.code, r.out, r.err)
	}
	return r
}

func (p *profiles) fails(r result, code string, exit int) result {
	p.t.Helper()
	if r.code != exit {
		p.t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", r.code, exit, r.out, r.err)
	}
	if e := r.errJSON(p.t); e["code"] != code {
		p.t.Fatalf("code %v, want %s\n%s", e["code"], code, r.err)
	}
	return r
}

func (p *profiles) config(src string) {
	p.t.Helper()
	if err := os.MkdirAll(p.userDir(), 0o700); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.userDir(), "config.toml"), []byte(src), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

func (p *profiles) meta(name string) *config.Meta {
	p.t.Helper()
	m, err := config.Store{Dir: p.dir(name)}.LoadMeta()
	if err != nil || m == nil {
		p.t.Fatalf("profile.json of %s: %v", name, err)
	}
	return m
}

func (p *profiles) mkdir(rel string) string {
	p.t.Helper()
	d := filepath.Join(p.home, rel)
	if err := os.MkdirAll(d, 0o700); err != nil {
		p.t.Fatal(err)
	}
	return d
}

func connection(id, label, service string) gen.Connection {
	return gen.Connection{Id: id, Label: label, Connector: service, Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default"}
}

// A legacy login (from before profiles) at the user config's root moves into profiles/default/ on the first run,
// once, and keeps working.
func TestLegacyLoginMigrates(t *testing.T) {
	p := newProfiles(t)
	p.env["KELSO_CONFIG_DIR"] = p.userDir() // the legacy place of the state files
	p.ok(p.run("login", "--gateway", p.g.URL()))
	delete(p.env, "KELSO_CONFIG_DIR")
	r := p.ok(p.run("whoami"))
	if !strings.Contains(r.err, `moved your sign-in into the profile "default"`) {
		t.Fatalf("no notice: %s", r.err)
	}
	if _, err := os.Stat(filepath.Join(p.dir("default"), config.TokensFile)); err != nil {
		t.Fatal(err)
	}
	r = p.ok(p.run("whoami"))
	if strings.Contains(r.err, "moved") {
		t.Fatalf("moved twice: %s", r.err)
	}
	st := p.ok(p.run("status")).json(t)
	if st["profile"] != "default" || st["rule"] != "only_profile" || st["signed_in"] != true {
		t.Fatalf("status %v", st)
	}
}

func TestLoginProfiles(t *testing.T) {
	p := newProfiles(t)
	p.g.Connections = []gen.Connection{connection("con_x", "github-x", "github")}
	// A sign-in is a person's act.
	p.fails(p.run("login", "--gateway", p.g.URL()), "terminal_required", 4)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	m := p.meta("default")
	if m.Kind != config.KindLogin || len(m.LoginID) < 22 {
		t.Fatalf("profile.json %+v", m)
	}
	first := m.LoginID
	// Signing in again keeps the settings and writes a new login_id.
	p.ok(p.run("account", "default", "github", "con_x"))
	p.ok(p.term("", "login"))
	if p.meta("default").LoginID == first {
		t.Fatal("login_id unchanged")
	}
	b, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if !strings.Contains(string(b), `default = "con_x"`) {
		t.Fatalf("settings lost:\n%s", b)
	}
	// A login never moves a profile to another gateway.
	p.fails(p.term("", "login", "--gateway", "https://other.example"), "signed_in_elsewhere", 4)
	// A second profile needs --gateway. The one there was becomes default_profile, so bare commands keep
	// using it; without a default, two profiles make resolution ambiguous outside folders.
	p.fails(p.term("", "login", "--profile", "work"), "usage", 2)
	r := p.ok(p.term("", "login", "--profile", "work", "--gateway", p.g.URL()))
	if !strings.Contains(r.err, "default_profile is now default") {
		t.Fatalf("no notice: %s", r.err)
	}
	if st := p.ok(p.run("status")).json(t); st["profile"] != "default" || st["rule"] != "default_profile" {
		t.Fatalf("status %v", st)
	}
	// A third profile leaves the default alone.
	p.ok(p.term("", "login", "--profile", "third", "--gateway", p.g.URL()))
	if st := p.ok(p.run("status")).json(t); st["profile"] != "default" {
		t.Fatalf("status %v", st)
	}
	p.dropDefault(t)
	r = p.fails(p.run("whoami"), "profile_ambiguous", 2)
	if got := errChoices(t, r); !slices.Equal(got, []string{"default", "third", "work"}) {
		t.Fatalf("choices %v: %s", got, r.err)
	}
	p.ok(p.run("whoami", "--profile", "work"))
	p.env["KELSO_PROFILE"] = "work"
	p.ok(p.run("whoami"))
}

// A sign-in that adds a profile writes it into config.toml as it is when the sign-in ends, keeping what the
// person changed while the browser was open.
func TestLoginKeepsConcurrentConfigEdits(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.browser = func() {
		f, err := os.OpenFile(filepath.Join(p.userDir(), "config.toml"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("\n# edited during the sign-in\n")
		_ = f.Close()
	}
	p.ok(p.term("", "login", "--profile", "work", "--gateway", p.g.URL()))
	p.browser = nil
	b, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if !strings.Contains(string(b), "# edited during the sign-in") || !strings.Contains(string(b), "[profile.work]") {
		t.Fatalf("config.toml after the sign-in:\n%s", b)
	}
}

func TestFolderRules(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.term("", "login", "--profile", "acme", "--gateway", p.g.URL()))
	acme := p.mkdir("work/acme/api")
	p.ok(p.run("folder", "add", filepath.Join(p.home, "work/acme"), "--profile", "acme", "--note", "ACME client work."))
	p.ok(p.run("folder", "add", p.mkdir("src"), "--profile", "default"))
	b, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if !strings.Contains(string(b), `path = "~/work/acme"`) {
		t.Fatalf("config:\n%s", b)
	}
	// A duplicate entry (by identity) is refused before anything is written.
	if err := os.Symlink(filepath.Join(p.home, "work/acme"), filepath.Join(p.home, "acme-link")); err != nil {
		t.Fatal(err)
	}
	p.fails(p.run("folder", "add", filepath.Join(p.home, "acme-link"), "--profile", "acme"), "config", 2)

	p.cwd = acme
	st := p.ok(p.run("status")).json(t)
	if st["profile"] != "acme" || st["rule"] != "folder_only" || st["folder"].(map[string]any)["note"] != "ACME client work." {
		t.Fatalf("status %v", st)
	}
	p.fails(p.run("whoami", "--profile", "default"), "profile_not_allowed", 2)
	p.env["KELSO_PROFILE"] = "default"
	p.fails(p.run("whoami"), "profile_not_allowed", 2)
	delete(p.env, "KELSO_PROFILE")
	// KELSO_CONFIG_DIR inside profiles/ is --profile with the folder's allow check.
	p.env["KELSO_CONFIG_DIR"] = p.dir("default")
	p.fails(p.run("whoami"), "profile_not_allowed", 2)
	p.env["KELSO_CONFIG_DIR"] = p.dir("acme")
	p.ok(p.run("whoami"))
	// A flag or KELSO_PROFILE naming another profile than KELSO_CONFIG_DIR's is refused, not ignored.
	r := p.fails(p.run("whoami", "--profile", "default"), "invalid_input", 2)
	if !strings.Contains(r.err, "--profile names profile default") {
		t.Fatal(r.err)
	}
	p.env["KELSO_PROFILE"] = "default"
	p.fails(p.run("whoami"), "invalid_input", 2)
	p.fails(p.term("", "login"), "invalid_input", 2)
	delete(p.env, "KELSO_PROFILE")
	delete(p.env, "KELSO_CONFIG_DIR")
	// login and logout get the folder's allow check like every command.
	p.fails(p.term("", "login", "--profile", "default"), "profile_not_allowed", 2)
	p.fails(p.run("logout", "--profile", "default"), "profile_not_allowed", 2)
	// A repository symlink into another entry's tree chooses nothing.
	repo := p.mkdir("src/repo")
	if err := os.Symlink(filepath.Join(p.home, "work/acme"), filepath.Join(repo, "acme")); err != nil {
		t.Fatal(err)
	}
	p.cwd = filepath.Join(repo, "acme")
	p.fails(p.run("whoami"), "folder_ambiguous", 2)
	p.ok(p.run("whoami", "--folder", acme))
	// Outside every folder with two profiles and no default_profile: ambiguous.
	p.cwd = p.home
	p.dropDefault(t)
	p.fails(p.run("whoami"), "profile_ambiguous", 2)
}

func TestAccountsAndDefaults(t *testing.T) {
	p := newProfiles(t)
	p.g.Connections = []gen.Connection{connection("con_work", "github-work", "github"), connection("con_oss", "github-oss", "github")}
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	src := p.mkdir("src")
	p.ok(p.run("folder", "add", src, "--profile", "default"))
	p.ok(p.run("account", "alias", "github", "oss", "github-oss"))
	p.fails(p.run("account", "alias", "github", "x", "nope"), "account_unknown", 3)
	p.fails(p.run("account", "alias", "github", "github-work", "github-oss"), "conflict", 2)
	p.fails(p.run("account", "alias", "github", "me", "github-oss"), "usage", 2) // reserved: the account that is you
	p.fails(p.run("account", "alias", "github", "bot", "github-oss"), "usage", 2)
	p.fails(p.run("account", "default", "github", "nope"), "account_unknown", 3)
	p.ok(p.run("account", "default", "github", "github-work"))
	p.ok(p.run("account", "default", "github", "oss", "--folder", src))
	p.cwd = src
	st := p.ok(p.run("status")).json(t)
	accts, _ := json.Marshal(st["accounts"])
	if !strings.Contains(string(accts), `{"alias":"oss","default":true,"default_from":"folder","id":"con_oss","in_focus":true,"label":"github-oss","ref":"github@oss"`) ||
		!strings.Contains(string(accts), `"ref":"github@github-work"`) {
		t.Fatalf("accounts %s", accts)
	}
	p.env["KELSO_ACCOUNT_GITHUB"] = "github-work"
	r := p.ok(p.run("status"))
	if !strings.Contains(r.err, "account github-work from KELSO_ACCOUNT_GITHUB overrides this folder's default oss") ||
		!strings.Contains(r.out, `"default_from": "env"`) {
		t.Fatalf("env: %s %s", r.out, r.err)
	}
	b, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	for _, want := range []string{`oss = "con_oss"`, `default = "github-work"`, `accounts = { github = "oss" }`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("config.toml lacks %s:\n%s", want, b)
		}
	}
}

// A dead family fails every command with reauth_required and the exact login command.
func TestReauthRequired(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.g.RevokeAll()
	p.g.ExpireAccess()
	r := p.fails(p.run("whoami"), "reauth_required", 4)
	if !slices.Contains(errNext(t, r), "kelso login --profile default") {
		t.Fatal(r.err)
	}
}

// A sign-in whose renewal by `kelso mcp` got no answer: that server goes on and says so once, and every other command asks
// for a new sign-in, without sending the old refresh token.
func TestLoginRenewalWithoutAnAnswer(t *testing.T) {
	p := newProfiles(t)
	p.g.MCP = officialServer(true)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	hello := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},` +
		`"clientInfo":{"name":"agent","version":"1"}}}` + "\n"
	st := config.Store{Dir: p.dir("default")}
	if err := st.Tokens().Update(t.Context(), func(tok *kelso.Tokens) (*kelso.Tokens, error) {
		// The fake gateway renews one family for every resource, so its token plays the exchanged one.
		tok.Exchanged = map[string]string{kelso.ResourceMCP: tok.Refresh}
		tok.Refresh = "maybe-spent"
		api := tok.Access[kelso.ResourceAPI]
		api.Expiry = time.Now().Add(-8 * 24 * time.Hour)
		tok.Access[kelso.ResourceAPI] = api
		h := sha256.Sum256([]byte(tok.Refresh))
		tok.LoginRenewal = &kelso.LoginRenewal{Token: hex.EncodeToString(h[:]), Started: time.Now().Add(-time.Hour)}
		return tok, nil
	}); err != nil {
		t.Fatal(err)
	}
	tokenRequests := func() (n int) {
		for _, r := range p.g.Requests() {
			if r.Path == "/oauth2/token" {
				n++
			}
		}
		return n
	}
	const notice = "sign in again with `kelso login`"
	if r := p.ok(p.runIn(hello, "mcp")); !strings.Contains(r.out, "fake-gateway") || strings.Count(r.err, notice) != 1 {
		t.Fatalf("out %s\nerr %s", r.out, r.err)
	}
	if r := p.ok(p.runIn(hello, "mcp")); !strings.Contains(r.out, "fake-gateway") || strings.Contains(r.err, notice) {
		t.Fatalf("a second time: out %s\nerr %s", r.out, r.err)
	}
	sent := tokenRequests()
	r := p.fails(p.run("whoami"), "reauth_required", 4)
	if !slices.Contains(errNext(t, r), "kelso login --profile default") {
		t.Fatal(r.err)
	}
	if n := tokenRequests(); n != sent {
		t.Fatalf("%d token requests, want none", n-sent)
	}
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.run("whoami"))
}

const childConfig = `
[profile.default]
gateway = "%GW%"

[profile.acme-ro]
kind = "child"
parent = "default"
connections = ["github-acme"]
ops = ["*.get"]
ttl = "1h"
`

func (p *profiles) childSetup() {
	p.t.Helper()
	p.g.Connections = []gen.Connection{connection("con_acme", "github-acme", "github"), connection("con_home", "github-home", "github")}
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.config(strings.ReplaceAll(childConfig, "%GW%", p.g.URL()))
}

// The child's tokens are dropped, so the next command renews it from the parent.
func (p *profiles) dropChildTokens() {
	p.t.Helper()
	if err := os.Remove(filepath.Join(p.dir("acme-ro"), config.TokensFile)); err != nil {
		p.t.Fatal(err)
	}
}

// expireChildAccess leaves the child its refresh tokens only.
func (p *profiles) expireChildAccess() {
	p.t.Helper()
	st := config.Store{Dir: p.dir("acme-ro")}
	if err := st.Tokens().Update(p.t.Context(), func(t *kelso.Tokens) (*kelso.Tokens, error) {
		t.Access = nil
		return t, nil
	}); err != nil {
		p.t.Fatal(err)
	}
}

func TestChildProfileSessions(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()

	// No session yet and no terminal: session_required, naming the command for the person.
	r := p.fails(p.run("whoami", "--profile", "acme-ro"), "session_required", 4)
	if !slices.Contains(errNext(t, r), "kelso profile init acme-ro") {
		t.Fatal(r.err)
	}
	if len(p.g.Sessions) != 0 || len(p.g.Exchanges) != 0 {
		t.Fatalf("sessions %v exchanges %v", p.g.Sessions, p.g.Exchanges)
	}
	p.fails(p.run("profile", "init", "acme-ro"), "terminal_required", 4)
	// profile init gets the folder's allow check too.
	p.cwd = p.mkdir("elsewhere")
	p.config(strings.ReplaceAll(childConfig, "%GW%", p.g.URL()) + "\n[[folder]]\npath = \"~/elsewhere\"\nprofiles = [\"default\"]\n")
	p.fails(p.term("", "profile", "init", "acme-ro"), "profile_not_allowed", 2)
	p.cwd = p.home
	p.config(strings.ReplaceAll(childConfig, "%GW%", p.g.URL()))
	p.ok(p.term("", "profile", "init", "acme-ro"))
	m := p.meta("acme-ro")
	ws := m.Child.Session.WSID
	if len(p.g.Sessions) != 1 || ws != p.g.Sessions[0].Id || m.Child.Session.ParentLoginID != p.meta("default").LoginID ||
		m.Child.Connections["github-acme"] != "con_acme" {
		t.Fatalf("meta %+v sessions %v", m.Child, p.g.Sessions)
	}
	for _, x := range p.g.Exchanges {
		if x.Session != ws || x.Constraints != `{"connections":["con_acme"],"ops":["*.get"],"ttl":"1h"}` {
			t.Fatalf("exchange %+v", x)
		}
	}
	p.ok(p.run("whoami", "--profile", "acme-ro"))

	// Renewals (without a terminal) stay in the child's own session.
	for range 2 {
		p.dropChildTokens()
		p.ok(p.run("whoami", "--profile", "acme-ro"))
	}
	if len(p.g.Sessions) != 1 {
		t.Fatalf("sessions %v", p.g.Sessions)
	}
	for _, x := range p.g.Exchanges {
		if x.Session != ws {
			t.Fatalf("a renewal left the session: %+v", x)
		}
	}

	// A session that ended, the parent still signed in: session_ended, never a new session by itself.
	p.g.EndSession(ws)
	p.expireChildAccess() // the renewal of its own tokens is refused, and so is a new mint into the session
	r = p.fails(p.run("whoami", "--profile", "acme-ro"), "session_ended", 4)
	if !slices.Contains(errNext(t, r), "kelso session new --profile acme-ro") {
		t.Fatal(r.err)
	}
	p.dropChildTokens()
	r = p.fails(p.run("whoami", "--profile", "acme-ro"), "session_ended", 4)
	if !slices.Contains(errNext(t, r), "kelso session new --profile acme-ro") {
		t.Fatal(r.err)
	}
	p.fails(p.term("", "whoami", "--profile", "acme-ro"), "session_ended", 4) // not even from a terminal
	if len(p.g.Sessions) != 1 {
		t.Fatalf("a session was started: %v", p.g.Sessions)
	}
	p.fails(p.run("session", "new", "--profile", "acme-ro"), "terminal_required", 4)
	p.ok(p.term("", "session", "new", "--profile", "acme-ro"))
	ws2 := p.meta("acme-ro").Child.Session.WSID
	if len(p.g.Sessions) != 2 || ws2 == ws {
		t.Fatalf("sessions %v", p.g.Sessions)
	}

	// An outside-lineage refusal with an unchanged login_id waits for a person too.
	m = p.meta("acme-ro")
	m.Child.Session.WSID = "ws_zzzzzzzzzzzzzzzzzzzzzzzzzz"
	if err := (config.Store{Dir: p.dir("acme-ro")}).SaveMeta(m); err != nil {
		t.Fatal(err)
	}
	p.dropChildTokens()
	p.fails(p.run("whoami", "--profile", "acme-ro"), "session_ended", 4)
	m.Child.Session.WSID = ws2
	if err := (config.Store{Dir: p.dir("acme-ro")}).SaveMeta(m); err != nil {
		t.Fatal(err)
	}

	// After the parent signs in again (a new family, a new login_id), the child gets a new session without a
	// terminal, and says so.
	r = p.ok(p.term("", "login", "--profile", "default"))
	if !strings.Contains(r.err, "Child profiles acme-ro start new work sessions") {
		t.Fatal(r.err)
	}
	r = p.ok(p.run("whoami", "--profile", "acme-ro"))
	if !strings.Contains(r.err, "signed in again") || len(p.g.Sessions) != 3 {
		t.Fatalf("%s %v", r.err, p.g.Sessions)
	}
	m = p.meta("acme-ro")
	if m.Child.Session.WSID != p.g.Sessions[2].Id || m.Child.Session.ParentLoginID != p.meta("default").LoginID {
		t.Fatalf("meta %+v", m.Child.Session)
	}
	// The child never shares the parent's session, and never asks for a new one by exchange.
	for _, x := range p.g.Exchanges {
		if x.Session == "" || x.Session == "new" {
			t.Fatalf("exchange %+v", x)
		}
	}
}

// A child's connections are pinned by id at the first mint; a label that now names another connection refuses
// the renewal until a person confirms it.
func TestChildConnectionsPinned(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	p.ok(p.term("", "profile", "init", "acme-ro"))
	p.g.Connections = []gen.Connection{connection("con_other", "github-acme", "github"), connection("con_acme", "github-acme-old", "github")}
	p.dropChildTokens()
	r := p.fails(p.run("whoami", "--profile", "acme-ro"), "child_connections_changed", 4)
	if !strings.Contains(r.err, "con_acme → con_other") {
		t.Fatal(r.err)
	}
	p.ok(p.term("", "profile", "init", "acme-ro"))
	if p.meta("acme-ro").Child.Connections["github-acme"] != "con_other" {
		t.Fatal(p.meta("acme-ro").Child)
	}
	// A child whose parent's sign-in ended asks for the parent's login.
	p.g.RevokeAll()
	p.g.ExpireAccess()
	p.dropChildTokens()
	r = p.fails(p.run("whoami", "--profile", "acme-ro"), "reauth_required", 4)
	if !slices.Contains(errNext(t, r), "kelso login --profile default") {
		t.Fatal(r.err)
	}
}

func TestConfigEditAndProfileRemove(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.term("", "login", "--profile", "old", "--gateway", p.g.URL()))
	p.dropDefault(t) // the edit below sets it again
	p.ok(p.run("folder", "add", p.mkdir("src"), "--profile", "default,old", "--default", "old"))

	// config edit: refused without a terminal; an invalid save is refused and the file kept.
	p.fails(p.run("config", "edit"), "terminal_required", 4)
	editor := filepath.Join(p.home, "editor.sh")
	if err := os.WriteFile(editor, []byte("#!/bin/sh\nprintf 'bogus = 1\\n' >> \"$1\"\n"), 0o700); err != nil { //nolint:gosec // G306: an executable editor script
		t.Fatal(err)
	}
	p.env["EDITOR"] = editor
	before, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	r := p.term("n\n", "config", "edit")
	if r.code != 2 || !strings.Contains(r.err, "bogus") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	after, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if !bytes.Equal(before, after) {
		t.Fatal("an invalid edit was saved")
	}
	if err := os.WriteFile(editor, []byte("#!/bin/sh\nprintf 'default_profile = \"default\"\\n' | cat - \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n"), 0o700); err != nil { //nolint:gosec // G306: an executable editor script //nolint:gosec // G306: an executable editor script
		t.Fatal(err)
	}
	p.ok(p.term("", "config", "edit"))
	p.ok(p.run("whoami")) // default_profile applies outside the folder

	// profile remove: terminal only, confirmed by name; it signs out, deletes the directory and the references.
	p.fails(p.run("profile", "remove", "old"), "terminal_required", 4)
	p.fails(p.term("nope\n", "profile", "remove", "old"), "cancelled", 4)
	r = p.ok(p.term("old\n", "profile", "remove", "old"))
	if r.json(t)["revoked"] != true {
		t.Fatal(r.out)
	}
	if _, err := os.Stat(p.dir("old")); !os.IsNotExist(err) {
		t.Fatal("directory left")
	}
	b, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if strings.Contains(string(b), `"old"`) || strings.Contains(string(b), "profile.old") {
		t.Fatalf("references left:\n%s", b)
	}
	list := p.ok(p.run("profile", "list")).out
	if !strings.Contains(list, `"name": "default"`) || strings.Contains(list, `"name": "old"`) {
		t.Fatal(list)
	}
}

// The profile and config commands work on local files (and the gateway's listing at most), so the
// OpenAPI document doesn't annotate them.
func init() {
	for _, n := range []string{"status", "profile list", "profile remove", "profile init", "session new", "config edit",
		"folder add", "folder list", "account list", "account alias", "account default"} {
		cliOnly[n] = true
	}
}

// Changes to config.toml hold its lock from reading it to replacing it: concurrent commands keep every change, and
// a config edit whose file changed while the editor was open saves nothing and keeps the edited copy.
func TestConfigChangesAreSerialised(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	const n = 8
	dirs := make([]string, n)
	for i := range dirs {
		dirs[i] = p.mkdir(fmt.Sprintf("src/p%d", i))
	}
	var wg sync.WaitGroup
	codes := make([]result, n)
	for i := range dirs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = p.run("folder", "add", dirs[i], "--profile", "default")
		}()
	}
	wg.Wait()
	for _, r := range codes {
		p.ok(r)
	}
	b, _ := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if c := strings.Count(string(b), "[[folder]]"); c != n {
		t.Fatalf("%d folder entries of %d:\n%s", c, n, b)
	}

	cfgPath := filepath.Join(p.userDir(), "config.toml")
	editor := filepath.Join(p.home, "editor.sh")
	script := "#!/bin/sh\nprintf '# changed meanwhile\\n' >> " + shellJoin([]string{cfgPath}) + "\nprintf 'default_profile = \"default\"\\n' >> \"$1\"\n"
	if err := os.WriteFile(editor, []byte(script), 0o700); err != nil { //nolint:gosec // G306: an executable editor script
		t.Fatal(err)
	}
	p.env["EDITOR"] = editor
	r := p.fails(p.term("", "config", "edit"), "conflict", 2)
	b, _ = os.ReadFile(cfgPath)
	if !strings.Contains(string(b), "# changed meanwhile") || strings.Contains(string(b), "default_profile") {
		t.Fatalf("config.toml:\n%s", b)
	}
	m := regexp.MustCompile(`your edited copy is (\S+?);`).FindStringSubmatch(r.err)
	if m == nil {
		t.Fatalf("no copy named: %s", r.err)
	}
	if kept, err := os.ReadFile(m[1]); err != nil || !strings.Contains(string(kept), "default_profile") {
		t.Fatalf("the edited copy: %v", err)
	}
}

// errChoices are the refs of a JSON error's choices.
func errChoices(t *testing.T, r result) []string {
	t.Helper()
	var out []string
	l, _ := r.errJSON(t)["choices"].([]any)
	for _, c := range l {
		if m, ok := c.(map[string]any); ok {
			out = append(out, fmt.Sprint(m["ref"]))
		}
	}
	return out
}

// errNext are a JSON error's next commands, each joined with spaces.
func errNext(t *testing.T, r result) []string {
	t.Helper()
	var out []string
	l, _ := r.errJSON(t)["next"].([]any)
	for _, argv := range l {
		var words []string
		for _, w := range argv.([]any) {
			words = append(words, fmt.Sprint(w))
		}
		out = append(out, strings.Join(words, " "))
	}
	return out
}

// kelso skill install takes its directory from skills_dir in config.toml when neither --dir nor KELSO_SKILLS_DIR
// names one; ~ expands.
func TestSkillInstallReadsSkillsDir(t *testing.T) {
	p := newProfiles(t)
	p.config("skills_dir = \"~/agent-skills\"\n")
	r := p.ok(p.run("skill", "install"))
	want := filepath.Join(p.home, "agent-skills", "kelso", "SKILL.md")
	if strings.TrimSpace(r.out) != want {
		t.Fatalf("installed at %q, want %q", r.out, want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatal(err)
	}
	// KELSO_SKILLS_DIR comes first.
	p.env["KELSO_SKILLS_DIR"] = p.mkdir("env-skills")
	r = p.ok(p.run("skill", "install"))
	if !strings.HasPrefix(strings.TrimSpace(r.out), p.env["KELSO_SKILLS_DIR"]) {
		t.Fatal(r.out)
	}
}
