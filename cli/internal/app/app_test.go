package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/sdk/go/seal"
)

// result is one CLI run.
type result struct {
	code     int
	out, err string
	opened   []string
}

func (r result) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(r.out), &m); err != nil {
		t.Fatalf("stdout is not a JSON object: %v\n%s", err, r.out)
	}
	return m
}

func (r result) errJSON(t *testing.T) map[string]any {
	t.Helper()
	var m struct {
		Error map[string]any `json:"error"`
	}
	lines := strings.Split(strings.TrimSpace(r.err), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &m); err != nil || m.Error == nil {
		t.Fatalf("stderr is not a JSON error: %v\n%s", err, r.err)
	}
	return m.Error
}

// harness runs the CLI in process against a fake gateway with its own config directory.
type harness struct {
	t          *testing.T
	g          *fakegw.Gateway
	dir        string
	tty        bool
	stdinTTY   bool
	readSecret func(context.Context, string) ([]byte, error) // the terminal's hidden input, when stdinTTY
	browse     func(u string)                                // the browser: called with every URL the CLI opens
	stdout     io.Writer                                     // when set, replaces the buffer that a result comes from
	stdin      io.Reader                                     // when set, replaces runIn's stdin (a terminal the test types into while the command runs)
	environ    func() []string                               // the environment of a command that the CLI runs
	// client, when set, replaces the fake's CA-trusting client (a CLI that doesn't trust the gateway's CA).
	client *http.Client
	// clock, when set by fakeClock, is the CLI's time: its sleeps advance it instead of returning at once, so a poll
	// that never ends runs into its deadline at once instead of hanging the test.
	clock *fakeClock
	sleep func(context.Context, time.Duration) error
	// machine, when set, is the machine that `kelso browser` works on.
	machine machine
	// envs are more variables of the environment.
	envs map[string]string
}

// fakeClock is a time that moves only when the CLI sleeps.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return nil
}

// fakeClock puts the CLI on a fake clock that starts now.
func (h *harness) fakeClock() *fakeClock {
	h.clock = &fakeClock{now: time.Now()}
	return h.clock
}

func newHarness(t *testing.T) *harness {
	g := fakegw.Start(t)
	return &harness{t: t, g: g, dir: filepath.Join(t.TempDir(), "kelso")}
}

func (h *harness) env() map[string]string {
	env := map[string]string{"KELSO_CONFIG_DIR": h.dir, "KELSO_KEYSTORE": "file"}
	for k, v := range h.envs {
		env[k] = v
	}
	return env
}

func (h *harness) runIn(stdin string, args ...string) result {
	h.t.Helper()
	var out, errb bytes.Buffer
	var mu sync.Mutex
	var opened []string
	env := h.env()
	var stdout io.Writer = &out
	if h.stdout != nil {
		stdout = h.stdout
	}
	var in io.Reader = strings.NewReader(stdin)
	if h.stdin != nil {
		in = h.stdin
	}
	sleep, now := func(context.Context, time.Duration) error { return nil }, (func() time.Time)(nil)
	if h.clock != nil {
		sleep, now = h.clock.Sleep, h.clock.Now
	}
	if h.sleep != nil {
		sleep = h.sleep
	}
	code := Run(context.Background(), Env{
		Args: args, Stdin: in, Stdout: stdout, Stderr: &errb,
		StdoutTTY: h.tty, StdinTTY: h.stdinTTY, ReadSecret: h.readSecret,
		Getenv:     func(k string) string { return env[k] },
		Environ:    h.environ,
		HTTPClient: h.httpClient(),
		Sleep:      sleep,
		Now:        now,
		machine:    h.machine,
		OpenURL: func(u string) error {
			mu.Lock()
			opened = append(opened, u)
			mu.Unlock()
			if h.browse != nil {
				h.browse(u)
			}
			return nil
		},
	})
	r := result{code: code, out: out.String(), err: errb.String(), opened: opened}
	// No token the fake issued may ever reach the output.
	for _, s := range []string{r.out, r.err} {
		if canary.Contains([]byte(s)) {
			h.t.Fatalf("a token reached the output of %v:\n%s", args, s)
		}
	}
	return r
}

// runTTYIn runs with stdin as a terminal (answers typed at a prompt).
func (h *harness) runTTYIn(stdin string, args ...string) result {
	h.t.Helper()
	h.stdinTTY = true
	defer func() { h.stdinTTY = false }()
	return h.runIn(stdin, args...)
}

func (h *harness) httpClient() *http.Client {
	if h.client != nil {
		return h.client
	}
	return h.g.Client()
}

func (h *harness) run(args ...string) result { h.t.Helper(); return h.runIn("", args...) }

func (h *harness) login() {
	h.t.Helper()
	if r := h.run("login", "--gateway", h.g.URL()); r.code != 0 {
		h.t.Fatalf("login: %d %s", r.code, r.err)
	}
}

// loginAdmin signs in (device flow), then at the top level (kelso login --admin) through a browser that follows
// the gateway's redirect back to the loopback listener.
func (h *harness) loginAdmin() {
	h.t.Helper()
	h.login()
	tty, browse := h.tty, h.browse
	h.tty, h.browse = true, follow(h.t, h)
	defer func() { h.tty, h.browse = tty, browse }()
	if r := h.run("login", "--admin"); r.code != 0 {
		h.t.Fatalf("login --admin: %d %s", r.code, r.err)
	}
}

func (h *harness) callRequests() []fakegw.Request {
	var out []fakegw.Request
	for _, r := range h.g.Requests() {
		if strings.Contains(r.Path, "/ops/") {
			out = append(out, r)
		}
	}
	return out
}

func TestLoginDeviceFlowWithDPoP(t *testing.T) {
	h := newHarness(t)
	h.g.DevicePendingPolls = 2
	h.g.RequireNonce = true // every proof must carry the server nonce after the first challenge
	r := h.run("login", "--gateway", h.g.URL())
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if got := r.json(t)["principal"]; got != "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("whoami after login: %v", got)
	}
	if !strings.Contains(r.err, "WDJB-") || !strings.Contains(r.err, h.g.URL()+"/device") {
		t.Fatalf("no user code and verification URL on stderr:\n%s", r.err)
	}
	cfg, err := config.Store{Dir: h.dir}.Load()
	if err != nil || cfg.Gateway != h.g.URL() || cfg.GatewayIdentity != h.g.Fingerprint() {
		t.Fatalf("config %+v (%v); want the gateway and its identity pinned", cfg, err)
	}
	if !strings.Contains(r.err, h.g.Fingerprint()) {
		t.Fatalf("the first login does not show the identity fingerprint it trusted:\n%s", r.err)
	}
	for _, f := range []string{config.TokensFile, config.KeyFile, config.ConfigFile} {
		fi, err := os.Stat(filepath.Join(h.dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, err, fi)
		}
	}
	// The DPoP key survives: a second command proves possession of the same key.
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("whoami: %d %s", r.code, r.err)
	}
}

// TestLoginGatewayURLs: an upper-case host is the same gateway, saved canonically; a path prefix is refused
// before any connection.
func TestLoginGatewayURLs(t *testing.T) {
	h := newHarness(t)
	u, _ := url.Parse(h.g.URL())
	lower := "https://localhost:" + u.Port()
	h.g.PublicURL = lower
	h.g.BindOrigin(lower)
	if r := h.run("login", "--gateway", "https://LocalHost:"+u.Port()+"/"); r.code != 0 {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	if cfg := h.cfg(); cfg.Gateway != lower || cfg.GatewayIdentity != h.g.Fingerprint() {
		t.Fatalf("config %+v", cfg)
	}
	// Again with another spelling: the pin is found, not trusted on first use again.
	if r := h.run("login", "--gateway", "https://LOCALHOST:"+u.Port()); r.code != 0 || strings.Contains(r.err, "trusted on first use") {
		t.Fatalf("second login: %d %s", r.code, r.err)
	}
	n := len(h.g.Requests())
	r := h.run("login", "--gateway", lower+"/kelso")
	if r.code != 2 || !strings.Contains(r.err, "without a path") || len(h.g.Requests()) != n {
		t.Fatalf("path prefix: %d %s", r.code, r.err)
	}
}

func TestLoginRefusesAMismatchedGatewayIdentity(t *testing.T) {
	h := newHarness(t)
	other := gatewayid.Fingerprint(bytes.Repeat([]byte{1}, 32))
	r := h.run("login", "--gateway", h.g.URL(), "--gateway-identity", other)
	if r.code != 4 || r.errJSON(t)["code"] != "gateway_identity_changed" {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Requests()) != 0 || h.g.FamilyRevoked() {
		t.Fatal("the CLI talked to an unverified gateway")
	}
	if r := h.run("login", "--gateway", h.g.URL(), "--gateway-identity", "not-a-fingerprint"); r.code != 2 {
		t.Fatalf("bad fingerprint: %d %s", r.code, r.err)
	}
	if r := h.run("login", "--gateway", h.g.URL(), "--gateway-identity", strings.ToUpper(h.g.Fingerprint())); r.code != 0 {
		t.Fatalf("matching identity refused: %s", r.err)
	}
	if strings.Contains(h.run("whoami").err, "trusted on first use") {
		t.Fatal("not first use")
	}
}

func TestLoginDenied(t *testing.T) {
	h := newHarness(t)
	h.g.DenyDevice = true
	r := h.run("login", "--gateway", h.g.URL())
	if r.code != 4 || r.errJSON(t)["code"] != "access_denied" {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

// Signing in again replaces the device's sign-in: the gateway signs the old one out with the agents registered
// under it (05). The CLI names them before the browser step, and ends the old sign-in only once the new one
// is confirmed, so a person who stops there keeps both.
func TestLoginAgainNamesTheAgentsItSignsOut(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.g.Policy.Agents = []gen.Agent{
		{Id: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "triage", Parent: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", CreatedAt: time.Now()},
		{Id: "agt_bbbbbbbbbbbbbbbbbbbbbbbbbb", Name: "elsewhere", Parent: "dev_bbbbbbbbbbbbbbbbbbbbbbbbbb", CreatedAt: time.Now()},
	}
	h.g.DenyDevice = true
	r := h.run("login")
	if r.code != 4 || !strings.Contains(r.err, "triage") || strings.Contains(r.err, "elsewhere") ||
		!strings.Contains(r.err, "kelso agent token") {
		t.Fatalf("denied: exit %d: %s", r.code, r.err)
	}
	if h.g.FamilyRevoked() {
		t.Fatal("a sign-in that wasn't confirmed ended the previous one")
	}
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("the previous sign-in stopped working: %d %s", r.code, r.err)
	}
	h.g.DenyDevice = false
	r = h.run("login")
	if r.code != 0 || !h.g.FamilyRevoked() || strings.Index(r.err, "triage") > strings.Index(r.err, "Signed in") {
		t.Fatalf("again: exit %d (revoked %v): %s", r.code, h.g.FamilyRevoked(), r.err)
	}
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("the new sign-in doesn't work: %d %s", r.code, r.err)
	}
}

func TestLoginRefusesPlainHTTP(t *testing.T) {
	h := newHarness(t)
	if r := h.run("login", "--gateway", "http://kelso.example.org"); r.code != 2 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

func TestNotSignedIn(t *testing.T) {
	h := newHarness(t)
	r := h.run("whoami")
	e := r.errJSON(t)
	if r.code != 4 || e["code"] != "unauthenticated" || !strings.Contains(e["hint"].(string), "kelso login") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Requests()) != 0 {
		t.Fatal("a request was sent without a token")
	}
}

func TestExpiredTokenIsRefreshedAndRevocationSignsOut(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.g.ExpireAccess()
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("whoami after expiry: %d %s", r.code, r.err)
	}
	if h.g.FamilyRevoked() {
		t.Fatal("refresh reused a rotated token")
	}
	h.g.RevokeAll()
	h.g.ExpireAccess()
	r := h.run("whoami")
	if r.code != 4 || r.errJSON(t)["code"] != "unauthenticated" {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

func TestLogoutRevokesTheFamily(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("logout")
	if r.code != 0 || r.json(t)["revoked"] != true || !h.g.FamilyRevoked() {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, config.TokensFile)); !os.IsNotExist(err) {
		t.Fatal("tokens left on disk")
	}
	if r := h.run("whoami"); r.code != 4 {
		t.Fatalf("whoami after logout: %d", r.code)
	}
}

// The top-level family has no refresh token: logout revokes it through its access token.
func TestLogoutRevokesTheTopFamily(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	if r := h.run("logout"); r.code != 0 || !h.g.TopRevoked() {
		t.Fatalf("exit %d: %s %s", r.code, r.out, r.err)
	}
}

func TestConfigShowNeverPrintsTokens(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("config", "show")
	m := r.json(t)
	if r.code != 0 || m["tokens"] != "set" || m["gateway"] != h.g.URL() || m["dpop_jkt"] == "" {
		t.Fatalf("%s", r.out)
	}
}

func TestRefusesAConfigOthersCanRead(t *testing.T) {
	h := newHarness(t)
	h.login()
	if err := os.Chmod(filepath.Join(h.dir, config.TokensFile), 0o644); err != nil { //nolint:gosec // G302: on purpose
		t.Fatal(err)
	}
	r := h.run("whoami")
	if r.code == 0 || !strings.Contains(r.err, "readable by other users") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

func TestHelpNeedsNoServer(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{{"--help"}, {"help"}, {}, {"approvals", "approve", "--help"}, {"approvals", "approve", "apr_x", "--frob", "--help"}, {"version"}, {"--version"}, {"connections", "credential", "-h"}, {"whoami", "--help"}, {"policy", "test", "p.yaml", "-h"}, {"--json", "logout", "--help"}} {
		r := h.run(args...)
		if r.code != 0 {
			t.Errorf("%v: exit %d %s", args, r.code, r.err)
		}
	}
	help := h.run("approvals", "approve", "--help").out
	if !strings.Contains(help, "Examples:") || !strings.Contains(help, "--no-browser") {
		t.Fatalf("%s", help)
	}
	if len(h.g.Requests()) != 0 {
		t.Fatal("help contacted the gateway")
	}
	if r := h.run("frobnicate"); r.code != 2 {
		t.Fatalf("unknown command: exit %d", r.code)
	}
}

func TestEveryCommandIsDocumentedAndItsExamplesParse(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands {
		if seen[c.name] {
			t.Errorf("duplicate command %q", c.name)
		}
		seen[c.name] = true
		if c.summary == "" || strings.Contains(c.summary, "\n") {
			t.Errorf("%s: one-line summary required", c.name)
		}
		if len(c.examples) < 2 {
			t.Errorf("%s: %d example(s), want 2", c.name, len(c.examples))
		}
		for _, e := range c.examples {
			words := shellWords(e)
			if len(words) == 0 || words[0] != "kelso" {
				continue // an example for another program (claude mcp add …)
			}
			got, rest := findCommand(words[1:])
			if got != c {
				t.Errorf("example %q resolves to another command", e)
				continue
			}
			if _, err := parseOnly(got, rest); err != nil {
				t.Errorf("example %q: %v", e, err)
			}
		}
		for _, f := range c.spec.Flags {
			if f.Name == "json" || f.Name == "fields" || f.Name == "help" {
				t.Errorf("%s: flag --%s shadows a global flag", c.name, f.Name)
			}
		}
	}
}

func TestTablesOnATerminalHaveNoEscapes(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	h.g.Approvals["apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"] = approval("apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "Merge\x1b[2J\x1b]0;pwned\x07 PR\u202e #412")
	r := h.run("approvals", "list")
	if r.code != 0 || !strings.HasPrefix(r.out, "ID ") || strings.ContainsAny(r.out, "\x1b\x07\u202e") || !strings.Contains(r.out, "Merge PR #412") {
		t.Fatalf("exit %d:\n%q", r.code, r.out)
	}
}

func approval(id, summary string) *gen.Approval {
	label := "github-org"
	yes := true
	a := &gen.Approval{
		Id: id, Call: "call_1", Connection: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", ConnectionLabel: &label, Op: "github.pull.merge@1",
		Tier: gen.ApprovalTierOp, Effects: []string{"write"}, Summary: summary, Status: gen.ApprovalStatusPending,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CanDecide: &yes, CanDecideWithPasskey: &yes,
	}
	a.Requester.Chain, a.Requester.Leaf, a.Requester.Root = []string{"usr_a", "agt_b"}, "agt_b", "usr_a"
	return a
}

// shellWords splits an example like a shell would (quotes, no expansion), up to a redirection.
func shellWords(line string) []string {
	var words []string
	var cur strings.Builder
	var quote rune
	any := false
	for _, ch := range line {
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				cur.WriteRune(ch)
			}
		case ch == '\'' || ch == '"':
			quote, any = ch, true
		case ch == ' ':
			if cur.Len() > 0 || any {
				words = append(words, cur.String())
			}
			cur.Reset()
			any = false
		case ch == '<' || ch == '|':
			return words
		default:
			cur.WriteRune(ch)
		}
	}
	if cur.Len() > 0 || any {
		words = append(words, cur.String())
	}
	return words
}

// parseOnly parses a built-in command's arguments without running it.
func parseOnly(c *command, rest []string) (*argv.Result, error) {
	rest = append([]string(nil), rest...)
	for i := range rest {
		if rest[i] == "--input" && i+1 < len(rest) {
			rest[i+1] = "{}" // the example's file or stdin does not exist here
		}
	}
	return argv.Parse(c.spec, globalFlags, rest, strings.NewReader("{}"))
}

// pinBroker adds a broker pin, as a credential put after a SAS comparison would.
func (h *harness) pinBroker() {
	h.t.Helper()
	st := config.Store{Dir: h.dir}
	cfg, err := st.Load()
	if err != nil {
		h.t.Fatal(err)
	}
	cfg.Pins = map[string]seal.Pin{"brk_aaaaaaaaaaaaaaaaaaaaaaaaaa": {Broker: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}
	if err := st.Save(cfg); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) cfg() *config.Config {
	h.t.Helper()
	cfg, err := config.Store{Dir: h.dir}.Load()
	if err != nil {
		h.t.Fatal(err)
	}
	return cfg
}

// TestChangedGatewayIdentityIsRefusedUntilRepinned: a new identity key without a rotation chain is refused on
// every connection until the user confirms its fingerprint; broker pins survive the repin.
func TestChangedGatewayIdentityIsRefusedUntilRepinned(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.pinBroker()
	old := h.g.Fingerprint()
	h.g.RotateIdentity(false)
	for _, args := range [][]string{{"login"}, {"whoami"}} {
		r := h.run(args...)
		if e := r.errJSON(t); r.code != 4 || e["code"] != "gateway_identity_changed" ||
			!strings.Contains(e["message"].(string), old) || !strings.Contains(e["message"].(string), h.g.Fingerprint()) {
			t.Fatalf("%v: exit %d: %s", args, r.code, r.err)
		}
	}
	// Without a terminal, repin needs --expect, and a wrong one is refused.
	if r := h.run("gateway", "repin"); r.code != 4 {
		t.Fatalf("repin without confirmation: %d", r.code)
	}
	if r := h.run("gateway", "repin", "--expect", old); r.code != 4 {
		t.Fatalf("repin with the wrong fingerprint: %d", r.code)
	}
	// On a terminal, the user must paste the new fingerprint; "yes", or the old one, keeps the pin.
	h.tty = true
	for _, typed := range []string{"yes", "no", old} {
		if r := h.runTTYIn(typed+"\n", "gateway", "repin"); r.code != 4 || !strings.Contains(r.err, old) || !strings.Contains(r.err, h.g.Fingerprint()) {
			t.Fatalf("repin with %q typed: %d %s", typed, r.code, r.err)
		}
	}
	if h.cfg().GatewayIdentity != old {
		t.Fatal("the pin changed without confirmation")
	}
	if r := h.runTTYIn(" "+h.g.Fingerprint()+"\n", "gateway", "repin"); r.code != 0 {
		t.Fatalf("repin: %d %s", r.code, r.err)
	}
	h.tty = false
	if cfg := h.cfg(); cfg.GatewayIdentity != h.g.Fingerprint() || len(cfg.Pins) != 1 {
		t.Fatalf("after repin: %+v", cfg)
	}
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("whoami after repin: %d %s", r.code, r.err)
	}
	if r := h.run("gateway", "repin"); r.code != 0 || r.json(t)["changed"] != false {
		t.Fatalf("repin unchanged: %d %s", r.code, r.out)
	}
	h.g.RotateIdentity(false)
	if r := h.run("gateway", "repin", "--expect", h.g.Fingerprint()); r.code != 0 || len(h.cfg().Pins) != 1 {
		t.Fatalf("repin --expect: %d %s", r.code, r.err)
	}
}

// TestLoginWithExplicitNewIdentity: --gateway-identity accepts a new identity without a chain and keeps the
// broker pins.
func TestLoginWithExplicitNewIdentity(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.pinBroker()
	h.g.RotateIdentity(false)
	if r := h.run("login", "--gateway-identity", h.g.Fingerprint()); r.code != 0 {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	if cfg := h.cfg(); cfg.GatewayIdentity != h.g.Fingerprint() || len(cfg.Pins) != 1 {
		t.Fatalf("%+v", cfg)
	}
}

func TestLoginElsewhereKeepsBrokerPins(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.pinBroker()
	other := fakegw.Start(t)
	r := h.run("login", "--gateway", other.URL(), "--gateway-identity", other.Fingerprint(), "--tls-binding-only")
	if r.code != 4 || r.errJSON(t)["code"] != "signed_in_elsewhere" {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	// The line for a second gateway works as it is: it repeats what was given about that gateway.
	if want := "kelso login --profile <new> --gateway " + other.URL() + " --gateway-identity " + other.Fingerprint() + " --tls-binding-only"; !strings.Contains(r.errJSON(t)["hint"].(string), want) {
		t.Fatalf("no %q in %s", want, r.err)
	}
	if r := h.run("logout"); r.code != 0 {
		t.Fatal(r.err)
	}
	// Each fake has its own CA: use other's client.
	h.g = other
	if r := h.run("login", "--gateway", other.URL()); r.code != 0 {
		t.Fatalf("login elsewhere: %d %s", r.code, r.err)
	}
	if cfg := h.cfg(); cfg.Gateway != other.URL() || cfg.GatewayIdentity != other.Fingerprint() || len(cfg.Pins) != 1 {
		t.Fatalf("%+v", cfg)
	}
}

// TestTLSBindingRefusals: a redirect, a TLS key the binding doesn't list, an expired binding, a binding for another
// origin or none at all fail closed with tls_binding_missing, before any authenticated request.
func TestTLSBindingRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(g *fakegw.Gateway)
		first   bool // refused at the first login, not after it
	}{
		"redirect":       {breakIt: func(g *fakegw.Gateway) { g.WellKnownRedirect = "https://elsewhere.example/.well-known/kelso" }},
		"unlisted key":   {breakIt: func(g *fakegw.Gateway) { g.RotateTLSKey(false) }},
		"expired":        {breakIt: func(g *fakegw.Gateway) { g.ExpireBinding() }},
		"another origin": {breakIt: func(g *fakegw.Gateway) { g.BindOrigin("https://kelso.example.org") }},
		"no binding":     {breakIt: func(g *fakegw.Gateway) { g.DropBinding() }},
		"redirect first": {breakIt: func(g *fakegw.Gateway) { g.WellKnownRedirect = "https://elsewhere.example/.well-known/kelso" }, first: true},
		"expired first":  {breakIt: func(g *fakegw.Gateway) { g.ExpireBinding() }, first: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if !c.first {
				h.login()
			}
			before := len(h.g.Requests())
			c.breakIt(h.g)
			args := []string{"whoami"}
			if c.first {
				args = []string{"login", "--gateway", h.g.URL()}
			}
			r := h.run(args...)
			if r.code != 4 || r.errJSON(t)["code"] != "tls_binding_missing" {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			if len(h.g.Requests()) != before {
				t.Fatal("an authenticated request reached a gateway whose binding failed")
			}
			if c.first {
				if _, err := os.Stat(filepath.Join(h.dir, config.ConfigFile)); err == nil && h.cfg().GatewayIdentity != "" {
					t.Fatal("an identity was pinned without a valid binding")
				}
			}
		})
	}
}

// TestTLSBindingOnly: a self-signed install (the CLI doesn't trust the CA) works only with an explicit identity,
// which then alone authenticates the TLS key.
func TestTLSBindingOnly(t *testing.T) {
	h := newHarness(t)
	h.client = &http.Client{}
	if r := h.run("login", "--gateway", h.g.URL()); r.code == 0 {
		t.Fatal("an untrusted certificate was accepted without --tls-binding-only")
	}
	if r := h.run("login", "--gateway", h.g.URL(), "--tls-binding-only"); r.code != 2 {
		t.Fatalf("--tls-binding-only without an identity: %d %s", r.code, r.err)
	}
	if r := h.run("login", "--gateway", h.g.URL(), "--tls-binding-only", "--gateway-identity", gatewayid.Fingerprint(bytes.Repeat([]byte{2}, 32))); r.code != 4 {
		t.Fatalf("wrong identity: %d %s", r.code, r.err)
	}
	if r := h.run("login", "--gateway", h.g.URL(), "--tls-binding-only", "--gateway-identity", h.g.Fingerprint()); r.code != 0 {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	if !h.cfg().TLSBindingOnly {
		t.Fatal("binding-only not remembered")
	}
	h.g.RotateTLSKey(true)
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("whoami after a bound TLS rotation: %d %s", r.code, r.err)
	}
	h.g.RotateTLSKey(false)
	if r := h.run("whoami"); r.code != 4 || r.errJSON(t)["code"] != "tls_binding_missing" {
		t.Fatalf("unbound key: %d %s", r.code, r.err)
	}
}

// TestLegacySPKIPinMigrates: a config from before gateway identities (a TLS key pin) moves to the identity only if
// the gateway still presents the pinned TLS key.
func TestLegacySPKIPinMigrates(t *testing.T) {
	for name, legacy := range map[string]func(g *fakegw.Gateway) string{
		"same key":    func(g *fakegw.Gateway) string { return g.SPKI() },
		"another key": func(*fakegw.Gateway) string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			st := config.Store{Dir: h.dir}
			if err := st.Save(&config.Config{Gateway: h.g.URL(), LegacySPKI: legacy(h.g)}); err != nil {
				t.Fatal(err)
			}
			r := h.run("login")
			if name == "same key" {
				if r.code != 0 || h.cfg().GatewayIdentity != h.g.Fingerprint() || h.cfg().LegacySPKI != "" {
					t.Fatalf("%d %s %+v", r.code, r.err, h.cfg())
				}
				return
			}
			if r.code != 4 || r.errJSON(t)["code"] != "gateway_key_changed" || !strings.Contains(r.err, h.g.Fingerprint()) {
				t.Fatalf("%d %s", r.code, r.err)
			}
		})
	}
}

func TestLoginRefusesAnOffOriginConfirmationPage(t *testing.T) {
	h := newHarness(t)
	h.g.VerificationBase = "https://phish.example"
	r := h.run("login", "--gateway", h.g.URL())
	if r.code != 4 || r.errJSON(t)["code"] != "gateway_mismatch" || strings.Contains(r.err, "phish.example/device") {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

func TestReLoginRevokesThePreviousSignIn(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.login()
	if !h.g.FamilyRevoked() {
		t.Fatal("the previous token family is still live")
	}
	if r := h.run("whoami"); r.code != 0 {
		t.Fatalf("whoami: %d %s", r.code, r.err)
	}
}

// TestNotesAreCleanWithoutATerminal: gateway text in a note is sanitised even when neither stdin nor stdout is a
// terminal (stderr may still be one).
func TestNotesAreCleanWithoutATerminal(t *testing.T) {
	h := newHarness(t)
	h.login()
	withCatalog(h.g)
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		var ar gen.CallOp202JSONResponse
		ar.Status = "approval_required"
		ar.Approval.Id, ar.Approval.Summary = apr, "Merge\x1b]8;;https://evil\x07 PR\u202e"
		return ar
	}
	a := approval(apr, "x")
	a.Status = gen.ApprovalStatusDenied
	h.g.WaitResult[apr] = gen.ApprovalWait{Approval: *a}
	r := h.run("call", "github.issue.get", "--account", "github-org", "--input", `{"repo":"a/b","number":1}`, "--wait")
	if strings.ContainsAny(r.err, "\x1b\x07\u202e") || !strings.Contains(r.err, "Merge") {
		t.Fatalf("%q", r.err)
	}
}
