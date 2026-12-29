package agentiface

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/sdk/go/seal"
)

// The harness: two installations, each started once and shared by the tests that need it.
//
//	single: GitHub (kelso-octo) and Jira, one account per service (example 1)
//	double: the same plus a second GitHub connection, github-oss (kelso-other), for examples 2 and 3
//
// Each test is its own user: a private HOME (config.toml in $HOME/.config/kelso), signed in with the device flow
// that the owner confirms in the browser with a passkey step-up.

// bins are the binaries TestMain built.
var bins stack.Bins

var repoRoot = filepath.Join("..", "..", "..")

var installs = map[string]*install{"single": {}, "double": {}}

// TestMain builds the binaries once, and closes the installations the tests started.
func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "kelso-e2e-agentiface-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := func() int {
		defer func() { _ = os.RemoveAll(dir) }()
		abs, err := filepath.Abs(repoRoot)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		repoRoot = abs
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if bins, err = stack.Build(ctx, stack.BuildOptions{Root: abs, Dir: dir, Race: raceEnabled, Log: os.Stderr}); err != nil {
			fmt.Fprintf(os.Stderr, "e2e/agentiface: %v\n", err)
			return 1
		}
		defer func() {
			for _, in := range installs {
				if in.env != nil {
					in.env.S.Close()
				}
			}
		}()
		return m.Run()
	}()
	os.Exit(code)
}

type install struct {
	once sync.Once
	env  *env
	err  error
}

// env is one installation: the dev stack and its connections by label (github, jira, and in double github-oss).
type env struct {
	S     *stack.Stack
	Conns map[string]stack.Connection
	log   bytes.Buffer
	// passkey serialises the owner's passkey confirmations (device logins, approvals): the test passkey numbers its
	// assertions, and the gateway refuses one whose counter isn't above the last it verified.
	passkey sync.Mutex
	// devices paces the users' device sign-ins to the gateway's limit per client address (httpapi.DefaultDeviceLimit:
	// 10 at once, one more every 30 s), which every user here shares as 127.0.0.1. A login spends two: its first
	// request is answered use_dpop_nonce. The burst is 8, not 10: measured, the gateway refuses the sixth login in
	// a row once the five before it have spent ten, so about two go elsewhere. Runs that reuse an installation
	// (-count) would otherwise be refused, with a 429 the CLI reports as server_error.
	devices *rate.Limiter
	// github serialises the tests that count what reached the GitHub fake on one installation (examples 2 and
	// 3 on double): a parallel test's reads and approved writes would land between their before and after.
	github sync.Mutex
}

// exclusiveGitHub holds the installation's GitHub fake for the rest of t.
func (e *env) exclusiveGitHub(t *testing.T) {
	t.Helper()
	e.github.Lock()
	t.Cleanup(e.github.Unlock)
}

// shared returns the installation name ("single" or "double"), starting it on first use.
func shared(t *testing.T, name string) *env {
	t.Helper()
	if testing.Short() {
		t.Skip("end-to-end: builds and runs the binaries")
	}
	in := installs[name]
	in.once.Do(func() { in.env, in.err = start(name == "double") })
	if in.err != nil {
		t.Fatal(in.err)
	}
	t.Cleanup(func() { in.env.check(t) })
	return in.env
}

func start(second bool) (*env, error) {
	dsn := os.Getenv(testkit.EnvPG)
	if dsn == "" {
		return nil, fmt.Errorf("%s not set: run `make pg-up` and export %s=$(scripts/pg.sh url)", testkit.EnvPG, testkit.EnvPG)
	}
	dir, err := os.MkdirTemp("", "kelso-e2e-agentiface-")
	if err != nil {
		return nil, err
	}
	e := &env{Conns: map[string]stack.Connection{}, devices: rate.NewLimiter(rate.Every(30*time.Second), 8)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	e.S, err = stack.Start(ctx, stack.Config{Root: repoRoot, Dir: dir, Bins: bins, DatabaseURL: dsn,
		Connectors: []string{"atlassian"}, Log: &e.log})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start: %w\n%s", err, e.log.String())
	}
	for _, c := range e.S.Conns {
		e.Conns[c.Label] = c
	}
	// GitHub two ways, so both tell the gateway who the account is (the identity the CLI's choices, via lines and
	// approval summaries show): in single on the broker host, as a local operator adds it (the broker reports the
	// account's label with the record); in double in the admin, the token sealed to the broker: kelso-octo, and
	// kelso-other, who sees only the public repository.
	if !second {
		c, err := e.S.Admin.AddAtBroker(ctx, e.S.Broker, "github", "github", "trusted-writes", nil, "", fakes.GitHubToken)
		if err != nil {
			e.S.Close()
			return nil, fmt.Errorf("github at the broker: %w", err)
		}
		e.Conns["github"] = c
		return e, nil
	}
	for label, token := range map[string]string{"github-work": fakes.GitHubToken, "github-oss": fakes.GitHubOtherToken} {
		c, err := e.addGitHub(ctx, label, token)
		if err != nil {
			e.S.Close()
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		e.Conns[label] = c
	}
	return e, nil
}

// addGitHub creates a GitHub connection in the admin and seals its token to the broker.
func (e *env) addGitHub(ctx context.Context, label, token string) (stack.Connection, error) {
	c, err := e.S.Admin.CreateAtGateway("github", label, "trusted-writes")
	if err != nil {
		return c, err
	}
	if _, err := e.S.Admin.SealTo(c.ID, e.S.Broker.SAS, "default", func(t *seal.Target) ([]byte, error) {
		return seal.Default.Seal(t, "default", []byte(token))
	}, token); err != nil {
		return c, err
	}
	// The broker host's operator raises the ceiling to read_write, as for a connection made there.
	cj, _ := json.Marshal(stack.ReadWriteCeiling())
	if _, err := e.S.Broker.Cmd(ctx, string(cj), "ceiling", "apply", "--connection", c.ID); err != nil {
		return c, err
	}
	return e.S.Admin.WaitConnection(c.ID, "its account and the read_write ceiling", func(c stack.Connection) bool {
		return c.AccountLabel != nil && *c.AccountLabel != "" && c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})
}

// check fails t for processes that raced or printed a secret.
func (e *env) check(t *testing.T) {
	t.Helper()
	for _, p := range e.S.Problems() {
		t.Error(p)
	}
	if t.Failed() {
		for _, p := range e.S.Procs() {
			t.Logf("--- %s:\n%s", p.Name, stack.Tail(p.Out.String(), 8000))
		}
	}
}

// approve approves a pending approval for op on the owner's approval page.
func (e *env) approve(t *testing.T, id, op string) {
	t.Helper()
	e.passkey.Lock()
	defer e.passkey.Unlock()
	if err := e.S.Owner.Approve(id, op, "approve"); err != nil {
		t.Fatalf("approve %s: %v", id, err)
	}
}

// approval reads an approval as the owner's browser sees it.
func (e *env) approval(t *testing.T, id string) map[string]any {
	t.Helper()
	res, err := e.S.Owner.Must(http.StatusOK, stack.Request{Method: "GET", Route: "/v1/approvals/{approval}",
		Params: map[string]string{"approval": id}})
	if err != nil {
		t.Fatal(err)
	}
	var a map[string]any
	if err := res.Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

// user is a person's account on the machine: a private HOME, the CLI's user config directory under it.
type user struct {
	t    *testing.T
	e    *env
	home string
	env  []string
}

func (e *env) newUser(t *testing.T) *user {
	t.Helper()
	home := t.TempDir()
	return &user{t: t, e: e, home: home, env: append(e.S.BaseEnv(home), "KELSO_KEYSTORE=file",
		"XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "XDG_CACHE_HOME="+filepath.Join(home, ".cache"))}
}

// dir creates a directory under HOME and returns its path.
func (u *user) dir(rel string) string {
	u.t.Helper()
	p := filepath.Join(u.home, rel)
	if err := os.MkdirAll(p, 0o700); err != nil {
		u.t.Fatal(err)
	}
	return p
}

// configPath is config.toml in the user config directory.
func (u *user) configPath() string { return filepath.Join(u.home, ".config", "kelso", "config.toml") }

// editConfig changes config.toml as a person would with an editor.
func (u *user) editConfig(f func(string) string) {
	u.t.Helper()
	b, err := os.ReadFile(u.configPath())
	if err != nil {
		u.t.Fatal(err)
	}
	if err := os.WriteFile(u.configPath(), []byte(f(string(b))), 0o600); err != nil {
		u.t.Fatal(err)
	}
}

// result is a finished kelso command.
type result struct {
	stdout, stderr string
	code           int // the exit code; -1 when it didn't run
}

func (r result) String() string {
	return fmt.Sprintf("exit %d\nstdout: %s\nstderr: %s", r.code, stack.Tail(r.stdout, 3000), stack.Tail(r.stderr, 3000))
}

// json decodes stdout.
func (r result) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(r.stdout), v); err != nil {
		t.Fatalf("stdout isn't JSON: %v\n%s", err, r)
	}
}

// run runs kelso in dir (HOME when empty) to completion; stdin is a terminal with tty.
func (u *user) run(dir string, tty bool, args ...string) result {
	u.t.Helper()
	if dir == "" {
		dir = u.home
	}
	ctx, cancel := context.WithTimeout(u.t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bins.CLI, args...) //nolint:gosec // G204: the binary TestMain built
	cmd.Env, cmd.Dir = u.env, dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if tty {
		pt, err := openPTY()
		if err != nil {
			u.t.Fatalf("a terminal for kelso %s: %v", strings.Join(args, " "), err)
		}
		defer pt.Close()
		cmd.Stdin = pt.tty
	}
	err := cmd.Run()
	r := result{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	default:
		u.t.Fatalf("kelso %s: %v", strings.Join(args, " "), err)
	}
	if strings.Contains(r.stdout+r.stderr, canary.Marker) {
		u.t.Errorf("kelso %s printed a secret:\n%s", strings.Join(args, " "), r)
	}
	return r
}

// must runs kelso in dir and fails the test unless it exits 0.
func (u *user) must(dir string, args ...string) result {
	u.t.Helper()
	r := u.run(dir, false, args...)
	if r.code != 0 {
		u.t.Fatalf("kelso %s: %s", strings.Join(args, " "), r)
	}
	return r
}

// want runs kelso in dir and fails the test unless it exits with code.
func (u *user) want(code int, dir string, args ...string) result {
	u.t.Helper()
	r := u.run(dir, false, args...)
	if r.code != code {
		u.t.Fatalf("kelso %s: want exit %d, got %s", strings.Join(args, " "), code, r)
	}
	return r
}

var reDeviceCode = regexp.MustCompile(`confirm code (\S+) at`)

// login signs a profile in with the device flow (profile "" is the first profile, default); the owner confirms
// the code in the browser.
func (u *user) login(profile string) {
	u.t.Helper()
	args := []string{"login", "--gateway", u.e.S.Origin, "--gateway-identity", u.e.S.GID, "--no-browser"}
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	if err := u.e.devices.WaitN(u.t.Context(), 2); err != nil {
		u.t.Fatalf("the gateway's device sign-in limit: %v", err)
	}
	cmd := exec.CommandContext(u.t.Context(), bins.CLI, args...) //nolint:gosec // G204: the binary TestMain built
	cmd.Env, cmd.Dir = u.env, u.home
	out := &stack.SyncBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	// A person at a terminal: kelso login refuses to sign a profile in from anything else.
	pt, err := openPTY()
	if err != nil {
		u.t.Fatalf("a terminal for kelso login: %v", err)
	}
	defer pt.Close()
	cmd.Stdin = pt.tty
	if err := cmd.Start(); err != nil {
		u.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var code string
	if err := stack.WaitFor("kelso login's device code", 30*time.Second, func() (bool, error) {
		select {
		case err := <-done:
			return false, fmt.Errorf("kelso login exited: %w\n%s", err, out.String())
		default:
		}
		if m := reDeviceCode.FindStringSubmatch(out.String()); m != nil {
			code = m[1]
			return true, nil
		}
		return false, nil
	}); err != nil {
		u.t.Fatal(err)
	}
	u.e.passkey.Lock()
	_, err = u.e.S.Owner.Must(http.StatusOK, stack.Request{Method: "POST", Route: "/v1/device-authorizations/{user_code}/decision",
		Params: map[string]string{"user_code": code}, StepUp: true,
		Body: map[string]any{"verdict": "approve", "device_name": "xe laptop"}})
	u.e.passkey.Unlock()
	if err != nil {
		u.t.Fatalf("confirm the device code: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			u.t.Fatalf("kelso login: %v\n%s", err, out.String())
		}
	case <-time.After(time.Minute):
		u.t.Fatalf("kelso login didn't finish:\n%s", out.String())
	}
}

// agent is an MCP client (the official Go SDK) connected to `kelso mcp` run in a directory.
type agent struct {
	t      *testing.T
	cs     *mcp.ClientSession
	stderr *stack.SyncBuffer
}

// mcp starts `kelso mcp args…` in dir and connects the SDK client to it over stdio.
func (u *user) mcp(dir string, args ...string) *agent {
	u.t.Helper()
	cmd := exec.CommandContext(u.t.Context(), bins.CLI, append([]string{"mcp"}, args...)...) //nolint:gosec // G204: the binary TestMain built
	cmd.Env, cmd.Dir = u.env, dir
	a := &agent{t: u.t, stderr: &stack.SyncBuffer{}}
	cmd.Stderr = a.stderr
	c := mcp.NewClient(&mcp.Implementation{Name: "xe-agent", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(u.t.Context(), 30*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		u.t.Fatalf("connect to kelso mcp: %v\nstderr: %s", err, a.stderr.String())
	}
	a.cs = cs
	u.t.Cleanup(func() {
		_ = cs.Close()
		if strings.Contains(a.stderr.String(), canary.Marker) {
			u.t.Errorf("kelso mcp printed a secret:\n%s", a.stderr.String())
		}
	})
	return a
}

func (a *agent) instructions() string { return a.cs.InitializeResult().Instructions }

// tools lists the tools by name.
func (a *agent) tools() map[string]*mcp.Tool {
	a.t.Helper()
	out := map[string]*mcp.Tool{}
	for tool, err := range a.cs.Tools(a.t.Context(), nil) {
		if err != nil {
			a.t.Fatalf("tools/list: %v\nstderr: %s", err, a.stderr.String())
		}
		out[tool.Name] = tool
	}
	return out
}

// toolResult is a tools/call result: its structured content, its text and whether it is an error.
type toolResult struct {
	sc    map[string]any
	text  string
	isErr bool
}

func (r toolResult) String() string {
	b, _ := json.Marshal(r.sc)
	return fmt.Sprintf("isError=%v structuredContent=%s text=%s", r.isErr, b, stack.Tail(r.text, 2000))
}

// call calls a tool.
func (a *agent) call(name string, args map[string]any) toolResult {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(a.t.Context(), time.Minute)
	defer cancel()
	res, err := a.cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		a.t.Fatalf("tools/call %s: %v\nstderr: %s", name, err, a.stderr.String())
	}
	r := toolResult{isErr: res.IsError}
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(b, &r.sc)
	}
	var text strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text.WriteString(tc.Text + "\n")
		}
	}
	r.text = text.String()
	if strings.Contains(r.text, canary.Marker) {
		a.t.Errorf("tools/call %s returned a secret", name)
	}
	return r
}

// enum is the enum of a tool's input property.
func enum(t *mcp.Tool, prop string) []string {
	b, _ := json.Marshal(t.InputSchema)
	var s struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	_ = json.Unmarshal(b, &s)
	return s.Properties[prop].Enum
}

// required reports whether a tool's input requires prop.
func required(t *mcp.Tool, prop string) bool {
	b, _ := json.Marshal(t.InputSchema)
	var s struct {
		Required []string `json:"required"`
	}
	_ = json.Unmarshal(b, &s)
	return slices.Contains(s.Required, prop)
}

// mapWith is m with k set to v.
func mapWith(m map[string]any, k string, v any) map[string]any {
	m[k] = v
	return m
}

// str follows a path of keys in decoded JSON and returns the string there ("" when absent).
func str(v any, path ...string) string {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[k]
	}
	s, _ := v.(string)
	return s
}

var reApproval = regexp.MustCompile(`apr_[a-z2-7]{26}`)

// issueArgs are the key=value fields of the fixture issue kelso-test/widgets#1, which only kelso-octo can see.
var issueArgs = []string{"owner=" + fakes.GitHubOrg, "name=" + fakes.GitHubRepo, "number=1"}

// issueInput is the same as op input.
func issueInput() map[string]any {
	return map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "number": fakes.GitHubIssuePlain}
}

// jiraComments counts the comments on the fixture issue KEL-1.
func (e *env) jiraComments() int {
	is, _ := e.S.Fakes.Jira.Issue(fakes.JiraIssuePlain)
	return len(is.Comments)
}

// githubComments counts the comments on kelso-test/widgets#1, by author.
func (e *env) githubComments() map[string]int {
	out := map[string]int{}
	for _, c := range e.S.Fakes.GitHub.Comments(fakes.GitHubOrg, fakes.GitHubRepo, fakes.GitHubIssuePlain) {
		out[c.User.Login]++
	}
	return out
}

// githubRequestsAs counts the requests the GitHub fake received with token, to path when it isn't empty: which
// account a call really ran as.
func (e *env) githubRequestsAs(token, path string) int {
	n := 0
	for _, r := range e.S.Fakes.Requests(fakes.HostGitHubAPI) {
		if strings.HasSuffix(r.Header.Get("Authorization"), " "+token) && (path == "" || r.Path == path) {
			n++
		}
	}
	return n
}

// issuePath is the GitHub API path of kelso-test/widgets#1.
var issuePath = fmt.Sprintf("/repos/%s/%s/issues/%d", fakes.GitHubOrg, fakes.GitHubRepo, fakes.GitHubIssuePlain)

// reHeldOn is the CLI's line for a held call: the approval, its summary and the account it runs on.
var reHeldOn = regexp.MustCompile(`held for approval (apr_[a-z2-7]{26}) ".*" on (\S+) \(([^)]+)\)`)
