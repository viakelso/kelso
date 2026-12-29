//go:build kelso_e2e

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// The dev stack, tested twice: from Go with the conformance app client (the control, the consent page, approvals,
// the fake clock), and from TypeScript with @kelso/sdk-ts/app (web/packages/sdk-ts/test/app/devstack.test.ts).
// `make sdk-ts-dev` runs this file; it needs KELSO_TEST_PG and the web workspace installed.

var root = filepath.Join("..", "..", "..")

const redirectURI = "https://localhost:4901/callback"

// The refusal of an op on a connection the user left unticked at consent: to the app's token it doesn't exist.
const (
	uncheckedStatus = http.StatusNotFound
	uncheckedCode   = "not_found"
)

func startStack(t *testing.T, apps []stack.AppSpec) *stack.Stack {
	t.Helper()
	dsn := os.Getenv(testkit.EnvPG)
	if dsn == "" {
		t.Fatalf("%s is required", testkit.EnvPG)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	bins, err := stack.Build(ctx, stack.BuildOptions{Root: abs, Dir: filepath.Join(dir, "bin"), Race: raceEnabled})
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	s, err := stack.Start(ctx, stack.Config{Root: abs, Dir: filepath.Join(dir, "state"), Bins: bins, DatabaseURL: dsn, Apps: apps,
		Log: &log, DevClock: true}) // written by Start's goroutine only (Echo is off)
	if err != nil {
		t.Fatalf("start: %v\n%s", err, log.String())
	}
	t.Cleanup(func() {
		probs := s.Problems()
		if t.Failed() || len(probs) > 0 {
			for _, p := range s.Procs() {
				t.Logf("--- %s:\n%s", p.Name, stack.Tail(p.Out.String(), 8000))
			}
		}
		s.Close()
		for _, p := range probs {
			t.Error(p)
		}
	})
	return s
}

func ctl(t *testing.T, s *stack.Stack, method, path string, body any, out any) int {
	t.Helper()
	return ctlDo(t, s, method, path, body, out, false)
}

// ctlRaw is ctl that decodes an error answer into out too.
func ctlRaw(t *testing.T, s *stack.Stack, method, path string, body any, out any) int {
	t.Helper()
	return ctlDo(t, s, method, path, body, out, true)
}

func ctlDo(t *testing.T, s *stack.Stack, method, path string, body any, out any, always bool) int {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, s.Control+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	if out != nil && (always || res.StatusCode == http.StatusOK) {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
	if res.StatusCode != http.StatusOK && !always {
		t.Logf("%s %s: %d %s", method, path, res.StatusCode, b)
	}
	return res.StatusCode
}

// TestDevStackControl: every connector is connected and adopted, an app registered from its JWKS signs a user in
// through the control's consent (an unticked connection stays out), a held write is approved through the control,
// the fake clock moves, and the control refuses what a browser page could send.
func TestDevStackControl(t *testing.T) {
	app, err := appclient.New("https://placeholder", redirectURI, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := startStack(t, []stack.AppSpec{{Name: "Example app (test)", RedirectURIs: []string{redirectURI}, JWKS: app.JWKS(),
		Scopes: []string{"ops:read", "ops:write", "events:read", "events:watch", "approvals:read"}, Automation: "interactive"}})

	var info stack.Info
	if ctl(t, s, "GET", "/status", nil, &info) != http.StatusOK {
		t.Fatal("status")
	}
	var got []string
	for _, c := range info.Connections {
		if c.Account == "" {
			t.Errorf("connection %s has no account pin", c.Connector)
		}
		got = append(got, c.Connector)
	}
	if want := len(stack.DevConnectors()); len(got) != want {
		t.Fatalf("connections %v, want %d", got, want)
	}
	if len(info.Apps) != 1 || !strings.HasPrefix(info.Apps[0].ClientID, "app_") || info.Owner == "" {
		t.Fatalf("info %+v", info)
	}

	app.Issuer, app.ClientID = s.Origin, info.Apps[0].ClientID
	app.HTTP = stack.NewHTTPClient(s.CA.Pool, nil, nil)
	f := app.Authorize("ops:read ops:write events:read approvals:read")
	var consent struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if ctl(t, s, "POST", "/consent", map[string]any{"authorize_url": f.URL, "untick": []string{"slack"}}, &consent) != http.StatusOK {
		t.Fatal("consent")
	}
	cb, err := url.Parse(consent.RedirectURI)
	if err != nil || !strings.HasPrefix(consent.RedirectURI, redirectURI+"?") {
		t.Fatalf("consent sent the browser to %q", consent.RedirectURI)
	}
	ctx := context.Background()
	if err := app.Exchange(ctx, f, cb.Query()); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	// The token carries the consent: an op on the unticked connection is refused, one on a ticked connection runs.
	var issues json.RawMessage
	if err := app.Do(ctx, "POST", "/v1/connections/github/ops/github.issue.list", map[string]any{"owner": "kelso-test",
		"name": "widgets"}, &issues, nil); err != nil || !strings.Contains(string(issues), "Crash on start") {
		t.Fatalf("github.issue.list: %v %s", err, issues)
	}
	err = app.Do(ctx, "POST", "/v1/connections/slack/ops/slack.channel.list", map[string]any{}, nil, nil)
	var pe *appclient.ProblemError
	if !errors.As(err, &pe) || pe.Status != uncheckedStatus || pe.Code != uncheckedCode || pe.Detail != "connection" {
		t.Fatalf("an op on the unticked slack connection: %v, want %d %s", err, uncheckedStatus, uncheckedCode)
	}
	// The same op runs once the user ticks slack: the refusal above was the consent's, not the op's.
	f3 := app.Authorize("ops:read ops:write events:read events:watch approvals:read")
	if ctl(t, s, "POST", "/consent", map[string]any{"authorize_url": f3.URL}, &consent) != http.StatusOK {
		t.Fatal("consent with every connection")
	}
	if cb, err = url.Parse(consent.RedirectURI); err != nil {
		t.Fatal(err)
	}
	if err := app.Exchange(ctx, f3, cb.Query()); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	var channels json.RawMessage
	if err := app.Do(ctx, "POST", "/v1/connections/slack/ops/slack.channel.list", map[string]any{}, &channels, nil); err != nil {
		t.Fatalf("slack.channel.list with slack ticked: %v", err)
	}
	// An app watches the account's direct messages and #general on each Slack connection. Regression: the DM
	// watch's fan-out polls took the history rate group's whole poll budget, so the #general watch beside it was
	// refused (limit_exceeded, poll_budget).
	for _, con := range []string{"slack", "slack-user"} {
		var sub, w map[string]any
		if err := app.Do(ctx, "POST", "/v1/subscriptions", map[string]any{"name": "watches-" + con}, &sub, nil); err != nil {
			t.Fatalf("subscription: %v", err)
		}
		if err := app.Do(ctx, "POST", "/v1/watches", map[string]any{"connection": con, "kind": "slack.dm.message.created",
			"args": map[string]any{}, "events": []string{"message.created"}, "subscription": sub["id"]}, &w, nil); err != nil {
			t.Fatalf("slack.dm.message.created watch on %s: %v", con, err)
		}
		if err := app.Do(ctx, "POST", "/v1/watches", map[string]any{"connection": con, "kind": "slack.message.created",
			"args": map[string]any{"channel": "C0KELSOGEN"}, "events": []string{"message.created"}, "subscription": sub["id"]}, &w, nil); err != nil {
			t.Fatalf("slack.message.created watch of #general on %s: %v", con, err)
		}
	}
	// The user-token Slack connection reads the account's own view: its reactions and the messages that mention it.
	var reacted, mentioned json.RawMessage
	if err := app.Do(ctx, "POST", "/v1/connections/slack-user/ops/slack.reaction.list", map[string]any{}, &reacted, nil); err != nil {
		t.Fatalf("slack.reaction.list on slack-user: %v", err)
	}
	if err := app.Do(ctx, "POST", "/v1/connections/slack-user/ops/slack.search.messages",
		map[string]any{"mentions": "U0KELSOUSR"}, &mentioned, nil); err != nil {
		t.Fatalf("slack.search.messages on slack-user: %v", err)
	}
	// An explicit op no preset allows is refused until the control adds the admin's rule for it.
	search := map[string]any{"involvement": "involves"}
	err = app.Do(ctx, "POST", "/v1/connections/github/ops/github.search.issues", search, nil, nil)
	if !errors.As(err, &pe) || pe.Status != http.StatusForbidden {
		t.Fatalf("github.search.issues without an admin rule: %v, want 403", err)
	}
	rules := []map[string]any{{"id": "dev-search", "match": map[string]any{"op": map[string]any{"id": []string{"github.search.issues"}}},
		"outcome": "allow"}}
	var added struct {
		Version int `json:"version"`
	}
	if ctl(t, s, "POST", "/policy/rules", map[string]any{"rules": rules}, &added) != http.StatusOK || added.Version < 2 {
		t.Fatalf("policy rules: version %d", added.Version)
	}
	if err := app.Do(ctx, "POST", "/v1/connections/github/ops/github.search.issues", search, nil, nil); err != nil {
		t.Fatalf("github.search.issues with the admin rule: %v", err)
	}
	// A rule the gateway refuses (the same id again) leaves the active policy as it was.
	if code := ctl(t, s, "POST", "/policy/rules", map[string]any{"rules": rules}, nil); code != http.StatusBadRequest {
		t.Errorf("a duplicate rule id: %d, want 400", code)
	}
	res, err := s.Owner.Must(http.StatusOK, stack.Request{Method: "GET", Route: "/v1/admin/policies/active"})
	var active struct {
		Version int `json:"version"`
	}
	if err != nil || res.Decode(&active) != nil || active.Version != added.Version {
		t.Errorf("the active policy after a refused rule: version %d (%v), want %d", active.Version, err, added.Version)
	}

	// A denied consent sends the browser back with access_denied.
	f2 := app.Authorize("ops:read")
	if ctl(t, s, "POST", "/consent", map[string]any{"authorize_url": f2.URL, "verdict": "deny"}, &consent) != http.StatusOK ||
		!strings.Contains(consent.RedirectURI, "error=access_denied") {
		t.Fatalf("deny: %q", consent.RedirectURI)
	}

	// A held write, approved by the owner through the control.
	var held struct {
		Status   string `json:"status"`
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	if err := app.Do(ctx, "POST", "/v1/connections/github/ops/github.issue.create", map[string]any{"owner": "kelso-test",
		"name": "widgets", "title": "From the dev stack", "body": "held"}, &held, nil); err != nil || held.Approval.ID == "" {
		t.Fatalf("held write: %v %+v", err, held)
	}
	var pending struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	ctl(t, s, "GET", "/approvals", nil, &pending)
	if !strings.Contains(fmt.Sprint(pending.Items), held.Approval.ID) {
		t.Fatalf("pending approvals %v lack %s", pending.Items, held.Approval.ID)
	}
	// An app's request is the app's, not the owner's own: the owner decides it on kelso's page (08 An app's
	// request), so the control's approval goes through.
	var refusal struct {
		Error string `json:"error"`
	}
	if code := ctlRaw(t, s, "POST", "/approvals/"+held.Approval.ID, map[string]any{"verdict": "approve"}, &refusal); code != http.StatusOK {
		t.Fatalf("the owner approving the app's request: %d %s", code, refusal.Error)
	}
	// The app cancels a request of its own that is still pending.
	var again struct {
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	if err := app.Do(ctx, "POST", "/v1/connections/github/ops/github.issue.create", map[string]any{"owner": "kelso-test",
		"name": "widgets", "title": "From the dev stack, again", "body": "held"}, &again, nil); err != nil || again.Approval.ID == "" {
		t.Fatalf("second held write: %v %+v", err, again)
	}
	var cancelled struct {
		Status string `json:"status"`
	}
	if err := app.Do(ctx, "POST", "/v1/approvals/"+again.Approval.ID+"/cancel", nil, &cancelled, nil); err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancel: %v %+v", err, cancelled)
	}

	// The fake clock and the change scripts.
	var clk struct {
		Now time.Time `json:"now"`
	}
	ctl(t, s, "GET", "/clock", nil, &clk)
	start := clk.Now
	ctl(t, s, "POST", "/scripts/linear/changes", map[string]any{"changes": []map[string]any{{"kind": "comment", "target": "ENG",
		"id": "x", "after_s": 30}}}, nil)
	var applied struct {
		Changes []json.RawMessage `json:"changes"`
	}
	ctl(t, s, "GET", "/scripts/linear/applied", nil, &applied)
	before := len(applied.Changes)
	ctl(t, s, "POST", "/clock/advance", map[string]any{"seconds": 60}, &clk)
	// The clock follows wall time too (Config.DevClock), so it may have moved a little before the advance.
	if clk.Now.Before(start.Add(time.Minute)) || clk.Now.After(start.Add(time.Minute+5*time.Second)) {
		t.Fatalf("clock %v after advancing %v by a minute", clk.Now, start)
	}
	ctl(t, s, "GET", "/scripts/linear/applied", nil, &applied)
	if len(applied.Changes) != before+1 {
		t.Fatalf("applied %d changes, want %d", len(applied.Changes), before+1)
	}
	if ctl(t, s, "POST", "/scripts/nope/changes", map[string]any{"changes": []any{}}, nil) != http.StatusNotFound {
		t.Error("an unknown service was accepted")
	}

	// The owner's web session ends (here: signed out; in a long run: the idle or absolute timeout). The control
	// signs the owner in again with the passkey and goes on.
	if _, err := s.Owner.Must(http.StatusNoContent, stack.Request{Method: "POST", Route: "/v1/auth/sign-out"}); err != nil {
		t.Fatalf("sign out: %v", err)
	}
	if code := ctl(t, s, "GET", "/approvals", nil, &pending); code != http.StatusOK {
		t.Fatalf("approvals after the owner's session ended: %d", code)
	}

	// Faults, lost responses and restarts: the stack recovers, and the app's tokens survive a gateway restart.
	list := func(what string) {
		t.Helper()
		var out json.RawMessage
		if err := app.Do(ctx, "POST", "/v1/connections/github/ops/github.issue.list", map[string]any{"owner": "kelso-test",
			"name": "widgets"}, &out, nil); err != nil || !strings.Contains(string(out), "Crash on start") {
			t.Fatalf("github.issue.list %s: %v %s", what, err, out)
		}
	}
	if ctl(t, s, "POST", "/scripts/github/faults", map[string]any{"faults": []map[string]any{{"status": 503, "count": 1}}}, nil) != http.StatusOK {
		t.Fatal("faults")
	}
	// The fault meets this call (or the broker's retry of it), whatever its answer; the next call runs.
	_ = app.Do(ctx, "POST", "/v1/connections/github/ops/github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"}, nil, nil)
	list("after a one-off 503")
	if ctl(t, s, "POST", "/front/drop", map[string]any{"method": "GET", "host": "api.github.com", "path_prefix": "/nothing"}, nil) != http.StatusOK {
		t.Fatal("front drop")
	}
	if ctl(t, s, "POST", "/scripts/slack/drop-sockets", nil, nil) != http.StatusOK {
		t.Error("drop-sockets slack")
	}
	if ctl(t, s, "POST", "/scripts/gmail/expire-sync", nil, nil) != http.StatusOK {
		t.Error("expire-sync gmail")
	}
	if ctl(t, s, "POST", "/broker/restart", nil, nil) != http.StatusOK {
		t.Fatal("broker restart")
	}
	list("after the broker restarted")
	if ctl(t, s, "POST", "/gateway/restart", nil, nil) != http.StatusOK {
		t.Fatal("gateway restart")
	}
	list("after the gateway restarted")
	ctl(t, s, "GET", "/status", nil, &info)
	running := map[string]bool{}
	for _, p := range info.Processes {
		running[p.Name] = p.Running
	}
	for _, name := range []string{"kelso-gateway serve", "kelso-broker run (broker)"} {
		if !running[name] {
			t.Errorf("%s is not running after the restarts: %+v", name, info.Processes)
		}
	}
	if code := ctl(t, s, "GET", "/approvals", nil, &pending); code != http.StatusOK {
		t.Fatalf("approvals after the gateway restart: %d", code)
	}

	// What a page could send: a cross-site request, a form post, another Host.
	for name, mod := range map[string]func(*http.Request){
		"origin":    func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"form post": func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"rebinding": func(r *http.Request) { r.Host = "evil.test" },
	} {
		req, _ := http.NewRequestWithContext(ctx, "POST", s.Control+"/clock/advance", strings.NewReader(`{"seconds":1}`))
		req.Header.Set("Content-Type", "application/json")
		mod(req)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode < 400 {
			t.Errorf("%s: the control answered %d", name, res.StatusCode)
		}
	}
}

// TestSDKTSAgainstDevStack runs the TypeScript SDK's app pieces against the stack.
func TestSDKTSAgainstDevStack(t *testing.T) {
	if _, err := exec.LookPath("pnpm"); err != nil {
		t.Fatal("pnpm is required (make web-install)")
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := key.PublicKey.Bytes()
	d, _ := key.Bytes()
	b64 := base64.RawURLEncoding.EncodeToString
	x, y := b64(pub[1:33]), b64(pub[33:65])
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	kid := b64(sum[:])
	priv, _ := json.Marshal(map[string]string{"kty": "EC", "crv": "P-256", "x": x, "y": y, "d": b64(d), "kid": kid})
	keyFile := filepath.Join(dir, "client-key.json")
	if err := os.WriteFile(keyFile, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid,
		"use": "sig", "alg": "ES256"}}})
	s := startStack(t, []stack.AppSpec{{Name: "Example app (test)", RedirectURIs: []string{redirectURI}, JWKS: jwks,
		Scopes: []string{"ops:read", "ops:write", "events:read", "events:watch", "approvals:read"}, Automation: "interactive"}})
	infoFile := filepath.Join(dir, "info.json")
	if err := s.WriteInfo(infoFile); err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(filepath.Join(root, "web", "packages", "sdk-ts"))
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pnpm", "exec", "vitest", "run", "--testTimeout=300000", "--hookTimeout=60000", "test/app/devstack.test.ts")
	cmd.Dir = abs
	cmd.Env = append(os.Environ(), "KELSO_DEV_INFO="+infoFile, "KELSO_DEV_CLIENT_KEY="+keyFile, "KELSO_DEV_REQUIRED=1",
		"NODE_EXTRA_CA_CERTS="+s.CAFile, "NO_COLOR=1")
	out, err := cmd.CombinedOutput()
	t.Logf("vitest:\n%s", out)
	if err != nil {
		t.Fatalf("vitest: %v", err)
	}
	if !strings.Contains(string(out), "passed") || strings.Contains(string(out), "skipped") {
		t.Fatal("the dev stack suite did not run every test")
	}
}
