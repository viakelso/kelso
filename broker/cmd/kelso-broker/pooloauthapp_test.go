package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// The host enters an app once for all stores, while the pool runs or not. A store signs in with it as soon as its managing app may
// use it. No answer, log line or error has the secret.
func TestPoolOAuthApps(t *testing.T) {
	f, h := newPool(t)
	var said bytes.Buffer
	h.opts.log = slog.New(slog.NewTextHandler(&syncWriter{w: &said}, nil))
	secret, next := canary.ClientSecret("pool-app"), canary.ClientSecret("pool-app-next")
	run := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out, errs bytes.Buffer
		e := &env{stdin: strings.NewReader(stdin), stdout: &out, stderr: &errs, opts: h.opts, getenv: func(string) string { return "" }}
		code := cli(context.Background(), append([]string{"--state-dir", h.dir, "pool", "oauth-app"}, args...), e)
		for _, s := range []string{secret, next} {
			if strings.Contains(out.String()+errs.String(), s) {
				t.Errorf("%s prints the secret", args[0])
			}
		}
		if code != 0 {
			return out.String(), errors.New(errs.String())
		}
		return out.String(), nil
	}
	ok := func(stdin string, args ...string) string {
		t.Helper()
		out, err := run(stdin, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	app := []string{"github", "--client-id", "client-1"}
	with := func(name string, more ...string) []string { return append(append([]string{name}, app...), more...) }

	if out := ok(secret+"\n", with("set")...); !strings.Contains(out, "https://github.com") || !strings.Contains(out, "No managing app may use it yet") {
		t.Errorf("entered: %s", out)
	}
	const unknown = "app_zzzzzzzzzzzzzzzzzzzzzzzzzz"
	for _, args := range [][]string{with("allow", "--managing-app", unknown), with("refuse", "--managing-app", unknown),
		{"set", "gitlab", "--client-id", "typo", "--owner", unknown}} {
		if out := ok(secret, args...); !strings.Contains(out, "doesn't know "+unknown) {
			t.Errorf("%v: nobody is told that this pool doesn't know the app: %s", args, out)
		} else if advice := strings.Contains(out, "pool managing-app allow"); advice != (args[0] != "refuse") {
			t.Errorf("%v: advice to allow it: %v: %s", args, advice, out)
		}
	}
	h.start(t)
	workspace := h.want(t, f)
	managing := h.status().Stores[0].App
	a := h.inUse(workspace)
	rec, err := a.state.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	signsInWith := func(want string) {
		t.Helper()
		b, err := a.oauth.Begin(context.Background(), rec.ID, "", nil, "", state.SourceTunnel)
		if want == "" {
			if grant.RefusalCode(err) != grant.RefusalChangeRequired {
				t.Errorf("a sign-in begins with %q, %v; want none", b.ClientID, err)
			}
			return
		}
		u, _ := url.Parse(b.AuthorizeURL)
		if err != nil || u.Query().Get("client_id") != want {
			t.Errorf("a sign-in begins with %q, %v; want %q", b.ClientID, err, want)
		}
	}
	signsInWith("")
	if out := ok("", with("allow", "--managing-app", managing)...); strings.Contains(out, "doesn't know") {
		t.Errorf("a managing app that this pool knows: %s", out)
	}
	signsInWith("client-1")
	if out := ok(next, with("set")...); !strings.Contains(out, "forget-previous") {
		t.Errorf("a new secret: %s", out)
	}
	if out := ok("", "list"); !strings.Contains(out, `"client-1"`) || !strings.Contains(out, managing) || !strings.Contains(out, `"previous_secret_kept": true`) {
		t.Errorf("list: %s", out)
	}
	ok("", with("forget-previous")...)
	if out := ok("", "list"); !strings.Contains(out, `"previous_secret_kept": false`) {
		t.Errorf("list: %s", out)
	}
	ok(secret, "set", "slack", "--client-id", "slack-client")
	ok(secret, "set", "google", "--client-id", "google-client")
	ok(secret, "set", "github", "--client-id", "client-2", "--owner", managing)
	if out := ok("", "list"); !strings.Contains(out, `"owner": "host"`) || !strings.Contains(out, `"owner": "`+managing+`"`) {
		t.Errorf("the list doesn't say whose each app is: %s", out)
	}
	// Everybody who connected an account before the statement has to sign in again, so every command on the way there says it.
	told := func(what, out string, want bool) {
		t.Helper()
		for _, s := range []string{"only by its MCP servers from 2027-02-01 on", "pool oauth-app for-agents google --client-id google-client", "before the first customer"} {
			if strings.Contains(out, s) != want {
				t.Errorf("%s: %q is there: %v: %s", what, s, !want, out)
			}
		}
	}
	told("the secret again", ok(secret, "set", "google", "--client-id", "google-client"), true)
	told("status, for nobody yet", h.ok("pool", "status"), false)
	told("allowed", ok("", "allow", "google", "--client-id", "google-client", "--managing-app", managing), true)
	told("status", h.ok("pool", "status"), true)
	told("list", ok("", "list"), true)
	ok("", "for-agents", "google", "--client-id", "google-client")
	told("status, stated", h.ok("pool", "status"), false)
	told("a secret, stated", ok(secret, "set", "google", "--client-id", "google-client"), false)
	if out := ok("", "list"); strings.Count(out, `"for_agents": true`) != 1 {
		t.Errorf("one app is marked for agents: %s", out)
	}
	ok(secret, "set", "google", "--client-id", "google-client")
	if out := ok("", "list"); strings.Count(out, `"for_agents": true`) != 1 {
		t.Errorf("a new secret took the statement away: %s", out)
	}
	if out := ok("", "not-for-agents", "google", "--client-id", "google-client"); !strings.Contains(out, "until its person signs in again") {
		t.Errorf("taking the statement back doesn't say what becomes of connected accounts: %s", out)
	}
	if out := ok("", "list"); strings.Contains(out, `"for_agents": true`) {
		t.Errorf("the statement can't be taken back: %s", out)
	}
	signsInWith("client-2")
	ok("", "remove", "github", "--client-id", "client-2")
	ok("", with("refuse", "--managing-app", managing)...)
	signsInWith("")

	for _, tc := range []struct {
		why   string
		args  []string
		words string
	}{
		{"no sign-in with an app", []string{"set", "telegram", "--client-id", "x"}, "no sign-in"},
		{"no such connector", []string{"set", "nothing", "--client-id", "x"}, "unknown connector"},
		{"no client id", []string{"set", "github"}, "--client-id is required"},
		{"no managing app", with("allow"), "--managing-app is required"},
		{"another owner", with("set", "--owner", managing), "owner"},
		{"nothing to mark", with("for-agents"), "nothing to state"},
		{"no such app to mark", []string{"for-agents", "google", "--client-id", "nobody"}, "no such OAuth app"},
		{"no such app", []string{"remove", "github", "--client-id", "client-2"}, "no such OAuth app"},
	} {
		if out, err := run(secret, tc.args...); err == nil || !strings.Contains(err.Error(), tc.words) {
			t.Errorf("%s: %s, %v", tc.why, out, err)
		}
	}
	h.stop(t)

	// An older register is brought back. The list says which secret is gone, and a new one is enough.
	path := filepath.Join(h.dir, registerFile)
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ok("", with("remove")...)
	if err := os.WriteFile(path, backup, 0o600); err != nil { //nolint:gosec // the test's own folder
		t.Fatal(err)
	}
	if out := ok("", "list"); !strings.Contains(out, `"problem": "its secret can't be opened`) || !strings.Contains(out, "or remove the app") {
		t.Errorf("the list doesn't say that the secret is gone and what to do: %s", out)
	}
	ok(secret, with("set")...)
	if out := ok("", "list"); strings.Contains(out, "problem") || strings.Contains(out, `"previous_secret_kept": true`) {
		t.Errorf("after a new secret: %s", out)
	}
	for _, s := range []string{secret, next} {
		if strings.Contains(said.String(), s) {
			t.Error("the log has the secret")
		}
	}
}

// syncWriter is a log that several stores write to.
type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

// The running pool wires both stores to one provider bucket, using the broker's sign-in metadata for its identity.
func TestPoolOAuthAppBudgetAcrossStores(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	var apps []*app
	ctx := context.Background()
	const con = "con_same"
	for range 2 {
		workspace := h.want(t, f)
		a := h.inUse(workspace)
		rec := brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: con, Connector: "slack", Major: 1, Status: brokerlocal.StatusActive,
			Account: fakes.SlackTeamID + ":" + fakes.SlackUserID, Slots: []string{brokerlocal.SlotDefault}, Scope: "shared",
			Fence: map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: {{Scheme: "https", Host: fakes.HostSlack, PathPrefix: "/api"}}},
			Ceiling: brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny,
				Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 10}}}
		if err := a.st.Update(func(tx *store.Tx) error { return tx.PutRecord(rec) }); err != nil {
			t.Fatal(err)
		}
		generation, err := a.st.NewGeneration()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := oauth.EncodeTokens(oauth.Tokens{Access: []byte(canary.SlackBot("pool-budget"))})
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.st.CommitRotated(ctx, store.Credential{Connection: con, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
			Secret: store.NewSecret(secret), Generation: generation, App: &store.App{Client: fakes.SlackClient.ID, ID: fakes.SlackAppID}}, 0)
		clear(secret)
		if err != nil {
			t.Fatal(err)
		}
		a.shareKey(ctx, con)
		apps = append(apps, a)
	}
	m, ok := h.pool.ms.Get("slack", 1)
	if !ok {
		t.Fatal("Slack manifest missing")
	}
	now := time.Now()
	for range 20 {
		if err := apps[0].groups.Call(con, &m.Manifest, "search", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := apps[1].groups.Call(con, &m.Manifest, "search", now); err == nil {
		t.Fatal("each store got the app's entire provider burst")
	}
	if err := apps[1].groups.Call(con, &m.Manifest, "history", now); err != nil {
		t.Fatal("unrelated method group shared the spent burst")
	}
}
