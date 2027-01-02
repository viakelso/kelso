package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/sas"
)

const (
	usrA  = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	agent = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// host is a broker host in a test: a state directory, the fakes for services and a test gateway.
type host struct {
	t    *testing.T
	dir  string
	gw   *tunneltest.Gateway
	env  *fakes.Env
	opts options
}

func newHost(t *testing.T) *host {
	t.Helper()
	gw := tunneltest.Start(t)
	env := fakes.Start(t)
	resolve := netguard.StaticResolver{}
	for _, h := range fakes.Hosts {
		resolve[h] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		m, err := fakes.Manifest(id)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(m)
		src = append(src, state.ManifestSource{JSON: b})
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "broker")
	return &host{t: t, dir: dir, gw: gw, env: env, opts: options{
		dialer: &netguard.Dialer{Resolver: resolve, AllowPrivate: fakes.Hosts,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, env.Addr)
			}},
		outboundRoots: env.CA.Pool, gatewayRoots: gw.RootCAs(), manifests: ms, log: slog.New(slog.DiscardHandler),
		minBackoff: 10 * time.Millisecond, maxBackoff: 50 * time.Millisecond, joinPoll: 10 * time.Millisecond,
	}}
}

// cmd runs a command line with stdin and returns stdout, stderr and the exit status.
func (h *host) cmd(stdin string, args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	e := &env{stdin: strings.NewReader(stdin), stdout: &out, stderr: &errb, opts: h.opts,
		getenv: func(string) string { return "" }}
	code := cli(context.Background(), append([]string{"--state-dir", h.dir}, args...), e)
	return out.String(), errb.String(), code
}

// cmdEnv is cmd with an environment.
func (h *host) cmdEnv(environ map[string]string, args ...string) (string, string, int) {
	var out, errb bytes.Buffer
	e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, opts: h.opts,
		getenv: func(k string) string { return environ[k] }}
	code := cli(context.Background(), append([]string{"--state-dir", h.dir}, args...), e)
	return out.String(), errb.String(), code
}

// ok runs a command that must succeed.
func (h *host) ok(stdin string, args ...string) string {
	h.t.Helper()
	out, errs, code := h.cmd(stdin, args...)
	if code != 0 {
		h.t.Fatalf("kelso-broker %s: exit %d: %s", strings.Join(args, " "), code, errs)
	}
	return out
}

func (h *host) join(flags ...string) string {
	h.t.Helper()
	return h.ok("", append([]string{"join", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)}, flags...)...)
}

func (h *host) rejoin(flags ...string) string {
	h.t.Helper()
	return h.join(append(flags, "--rejoin")...)
}

// run starts `kelso-broker run` and returns the running app.
func (h *host) run() (*app, *tunneltest.Session) {
	h.t.Helper()
	started := make(chan *app, 1)
	opts := h.opts
	opts.started = func(a *app) { started <- a }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		e := &env{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: opts}
		done <- cli(ctx, []string{"--state-dir", h.dir, "run"}, e)
	}()
	h.t.Cleanup(func() {
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				h.t.Errorf("run exited %d", code)
			}
		case <-time.After(10 * time.Second):
			h.t.Error("run did not stop")
		}
	})
	var a *app
	select {
	case a = <-started:
	case <-time.After(10 * time.Second):
		h.t.Fatal("run did not start")
	}
	return a, h.gw.Session(h.t)
}

var wideCeiling = `{"access":"read_write","ops":["*"],"raw":"allow","mcp":"deny","rate":{"rps":100,"burst":100,"concurrency":10}}`

// grant signs a grant for the broker with the gateway's grant key.
func (h *host) grant(a *app, con string, act grant.Action, kind string, eff ...grant.Effect) []byte {
	h.t.Helper()
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	ch, _ := grant.ChainHash(usrA, agent)
	now := uint64(time.Now().Unix())
	if eff == nil {
		eff = []grant.Effect{}
	}
	g := grant.Grant{V: 1, Kid: h.gw.GrantKey.Kid, Iss: h.gw.URL, Aud: a.cfg.BrokerID, Wsp: tunneltest.Workspace, Gid: gid,
		Iat: now, Exp: now + 60, Call: "call_1", Con: con, Act: act, Cls: grant.Class{Kind: kind, Eff: eff},
		Chain: grant.Chain{Root: usrA, Leaf: agent, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
	b, err := grant.Sign(context.Background(), h.gw.GrantKey, g)
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

// httpExec builds an execution request for an HTTP call with its grant.
func (h *host) httpExec(a *app, id, con, op, method, url string, body []byte, kind string, eff ...grant.Effect) *brokerv1.ExecRequest {
	h.t.Helper()
	hdr := http.Header{"Accept": {"application/json"}}
	if body != nil {
		hdr.Set("Content-Type", "application/json")
	}
	rh, err := grant.RequestHash(method, url, hdr, body)
	if err != nil {
		h.t.Fatal(err)
	}
	hr := &brokerv1.HttpRequest{Method: method, Url: url, BodySize: uint64(len(body))}
	for k, vs := range hdr {
		for _, v := range vs {
			hr.Headers = append(hr.Headers, &brokerv1.Header{Name: k, Value: v})
		}
	}
	g := h.grant(a, con, grant.Action{K: grant.ActionHTTP, Op: op, Slot: brokerlocal.SlotDefault, RH: rh}, kind, eff...)
	return &brokerv1.ExecRequest{ExecId: id, Grant: g, Action: &brokerv1.ExecRequest_Http{Http: hr}}
}

const issueURL = "https://" + fakes.HostGitHubAPI + "/repos/" + fakes.GitHubOrg + "/" + fakes.GitHubRepo + "/issues/1"

// TestEndToEnd joins, configures a connection locally, runs the broker and makes calls through the test gateway.
func TestEndToEnd(t *testing.T) {
	h := newHost(t)
	h.gw.SetPending(1)
	out := h.join()
	cfg, err := loadConfig(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	code, _ := sas.Derive(id.Public(), id.SealingPublic(), h.gw.GID, tunneltest.JoinTokenID)
	if !strings.Contains(out, cfg.BrokerID) || !strings.Contains(out, code) || !strings.Contains(out, "Waiting for an admin") {
		t.Fatalf("join output:\n%s", out)
	}
	if fi, _ := os.Stat(h.dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state directory mode %v", fi.Mode().Perm())
	}
	if _, _, code := h.cmd("", "join", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken); code == 0 {
		t.Fatal("join without the gateway identity")
	}

	// Local commands without a running broker open the store directly.
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-",
		"--label", "work")), &rec); err != nil || rec.ID == "" || rec.Ceiling.Access != "read_write" {
		t.Fatalf("connection add: %+v %v", rec, err)
	}
	// The one label rule the gateway applies at adoption: refused here, before anything is created.
	for _, label := range []string{"Work.GH", "work.gh", "-work", strings.Repeat("a", 64)} {
		if _, errs, code := h.cmd("", "connection", "add", "--connector", "github", "--label", label); code == 0 || !strings.Contains(errs, "lower-case letters") {
			t.Errorf("connection add --label %q: exit %d %s", label, code, errs)
		}
	}
	var cm committedJSON
	if err := json.Unmarshal([]byte(h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", rec.ID)), &cm); err != nil ||
		cm.AccountID != strconv.Itoa(fakes.GitHubUserID) || cm.Version != 1 {
		t.Fatalf("credential set: %+v %v", cm, err)
	}
	if _, errs, code := h.cmd("", "oauth", "start", "--connection", rec.ID); code == 0 || !strings.Contains(errs, "running broker") {
		t.Fatalf("oauth start without a running broker: %d %s", code, errs)
	}
	if _, errs, code := h.cmd("", "sources"); code == 0 || !strings.Contains(errs, "running broker") {
		t.Fatalf("sources without a running broker: %d %s", code, errs)
	}

	a, s := h.run()
	if s.Hello.GetBrokerId() != cfg.BrokerID {
		t.Fatal("hello")
	}
	// While the broker runs, local commands go over the control socket (the store is locked).
	var st statusJSON
	if err := json.Unmarshal([]byte(h.ok("", "status")), &st); err != nil || !st.Running || st.SAS != code {
		t.Fatalf("status %+v %v", st, err)
	}
	var views []map[string]any
	if err := json.Unmarshal([]byte(h.ok("", "sources")), &views); err != nil || views == nil {
		t.Fatalf("sources: %v %v", views, err)
	}
	h.ok("", "connection", "disable", "--connection", rec.ID)
	rep := s.Next(t, func(f *brokerv1.BrokerFrame) bool {
		for _, c := range f.GetState().GetChanges() {
			if c.GetId() == rec.ID && c.GetStatus() == brokerlocal.OutcomeAppliedLocally {
				return true
			}
		}
		return false
	})
	_ = rep
	r, _ := s.Exec(t, h.httpExec(a, "x0", rec.ID, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil)
	if r.GetStatus() != brokerv1.ExecResult_REFUSED {
		t.Fatalf("a call on a disabled connection: %v", r)
	}
	h.ok("", "connection", "enable", rec.ID)

	// A call end to end: grant → tunnel → broker → service → tunnel.
	r, body := s.Exec(t, h.httpExec(a, "x1", rec.ID, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil)
	if r.GetStatus() != brokerv1.ExecResult_OK || r.GetHttp().GetStatus() != http.StatusOK || !bytes.Contains(body, []byte(`"number":1`)) {
		t.Fatalf("call: %v %s", r, body)
	}
	rc, err := grant.VerifyReceipt(r.GetReceipt(), id.Public())
	if err != nil || rc.Out != "ok" || rc.Brk != cfg.BrokerID {
		t.Fatalf("receipt %+v %v", rc, err)
	}
	canary.AssertAbsent(t, "response body", body)
	if bytes.Contains(body, []byte(fakes.GitHubToken)) {
		t.Fatal("the token reached the gateway")
	}

	// An OAuth app secret goes over the tunnel only sealed to this broker in a held change: a grant without one, or a
	// proposal whose blob doesn't open, is refused.
	r, _ = s.Exec(t, &brokerv1.ExecRequest{ExecId: "x2", Grant: h.grant(a, rec.ID, grant.Action{K: grant.ActionCredential,
		Op: "put", Slot: brokerlocal.SlotApp, Change: "chg_app"}, "write"),
		Action: &brokerv1.ExecRequest_Credential{Credential: &brokerv1.CredentialAction{Op: "put", Slot: brokerlocal.SlotApp,
			ChangeId: "chg_app"}}}, nil)
	if r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalChangeRequired {
		t.Fatalf("app put by grant: %v", r)
	}
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Change{Change: &brokerv1.ChangeProposal{
		ChangeId: "chg_app", Kind: brokerv1.ChangeProposal_CREDENTIAL, ConnectionId: rec.ID, Slot: brokerlocal.SlotApp,
		Sealed: []byte("x"), Number: make([]byte, hpke.NumberSize)}}}); err != nil {
		t.Fatal(err)
	}
	s.Next(t, func(f *brokerv1.BrokerFrame) bool {
		for _, c := range f.GetState().GetChanges() {
			if c.GetChangeId() == "chg_app" {
				if c.GetCode() != brokerlocal.CodeSealMismatch {
					t.Fatalf("app put by proposal: %v", c)
				}
				return true
			}
		}
		return false
	})

	// The tunnel drops while a write is at the service: the gateway gets no result (it reports the outcome as
	// unknown), and the broker still finishes the call and logs its signed receipt.
	from := receiptCount(t, a)
	h.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Delay: 300 * time.Millisecond, Drop: true})
	wr := h.httpExec(a, "x3", rec.ID, "github.issue.comment.create@1", http.MethodPost, issueURL+"/comments",
		[]byte(`{"body":"hello"}`), "write", grant.EffectOutward)
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: wr}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Body{Body: &brokerv1.ExecBody{ExecId: "x3",
		Data: []byte(`{"body":"hello"}`), Last: true}}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	s.Drop()
	s = h.gw.Session(t)
	var got *grant.Receipt
	deadline := time.Now().Add(10 * time.Second)
	for got == nil && time.Now().Before(deadline) {
		got = lastReceipt(t, a, from, id.Public())
		time.Sleep(20 * time.Millisecond)
	}
	if got == nil || got.Out != "unknown" || got.Ref != grant.RefusalUpstreamError {
		t.Fatalf("receipt after a drop mid-write: %+v", got)
	}
	// The next call works on the new session.
	r, _ = s.Exec(t, h.httpExec(a, "x4", rec.ID, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil)
	if r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("after reconnect: %v", r)
	}

	// The change log shows the local changes.
	var log []logEntryJSON
	if err := json.Unmarshal([]byte(h.ok("", "state", "log")), &log); err != nil || len(log) < 4 {
		t.Fatalf("state log: %d entries, %v", len(log), err)
	}
}

func receiptCount(t *testing.T, a *app) uint64 {
	t.Helper()
	ex, err := a.rl.Export(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(len(ex.Entries))
}

// lastReceipt returns the newest receipt logged after the first `from` entries, or nil.
func lastReceipt(t *testing.T, a *app, from uint64, pub ed25519.PublicKey) *grant.Receipt {
	t.Helper()
	ex, err := a.rl.Export(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(ex.Entries) - 1; i >= int(from); i-- {
		e, err := receipts.Decode(ex.Entries[i])
		if err != nil || e.Receipt == nil {
			continue
		}
		rc, err := grant.VerifyReceipt(e.Receipt, pub)
		if err != nil {
			t.Fatal(err)
		}
		return &rc
	}
	return nil
}

// TestLocalOAuth: the local operator stores the OAuth app on the broker host and starts the authorization; the
// provider redirects to the gateway, which routes the state back to the broker over the tunnel to complete it. The
// connection is fully locked (27 Broker management modes and locks): a flow begun on the host completes, one the gateway begins is
// refused.
func TestLocalOAuth(t *testing.T) {
	h := newHost(t)
	h.join()
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &rec); err != nil {
		t.Fatal(err)
	}
	h.ok(fakes.GitHubClient.Secret+"\n", "credential", "set", "--connection", rec.ID, "--slot", "app",
		"--client-id", fakes.GitHubClient.ID)
	h.ok("", "lock", "set", rec.ID, "--full")
	a, s := h.run()
	var started oauthStarted
	if err := json.Unmarshal([]byte(h.ok("", "oauth", "start", "--connection", rec.ID)), &started); err != nil ||
		started.ClientID != fakes.GitHubClient.ID {
		t.Fatalf("oauth start: %+v %v", started, err)
	}
	// The browser: consent at the provider, which redirects to the gateway callback with the code and state.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, started.AuthorizeURL, nil)
	resp, err := h.env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("authorize answered %d", resp.StatusCode)
	}
	if !strings.HasPrefix(loc.String(), h.gw.URL+"/oauth/callback?") {
		t.Fatalf("redirected to %s", loc.Redacted())
	}
	st, code := loc.Query().Get("state"), loc.Query().Get("code")
	// The gateway routes by the state's prefix.
	if !strings.HasPrefix(st, a.cfg.BrokerID+"."+rec.ID+".") {
		t.Fatal("the state does not name the broker and connection")
	}
	sh := sha256Sum([]byte(st))
	ch, _ := grant.ChainHash(usrA)
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	now := uint64(time.Now().Unix())
	g, err := grant.Sign(context.Background(), h.gw.GrantKey, grant.Grant{V: 1, Kid: h.gw.GrantKey.Kid, Iss: h.gw.URL,
		Aud: a.cfg.BrokerID, Wsp: tunneltest.Workspace, Gid: gid, Iat: now, Exp: now + 60, Call: "call_o", Con: rec.ID,
		Act:   grant.Action{K: grant.ActionCredential, Op: state.OpOAuthComplete, Slot: brokerlocal.SlotDefault, SH: sh},
		Cls:   grant.Class{Kind: "write", Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: usrA, Leaf: usrA, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Exec(t, &brokerv1.ExecRequest{ExecId: "o1", Grant: g, Action: &brokerv1.ExecRequest_Credential{
		Credential: &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: brokerlocal.SlotDefault, OauthState: st,
			OauthCode: code}}}, nil)
	if r.GetStatus() != brokerv1.ExecResult_OK || r.GetCredential().GetAccountId() != strconv.Itoa(fakes.GitHubUserID) {
		t.Fatalf("oauth.complete: %v", r)
	}
	canary.AssertAbsent(t, "credential result", []byte(r.String()))
	r, body := s.Exec(t, h.httpExec(a, "o2", rec.ID, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil)
	if r.GetStatus() != brokerv1.ExecResult_OK || !bytes.Contains(body, []byte(`"number":1`)) {
		t.Fatalf("call with the OAuth token: %v", r)
	}
	begin := &brokerv1.ExecRequest{ExecId: "o3", Grant: h.grant(a, rec.ID, grant.Action{K: grant.ActionCredential,
		Op: state.OpOAuthBegin, Slot: brokerlocal.SlotDefault}, "write"), Action: &brokerv1.ExecRequest_Credential{
		Credential: &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: brokerlocal.SlotDefault}}}
	if r, _ := s.Exec(t, begin, nil); r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
		t.Fatalf("oauth.begin by the gateway on a locked connection: %v", r)
	}
	h.ok("", "lock", "clear", rec.ID)
	begin.ExecId = "o4"
	if r, _ := s.Exec(t, begin, nil); r.GetRefusal() == grant.RefusalLocalOnly {
		t.Fatalf("oauth.begin after unlock: %v", r)
	}
}

// A gateway whose brokers dial a tunnel origin of their own names its public OAuth callback in Welcome: the broker's
// sign-ins send that redirect URI (with its port), broker.json keeps it, and the next start uses it before any
// gateway answers.
func TestOAuthCallbackFromWelcome(t *testing.T) {
	const public = "https://kelso.example.org:8443/oauth/callback"
	h := newHost(t)
	h.join()
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "google", "--ceiling", "-")), &rec); err != nil {
		t.Fatal(err)
	}
	h.ok(fakes.GoogleClient.Secret+"\n", "credential", "set", "--connection", rec.ID, "--slot", "app",
		"--client-id", fakes.GoogleClient.ID)
	h.gw.OAuthCallback = public
	h.run()
	redirect := func() string {
		var started oauthStarted
		if err := json.Unmarshal([]byte(h.ok("", "oauth", "start", "--connection", rec.ID)), &started); err != nil {
			t.Fatalf("oauth start: %v", err)
		}
		u, _ := url.Parse(started.AuthorizeURL)
		return u.Query().Get("redirect_uri")
	}
	deadline := time.Now().Add(5 * time.Second)
	for redirect() != public {
		if time.Now().After(deadline) {
			t.Fatalf("the sign-in names %s, not the gateway's callback", redirect())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The broker takes the callback for sign-ins before it saves broker.json, so the file can lag the redirect.
	for {
		cfg, err := loadConfig(h.dir)
		if err == nil && cfg.OAuthCallback == public {
			return
		}
		if time.Now().After(deadline) {
			if err != nil {
				t.Fatalf("broker.json: %v", err)
			}
			t.Fatalf("broker.json oauth_callback %q", cfg.OAuthCallback)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// TestJoinTokenFromFile: the installer hands the join token over in a file (KELSO_JOIN_TOKEN_FILE), not on the
// command line or in the environment.
func TestJoinTokenFromFile(t *testing.T) {
	h := newHost(t)
	tok := filepath.Join(t.TempDir(), "join-token")
	if err := os.WriteFile(tok, []byte(tunneltest.JoinToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"join", "--gateway", h.gw.URL, "--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)}
	if _, errs, code := h.cmdEnv(map[string]string{"KELSO_JOIN_TOKEN": "x", "KELSO_JOIN_TOKEN_FILE": tok}, args...); code == 0 ||
		!strings.Contains(errs, "not both") {
		t.Fatalf("both set: exit %d: %s", code, errs)
	}
	if out, errs, code := h.cmdEnv(map[string]string{"KELSO_JOIN_TOKEN_FILE": tok}, args...); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, out, errs)
	}
	if _, err := loadConfig(h.dir); err != nil {
		t.Fatalf("not joined: %v", err)
	}
}

// TestInterruptedJoinResumes: a join interrupted while it waits for approval leaves a pending broker bound to its
// join token. A re-run with a new token (what the installer does) resumes with the saved token and its SAS, which is
// the one the admin page shows; once joined, the saved token is gone. A broker revoked before it joined starts again
// with a new identity.
func TestInterruptedJoinResumes(t *testing.T) {
	h := newHost(t)
	h.gw.SetPending(1 << 20)
	args := func(token string) []string {
		return []string{"--state-dir", h.dir, "join", "--gateway", h.gw.URL, "--token", token,
			"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
			"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		e := &env{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: h.opts,
			getenv: func(string) string { return "" }}
		done <- cli(ctx, args(tunneltest.JoinToken), e)
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if n, _, _ := h.gw.Counts(); n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the join never registered")
		}
	}
	cancel() // Ctrl-C while waiting for approval
	if code := <-done; code == 0 {
		t.Fatal("an interrupted join succeeded")
	}
	if fi, err := os.Stat(filepath.Join(h.dir, pendingJoinFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("pending join: %v %v", fi, err)
	}

	// Status while it waits says so, with the SAS the admin compares (not "no broker").
	id0, _ := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	sas0, _ := sas.Derive(id0.Public(), id0.SealingPublic(), h.gw.GID, tunneltest.JoinTokenID)
	if so, errs, code := h.cmd("", "status"); code == 0 || !strings.Contains(errs, "pending") || !strings.Contains(so, sas0) ||
		!strings.Contains(so, id0.BrokerID()) {
		t.Fatalf("status during a pending join: exit %d\n%s\n%s", code, so, errs)
	}

	h.gw.SetPending(1)
	out := h.ok("", args(tunneltest.JoinToken2)[2:]...)
	id, _ := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	code, _ := sas.Derive(id.Public(), id.SealingPublic(), h.gw.GID, tunneltest.JoinTokenID)
	if !strings.Contains(out, "Resuming") || !strings.Contains(out, code) {
		t.Fatalf("resumed join output:\n%s", out)
	}
	cfg, err := loadConfig(h.dir)
	if err != nil || cfg.JoinTokenID != tunneltest.JoinTokenID {
		t.Fatalf("config %+v %v", cfg, err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, pendingJoinFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the pending join outlived the join: %v", err)
	}
}

// TestRegisterOnly: join --register-only ends as soon as the gateway holds the broker as waiting, prints the id and the
// SAS the approval is checked with, and joins nothing. The same join run again completes it, and a broker approved by
// then joins at once.
func TestRegisterOnly(t *testing.T) {
	h := newHost(t)
	h.gw.SetPending(2)
	args := []string{"join", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)}
	register := func() registration {
		t.Helper()
		out := h.ok("", append(args, "--register-only")...)
		var r registration
		if err := json.Unmarshal([]byte(out), &r); err != nil || strings.Count(out, "\n") != 1 {
			t.Fatalf("not one line of JSON: %v\n%s", err, out)
		}
		return r
	}
	r := register()
	id, _ := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	code, _ := sas.Derive(id.Public(), id.SealingPublic(), h.gw.GID, tunneltest.JoinTokenID)
	if want := (registration{Broker: id.BrokerID(), SAS: code, Status: "pending"}); r != want {
		t.Fatalf("registered %+v, want %+v", r, want)
	}
	if _, err := loadConfig(h.dir); err == nil {
		t.Fatal("a waiting broker has joined")
	}
	if again := register(); again != r {
		t.Fatalf("registered again as %+v, was %+v", again, r)
	}
	if out := h.ok("", args...); !strings.Contains(out, "Joined workspace") {
		t.Fatalf("the join run again:\n%s", out)
	}
	if cfg, err := loadConfig(h.dir); err != nil || cfg.JoinTokenID != tunneltest.JoinTokenID {
		t.Fatalf("config %+v %v", cfg, err)
	}
}

// join --allow-changes raises the cap of new connections and nothing else: the cap's other fields and the connections
// that exist stay. A join without it leaves the cap alone, read-only on a new host.
func TestJoinAllowChanges(t *testing.T) {
	h := newHost(t)
	creationCap := func() ceilingJSON {
		t.Helper()
		var s settingsJSON
		if err := json.Unmarshal([]byte(h.ok("", "settings", "show")), &s); err != nil {
			t.Fatal(err)
		}
		return s.CreationCap
	}
	h.join()
	if c := creationCap(); c.Access != "read" || c.Raw != "deny" || c.MCP != "deny" {
		t.Fatalf("the cap of a plain join: %+v", c)
	}
	h.ok(`{"creation_cap":{"access":"read","ops":["github.*"],"raw":"deny","mcp":"deny","rate":{"rps":2,"burst":3,"concurrency":1}},"max_inflight":7}`,
		"settings", "apply")
	h.ok("", "connection", "add", "--connector", "github", "--label", "before")
	before := h.ok("", "connection", "list")

	h.rejoin("--allow-changes")
	want := creationCap()
	if want.Access != "read_write" || want.Raw != "allow" || want.MCP != "allow" || !slices.Equal(want.Ops, []string{"github.*"}) ||
		want.Rate.RPS != 2 || want.Rate.Burst != 3 || want.Rate.Concurrency != 1 {
		t.Fatalf("the cap with --allow-changes: %+v", want)
	}
	if after := h.ok("", "connection", "list"); after != before {
		t.Fatalf("a connection from before changed:\n%s\nwas\n%s", after, before)
	}
	h.rejoin()
	if c := creationCap(); !reflect.DeepEqual(c, want) {
		t.Fatalf("a join without the flag changed the cap to %+v", c)
	}
}

func TestRevokedBeforeJoiningStartsANewIdentity(t *testing.T) {
	h := newHost(t)
	if err := os.MkdirAll(h.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	h.gw.Revoke(old.BrokerID())
	out := h.ok("", "join", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken2,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash))
	cfg, err := loadConfig(h.dir)
	if err != nil || cfg.BrokerID == old.BrokerID() || !strings.Contains(out, "new broker identity") {
		t.Fatalf("config %+v %v\n%s", cfg, err, out)
	}
	// The revoked key is set aside, not deleted.
	if kept, _ := filepath.Glob(filepath.Join(h.dir, identityFile+".revoked-*")); len(kept) != 1 || !strings.Contains(out, kept[0]) {
		t.Fatalf("the revoked identity key: %v\n%s", kept, out)
	}
	// A joined broker that an admin revoked keeps its identity: --rejoin is refused.
	h.gw.Revoke(cfg.BrokerID)
	if _, errs, code := h.cmd("", "join", "--rejoin", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken2,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)); code == 0 || !strings.Contains(errs, "revoked") ||
		!strings.Contains(errs, "new join token") {
		t.Fatalf("rejoin of a revoked broker: exit %d %s", code, errs)
	}
}

// A joined broker enrols again with a new token and keeps what it holds, also when an admin moved it to another group since:
// its credentials are sealed for the group it first joined.
func TestAJoinedBrokerJoinsAgainWithANewToken(t *testing.T) {
	h := newHost(t)
	h.join()
	h.ok("", "connection", "add", "--connector", "github", "--label", "before")
	before, was := h.ok("", "connection", "list"), h.config()
	h.gw.Group = "bgr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.joinWith(tunneltest.JoinToken2, "--rejoin")
	now := h.config()
	if now.BrokerID != was.BrokerID || now.Group != was.Group || now.JoinTokenID != tunneltest.JoinToken2ID {
		t.Errorf("joined again as %s in %s with %s; was %s in %s", now.BrokerID, now.Group, now.JoinTokenID, was.BrokerID, was.Group)
	}
	if after := h.ok("", "connection", "list"); after != before {
		t.Errorf("the connections changed:\n%s\nwere\n%s", after, before)
	}
}

// Joining again needs the folder of a broker that is stopped. One that runs is noticed before the join token is spent.
func TestJoiningAgainWhileTheBrokerRuns(t *testing.T) {
	h := newHost(t)
	h.join()
	h.run()
	before, _, _ := h.gw.Counts()
	_, errs, code := h.cmd("", "join", "--rejoin", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken2,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash))
	if code == 0 || !strings.Contains(errs, "Stop it") || !strings.Contains(errs, "token is not used") {
		t.Errorf("exit %d: %s", code, errs)
	}
	if after, _, _ := h.gw.Counts(); after != before {
		t.Errorf("the gateway was asked %d times", after-before)
	}
}

// The gateway made the broker active, but its answer never arrived: the next join, with a new token, goes through with the
// same identity.
func TestAJoinWhoseLastAnswerWasLost(t *testing.T) {
	h := newHost(t)
	h.join()
	was := h.config()
	// What the host has when the answer is lost: its identity and the token it joined with, which is spent.
	for _, f := range []string{configFile, certFile, storeFile, keyringFile} {
		if err := os.Remove(filepath.Join(h.dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	gid := gatewayid.Fingerprint(h.gw.GID)
	hash := base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)
	if err := savePendingJoin(h.dir, pendingJoin{V: 1, Gateway: h.gw.URL, GatewayIdentity: gid, Token: tunneltest.JoinToken,
		TokenID: tunneltest.JoinTokenID, TrustBundleHash: hash}); err != nil {
		t.Fatal(err)
	}
	h.gw.Spend(tunneltest.JoinToken)
	h.joinWith(tunneltest.JoinToken2)
	if now := h.config(); now.BrokerID != was.BrokerID || now.JoinTokenID != tunneltest.JoinToken2ID {
		t.Errorf("joined as %s with %s, was %s", now.BrokerID, now.JoinTokenID, was.BrokerID)
	}
}

func (h *host) config() *config {
	h.t.Helper()
	cfg, err := loadConfig(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	return cfg
}

func (h *host) joinWith(token string, flags ...string) string {
	h.t.Helper()
	return h.ok("", append([]string{"join", "--gateway", h.gw.URL, "--token", token,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)}, flags...)...)
}

// TestStuckJoinSaysHowOut: when the gateway refuses the token because this host's identity is pending there under
// another token that the host no longer has, the error says to revoke the broker in the admin and join again.
func TestStuckJoinSaysHowOut(t *testing.T) {
	h := newHost(t)
	h.gw.SetPending(1 << 20)
	args := func(token string) []string {
		return []string{"--state-dir", h.dir, "join", "--gateway", h.gw.URL, "--token", token,
			"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
			"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash)}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		e := &env{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: h.opts,
			getenv: func(string) string { return "" }}
		done <- cli(ctx, args(tunneltest.JoinToken), e)
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if n, _, _ := h.gw.Counts(); n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the join never registered")
		}
	}
	cancel()
	<-done
	// The saved token is lost (a crash before it was written, or a wiped file): only the new token is left.
	if err := os.Remove(filepath.Join(h.dir, pendingJoinFile)); err != nil {
		t.Fatal(err)
	}
	id, _ := loadOrCreateIdentity(context.Background(), h.dir, h.opts)
	_, errs, code := h.cmd("", args(tunneltest.JoinToken2)[2:]...)
	if code == 0 || !strings.Contains(errs, "revoke it in the admin (Brokers)") || !strings.Contains(errs, id.BrokerID()) {
		t.Fatalf("exit %d:\n%s", code, errs)
	}
}

// resolve prints what the broker's own resolver makes of a host, with no state: the installer's check that the
// origin's name resolves on this host before it joins. Only names that need no network (an IP address, an invalid
// TLD) are used.
func TestResolve(t *testing.T) {
	run := func(args ...string) (string, string, int) {
		var out, errb bytes.Buffer
		e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb}
		code := cli(context.Background(), append([]string{"--state-dir", t.TempDir() + "/none"}, args...), e)
		return out.String(), errb.String(), code
	}
	if out, errOut, code := run("resolve", "192.0.2.7"); code != 0 || out != "192.0.2.7\n" {
		t.Fatalf("an address: %d %q %q", code, out, errOut)
	}
	if _, errOut, code := run("resolve", "no-such-host.invalid"); code != 1 || !strings.Contains(errOut, "no such host") {
		t.Fatalf("an unknown name: %d %q", code, errOut)
	}
	if _, _, code := run("resolve"); code != 2 {
		t.Fatalf("no host: %d", code)
	}
}

// TestLogLevel: KELSO_BROKER_LOG_LEVEL takes debug, info (the default), warn and error, and nothing else.
func TestLogLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"": slog.LevelInfo, "info": slog.LevelInfo, " DEBUG ": slog.LevelDebug,
		"warn": slog.LevelWarn, "error": slog.LevelError} {
		if got, err := logLevel(in); err != nil || got != want {
			t.Errorf("logLevel(%q) = %v %v, want %v", in, got, err, want)
		}
	}
	if _, err := logLevel("trace"); err == nil {
		t.Error("logLevel(trace) accepted")
	}
}

// TestVersion: version prints the release, the commit and the protocols with no state directory (an operator checks
// a binary before installing it, or with the service stopped), and takes no arguments.
func TestVersion(t *testing.T) {
	run := func(args ...string) (string, string, int) {
		var out, errb bytes.Buffer
		e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb}
		code := cli(context.Background(), append([]string{"--state-dir", t.TempDir() + "/none"}, args...), e)
		return out.String(), errb.String(), code
	}
	defer func(v, c string) { version, commit = v, c }(version, commit)
	version, commit = "v1.2.3-test", "0123456789abcdef0123456789abcdef01234567"
	out, errOut, code := run("version")
	want := "kelso-broker v1.2.3-test\ncommit 0123456789abcdef0123456789abcdef01234567\nprotocol tunnel 1, watch 1, file " +
		strconv.FormatUint(uint64(grant.MailFilesProtocol), 10) + "\n"
	if code != 0 || out != want || errOut != "" {
		t.Fatalf("version: %d %q %q, want %q", code, out, errOut, want)
	}
	commit = ""
	if out, _, code := run("version"); code != 0 || !strings.Contains(out, "\ncommit ") || strings.Contains(out, "\ncommit \n") {
		t.Fatalf("version without a stamped commit: %d %q", code, out)
	}
	if _, _, code := run("version", "--json"); code != 2 {
		t.Fatalf("version with an argument: %d", code)
	}
}

// TestRunCeilings: run takes the broker's ceilings on the response and the request size in whole MiB, within the
// gateway's own bounds, from the flag or the environment, and refuses anything else before it opens the broker.
func TestRunCeilings(t *testing.T) {
	try := func(environ map[string]string, args ...string) (string, int) {
		var errb bytes.Buffer
		e := &env{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &errb,
			getenv: func(k string) string { return environ[k] }}
		code := cli(context.Background(), append([]string{"--state-dir", t.TempDir() + "/none", "run"}, args...), e)
		return errb.String(), code
	}
	for _, c := range []struct{ flag, env, over string }{
		{"max-response-mib", "KELSO_BROKER_MAX_RESPONSE_MIB", "1025"},
		{"max-request-mib", "KELSO_BROKER_MAX_REQUEST_MIB", "65"},
	} {
		for _, v := range []string{"0", c.over, "x", "-1", "17592186044417", "18446744073709551615"} {
			if out, code := try(nil, "--"+c.flag, v); code != 2 || !strings.Contains(out, c.flag) {
				t.Errorf("--%s %q: %d %q", c.flag, v, code, out)
			}
			if out, code := try(map[string]string{c.env: v}); code != 2 || !strings.Contains(out, c.env) {
				t.Errorf("%s=%q: %d %q", c.env, v, code, out)
			}
		}
		// A valid ceiling passes the check; the run then stops at the missing broker.
		if out, code := try(nil, "--"+c.flag, "8"); code == 2 || strings.Contains(out, c.flag) {
			t.Errorf("--%s 8: %d %q", c.flag, code, out)
		}
	}
}

// TestRunMailLimits: run takes how much a mail server's answers may make the broker hold from flags or the
// environment, any whole number from the smallest that works, and refuses anything else before it opens the broker.
func TestRunMailLimits(t *testing.T) {
	try := func(environ map[string]string, args ...string) (options, string, int) {
		var errb bytes.Buffer
		e := &env{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &errb,
			getenv: func(k string) string { return environ[k] }}
		code := cli(context.Background(), append([]string{"--state-dir", t.TempDir() + "/none", "run"}, args...), e)
		return e.opts, errb.String(), code
	}
	for _, tc := range []struct {
		flag, env, low string
		get            func(options) int64
		unit           int64
	}{
		{"mail-max-nesting", "KELSO_BROKER_MAIL_MAX_NESTING", "0", func(o options) int64 { return int64(o.mailNesting) }, 1},
		{"mail-max-answer-mib", "KELSO_BROKER_MAIL_MAX_ANSWER_MIB", "0", func(o options) int64 { return o.mailAnswer }, 1 << 20},
		{"mail-max-reply-kib", "KELSO_BROKER_MAIL_MAX_REPLY_KIB", "15", func(o options) int64 { return o.mailReply }, 1 << 10},
	} {
		for _, v := range []string{tc.low, "x", "-1", "9223372036854775807000"} {
			if _, out, code := try(nil, "--"+tc.flag, v); code != 2 || !strings.Contains(out, tc.flag) {
				t.Errorf("--%s %q: %d %q", tc.flag, v, code, out)
			}
			if _, out, code := try(map[string]string{tc.env: v}); code != 2 || !strings.Contains(out, tc.env) {
				t.Errorf("%s %q: %d %q", tc.env, v, code, out)
			}
		}
		if o, out, code := try(map[string]string{tc.env: "5000"}); code == 2 || tc.get(o) != 5000*tc.unit {
			t.Errorf("%s 5000: %d %d %q", tc.env, tc.get(o), code, out)
		}
		if o, _, _ := try(nil); tc.get(o) != 0 {
			t.Errorf("%s unset: %d", tc.env, tc.get(o))
		}
	}
}

// TestJoinHelpRecommendsTheFile: the help says how to keep the join token off the command line.
func TestJoinHelpRecommendsTheFile(t *testing.T) {
	h := newHost(t)
	out, errs, _ := h.cmd("", "join", "-h")
	if s := out + errs; !strings.Contains(s, "prefer KELSO_JOIN_TOKEN_FILE") {
		t.Errorf("help: %s", s)
	}
}
