package e2e

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

// sdkClient is a Go SDK client on the e2e host with key and tokens.
func (w *world) sdkClient(key *dpop.Key, tokens *kelso.Tokens) *kelso.Client {
	w.t.Helper()
	if tokens == nil {
		tokens = &kelso.Tokens{}
	}
	return w.sdkClientOn(key, kelso.NewMemoryTokenStore(tokens))
}

func (w *world) sdkClientOn(key *dpop.Key, store kelso.TokenStore) *kelso.Client {
	w.t.Helper()
	c, err := kelso.New(kelso.Config{BaseURL: w.origin, HTTPClient: newHTTPClient(w.roots, nil, nil), Key: key,
		Tokens: store, UserAgent: "kelso-e2e"})
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

// agent is an agent with its own DPoP key and a token family exchanged from its device.
type agent struct {
	w  *world
	id string
	c  *kelso.Client
	// tokens is what c signs in with.
	tokens kelso.TokenStore
}

// newAgent runs `kelso agent token --lent` as the CLI user: the CLI registers the agent under its device with a key of its
// own, exchanges its login for a narrowed family bound to that key and writes them to a config directory for the
// agent. The agent here is a Go SDK program that reads that directory (the CLI's file keystore layout, see
// readAgentDir); `kelso mcp` reads the same directory as the agent.
func (c *cliUser) newAgent(name string, args ...string) (*agent, string) {
	w := c.w
	w.t.Helper()
	dir := filepath.Join(w.dir, "agent-"+name)
	var out struct {
		Agent struct {
			ID string `json:"id"`
		} `json:"agent"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	stdout := c.must("", append([]string{"agent", "token", name, "--lent", "--out", dir, "--json"}, args...)...)
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || !strings.HasPrefix(out.Agent.ID, "agt_") {
		w.t.Fatalf("kelso agent token: %v %s", err, stdout)
	}
	if exp := out.ExpiresAt; exp.IsZero() || exp.After(time.Now().Add(time.Hour+time.Minute)) {
		w.t.Fatalf("kelso agent token says the agent's family ends at %s, past the hour it may live", exp)
	}
	key, toks := w.readAgentDir(dir)
	store := kelso.NewMemoryTokenStore(toks)
	return &agent{w: w, id: out.Agent.ID, c: w.sdkClientOn(key, store), tokens: store}, dir
}

// readAgentDir reads the key and tokens `kelso agent token` wrote. This test can't import the CLI's config package
// (cli/internal): the names are config.TokensFile and config.KeyFile; tokens.json is a kelso.Tokens and
// dpop-key.pem the PKCS #8 key (KELSO_KEYSTORE=file). A change there shows up here.
func (w *world) readAgentDir(dir string) (*dpop.Key, *kelso.Tokens) {
	w.t.Helper()
	for _, f := range []string{"", "config.json", "tokens.json", "dpop-key.pem"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			w.t.Fatalf("the agent's %q: %v (mode %v), want private", f, err, fi)
		}
	}
	kb, err := os.ReadFile(filepath.Join(dir, "dpop-key.pem"))
	if err != nil {
		w.t.Fatal(err)
	}
	blk, _ := pem.Decode(kb)
	if blk == nil {
		w.t.Fatal("the agent's dpop-key.pem is not PEM")
	}
	key, err := dpop.ParsePKCS8(blk.Bytes)
	if err != nil {
		w.t.Fatal(err)
	}
	tb, err := os.ReadFile(filepath.Join(dir, "tokens.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	var toks kelso.Tokens
	if err := json.Unmarshal(tb, &toks); err != nil {
		w.t.Fatal(err)
	}
	return key, &toks
}

// call sends one authenticated JSON request with the SDK's DPoP transport.
func callWith(w *world, c *kelso.Client, method, path string, body any, hdr map[string]string) resp {
	w.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			w.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, w.origin+path, rd)
	if err != nil {
		w.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.HTTPClient(kelso.ResourceAPI).Do(req)
	if err != nil {
		w.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	return resp{status: res.StatusCode, header: res.Header, body: rb}
}

// accessToken returns the access token the agent's client uses now.
func (a *agent) accessToken() string {
	a.w.t.Helper()
	toks, err := a.tokens.Load(a.w.t.Context())
	if err != nil {
		a.w.t.Fatal(err)
	}
	at := toks.Access[kelso.ResourceAPI].Token
	if at == "" {
		a.w.t.Fatal("the agent's client holds no access token for the API")
	}
	return at
}

// getWith sends one GET with the agent's key and exactly this access token. Unlike c it never renews the token, so the
// answer is the gateway's to the token itself.
func (a *agent) getWith(token, path string) resp {
	a.w.t.Helper()
	hc := newHTTPClient(a.w.roots, nil, nil)
	nonce := ""
	for try := 0; ; try++ {
		req, err := http.NewRequest(http.MethodGet, a.w.origin+path, nil)
		if err != nil {
			a.w.t.Fatal(err)
		}
		proof, err := a.c.Key().Proof(req.Method, req.URL, token, nonce, time.Now())
		if err != nil {
			a.w.t.Fatal(err)
		}
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		res, err := hc.Do(req)
		if err != nil {
			a.w.t.Fatalf("GET %s: %v", path, err)
		}
		rb, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		_ = res.Body.Close()
		if n := res.Header.Get("DPoP-Nonce"); try == 0 && res.StatusCode == http.StatusUnauthorized && n != "" &&
			strings.Contains(res.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
			nonce = n
			continue
		}
		return resp{status: res.StatusCode, header: res.Header, body: rb}
	}
}

// op calls an op on a connection as the agent.
func (a *agent) op(connection, op string, input any, hdr ...string) resp {
	a.w.t.Helper()
	h := map[string]string{}
	for i := 0; i+1 < len(hdr); i += 2 {
		h[hdr[i]] = hdr[i+1]
	}
	if input == nil {
		input = map[string]any{}
	}
	// A well-behaved agent backs off when the connection's rate ceiling refuses it (rate_limited).
	for i := 0; ; i++ {
		r := callWith(a.w, a.c, "POST", "/v1/connections/"+url.PathEscape(connection)+"/ops/"+url.PathEscape(op), input, h)
		if r.status != http.StatusTooManyRequests || i == 20 {
			return r
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// checkAgentWorkSession is the agent's side of 05 Work sessions with a CLI that may read events: `kelso agent token`
// creates a work session as the device and the agent's family joins it. Without one, every events read by the
// agent was refused (insufficient_scope, detail session) and its reads raised no taint.
func (w *world) checkAgentWorkSession(b *browser) {
	w.t.Helper()
	cli := w.newCLI("events-cli")
	cli.login(b, "--scope", "ops:read ops:write catalog:read approvals:wait events:read events:watch")
	ag, _ := cli.newAgent("e2e-events-agent", "--connections", "github", "--ttl", "1h", "--resource", "api",
		"--scope", "ops:read catalog:read events:read events:watch")

	var me struct {
		Session *string `json:"session"`
	}
	r := callWith(w, ag.c, "GET", "/v1/me", nil, nil)
	r.decode(w.t, &me)
	if r.status != http.StatusOK || me.Session == nil || !strings.HasPrefix(*me.Session, "ws_") {
		w.t.Fatalf("the agent has no work session: %d %s", r.status, r.body)
	}
	taint := func() string {
		w.t.Helper()
		var ws struct {
			Taint string `json:"taint"`
		}
		r := callWith(w, ag.c, "GET", "/v1/sessions/"+url.PathEscape(*me.Session), nil, nil)
		r.decode(w.t, &ws)
		if r.status != http.StatusOK || ws.Taint == "" {
			w.t.Fatalf("the agent's session %s: %d %s", *me.Session, r.status, r.body)
		}
		return ws.Taint
	}
	if got := taint(); got != "none" {
		w.t.Fatalf("a new agent's session starts at taint %s, want none", got)
	}

	var sub struct {
		ID string `json:"id"`
	}
	r = callWith(w, ag.c, "POST", "/v1/subscriptions", map[string]any{"name": "e2e agent events"}, nil)
	r.decode(w.t, &sub)
	if r.status != http.StatusCreated || sub.ID == "" {
		w.t.Fatalf("the agent's subscription: %d %s", r.status, r.body)
	}
	if r := callWith(w, ag.c, "GET", "/v1/subscriptions/"+url.PathEscape(sub.ID)+"/events", nil, nil); r.status != http.StatusOK {
		w.t.Fatalf("the agent reads its subscription's events: %d %s, want 200", r.status, r.body)
	}

	// Issues by other GitHub users are untrusted text: reading them raises the reader's session.
	if r := ag.op("github", "github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"}); r.status != http.StatusOK {
		w.t.Fatalf("the agent's issue list: %d %s", r.status, r.body)
	}
	if got := taint(); got == "none" {
		w.t.Fatal("reading issues by untrusted authors left the agent's session at taint none")
	}
	if r := callWith(w, ag.c, "DELETE", "/v1/subscriptions/"+url.PathEscape(sub.ID), nil, nil); r.status >= 300 {
		w.t.Fatalf("delete the agent's subscription: %d %s", r.status, r.body)
	}
}
