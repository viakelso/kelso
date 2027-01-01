package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/seal"

	"viakelso.com/kelso/conformance/fakes"
)

// connection is the gateway's view of a connection (the fields the tests read).
type connection struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	Status        string   `json:"status"`
	Origin        string   `json:"origin"`
	AccountID     *string  `json:"account_id"`
	AppClientID   *string  `json:"app_client_id"`
	AccountLabel  *string  `json:"account_label"`
	AdoptedAt     *string  `json:"adopted_at"`
	StoredCeiling *ceiling `json:"stored_ceiling"`
	Broker        *string  `json:"broker"`
	RecordDigest  *string  `json:"record_digest"`
}

type ceiling struct {
	Access string   `json:"access"`
	Ops    []string `json:"ops"`
	Raw    string   `json:"raw"`
	MCP    string   `json:"mcp"`
	Rate   struct {
		RPS         int `json:"rps"`
		Burst       int `json:"burst"`
		Concurrency int `json:"concurrency"`
	} `json:"rate"`
}

func readWriteCeiling() ceiling {
	c := ceiling{Access: "read_write", Ops: []string{"*"}, Raw: "deny", MCP: "deny"}
	c.Rate.RPS, c.Rate.Burst, c.Rate.Concurrency = 10, 20, 4
	return c
}

// getConnection returns the admin view of a connection.
func (w *world) getConnection(b *browser, id string) (connection, bool) {
	var c connection
	r := b.call(request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": id}})
	if r.status != http.StatusOK {
		return c, false
	}
	r.decode(w.t, &c)
	return c, true
}

// waitConnection polls the gateway's view of a connection until ok holds.
func (w *world) waitConnection(b *browser, id, what string, ok func(connection) bool) connection {
	w.t.Helper()
	var c connection
	waitFor(w.t, id+": "+what, 30*time.Second, func() bool {
		var found bool
		c, found = w.getConnection(b, id)
		return found && ok(c)
	})
	return c
}

// followOAuth plays the user's browser through a provider's consent: the authorize URL (the fake consents at once
// and redirects to the gateway's /oauth/callback), then the callback, which the gateway routes to the broker.
func (w *world) followOAuth(b *browser, authorizeURL string) {
	w.t.Helper()
	u, err := url.Parse(authorizeURL)
	if err != nil {
		w.t.Fatal(err)
	}
	if u.Scheme != "https" {
		w.t.Fatalf("authorize URL %s", authorizeURL)
	}
	r := b.get(authorizeURL)
	if r.status != http.StatusFound && r.status != http.StatusSeeOther {
		w.t.Fatalf("authorize: %d %s", r.status, r.body)
	}
	cb := r.header.Get("Location")
	if !strings.HasPrefix(cb, w.origin+"/oauth/callback?") {
		w.t.Fatalf("the provider redirected to %s, want the gateway's callback", cb)
	}
	r = b.get(cb)
	if loc := r.header.Get("Location"); r.status != http.StatusSeeOther || !strings.HasPrefix(loc, "/oauth-done?") ||
		!strings.HasSuffix(loc, "&result=connected") {
		w.t.Fatalf("oauth callback: %d %s", r.status, loc)
	}
}

// oauthCallbackAnswer plays the consent like followOAuth and returns the gateway's answer to the callback.
func (w *world) oauthCallbackAnswer(b *browser, authorizeURL string) resp {
	w.t.Helper()
	r := b.get(authorizeURL)
	if r.status != http.StatusFound && r.status != http.StatusSeeOther {
		w.t.Fatalf("authorize: %d %s", r.status, r.body)
	}
	return b.get(r.header.Get("Location"))
}

// addGitHubAtBroker creates the GitHub connection on the broker host and has the owner adopt it in the browser with a
// preset.
func (w *world) addGitHubAtBroker(b *browser, h *brokerHost, label string) connection {
	w.t.Helper()
	return w.adopt(b, w.createGitHubAtBroker(b, h, label), label, "approve-writes")
}

// createGitHubAtBroker creates the GitHub connection with the broker's own commands: the OAuth app credential and the
// OAuth authorization happen on the host, so no credential ever passes through a page; the local operator sets a
// read_write ceiling. It returns the connection's id.
func (w *world) createGitHubAtBroker(b *browser, h *brokerHost, label string) string {
	w.t.Helper()
	var rec struct {
		ID string `json:"id"`
	}
	out := h.cmd("", "connection", "add", "--connector", "github", "--label", label, "--preset", "approve-writes")
	if err := json.Unmarshal([]byte(out), &rec); err != nil || rec.ID == "" {
		w.t.Fatalf("connection add: %q: %v", out, err)
	}
	h.cmd(fakes.GitHubClient.Secret, "credential", "set", "--connection", rec.ID, "--slot", "app", "--kind", "app",
		"--client-id", fakes.GitHubClient.ID)
	// The callback of a flow begun at the broker reaches the gateway, which routes it only to the broker holding the
	// connection (Admin.brokerFlow) and answers oauth_state_unknown until that broker has reported the record. The
	// report goes out after `connection add` returns, so a fast consent could outrun it.
	w.waitConnection(b, rec.ID, "the broker's record", func(c connection) bool { return c.Broker != nil && *c.Broker == h.id })
	var started struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	out = h.cmd("", "oauth", "start", "--connection", rec.ID)
	if err := json.Unmarshal([]byte(out), &started); err != nil || started.AuthorizeURL == "" {
		w.t.Fatalf("oauth start: %q: %v", out, err)
	}
	if !strings.HasPrefix(started.AuthorizeURL, "https://github.com/login/oauth/authorize?") {
		w.t.Fatalf("authorize URL %s is not the real manifest's", started.AuthorizeURL)
	}
	w.followOAuth(b, started.AuthorizeURL)
	cj, _ := json.Marshal(readWriteCeiling())
	h.cmd(string(cj), "ceiling", "apply", "--connection", rec.ID)
	c := w.waitConnection(b, rec.ID, "the account pin and the read_write ceiling", func(c connection) bool {
		return c.AccountID != nil && c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})
	if *c.AccountID != "583231" { // fakes.GitHubUserID: the numeric id the identity probe pins
		w.t.Fatalf("account pin %q, want the fake user's id", *c.AccountID)
	}
	return rec.ID
}

// adopt adopts a connection a broker's local operator created (passkey step-up); its ceiling stays as stored.
func (w *world) adopt(b *browser, id, label, preset string) connection {
	w.t.Helper()
	shown := w.waitConnection(b, id, "its broker record", func(c connection) bool { return c.RecordDigest != nil })
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/adopt",
		params: map[string]string{"connection": id}, stepUp: true,
		body: map[string]any{"label": label, "scope": "shared", "shortcut": preset, "record": *shown.RecordDigest}})
	return w.waitConnection(b, id, "adoption", func(c connection) bool { return c.AdoptedAt != nil })
}

// createAtGateway creates a connection in the admin (passkey step-up). The broker group's broker stores the record
// and reports it back; until then the connection has no holder.
func (w *world) createAtGateway(b *browser, connector, label, preset string) connection {
	w.t.Helper()
	var c connection
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true,
		body: map[string]any{"connector": connector, "label": label, "broker_group": w.brokerGroup(b),
			"scope": "shared", "shortcut": preset}}).decode(w.t, &c)
	return w.waitConnection(b, c.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
}

// sealCredential puts a credential the way the web admin does: it fetches the seal target, checks it against the
// gateway identity this client pinned and the SAS the broker host printed (recomputed from the raw keys), seals the
// secret to the broker's key with HPKE, and sends only the ciphertext, with a passkey step-up bound to it. It returns
// the account the broker's identity probe pinned.
func (w *world) sealCredential(b *browser, con, brokerSAS, secret string) (account string) {
	w.t.Helper()
	md := w.sealTo(b, con, brokerSAS, "default", func(t *seal.Target) ([]byte, error) { return seal.Default.Seal(t, "default", []byte(secret)) }, secret)
	return md.AccountID
}

// sealApp sets a connection's OAuth app the way the web admin's OAuth app form does: the client id and secret
// sealed together (an app-credential) to the broker's key. It returns the client id the broker stored.
func (w *world) sealApp(b *browser, con, brokerSAS, clientID, secret string) string {
	w.t.Helper()
	md := w.sealTo(b, con, brokerSAS, "app", func(t *seal.Target) ([]byte, error) { return seal.Default.SealApp(t, "app", clientID, []byte(secret)) }, secret)
	return md.ClientID
}

type credentialMetadata struct {
	AccountID string `json:"account_id"`
	ClientID  string `json:"client_id"`
}

func (w *world) sealTo(b *browser, con, brokerSAS, slot string, sealFn func(*seal.Target) ([]byte, error), secret string) credentialMetadata {
	w.t.Helper()
	var target api.SealTarget
	b.must(http.StatusOK, request{method: "GET", route: "/v1/admin/connections/{connection}/seal-target",
		params: map[string]string{"connection": con}, query: url.Values{"slot": {slot}}}).decode(w.t, &target)
	var disc api.Discovery
	b.must(http.StatusOK, request{method: "GET", route: "/.well-known/kelso"}).decode(w.t, &disc)
	pinned, err := gatewayid.ParseFingerprint(w.gid)
	if err != nil {
		w.t.Fatal(err)
	}
	if disc.GatewayIdentityPub == nil {
		w.t.Fatal("discovery without the gateway identity key")
	}
	pub, err := base64.RawURLEncoding.DecodeString(string(*disc.GatewayIdentityPub))
	if err != nil || !gatewayid.EqualGID(gatewayid.GID(pub), pinned) {
		w.t.Fatalf("discovery names another gateway identity than %s", w.gid)
	}
	t, err := seal.Default.Verify(target, seal.Gateway{Pinned: pinned, IdentityPub: pub}, con, brokerSAS, nil)
	if err != nil {
		w.t.Fatalf("seal target: %v", err)
	}
	blob, err := sealFn(t)
	if err != nil {
		w.t.Fatal(err)
	}
	if strings.Contains(string(blob), secret) {
		w.t.Fatal("the sealed blob contains the secret")
	}
	res := b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/credentials",
		params: map[string]string{"connection": con}, stepUp: true, body: map[string]any{
			"broker": t.Broker, "op": "put", "slot": slot, "sealed": base64.RawURLEncoding.EncodeToString(blob),
			"number": base64.RawURLEncoding.EncodeToString(t.Number)}})
	var md credentialMetadata
	res.decode(w.t, &md)
	return md
}
