package outbound_test

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	apimanifests "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// notionMCPWorld is a broker with the first-party manifests and a Notion connection whose MCP tier is allowed.
func notionMCPWorld(t *testing.T) (*world, string) {
	t.Helper()
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	return w, w.mcpConnection("notion", nil)
}

// TestMCPServerSignIn: the owner signs in to a vendor MCP server that takes only its own OAuth tokens. The
// broker discovers the server's authorization server, registers a public client, sends the person there with PKCE
// and the resource parameter, exchanges the code at the discovered token endpoint and stores the tokens in the
// connection's mcp slot, where tool calls use them; a refresh renews them at the same endpoint with the same
// client. The Notion API is never sent them.
func TestMCPServerSignIn(t *testing.T) {
	w, con := notionMCPWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	q := u.Query()
	resource := "https://" + fakes.HostNotionMCP + fakes.NotionMCPPath
	switch {
	case u.Host != fakes.HostNotionMCP || u.Path != fakes.OAuthAuthorizePath:
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	case q.Get("client_id") == "" || q.Get("client_id") != b.ClientID || q.Get("redirect_uri") != redirectURI:
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43:
		t.Fatal("no PKCE S256 challenge")
	case q.Get("resource") != resource || q.Get("scope") != fakes.NotionMCPScope:
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	case !strings.Contains(b.State, ".mcp~"):
		t.Fatalf("state %q doesn't name its slot", b.State)
	}
	if w.env.NotionMCP.Registered() != 1 {
		t.Fatalf("registered %d clients", w.env.NotionMCP.Registered())
	}
	code, st := w.consent(b.AuthorizeURL)
	// The code is for the mcp slot only.
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("other slot: %v", err)
	}
	// RFC 9207: an answer naming another authorization server is refused (a mix-up), the state spent with it.
	b, err = w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st = w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "https://elsewhere.example"); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("another issuer: %v", err)
	}
	if _, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "https://"+fakes.HostNotionMCP); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("the state after a mix-up: %v", err)
	}
	b, err = w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st = w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "https://"+fakes.HostNotionMCP)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientID != b.ClientID || c.Expires.IsZero() || c.Account.ID != "" {
		t.Fatalf("committed %+v", c)
	}
	cred, err := w.st.Credential(w.ctx, con, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := oauth.DecodeTokens(cred.SecretUnsent())
	if err != nil || len(tokens.Refresh) == 0 || tokens.Client == nil ||
		tokens.Client.TokenURL != "https://"+fakes.HostNotionMCP+fakes.OAuthTokenPath || tokens.Client.Resource != resource {
		t.Fatalf("stored tokens: %v %+v", err, tokens.Client)
	}
	for _, r := range w.env.NotionMCP.Resources() {
		if r != resource {
			t.Fatalf("resource parameters %v", w.env.NotionMCP.Resources())
		}
	}
	// A tool listing uses the MCP server's token.
	r := w.mcpExec(con, "notion", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_OK, "")
	var list struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(r.Frame.GetMcp().GetResult(), &list); err != nil || len(list.Tools) != 1 {
		t.Fatalf("tools %s", r.Frame.GetMcp().GetResult())
	}
	for _, rq := range w.env.Requests(fakes.HostNotionMCP) {
		if strings.HasPrefix(rq.Path, fakes.NotionMCPPath) && rq.Header.Get("Authorization") != "Bearer "+string(tokens.Access) {
			t.Fatalf("MCP request %s %s without the server's token", rq.Method, rq.Path)
		}
	}
	for _, rq := range w.env.Requests(fakes.HostNotion) {
		if strings.Contains(rq.Header.Get("Authorization"), string(tokens.Access)) {
			t.Fatal("the MCP server's token reached the Notion API")
		}
	}
	// The refresh renews at the discovered endpoint with the registered client, and keeps the client.
	renewed, err := w.oauth.Refresh(w.ctx, con, "mcp", cred.Version)
	if err != nil {
		t.Fatal(err)
	}
	next, err := oauth.DecodeTokens(renewed.SecretUnsent())
	if err != nil || string(next.Access) == string(tokens.Access) || next.Client == nil || next.Client.ID != b.ClientID {
		t.Fatalf("renewed: %v", err)
	}
	tr := w.env.Requests(fakes.HostNotionMCP)
	form, _ := url.ParseQuery(string(tr[len(tr)-1].Body))
	if form.Get("grant_type") != "refresh_token" || form.Get("client_id") != b.ClientID || form.Get("resource") != resource {
		t.Fatalf("refresh form %v", form.Get("grant_type"))
	}
	r = w.mcpExec(con, "notion", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_OK, "")
}

// TestMCPServerSignInRefusals: a server without dynamic registration, metadata whose issuer isn't the server named,
// and endpoints outside the connection's fence are refused before anyone is sent to sign in; the connection's own
// sign-in slot keeps the manifest's flow.
func TestMCPServerSignInRefusals(t *testing.T) {
	w, con := notionMCPWorld(t)
	w.env.NotionMCP.NoRegistration = true
	_, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if refusal(err) != grant.RefusalUpstreamError || !strings.Contains(err.Error(), "dynamic client registration") {
		t.Fatalf("no registration: %v", err)
	}
	w.env.NotionMCP.NoRegistration, w.env.NotionMCP.WrongIssuer = false, true
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal); refusal(err) != grant.RefusalUpstreamError {
		t.Fatalf("wrong issuer: %v", err)
	}
	w.env.NotionMCP.WrongIssuer = false
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", []string{"admin"}, "", state.SourceLocal); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("unlisted scope: %v", err)
	}
	// One scope token each, also where the server lists no scopes: "a b" would ask for two scopes no one named.
	w.env.NotionMCP.NoScopes = true
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", []string{fakes.NotionMCPScope + " admin"}, "", state.SourceLocal); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("scope with a space: %v", err)
	}
	w.env.NotionMCP.NoScopes = false
	// A server that says it always sends iss (RFC 9207): an answer without it is refused.
	w.env.NotionMCP.SendsISS = true
	b, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, ""); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("no iss: %v", err)
	}
	w.env.NotionMCP.SendsISS = false
	// With as many sign-ins in flight as a connection may have, another is refused before a client is registered.
	for range oauth.MaxPendingPerConnection {
		if _, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal); err != nil {
			t.Fatal(err)
		}
	}
	registered := w.env.NotionMCP.Registered()
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal); refusal(err) != grant.RefusalRateLimited {
		t.Fatalf("over capacity: %v", err)
	}
	if w.env.NotionMCP.Registered() != registered {
		t.Fatal("a client was registered for a sign-in refused for capacity")
	}
	w, con = notionMCPWorld(t) // a fresh broker for the fence check below
	if w.env.NotionMCP.Registered() != 0 {
		t.Fatal("a client was registered for a refused sign-in")
	}
	// A connection made before the manifest listed the endpoints: its mcp fence holds only the server.
	if err := w.st.Update(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		rec.Fence["mcp"] = rec.Fence["mcp"][:1]
		return tx.PutRecord(rec)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal); refusal(err) != grant.RefusalFenceViolation {
		t.Fatalf("outside the fence: %v", err)
	}
	// The default slot doesn't sign in this way: Notion's needs the owner's app, a connector without OAuth has no sign-in.
	if _, err := w.oauth.Begin(w.ctx, con, brokerlocal.SlotDefault, nil, "", state.SourceLocal); refusal(err) != grant.RefusalChangeRequired {
		t.Fatalf("default slot: %v", err)
	}
	if w.env.NotionMCP.Registered() != 0 {
		t.Fatal("a client was registered for the default slot")
	}
	if _, err := w.oauth.Begin(w.ctx, w.connection("telegram", false), brokerlocal.SlotDefault, nil, "", state.SourceLocal); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("a connector without OAuth: %v", err)
	}
}

// signInSlotWorld is a broker whose Notion manifest has the shape of Jira's from 1.9.0: the MCP server takes the
// connection's own credential (the default slot) and also has a sign-in slot of its own, mcp, from the fence.
func signInSlotWorld(t *testing.T) (*world, string) {
	t.Helper()
	var src []state.ManifestSource
	for _, m := range apimanifests.All() {
		dm, err := manifest.Decode(m.JSON)
		if err != nil || len(dm.Ops) == 0 {
			continue
		}
		b := m.JSON
		if m.ID == "notion" {
			var doc map[string]any
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			srv := doc["mcp"].(map[string]any)
			delete(srv, "slot")
			delete(srv, "account")
			fence := doc["fence"].(map[string]any)
			fence["default"] = append(fence["default"].([]any), srv["url"])
			if b, err = json.Marshal(doc); err != nil {
				t.Fatal(err)
			}
			if mm, err := manifest.Decode(b); err != nil || mm.MCP[0].CredentialSlot() != brokerlocal.SlotDefault || mm.MCPSignInSlot() != "mcp" {
				t.Fatalf("test manifest: %v", err)
			}
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	return w, w.mcpConnection("notion", nil)
}

// TestMCPSignInSlotBesideTheConnectionsCredential (as Atlassian's): an MCP server that takes the connection's
// own credential and has a sign-in slot of its own gets the connection's credential while the slot is empty; the
// owner signs in to the server into that slot (no identity probe runs with its token), and from then on the server
// gets the sign-in's token, never the API credential.
func TestMCPSignInSlotBesideTheConnectionsCredential(t *testing.T) {
	w, con := signInSlotWorld(t)
	if _, err := w.token(con, fakes.NotionToken); err != nil {
		t.Fatal(err)
	}
	// The slot is empty: the server gets the connection's credential (which this fake server refuses).
	r := w.mcpExec(con, "notion", manifest.ToolsList, "read", nil, `{}`)
	if r.Frame.GetStatus() == brokerv1.ExecResult_OK || r.Frame.GetRefusal() == grant.RefusalCredentialMissing {
		t.Fatalf("before the sign-in: %v %s", r.Frame.GetStatus(), r.Frame.GetRefusal())
	}
	sent := func(token string) bool {
		for _, rq := range w.env.Requests(fakes.HostNotionMCP) {
			if strings.HasPrefix(rq.Path, fakes.NotionMCPPath) && rq.Header.Get("Authorization") == "Bearer "+token {
				return true
			}
		}
		return false
	}
	if !sent(fakes.NotionToken) {
		t.Fatal("the server didn't get the connection's credential while the sign-in slot was empty")
	}
	// With the connection's own credential, the receipt names the connection's pinned account.
	if got := w.receipt(r).Acct; got == "" {
		t.Fatal("the connection's credential acted, but the receipt names no account")
	}

	b, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Account.ID != "" {
		t.Fatalf("an identity probe ran with the MCP server's token: %+v", c.Account)
	}
	cred, err := w.st.Credential(w.ctx, con, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := oauth.DecodeTokens(cred.SecretUnsent())
	if err != nil {
		t.Fatal(err)
	}
	before := len(w.env.Requests(fakes.HostNotionMCP))
	r = w.mcpExec(con, "notion", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_OK, "")
	// The sign-in's account was never checked against the pin: the receipt names none, so the audit tells this
	// call from one made with the connection's own credential.
	if got := w.receipt(r).Acct; got != "" {
		t.Fatalf("the sign-in acted, but the receipt names the pinned account %q", got)
	}
	for _, rq := range w.env.Requests(fakes.HostNotionMCP)[before:] {
		if strings.HasPrefix(rq.Path, fakes.NotionMCPPath) && rq.Header.Get("Authorization") != "Bearer "+string(tokens.Access) {
			t.Fatalf("after the sign-in, an MCP request %s %s without the sign-in's token", rq.Method, rq.Path)
		}
	}
	// The connection's own credential still serves the API.
	if cur, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err != nil || string(cur.SecretUnsent()) != fakes.NotionToken {
		t.Fatalf("the default slot: %v", err)
	}
}

// TestMCPSignInWithTheAppClient (Slack drafts): Slack's MCP server registers no clients, so its sign-in (manifest
// mcp.client app) uses the connection's own Slack app from the app slot. The broker discovers the server as for any
// MCP sign-in, sends the person to the discovered authorize endpoint with the app's client id, the manifest's
// default scopes and PKCE, exchanges the code at the discovered token endpoint with the app's secret in the form
// (client_secret_post, the metadata's method), and stores the tokens in the mcp slot without the secret: a refresh
// reads the secret from the app slot again, so a new secret for the app needs no new sign-in.
func TestMCPSignInWithTheAppClient(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("slack", nil)
	// Without an app there is no client to sign in with: refused before the server is asked.
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal); refusal(err) != grant.RefusalChangeRequired {
		t.Fatalf("no app: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostSlackMCP)); n != 0 {
		t.Fatalf("the server was asked %d times without an app", n)
	}
	w.app(con, fakes.SlackMCPClient)
	if _, err := w.token(con, fakes.SlackUserToken); err != nil { // the connection's account: the person's
		t.Fatal(err)
	}
	mf, _ := ms.Get("slack", 1)
	want := slices.Sorted(slices.Values(mf.Manifest.MCP[0].Scopes))
	b, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	q := u.Query()
	switch {
	case u.Host != fakes.HostSlack || u.Path != fakes.SlackMCPAuthorizePath:
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	case q.Get("client_id") != fakes.SlackMCPClient.ID || b.ClientID != fakes.SlackMCPClient.ID:
		t.Fatalf("client %q", q.Get("client_id"))
	case q.Get("scope") != strings.Join(want, " ") || !slices.Equal(b.Scopes, want):
		t.Fatalf("scopes %q", q.Get("scope"))
	case q.Get("code_challenge_method") != "S256" || q.Get("resource") != "https://"+fakes.HostSlackMCP:
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	}
	// The owner may ask for a scope the server lists beyond the default, never one it doesn't list.
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", []string{"users:read.email"}, "", state.SourceLocal); err != nil {
		t.Fatalf("a listed scope: %v", err)
	}
	if _, err := w.oauth.Begin(w.ctx, con, "mcp", []string{"admin"}, "", state.SourceLocal); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("an unlisted scope: %v", err)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientID != fakes.SlackMCPClient.ID || c.Account.ID != "" {
		t.Fatalf("committed %+v", c)
	}
	tr := w.env.Requests(fakes.HostSlack)
	form, _ := url.ParseQuery(string(tr[len(tr)-1].Body))
	if tr[len(tr)-1].Path != fakes.SlackMCPTokenPath || form.Get("client_secret") != fakes.SlackMCPClient.Secret ||
		form.Get("client_id") != fakes.SlackMCPClient.ID {
		t.Fatalf("code exchange %s", tr[len(tr)-1].Path)
	}
	cred, err := w.st.Credential(w.ctx, con, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := oauth.DecodeTokens(cred.SecretUnsent())
	if err != nil || tokens.Client == nil || !tokens.Client.App || len(tokens.Client.Secret) != 0 ||
		tokens.Client.TokenURL != "https://"+fakes.HostSlack+fakes.SlackMCPTokenPath {
		t.Fatalf("stored tokens: %v %+v", err, tokens.Client)
	}
	// Tool calls use the sign-in's token; the Web API never gets it.
	r := w.mcpExec(con, "slack", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_OK, "")
	for _, rq := range w.env.Requests(fakes.HostSlackMCP) {
		if rq.Path == fakes.SlackMCPPath && rq.Header.Get("Authorization") != "Bearer "+string(tokens.Access) {
			t.Fatalf("MCP request %s without the sign-in's token", rq.Method)
		}
	}
	for _, rq := range w.env.Requests(fakes.HostSlack) {
		if strings.Contains(rq.Header.Get("Authorization"), string(tokens.Access)) {
			t.Fatal("the MCP server's token reached the Web API")
		}
	}
	// The app's secret changes: the refresh reads it from the app slot.
	next := fakes.SlackMCPClient
	next.Secret = "rotated-" + next.Secret
	w.env.SlackMCP.OAuth.Register(next)
	w.app(con, next)
	renewed, err := w.oauth.Refresh(w.ctx, con, "mcp", cred.Version)
	if err != nil {
		t.Fatal(err)
	}
	got, err := oauth.DecodeTokens(renewed.SecretUnsent())
	if err != nil || string(got.Access) == string(tokens.Access) || got.Client == nil || !got.Client.App {
		t.Fatalf("renewed: %v", err)
	}
	tr = w.env.Requests(fakes.HostSlack)
	form, _ = url.ParseQuery(string(tr[len(tr)-1].Body))
	if form.Get("grant_type") != "refresh_token" || form.Get("client_secret") != next.Secret {
		t.Fatalf("refresh form %v", form.Get("grant_type"))
	}
	// An app entered for another server's token endpoint isn't sent to the one the MCP server's sign-in uses.
	if err := w.st.Update(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		rec.Fence[brokerlocal.SlotOAuth] = []brokerlocal.FenceEntry{{Scheme: "https", Host: "login.example.org", PathPrefix: "/token"}}
		return tx.PutRecord(rec)
	}); err != nil {
		t.Fatal(err)
	}
	w.app(con, next)
	asked := len(w.env.Requests(fakes.HostSlack))
	if _, err := w.oauth.Refresh(w.ctx, con, "mcp", renewed.Version); !errors.Is(err, oauth.ErrFence) {
		t.Errorf("a renewal with an app of another server: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostSlack)) - asked; n != 0 {
		t.Errorf("%d token requests with it", n)
	}
}

// The MCP sign-in's identity (slack 1.23.0, mcp.identity): the code exchange's answer names who signed in (Slack's
// team.id and user_id), and it must be the connection's pinned account, the same Slack user in the same workspace.
// Another user, another workspace, a bot connection (the MCP server signs in a person, never the bot) and a
// connection without an account yet are refused, and nothing is stored in the slot.
func TestMCPSignInIdentity(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	signIn := func(con, hint string) error {
		t.Helper()
		b, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
		if err != nil {
			t.Fatal(err)
		}
		u := b.AuthorizeURL
		if hint != "" {
			u += "&login_hint=" + url.QueryEscape(hint)
		}
		code, st := w.consent(u)
		_, err = w.oauth.Complete(w.ctx, con, "mcp", st, code, "")
		return err
	}
	stored := func(con string) bool {
		_, err := w.st.Credential(w.ctx, con, "mcp")
		return err == nil
	}
	con := w.mcpConnection("slack", nil)
	w.app(con, fakes.SlackMCPClient)
	if err := signIn(con, ""); refusal(err) != grant.RefusalAccountProbeFailed || stored(con) {
		t.Fatalf("no account yet: %v", err)
	}
	if _, err := w.token(con, fakes.SlackUserToken); err != nil {
		t.Fatal(err)
	}
	if err := signIn(con, fakes.SlackOutsiderID); refusal(err) != grant.RefusalAccountMismatch || stored(con) ||
		!strings.Contains(err.Error(), "the same user in the same workspace") {
		t.Fatalf("another user: %v", err)
	}
	w.env.SlackMCP.SetTeam("T0OTHERWS")
	if err := signIn(con, ""); refusal(err) != grant.RefusalAccountMismatch || stored(con) {
		t.Fatalf("another workspace: %v", err)
	}
	// A token pasted into the slot can't be checked: refused, whoever pastes it.
	for _, src := range []string{state.SourceLocal, state.SourceTunnel} {
		_, err := w.state.CommitCredential(w.ctx, state.Commit{Connection: con, Slot: "mcp", Kind: store.KindToken,
			Secret: []byte(fakes.SlackUserToken), Source: src})
		if code := state.Code(err); code != brokerlocal.CodeAccountProbeFailed || stored(con) || !strings.Contains(err.Error(), "sign in") {
			t.Fatalf("pasted (%s): %v", src, err)
		}
	}
	w.env.SlackMCP.SetTeam("")
	if err := signIn(con, ""); err != nil || !stored(con) {
		t.Fatalf("the connection's own person: %v", err)
	}
	bot := w.mcpConnection("slack", nil)
	w.app(bot, fakes.SlackMCPClient)
	if _, err := w.token(bot, fakes.SlackBotToken); err != nil {
		t.Fatal(err)
	}
	if err := signIn(bot, ""); refusal(err) != grant.RefusalAccountMismatch || stored(bot) {
		t.Fatalf("a bot connection: %v", err)
	}
}
