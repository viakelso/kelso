package outbound_test

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	apimanifests "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// ownClientWorld is a broker whose GitHub manifest says that the MCP server's sign-in has a client of its own.
func ownClientWorld(t *testing.T) (*world, string) {
	t.Helper()
	const probe, server = "https://" + fakes.HostGitHubAPI + "/user", "https://" + fakes.HostGitHubMCP + fakes.GitHubMCPPath
	var src []state.ManifestSource
	for _, m := range apimanifests.All() {
		if m.ID != "github" {
			continue
		}
		var doc map[string]any
		local := strings.NewReplacer("https://github.com/login/oauth/authorize", "https://"+fakes.HostOAuth+fakes.OAuthAuthorizePath,
			"https://github.com/login/oauth/access_token", "https://"+fakes.HostOAuth+fakes.OAuthTokenPath).Replace(string(m.JSON))
		must(t, json.Unmarshal([]byte(local), &doc))
		doc["account"].(map[string]any)["probe"] = map[string]any{"method": "GET", "url": probe}
		fence := doc["fence"].(map[string]any)
		fence["mcp"] = []string{server, probe}
		fence["default"] = slices.DeleteFunc(fence["default"].([]any), func(u any) bool { return strings.Contains(u.(string), fakes.HostGitHubMCP) })
		doc["mcp"].(map[string]any)["client"] = manifest.MCPClientOwn
		doc["mcp"].(map[string]any)["one_client"] = "one_app"
		doc["config"] = []any{map[string]any{"name": "one_app", "description": "The app is for agents too.", "pattern": "yes", "optional": true}}
		doc["ops"] = append(doc["ops"].([]any), map[string]any{"id": "github.ticket.get", "version": 1, "kind": "read", "risk": 1, "effects": []string{},
			"flow": []string{}, "wire": "single", "routes": []any{map[string]any{"tool": map[string]any{"name": fakes.MCPToolRead}}}})
		b, err := json.Marshal(doc)
		must(t, err)
		dm, err := manifest.Decode(b)
		must(t, err)
		if fs := manifest.Lint(dm); len(fs) > 0 {
			t.Fatal(fs)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	ms, err := state.NewManifests(src)
	must(t, err)
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("github", nil)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	return w, con
}

// agents registers a second client at the service, whose sign-ins are account's, and stores it for the MCP server.
func (w *world) agents(con, account string) fakes.Client {
	w.t.Helper()
	c := fakes.GitHubClient
	c.ID, c.Secret, c.Account = "agents-"+account, canary.ClientSecret("agents"), account
	w.env.OAuth.Register(c)
	_, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotMCPApp, Kind: store.KindApp,
		Secret: []byte(c.Secret), ClientID: c.ID})
	must(w.t, err)
	return c
}

func (w *world) signInTo(con, slot string) (state.Committed, error) {
	w.t.Helper()
	b, err := w.oauth.Begin(w.ctx, con, slot, nil, "", state.SourceTunnel)
	if err != nil {
		return state.Committed{}, err
	}
	code, st := w.consent(b.AuthorizeURL)
	return w.oauth.Complete(w.ctx, con, slot, st, code, "")
}

func (w *world) accessOf(con, slot string) string {
	w.t.Helper()
	tk := w.tokens(con, slot)
	return string(tk.Access)
}

// TestMCPSignInWithItsOwnClient: the MCP server gets the sign-in made with the second client and nothing else does, and each
// sign-in is renewed with its own client.
func TestMCPSignInWithItsOwnClient(t *testing.T) {
	w, con := ownClientWorld(t)
	last := func(host string) string {
		rs := w.env.Requests(host)
		return strings.TrimPrefix(rs[len(rs)-1].Header.Get("Authorization"), "Bearer ")
	}
	list := func() {
		t.Helper()
		expect(t, w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`), brokerv1.ExecResult_OK, "")
	}
	first := w.accessOf(con, brokerlocal.SlotDefault)
	if _, err := w.oauth.Begin(w.ctx, con, brokerlocal.SlotMCP, nil, "", state.SourceTunnel); refusal(err) != grant.RefusalChangeRequired ||
		!strings.Contains(err.Error(), brokerlocal.SlotMCPApp) {
		t.Fatalf("a sign-in without the second client: %v", err)
	}
	agents := w.agents(con, fakes.GitHubLogin)
	b, err := w.oauth.Begin(w.ctx, con, brokerlocal.SlotMCP, nil, "", state.SourceTunnel)
	must(t, err)
	if u, _ := url.Parse(b.AuthorizeURL); b.ClientID != agents.ID || u.Query().Get("client_id") != agents.ID || !strings.Contains(b.State, ".mcp~") {
		t.Fatalf("begun %+v", b)
	}
	c, err := w.signInTo(con, brokerlocal.SlotMCP)
	must(t, err)
	if rec, _, _ := w.state.Record(con); c.Account.ID == "" || c.Account.ID != rec.Account {
		t.Fatalf("the account wasn't checked: %+v", c.Account)
	}
	second := w.accessOf(con, brokerlocal.SlotMCP)
	list()
	if last(fakes.HostGitHubMCP) != second {
		t.Fatal("the server didn't get its own sign-in")
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	if last(fakes.HostGitHubAPI) != first || w.accessOf(con, brokerlocal.SlotDefault) != first {
		t.Fatal("the API didn't keep the connection's sign-in")
	}
	for slot, id := range map[string]string{brokerlocal.SlotDefault: fakes.GitHubClient.ID, brokerlocal.SlotMCP: agents.ID} {
		cur, err := w.st.Credential(w.ctx, con, slot)
		must(t, err)
		if _, err := w.oauth.Refresh(w.ctx, con, slot, cur.Version); err != nil {
			t.Fatalf("%s: %v", slot, err)
		}
		rs := w.env.Requests(fakes.HostOAuth)
		if form, _ := url.ParseQuery(string(rs[len(rs)-1].Body)); form.Get("grant_type") != "refresh_token" || form.Get("client_id") != id {
			t.Errorf("%s was renewed with client %q", slot, form.Get("client_id"))
		}
	}
}

// TestMCPWithoutItsOwnSignIn: the connection's sign-in belongs to a client that the service doesn't want at its MCP servers, so
// without the second one nothing is sent there, whether the slot is empty or the connection is from before it existed.
func TestMCPWithoutItsOwnSignIn(t *testing.T) {
	for name, before := range map[string]func(w *world, con string){
		"empty":            func(*world, string) {},
		"the client alone": func(w *world, con string) { w.agents(con, fakes.GitHubLogin) },
		"deleted": func(w *world, con string) {
			w.agents(con, fakes.GitHubLogin)
			_, err := w.signInTo(con, brokerlocal.SlotMCP)
			must(w.t, err)
			must(w.t, w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotMCP))
		},
		"no such slot": func(w *world, con string) {
			rec, _, err := w.state.Record(con)
			must(w.t, err)
			rec.Slots = slices.DeleteFunc(slices.Clone(rec.Slots), func(s string) bool { return s == brokerlocal.SlotMCP || s == brokerlocal.SlotMCPApp })
			delete(rec.Fence, brokerlocal.SlotMCP)
			must(w.t, w.st.Update(func(tx *store.Tx) error { return tx.PutRecord(rec) }))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, con := ownClientWorld(t)
			before(w, con)
			for what, r := range map[string]verify.Result{
				"the list":            w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`),
				"an operation's tool": w.mcpExecOp(con, "github.ticket.get@1", "github", fakes.MCPToolRead, "read", nil, `{"owner":"kelso-test","repo":"widgets","issue_number":1}`),
			} {
				if r.Frame.GetStatus() != brokerv1.ExecResult_REFUSED || r.Frame.GetRefusal() != grant.RefusalCredentialMissing {
					t.Errorf("%s: %v %s", what, r.Frame.GetStatus(), r.Frame.GetRefusal())
				}
			}
			if n := len(w.env.Requests(fakes.HostGitHubMCP)); n != 0 {
				t.Errorf("the server got %d requests", n)
			}
			expect(t, w.get(con), brokerv1.ExecResult_OK, "")
		})
	}
}

// TestMCPWithOneClientForEverything: where a person states that the connection's one client is good for the MCP servers too, they get
// its sign-in like the API, and a second one beside it is never used, not even when the first is missing.
func TestMCPWithOneClientForEverything(t *testing.T) {
	w, old := ownClientWorld(t)
	stated := map[string]string{"one_app": manifest.OneClientStated}
	call := func(con string) []verify.Result {
		return []verify.Result{
			w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`),
			w.mcpExecOp(con, "github.ticket.get@1", "github", fakes.MCPToolRead, "read", nil, `{"owner":"kelso-test","repo":"widgets","issue_number":1}`),
		}
	}
	works := func(con string) {
		t.Helper()
		sent := len(w.env.Requests(fakes.HostGitHubMCP))
		for _, r := range call(con) {
			expect(t, r, brokerv1.ExecResult_OK, "")
		}
		rs := w.env.Requests(fakes.HostGitHubMCP)[sent:]
		want := "Bearer " + w.accessOf(con, brokerlocal.SlotDefault)
		if len(rs) == 0 || slices.ContainsFunc(rs, func(q fakes.Recorded) bool { return q.Header.Get("Authorization") != want }) {
			t.Errorf("%d requests, not all with the connection's sign-in", len(rs))
		}
		expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	}
	refused := func(con string) {
		t.Helper()
		sent := len(w.env.Requests(fakes.HostGitHubMCP))
		for _, r := range call(con) {
			expect(t, r, brokerv1.ExecResult_REFUSED, grant.RefusalCredentialMissing)
		}
		if n := len(w.env.Requests(fakes.HostGitHubMCP)) - sent; n != 0 {
			t.Errorf("the server got %d requests", n)
		}
	}

	con := w.mcpConnection("github", stated)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	works(con)
	w.agents(con, fakes.GitHubLogin)
	_, err := w.signInTo(con, brokerlocal.SlotMCP)
	must(t, err)
	works(con)
	must(t, w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault))
	refused(con)

	// A sign-in made before the statement was meant for the API alone: the statement waits until it is gone.
	refused(old)
	if _, err := w.state.LocalEditConnection(w.ctx, old, state.LocalEdit{Config: stated}); err == nil {
		t.Fatal("the statement took over a sign-in made without it")
	}
	refused(old)
	must(t, w.state.LocalDeleteCredential(w.ctx, old, brokerlocal.SlotDefault))
	_, err = w.state.LocalEditConnection(w.ctx, old, state.LocalEdit{Config: stated})
	must(t, err)
	w.connectOAuth(old)
	works(old)
}

// signInGone deletes the MCP servers' sign-in before the request number at of an action takes it.
type signInGone struct {
	outbound.Refresher
	w  *world
	at int
}

func (g *signInGone) Prepare(ctx context.Context, con, slot string) (store.Credential, error) {
	if slot == brokerlocal.SlotMCP {
		if g.at--; g.at == 0 {
			must(g.w.t, g.w.state.LocalDeleteCredential(ctx, con, slot))
		}
	}
	return g.Refresher.Prepare(ctx, con, slot)
}

// TestMCPSessionKeepsItsSignIn: a session that began with the MCP servers' own sign-in never goes on with the connection's,
// not even to end itself. If the sign-in goes before or in between, the action is refused without the tool having run, and so is
// the next one.
func TestMCPSessionKeepsItsSignIn(t *testing.T) {
	t.Run("a tool as such", func(t *testing.T) { sessionKeepsItsSignIn(t, "") })
	t.Run("an operation's tool", func(t *testing.T) { sessionKeepsItsSignIn(t, "github.ticket.get@1") })
}

func sessionKeepsItsSignIn(t *testing.T, op string) {
	w, con := ownClientWorld(t)
	w.agents(con, fakes.GitHubLogin)
	tool, _ := w.env.GitHubMCP.Tool(fakes.MCPToolRead)
	def, _ := json.Marshal(tool)
	tdh, err := manifest.ToolDefinitionHash(def)
	must(t, err)
	if op != "" {
		tdh = nil // an operation's tool has no pin
	}
	first := "Bearer " + w.accessOf(con, brokerlocal.SlotDefault)
	call := func() verify.Result {
		return w.mcpExecOp(con, op, "github", fakes.MCPToolRead, "read", tdh, `{"owner":"kelso-test","repo":"widgets","issue_number":1}`)
	}
	for at, before := range []string{1: "initialize", 2: "initialized", 3: "the tools", 4: "more tools", 5: "the call", 6: "the end"} {
		if at == 0 {
			continue
		}
		_, err := w.signInTo(con, brokerlocal.SlotMCP)
		must(t, err)
		w.out.SetRefresher(&signInGone{Refresher: w.oauth, w: w, at: at})
		sent, ran := len(w.env.Requests(fakes.HostGitHubMCP)), w.env.GitHubMCP.CallCount(fakes.MCPToolRead)
		r := call()
		w.out.SetRefresher(w.oauth)
		rs := w.env.Requests(fakes.HostGitHubMCP)[sent:]
		withFirst := slices.ContainsFunc(rs, func(q fakes.Recorded) bool { return q.Header.Get("Authorization") == first })
		ran = w.env.GitHubMCP.CallCount(fakes.MCPToolRead) - ran
		if withFirst || len(rs) != at-1 {
			t.Errorf("gone before %s: %d requests, with the connection's sign-in: %v", before, len(rs), withFirst)
		}
		if at == 6 {
			expect(t, r, brokerv1.ExecResult_OK, "")
			continue
		}
		expect(t, r, brokerv1.ExecResult_REFUSED, grant.RefusalCredentialMissing)
		if ran != 0 {
			t.Errorf("gone before %s: the tool ran", before)
		}
		sent = len(w.env.Requests(fakes.HostGitHubMCP))
		expect(t, call(), brokerv1.ExecResult_REFUSED, grant.RefusalCredentialMissing)
		if len(w.env.Requests(fakes.HostGitHubMCP)) != sent {
			t.Errorf("gone before %s: the next call reached the server", before)
		}
	}
}

// TestMCPSignInOfAnotherAccount: a second sign-in as somebody else is refused and nothing of it is kept.
func TestMCPSignInOfAnotherAccount(t *testing.T) {
	w, con := ownClientWorld(t)
	w.agents(con, fakes.GitHubOtherLogin)
	if _, err := w.signInTo(con, brokerlocal.SlotMCP); refusal(err) != grant.RefusalAccountMismatch {
		t.Fatalf("another account: %v", err)
	}
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotMCP); err == nil {
		t.Fatal("the sign-in was stored")
	}
}

// TestSecondClientIsNoCredential: over the tunnel the second client can be set and nothing else, one from the host stays the
// host's, and it is never used for a call.
func TestSecondClientIsNoCredential(t *testing.T) {
	w, con := ownClientWorld(t)
	w.agents(con, fakes.GitHubLogin)
	for _, op := range []string{state.OpCheck, state.OpOAuthBegin} {
		r := w.credential(t, con, usrA, &brokerv1.CredentialAction{Op: op, Slot: brokerlocal.SlotMCPApp}, nil)
		if r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalLocalOnly {
			t.Errorf("%s: %v %s", op, r.GetStatus(), r.GetRefusal())
		}
	}
	if _, err := w.state.CommitCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotMCPApp, Kind: store.KindApp,
		Secret: []byte("another"), ClientID: "another", Source: state.SourceTunnel}); state.Code(err) != brokerlocal.CodeAppSecretLocalOnly {
		t.Errorf("replaced over the tunnel: %v", err)
	}
	if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotMCPApp, Kind: store.KindToken,
		Secret: []byte(fakes.GitHubToken)}); err == nil {
		t.Error("a token was stored as a client")
	}
	if rec, _, _ := w.state.Record(con); !slices.Contains(rec.Slots, brokerlocal.SlotMCPApp) || rec.Fence[brokerlocal.SlotMCPApp] != nil {
		t.Errorf("slots %v", rec.Slots)
	}
}
