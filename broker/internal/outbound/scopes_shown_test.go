package outbound_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

func (w *world) tokens(con, slot string) oauth.Tokens {
	w.t.Helper()
	c, err := w.st.Credential(w.ctx, con, slot)
	if err != nil {
		w.t.Fatal(err)
	}
	tok, err := oauth.DecodeTokens(c.SecretUnsent())
	if err != nil {
		w.t.Fatal(err)
	}
	return tok
}

// answer makes the next token answer of host a success with this scope field.
func (w *world) answer(host, access, refresh, scope string) {
	w.t.Helper()
	b, err := json.Marshal(map[string]any{"access_token": access, "refresh_token": refresh, "token_type": "bearer", "expires_in": 3600, "scope": scope})
	if err != nil {
		w.t.Fatal(err)
	}
	w.env.Inject(host, fakes.Fault{Status: http.StatusOK, Body: string(b)})
}

// shows fails if the scopes of a slot are others than want, in the store, in an answer to the gateway or in the report.
func (w *world) shows(con, slot string, want ...string) {
	w.t.Helper()
	meta := map[string][]string{}
	if err := w.st.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(con, slot)
		meta["row"] = m.Scopes
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	c, err := w.st.Credential(w.ctx, con, slot)
	if err != nil {
		w.t.Fatal(err)
	}
	meta["credential"] = c.Scopes
	checked, err := w.state.Check(w.ctx, con, slot)
	if err != nil {
		w.t.Fatal(err)
	}
	meta["check"] = w.state.Result(con, checked).GetScopes()
	if slot == brokerlocal.SlotDefault {
		for _, r := range w.state.CredentialStates() {
			if r.GetConnectionId() == con && r.GetSlot() == slot {
				meta["report"] = r.GetScopes()
			}
		}
	}
	for where, got := range meta {
		if !slices.Equal(got, want) {
			w.t.Errorf("%s: scopes %q, want %q", where, got, want)
		}
	}
}

// A service writes what it likes into the scopes of its answer, the tokens too. They are shown to people and stored in
// the clear, so only names the connector knows stay, and a word that there were others.
func TestScopesOfAnAnswerAreTheConnectorsOwn(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	tok := w.tokens(con, brokerlocal.SlotDefault)

	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	w.answer(fakes.HostOAuth, string(tok.Access), string(tok.Refresh), "repo "+string(tok.Refresh)+" "+code)
	done, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"repo", manifest.OtherScopes}; !slices.Equal(done.Scopes, want) {
		t.Errorf("the sign-in answers scopes %q, want %q", done.Scopes, want)
	}
	w.shows(con, brokerlocal.SlotDefault, "repo", manifest.OtherScopes)

	// The renewed token is the only one that is still good, so it stays whatever the scopes say.
	cur, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	next := canary.New("refresh")
	w.answer(fakes.HostOAuth, string(tok.Access), next, string(tok.Refresh))
	if _, err := w.oauth.Refresh(w.ctx, con, brokerlocal.SlotDefault, cur.Version); err != nil {
		t.Fatal(err)
	}
	if got := w.tokens(con, brokerlocal.SlotDefault); string(got.Refresh) != next {
		t.Fatal("the renewed token isn't stored")
	}
	w.shows(con, brokerlocal.SlotDefault, manifest.OtherScopes)
}

// A credential stored before this rule has the service's text in its row. What the broker says of it follows the rule, and
// so replaces what the gateway keeps.
func TestScopesStoredEarlierAreNotShown(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	c, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	c.Scopes = []string{"repo", canary.New("scope")}
	if _, err := w.st.CommitRotated(w.ctx, c, c.Version); err != nil {
		t.Fatal(err)
	}
	want := []string{"repo", manifest.OtherScopes}
	for _, r := range w.state.CredentialStates() {
		if r.GetConnectionId() == con && r.GetSlot() == brokerlocal.SlotDefault && !slices.Equal(r.GetScopes(), want) {
			t.Errorf("the report has scopes %q, want %q", r.GetScopes(), want)
		}
	}
	checked, err := w.state.Check(w.ctx, con, "default")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(checked.Scopes, want) {
		t.Errorf("a check answers scopes %q, want %q", checked.Scopes, want)
	}
}

// What the caller asked for by name is no news to anybody, also if a token happens to contain it.
func TestScopesNamedAtAnMCPSignInAreShown(t *testing.T) {
	const named = "read:other-product"
	w, con := notionMCPWorld(t)
	w.env.NotionMCP.ListsMore = []string{named}
	b, err := w.oauth.Begin(w.ctx, con, "mcp", []string{named}, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	w.answer(fakes.HostNotionMCP, canary.New("access")+named, canary.New("refresh"), named)
	if _, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "https://"+fakes.HostNotionMCP); err != nil {
		t.Fatal(err)
	}
	w.shows(con, "mcp", named)
}

// No list says which scopes an MCP server has. A name stays if it has the form of one and is no part of a secret.
func TestScopesOfAnMCPSignIn(t *testing.T) {
	w, con := notionMCPWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "mcp", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	access, refresh := canary.New("access"), canary.New("refresh")
	w.answer(fakes.HostNotionMCP, access, refresh, strings.Join([]string{"files:read", refresh[:4], refresh, access[:12], "x" + code, `<b>`, strings.Repeat("a", 129)}, " "))
	if _, err := w.oauth.Complete(w.ctx, con, "mcp", st, code, "https://"+fakes.HostNotionMCP); err != nil {
		t.Fatal(err)
	}
	// A short name that is a part of a token by chance ("mcp" of "mcp_...") tells nothing of it.
	w.shows(con, "mcp", "files:read", refresh[:4], manifest.OtherScopes)

	cur, err := w.st.Credential(w.ctx, con, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	next := canary.New("next")
	w.answer(fakes.HostNotionMCP, canary.New("access"), next, "files:read files:write "+refresh+" "+access)
	if _, err := w.oauth.Refresh(w.ctx, con, "mcp", cur.Version); err != nil {
		t.Fatal(err)
	}
	if got := w.tokens(con, "mcp"); string(got.Refresh) != next {
		t.Fatal("the renewed token isn't stored")
	}
	w.shows(con, "mcp", "files:read", "files:write", manifest.OtherScopes)

	// The token that a renewal replaces may still be good.
	was := string(w.tokens(con, "mcp").Access)
	w.answer(fakes.HostNotionMCP, canary.New("later"), next, "files:read "+was)
	if _, err := w.oauth.Refresh(w.ctx, con, "mcp", cur.Version+1); err != nil {
		t.Fatal(err)
	}
	w.shows(con, "mcp", "files:read", manifest.OtherScopes)
}

// The connection is disabled while the service answers a renewal. The old token may be spent then, so the new one is kept, and
// with its scopes: enabled again, the connection offers what it did before.
func TestRenewalOfAConnectionJustDisabledKeepsItsScopes(t *testing.T) {
	for name, scope := range map[string]any{"named in the answer": "repo", "not named": nil} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			con := w.connection("github", false)
			w.app(con, fakes.GitHubClient)
			before := w.connectOAuth(con).Scopes
			next := canary.New("refresh")
			same := string(w.tokens(con, brokerlocal.SlotDefault).Access) // one that the fake service knows
			b, err := json.Marshal(map[string]any{"access_token": same, "refresh_token": next, "token_type": "bearer", "expires_in": 3600, "scope": scope})
			if err != nil {
				t.Fatal(err)
			}
			w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusOK, Body: string(b), Delay: 500 * time.Millisecond})
			asked := len(w.env.Requests(fakes.HostOAuth))
			done := make(chan error, 1)
			go func() {
				_, err := w.oauth.Refresh(w.ctx, con, brokerlocal.SlotDefault, 1)
				done <- err
			}()
			for end := time.Now().Add(10 * time.Second); len(w.env.Requests(fakes.HostOAuth)) == asked; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("the renewal isn't sent")
				}
			}
			w.setStatus(con, brokerlocal.StatusDisabled)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := w.tokens(con, brokerlocal.SlotDefault); string(got.Refresh) != next {
				t.Fatal("the renewed token isn't stored")
			}
			w.setStatus(con, brokerlocal.StatusActive)
			want := []string{"repo"}
			if scope == nil {
				want = before
			}
			w.shows(con, brokerlocal.SlotDefault, want...)
		})
	}
}

func (w *world) setStatus(con, status string) {
	w.t.Helper()
	if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Status: &status}); err != nil {
		w.t.Fatal(err)
	}
}
