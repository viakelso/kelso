package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// testApp is an OAuth app whose secret goes to any server.
func testApp(id string, secret []byte) app {
	return app{id: id, cred: store.Credential{Kind: store.KindOAuth2, Secret: store.NewSecret(secret)}}
}

// tokenEndpoint is a fake token endpoint that answers every request with body, and records the forms it got.
func tokenEndpoint(t *testing.T, body func(form url.Values) string) (*Manager, brokerlocal.ConnectionRecord, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, body(r.PostForm))
	}))
	t.Cleanup(srv.Close)
	tokenURL := srv.URL + "/api/oauth.v2.access"
	tg, err := netguard.ParseURL(tokenURL)
	if err != nil {
		t.Fatal(err)
	}
	rec := brokerlocal.ConnectionRecord{Fence: map[string][]brokerlocal.FenceEntry{
		brokerlocal.SlotOAuth: {brokerlocal.FenceEntryOf(tg)}}}
	m := &Manager{c: Config{HTTP: srv.Client(), UserAgent: "kelso-broker/test", Now: time.Now}, pending: map[string]pendingAuth{}}
	return m, rec, tokenURL
}

func userVariant(tokenURL string) *manifest.OAuth {
	return &manifest.OAuth{TokenURL: tokenURL, ClientAuth: "post", PKCE: "S256", Scopes: []string{"im:history"},
		ScopeParam: manifest.ScopeParamUser, TokenAt: manifest.TokenAtUser}
}

var exchange = url.Values{"grant_type": {"authorization_code"}, "code": {"c"}}

// TestUserTokenAt: a user variant keeps the token under authed_user, never the bot token next to it; an answer
// without the declared token is refused, and neither token reaches an error.
func TestUserTokenAt(t *testing.T) {
	bot, user := canary.SlackBot("bot"), canary.SlackUser("user")
	both := func(url.Values) string {
		b, _ := json.Marshal(map[string]any{"ok": true, "access_token": bot, "token_type": "bot", "scope": "chat:write",
			"authed_user": map[string]any{"id": "U1", "access_token": user, "token_type": "user", "scope": "im:history,search:read"}})
		return string(b)
	}
	m, rec, tu := tokenEndpoint(t, both)
	is, err := m.tokenRequest(context.Background(), rec, userVariant(tu), nil, testApp("a", []byte("s")), exchange)
	if err != nil {
		t.Fatal(err)
	}
	if string(is.tokens.Access) != user || is.tokens.Type != "user" || strings.Join(is.scopes, " ") != "im:history search:read" {
		t.Fatalf("kept %+v scopes %v, want the user token and its scopes", is.tokens.Type, is.scopes)
	}
	if s := fmt.Sprintf("%v %+v", is, is.tokens); strings.Contains(s, bot) {
		t.Fatal("the bot token was kept")
	}
	// A bot variant (top level) of the same answer keeps the bot token, as before.
	top := *userVariant(tu)
	top.ScopeParam, top.TokenAt = "", ""
	if is, err := m.tokenRequest(context.Background(), rec, &top, nil, testApp("a", []byte("s")), exchange); err != nil ||
		string(is.tokens.Access) != bot {
		t.Fatalf("top level: %v", err)
	}

	for name, body := range map[string]string{
		"no authed_user":       `{"ok":true,"access_token":"` + bot + `"}`,
		"authed_user no token": `{"ok":true,"access_token":"` + bot + `","authed_user":{"id":"U1"}}`,
		"ok false":             `{"ok":false,"error":"invalid_code","authed_user":{"access_token":"` + user + `"}}`,
		"not json":             `{"ok":true,"authed_user":{"access_token":"` + user + `"`,
		"authed_user wrong":    `{"ok":true,"authed_user":"` + user + `"}`,
	} {
		m, rec, tu := tokenEndpoint(t, func(url.Values) string { return body })
		_, err := m.tokenRequest(context.Background(), rec, userVariant(tu), nil, testApp("a", []byte("s")), exchange)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if !errors.Is(err, ErrRefused) && !errors.Is(err, ErrTransport) {
			t.Fatalf("%s: %v", name, err)
		}
		canary.AssertAbsent(t, name, []byte(err.Error()))
	}

	// A refresh answers the refreshed token at the top level, also for a user variant.
	m, rec, tu = tokenEndpoint(t, func(f url.Values) string {
		if f.Get("grant_type") != "refresh_token" {
			return `{"ok":false,"error":"invalid_grant"}`
		}
		return `{"ok":true,"access_token":"` + user + `","token_type":"user","refresh_token":"` + canary.Refresh("r") + `","expires_in":43200}`
	})
	is, err = m.tokenRequest(context.Background(), rec, userVariant(tu), nil, testApp("a", []byte("s")),
		url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"r"}})
	if err != nil || string(is.tokens.Access) != user {
		t.Fatalf("refresh: %v", err)
	}
}

// An answer that names no scope is not one that says nothing about them (RFC 6749 5.1: then they are the requested
// ones, and at a renewal the previous ones). null says nothing, as in the broker protocol's JSON form.
func TestAnswerScopes(t *testing.T) {
	asked := []string{"repo"}
	for body, want := range map[string][]string{
		``:                      asked,
		`,"scope":null`:         asked,
		`,"scope":""`:           {},
		`,"scope":" "`:          {},
		`,"scope":"read,write"`: {"read", "write"},
	} {
		m, rec, tu := tokenEndpoint(t, func(url.Values) string {
			return `{"access_token":"` + canary.GitHubOAuth("a") + `"` + body + `}`
		})
		top := *userVariant(tu)
		top.ScopeParam, top.TokenAt = "", ""
		is, err := m.tokenRequest(context.Background(), rec, &top, nil, testApp("a", []byte("s")), exchange)
		if err != nil {
			t.Fatal(err)
		}
		if got := is.grantedOr(asked); got == nil || !slices.Equal(got, want) {
			t.Errorf("%s: %#v, want %#v", body, got, want)
		}
	}
	for _, scope := range []string{`7`, `["repo"]`, `{}`} { // malformed: not taken for an answer that says nothing
		m, rec, tu := tokenEndpoint(t, func(url.Values) string {
			return `{"access_token":"` + canary.GitHubOAuth("a") + `","scope":` + scope + `}`
		})
		top := *userVariant(tu)
		top.ScopeParam, top.TokenAt = "", ""
		if _, err := m.tokenRequest(context.Background(), rec, &top, nil, testApp("a", []byte("s")), exchange); !errors.Is(err, ErrTransport) {
			t.Errorf("scope %s: %v", scope, err)
		}
	}
	if got := (issued{}).grantedOr([]string{}); got == nil {
		t.Error("a renewal that names no scopes forgets that none were granted")
	}
}

func TestChooseVariant(t *testing.T) {
	bot := &manifest.OAuth{Scopes: []string{"channels:history", "chat:write"}}
	usr := &manifest.OAuth{Scopes: []string{"channels:history", "im:history", "search:read"}, ScopeParam: manifest.ScopeParamUser,
		TokenAt: manifest.TokenAtUser}
	m := manifest.Manifest{Auth: manifest.Auth{Variants: []manifest.AuthVariant{
		{ID: "oauth_app", Kind: manifest.AuthOAuth2, OAuth: bot},
		{ID: "token", Kind: manifest.AuthBearer},
		{ID: "oauth_user", Kind: manifest.AuthOAuth2, OAuth: usr},
	}}}
	for _, tc := range []struct {
		name   string
		scopes []string
		want   *manifest.OAuth
		id     string
		ok     bool
	}{
		{"", nil, bot, "oauth_app", true},
		{"", []string{"channels:history"}, bot, "oauth_app", true},
		{"", []string{"channels:history", "im:history"}, usr, "oauth_user", true},
		{"", []string{"search:read"}, usr, "oauth_user", true},
		{"", []string{"chat:write", "im:history"}, bot, "oauth_app", true},    // no variant holds both: the first, whose check then refuses
		{"oauth_user", []string{"channels:history"}, usr, "oauth_user", true}, // named: a user token for shared scopes
		{"oauth_user", nil, usr, "oauth_user", true},
		{"oauth_app", []string{"im:history"}, bot, "oauth_app", true}, // named: Begin's scope check refuses im:history
		{"token", nil, nil, "token", false},                           // not an oauth2 variant
		{"nope", nil, nil, "nope", false},
	} {
		id, o, ok := chooseVariant(m, tc.name, tc.scopes, bot)
		if o != tc.want || id != tc.id || ok != tc.ok {
			t.Errorf("%q %v: variant %q ok %v", tc.name, tc.scopes, id, ok)
		}
	}
	if scopeParam(usr) != "user_scope" || scopeParam(bot) != "scope" {
		t.Fatal("scopeParam")
	}
}

func TestOnlyTheConnectorsOwnScopesAreNamed(t *testing.T) {
	m := manifest.Manifest{Auth: manifest.Auth{Variants: []manifest.AuthVariant{{}, {OAuth: &manifest.OAuth{Scopes: []string{"chat:write"}}}}}}
	if got := m.ShownScopes([]string{"chat:write", "text-of-the-service"}); !slices.Equal(got, []string{"chat:write", "others"}) {
		t.Fatalf("%q", got)
	}
}

// A token that holds what only another kind asks for is wider than the choice, at every service: a read-only sign-in that
// comes back with the write scope isn't kept. A scope no kind lists, or one another token of the service has, says nothing.
func TestTokenBeyondTheChosenKind(t *testing.T) {
	oauthOf := func(scopes ...string) *manifest.OAuth { return &manifest.OAuth{Scopes: scopes} }
	full, read, user := oauthOf("read", "read,write"), oauthOf("read"), userVariant("https://x.test/token")
	m := manifest.Manifest{Auth: manifest.Auth{Variants: []manifest.AuthVariant{{ID: "full", OAuth: full}, {ID: "token"}, {ID: "read", OAuth: read}, {ID: "user", OAuth: user}}}}
	for _, tc := range []struct {
		name    string
		o       *manifest.OAuth
		granted []string
		want    []string
	}{
		{"read-only, granted write", read, []string{"read", "write"}, []string{"write"}},
		{"read-only", read, []string{"read"}, nil},
		{"full", full, []string{"read", "write"}, nil},
		{"unknown scope", read, []string{"read", "profile"}, nil},
		{"a user token's scope", read, []string{"read", "im:history"}, nil},
		{"user token, any other scope", user, []string{"im:history", "search:read"}, []string{"search:read"}},
		{"scopes not known", read, nil, nil},
	} {
		if got := beyondVariant(m, tc.o, tc.granted); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
