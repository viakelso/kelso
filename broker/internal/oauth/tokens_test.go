package oauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func TestTokensRoundTrip(t *testing.T) {
	in := Tokens{Access: []byte(canary.GitHubOAuth("a")), Refresh: []byte(canary.Refresh("a")), Type: "bearer"}
	b, err := EncodeTokens(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeTokens(b)
	if err != nil || !bytes.Equal(out.Access, in.Access) || !bytes.Equal(out.Refresh, in.Refresh) || out.Type != "bearer" {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := EncodeTokens(Tokens{}); err == nil {
		t.Fatal("no access token encoded")
	}
	if s := fmt.Sprintf("%v %+v %#v", in, in, in); canary.Contains([]byte(s)) {
		t.Fatal("Tokens printed a token")
	}
	at, err := AccessToken(store.Credential{Kind: store.KindOAuth2, Secret: store.NewSecret(b)}, "https://any.example")
	if err != nil || !bytes.Equal(at, in.Access) {
		t.Fatal("AccessToken oauth2")
	}
	const api = "https://api.example"
	pat := store.Credential{Kind: store.KindToken, Secret: store.NewSecret([]byte("pat")), Servers: []string{api}}
	if at, err := AccessToken(pat, api); err != nil || string(at) != "pat" {
		t.Fatal("AccessToken token")
	}
	if _, err := AccessToken(pat, "https://other.example"); err == nil {
		t.Fatal("a token for another server")
	}
	if _, err := AccessToken(store.Credential{Kind: store.KindApp, Secret: store.NewSecret([]byte("secret")), Servers: []string{api}}, api); err == nil {
		t.Fatal("an app secret is injectable")
	}
}

func TestAnswerFields(t *testing.T) {
	tests := []struct {
		raw  string
		n    int64
		okay bool
	}{{`3600`, 3600, true}, {`"3599"`, 3599, true}, {`0`, 0, false}, {`-5`, 0, false}, {`null`, 0, false},
		{`1e9`, 0, false}, {`"x"`, 0, false}, {``, 0, false}, {`999999999999`, 0, false}}
	for _, tc := range tests {
		n, ok := expiresIn(json.RawMessage(tc.raw))
		if n != tc.n || ok != tc.okay {
			t.Errorf("expiresIn(%s) = %d %v", tc.raw, n, ok)
		}
	}
	if got := splitScopes("repo, read:org repo  user"); !slices.Equal(got, []string{"repo", "read:org", "user"}) {
		t.Fatalf("splitScopes = %v", got)
	}
	if got := splitScopes("repo caf\u00e9 " + strings.Repeat("a", 257)); !slices.Equal(got, []string{"repo", manifest.OtherScopes}) {
		t.Fatalf("splitScopes hides that there were others: %v", got)
	}
	if errorCode("invalid_grant") != "invalid_grant" || errorCode("bad\ncode") != "unknown" ||
		errorCode("a_code_we_never_saw") != "unknown" || errorCode("") != "unknown" {
		t.Fatal("errorCode")
	}
}

func FuzzDecodeTokens(f *testing.F) {
	b, _ := EncodeTokens(Tokens{Access: []byte("a"), Refresh: []byte("r")})
	f.Add(b)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		tk, err := DecodeTokens(b)
		if err == nil && len(tk.Access) == 0 {
			t.Fatal("decoded tokens without an access token")
		}
	})
}

func FuzzTokenAnswer(f *testing.F) {
	f.Add([]byte(`{"access_token":"x","expires_in":"60","scope":"a,b"}`))
	f.Add([]byte(`{"ok":false}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var a tokenAnswer
		if json.Unmarshal(raw, &a) != nil {
			return
		}
		_, _ = expiresIn(a.ExpiresIn)
		if a.Scope == nil {
			return
		}
		for _, s := range splitScopes(*a.Scope) {
			if s == "" || len(s) > 256 {
				t.Fatal("bad scope")
			}
		}
		if c := errorCode(a.Error); c != "unknown" && !slices.Contains(knownErrors, c) {
			t.Fatal("an error code of the service's own")
		}
	})
}

// The gateway doesn't know the broker's own code for a lock. Without the mapping, a locked account would look like a broker
// that failed, and the sign-in would be tried again.
func TestLockedAccountIsLocalOnly(t *testing.T) {
	if got := grantCode(&state.ChangeError{Code: brokerlocal.CodeCeilingLocked}); got != grant.RefusalLocalOnly {
		t.Fatalf("%s, want %s", got, grant.RefusalLocalOnly)
	}
}

// Microsoft names the granted scopes by their full address, in lower case. Kept so, the gateway would find that the sign-in
// allows none of the connector's operations.
func TestGrantedScopesHaveTheManifestsNames(t *testing.T) {
	m, rec, tokenURL := tokenEndpoint(t, func(url.Values) string {
		return `{"token_type":"Bearer","access_token":"` + canary.New("microsoft") + `","scope":"https://graph.microsoft.com/mail.read https://graph.microsoft.com/user.read https://outlook.office.com/mail.read"}`
	})
	o := &manifest.OAuth{TokenURL: tokenURL, ClientAuth: "post", PKCE: "S256", Scopes: []string{"Mail.Read", "User.Read"}, ScopePrefix: "https://graph.microsoft.com/"}
	got, err := m.tokenRequest(t.Context(), rec, o, nil, testApp("app", []byte("secret")), exchange)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Mail.Read", "User.Read", "https://outlook.office.com/mail.read"}; !slices.Equal(got.scopes, want) {
		t.Errorf("%q, want %q", got.scopes, want)
	}
}
