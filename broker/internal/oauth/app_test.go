package oauth

import (
	"context"
	"net/url"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Slack names its app in the answer, also of a user token, which stands in a part of its own. Another service's field of
// that name says nothing, and a text that is no app id isn't kept.
func TestServiceNamesTheApp(t *testing.T) {
	for _, tc := range []struct{ connector, id, want string }{
		{"slack", "A0KELSOAPP", "A0KELSOAPP"},
		{"slack", "xoxb-not-an-id", ""},
		{"slack", "", ""},
		{"github", "A0KELSOAPP", ""},
	} {
		m, rec, tokenURL := tokenEndpoint(t, func(url.Values) string {
			return `{"ok":true,"app_id":"` + tc.id + `","access_token":"b","authed_user":{"access_token":"u","app_id":"A0OTHER"}}`
		})
		rec.Connector = tc.connector
		bot := *userVariant(tokenURL)
		bot.TokenAt, bot.ScopeParam = "", ""
		for name, o := range map[string]func() (issued, error){
			"user": func() (issued, error) {
				return m.tokenRequest(context.Background(), rec, userVariant(tokenURL), nil, testApp("client-1", []byte("s")), url.Values{"grant_type": {"authorization_code"}})
			},
			"bot": func() (issued, error) {
				return m.tokenRequest(context.Background(), rec, &bot, nil, testApp("client-1", []byte("s")), url.Values{"grant_type": {"authorization_code"}})
			},
		} {
			is, err := o()
			if err != nil {
				t.Fatal(err)
			}
			if want := (store.App{Client: "client-1", ID: tc.want}); is.app != want {
				t.Errorf("%s, %s token, app_id %q: %+v, want %+v", tc.connector, name, tc.id, is.app, want)
			}
		}
	}
}

// Consents outlive a renewal only while it shows the app the person agreed to.
func TestRenewedByAnotherApp(t *testing.T) {
	consents := []store.Consent{{Consumer: store.Workspace}}
	for _, tc := range []struct {
		name          string
		had, used, id store.App
		kept          int
	}{
		{"the same", store.App{Client: "c", ID: "A1"}, store.App{Client: "c", ID: "A1"}, store.App{Client: "c", ID: "A1"}, 1},
		{"an answer without the app", store.App{Client: "c", ID: "A1"}, store.App{Client: "c"}, store.App{Client: "c", ID: "A1"}, 1},
		{"the service names it now", store.App{Client: "c"}, store.App{Client: "c", ID: "A1"}, store.App{Client: "c", ID: "A1"}, 1},
		{"another client", store.App{Client: "c", ID: "A1"}, store.App{Client: "d"}, store.App{Client: "d"}, 0},
		{"another app", store.App{Client: "c", ID: "A1"}, store.App{Client: "c", ID: "A2"}, store.App{Client: "c", ID: "A2"}, 0},
	} {
		app, kept := renewedApp(store.Credential{App: &tc.had, Consents: consents}, tc.used)
		if *app != tc.id || len(kept) != tc.kept {
			t.Errorf("%s: %+v with %d consents, want %+v with %d", tc.name, *app, len(kept), tc.id, tc.kept)
		}
	}
}

// A sign-in that ends with another client than the one the person was asked about brings no consent, as when the connection's
// app is replaced while the code is exchanged. Nor does one of which nobody knows for whom it was.
func TestConsentIsForTheClientAsked(t *testing.T) {
	for _, tc := range []struct {
		name          string
		consumer      store.Consumer
		asked, signed string
		agreed        bool
	}{
		{"the client asked", store.Workspace, "client-1", "client-1", true},
		{"another client", store.Workspace, "client-1", "client-2", false},
		{"nobody known", store.Consumer{}, "client-1", "client-1", false},
	} {
		p := pendingAuth{consumer: tc.consumer, clientID: tc.asked, consent: 1}
		if got := p.agreed(store.App{Client: tc.signed}, []string{"repo"}, func(string) bool { return false }); (got != nil) != tc.agreed {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// A scope that the service adds is the product's only if no other sign-in can have brought it: a service may remember what the
// same person granted the app through another connection. A renewal that names more is judged alike.
func TestWhoseAnAddedScopeIs(t *testing.T) {
	m := manifest.Manifest{}
	m.Auth.Variants = []manifest.AuthVariant{{OAuth: &manifest.OAuth{Scopes: []string{"read", "write"}}}}
	const others = manifest.OtherScopes
	for name, tc := range map[string]struct {
		client        *Client
		granted, want []string
	}{
		"shared app, one a sign-in can ask for": {nil, []string{"read", "write"}, []string{"read"}},
		"shared app, one kelso doesn't name":    {nil, []string{"read", others}, []string{"read", others}},
		"a client of its own":                   {&Client{ID: "c"}, []string{"read", "write", others}, []string{"read", "write", others}},
		"an MCP server's, with the shared app":  {&Client{ID: "c", App: true}, []string{"read", "write", others}, []string{"read"}},
	} {
		mine := ownScopes(m, tc.client)
		p := pendingAuth{consumer: store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}, clientID: "c", consent: 1, scopes: []string{"read"}}
		if got := p.agreed(store.App{Client: "c"}, tc.granted, mine); !slices.Equal(got.Scopes, tc.want) {
			t.Errorf("%s: %q, want %q", name, got.Scopes, tc.want)
		}
		had := []store.Consent{{Scopes: []string{"read"}}}
		if got := renewedScopes(had, tc.granted, mine)[0].Scopes; !slices.Equal(got, tc.want) {
			t.Errorf("%s, at a renewal: %q, want %q", name, got, tc.want)
		}
		if len(had[0].Scopes) != 1 {
			t.Errorf("%s: the credential in use changed", name)
		}
	}
	// Where the connector's MCP server uses the shared app too, a sign-in there can have asked for what the manifest doesn't name.
	for client, own := range map[string]bool{"": true, manifest.MCPClientApp: false} {
		m := m
		m.MCP = manifest.MCPServers{{Client: client}}
		if got := ownScopes(m, nil)(others); got != own {
			t.Errorf("a scope the manifest doesn't name, MCP client %q: its own %v", client, got)
		}
	}

	// A sign-in at an MCP server that says nothing of scopes asks for none by name. The answer is no more its own for that.
	planner := store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}
	for name, tc := range map[string]struct {
		client  *Client
		whose   store.Consumer
		granted []string
		may     bool
	}{
		"the shared app, for a product":           {&Client{ID: "c", App: true}, planner, []string{"read"}, false},
		"the shared app, for the workspace":       {&Client{ID: "c", App: true}, store.Workspace, []string{"read"}, true},
		"a client of its own, for a product":      {&Client{ID: "c"}, planner, []string{"read"}, true},
		"the shared app, and nobody names scopes": {&Client{ID: "c", App: true}, planner, nil, true},
	} {
		mine := ownScopes(m, tc.client)
		p := pendingAuth{consumer: tc.whose, clientID: "c", consent: 1}
		for when, c := range map[string]store.Consent{
			"sign-in": *p.agreed(store.App{Client: "c"}, tc.granted, mine),
			"renewal": renewedScopes([]store.Consent{{Consumer: tc.whose}}, tc.granted, mine)[0],
		} {
			who := appuse.Consumer{Kind: c.Consumer.Kind, ID: c.Consumer.ID}
			got := appuse.Decide(appuse.Credential{Scopes: tc.granted, Entries: []appuse.Entry{{Consumer: who,
				Scopes: brokerlocal.ScopesOf(c.Scopes, c.NoScopes)}}}, who, appuse.Use{Free: true}, appuse.Host{Read: true}, appuse.Hosted)
			if (got == appuse.Permitted) != tc.may {
				t.Errorf("%s, no scopes asked for, at the %s: %q for %+v", name, when, got, c)
			}
		}
	}
	had := []store.Consent{{Scopes: []string{"read", "write"}}, {NoScopes: true}}
	got := renewedScopes(had, []string{"read"}, ownScopes(m, nil))
	if !slices.Equal(got[0].Scopes, had[0].Scopes) || !got[1].NoScopes || len(got[1].Scopes) != 0 {
		t.Errorf("a renewal that names fewer took a consent away, or gave one: %+v", got)
	}
}

// twoSecrets is a host that replaces the secret of its app.
type twoSecrets struct {
	HostApps
	servers []string
}

func (a twoSecrets) Use(context.Context, string, string) ([]store.Credential, error) {
	var out []store.Credential
	for _, s := range []string{"present-secret", "former-secret"} {
		out = append(out, store.Credential{Slot: brokerlocal.SlotApp, Kind: store.KindApp, ClientID: "client-1", Secret: store.NewSecret([]byte(s)), Servers: a.servers})
	}
	return out, nil
}

func (twoSecrets) NoUse(string, string, string) {}

// The secret that the service refused was sent to it, so a scope that repeats it is withheld as well.
func TestARefusedSecretIsNoScope(t *testing.T) {
	m, rec, _ := tokenEndpoint(t, func(url.Values) string { return "" })
	m.c.Apps = twoSecrets{servers: rec.Servers(brokerlocal.SlotApp, nil)}
	var tried int
	is, err := m.withApp(context.Background(), rec, brokerlocal.SlotDefault, "client-1", func(app) (issued, error) {
		if tried++; tried == 1 {
			return issued{}, &refusedError{code: "invalid_client"}
		}
		return issued{}, nil
	})
	if err != nil || tried != 2 {
		t.Fatalf("%d requests, %v", tried, err)
	}
	if got := is.shownScopes(manifest.Manifest{}, true, nil, []string{"present-secret", "read"}); !slices.Equal(got, []string{"read", manifest.OtherScopes}) {
		t.Errorf("scopes %v", got)
	}
}
