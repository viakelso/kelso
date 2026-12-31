package oauth

import (
	"context"
	"net/url"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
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
		if got := p.agreed(store.App{Client: tc.signed}, []string{"repo"}); (got != nil) != tc.agreed {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}
