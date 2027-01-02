package outbound_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	apimanifests "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	googleProfile  = "https://gmail.googleapis.com/gmail/v1/users/me/profile"
	googleMessages = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
	googleSend     = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
	googleCalList  = "https://www.googleapis.com/calendar/v3/users/me/calendarList"
)

// googleRestricted are the scopes Google restricts: one of them puts the whole app under its yearly assessment.
var googleRestricted = []string{fakes.ScopeGmailRead, fakes.ScopeGmailModify, fakes.ScopeDriveRead, fakes.ScopeDrive}

// googleManifest is the first-party Google manifest with only the sign-ins' endpoints moved to the fake authorization
// server, so the scopes, the identity probe and the fence under test are the ones kelso ships.
func googleManifest(t *testing.T, replace ...string) *state.Manifests {
	t.Helper()
	mf, err := apimanifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	m.ProviderRules = nil // these tests use the API on any day; provider_rule_test.go has the rules
	token := "https://" + fakes.HostOAuth + fakes.OAuthTokenPath
	for _, v := range m.Auth.Variants {
		v.OAuth.AuthorizeURL, v.OAuth.TokenURL = "https://"+fakes.HostOAuth+fakes.OAuthAuthorizePath, token
	}
	m.Fence[brokerlocal.SlotOAuth] = []string{token}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: []byte(strings.NewReplacer(replace...).Replace(string(b)))}})
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// Google's narrower sign-ins ask for exactly their scopes, reach the same account, and the token does what they say and
// no more. Each client may ask for its own sign-in's scopes only, as an app registered for it: a scope too many ends in
// invalid_scope.
func TestGoogleNarrowSignIns(t *testing.T) {
	for _, tc := range []struct {
		variant      string
		scopes       []string
		works, fails []string
	}{
		{"oauth_calendar_send", []string{fakes.ScopeGmailSend, fakes.ScopeCalendarEvents, fakes.ScopeCalendarListRead,
			fakes.ScopeOpenID, fakes.ScopeEmail}, []string{googleCalList}, []string{googleMessages, googleProfile}},
		{"oauth_mail_files", []string{fakes.ScopeGmailRead, fakes.ScopeGmailModify, fakes.ScopeDriveRead, fakes.ScopeDrive,
			fakes.ScopeOpenID, fakes.ScopeEmail}, []string{googleMessages, googleProfile}, []string{googleCalList}},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			w := newWorldManifests(t, googleManifest(t))
			client := fakes.GoogleClient
			client.ID, client.Scopes = "kelso-test-"+tc.variant, tc.scopes
			w.env.OAuth.Register(client)
			con := w.connection("google", false)
			w.app(con, client)
			w.env.OAuth.AccessTTL = 30 * time.Second // renewed before its first use
			b, err := w.oauth.Begin(w.ctx, con, "", nil, tc.variant, state.SourceTunnel)
			if err != nil {
				t.Fatal(err)
			}
			q, _ := url.ParseQuery(strings.SplitN(b.AuthorizeURL, "?", 2)[1])
			if got := strings.Fields(q.Get("scope")); !sameSet(got, tc.scopes) || q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
				t.Fatalf("authorize url %s", b.AuthorizeURL)
			}
			code, st := w.consent(b.AuthorizeURL)
			c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
			if err != nil || c.Account.ID != fakes.GoogleSub(fakes.GmailAddress) || c.Account.ActsAs != strings.ToLower(fakes.GmailAddress) || !sameSet(c.Scopes, tc.scopes) {
				t.Fatalf("complete: %+v %v", c, err)
			}
			w.env.OAuth.AccessTTL = time.Hour
			before, _ := stored(t, w, con)
			for _, u := range tc.works {
				if r := w.call(con, "http.raw", httpReq{method: http.MethodGet, url: u}, manifest.KindRead); r.Frame.GetHttp().GetStatus() != http.StatusOK {
					t.Errorf("GET %s: %s %s %d", u, r.Frame.GetStatus(), r.Frame.GetRefusal(), r.Frame.GetHttp().GetStatus())
				}
			}
			for _, u := range tc.fails {
				if r := w.call(con, "http.raw", httpReq{method: http.MethodGet, url: u}, manifest.KindRead); r.Frame.GetHttp().GetStatus() != http.StatusForbidden {
					t.Errorf("GET %s with too narrow a token: %s %d", u, r.Frame.GetStatus(), r.Frame.GetHttp().GetStatus())
				}
			}
			// Both send mail: gmail.modify covers gmail.send.
			mail := httpReq{method: http.MethodPost, url: googleSend, header: http.Header{"Content-Type": {"application/json"}},
				body: []byte(`{"raw":"` + base64.RawURLEncoding.EncodeToString([]byte("To: bob@example.com\r\nSubject: hi\r\n\r\nhello\r\n")) + `"}`)}
			if r := w.call(con, "google.message.send@1", mail, manifest.KindWrite, grant.EffectOutward); r.Frame.GetHttp().GetStatus() != http.StatusOK {
				t.Errorf("send: %s %s %d", r.Frame.GetStatus(), r.Frame.GetRefusal(), r.Frame.GetHttp().GetStatus())
			}
			after, _ := stored(t, w, con)
			if after.Version != before.Version+1 || !sameSet(after.Scopes, tc.scopes) {
				t.Errorf("the renewal: version %d after %d, scopes %v", after.Version, before.Version, after.Scopes)
			}
			if c, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); err != nil || c.Account.ID != fakes.GoogleSub(fakes.GmailAddress) {
				t.Errorf("check: %+v %v", c, err)
			}

			// A scope of the other sign-in is refused under this one, before anyone is sent to Google.
			other := fakes.ScopeCalendarEvents
			if tc.variant == "oauth_calendar_send" {
				other = fakes.ScopeGmailRead
			}
			if _, err := w.oauth.Begin(w.ctx, con, "", []string{other}, tc.variant, state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch {
				t.Errorf("a scope beyond the sign-in: %v", err)
			}
		})
	}
}

// An answer without the sub names the account by its address only. It is refused: a new connection would get an address
// as its id, and one from before the sub would pass its check and keep the address.
func TestGoogleAccountNeedsItsSub(t *testing.T) {
	w := newWorldManifests(t, googleManifest(t))
	address := strings.ToLower(fakes.GmailAddress)
	con := w.connection("google", false)
	noSub := func() {
		w.env.Inject(fakes.HostUserinfo, fakes.Fault{Status: http.StatusOK, Body: `{"email":"` + address + `","email_verified":true}`})
	}
	noSub()
	if c, err := w.token(con, fakes.GmailToken); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
		t.Fatalf("a credential: %+v %v", c.Account, err)
	}
	if _, err := w.token(con, fakes.GmailToken); err != nil {
		t.Fatal(err)
	}
	if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Account: &address}); err != nil {
		t.Fatal(err)
	}
	noSub()
	if c, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
		t.Errorf("a check of a connection from before: %+v %v", c.Account, err)
	}
	if c, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); err != nil || c.Account.ID != fakes.GoogleSub(fakes.GmailAddress) || c.AccountWas != address {
		t.Errorf("the next check: %+v %v", c, err)
	}
}

// The pin is a sub and the earlier pin an address. An answer in which one has the form of the other is refused, or an
// account could take the place of another one.
func TestGoogleIDsKeepTheirForm(t *testing.T) {
	w := newWorldManifests(t, googleManifest(t))
	con := w.connection("google", false)
	for name, body := range map[string]string{
		"an address as the sub": `{"sub":"ann@example.com","email":"bob@example.com","email_verified":true}`,
		"a sub as the address":  `{"sub":"1100","email":"2200","email_verified":true}`,
	} {
		w.env.Inject(fakes.HostUserinfo, fakes.Fault{Status: http.StatusOK, Body: body})
		if c, err := w.token(con, fakes.GmailToken); state.Code(err) != brokerlocal.CodeAccountProbeFailed {
			t.Errorf("%s: %+v %v", name, c.Account, err)
		}
	}
}

// The guide's way to both parts through two apps (docs/setup/google.md): the broker refuses the account to a second
// connection until its operator allows that one, then each connection works and renews within its own sign-in. The setting
// covers the one connection only.
func TestGoogleTwoNarrowConnections(t *testing.T) {
	w := newWorldManifests(t, googleManifest(t))
	w.env.OAuth.AccessTTL = 30 * time.Second // renewed before its first use
	add := func() string {
		t.Helper()
		con := w.connection("google", false)
		client := fakes.GoogleClient
		client.ID = "kelso-test-" + con
		w.env.OAuth.Register(client)
		w.app(con, client)
		return con
	}
	signIn := func(con, variant string) error {
		t.Helper()
		b, err := w.oauth.Begin(w.ctx, con, "", nil, variant, state.SourceTunnel)
		if err != nil {
			t.Fatal(err)
		}
		code, st := w.consent(b.AuthorizeURL)
		_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
		return err
	}
	status := func(con, u string) int32 {
		t.Helper()
		return int32(w.call(con, "http.raw", httpReq{method: http.MethodGet, url: u}, manifest.KindRead).Frame.GetHttp().GetStatus())
	}
	calendar, mail, third := add(), add(), add()
	if err := signIn(calendar, "oauth_calendar_send"); err != nil {
		t.Fatal(err)
	}
	if err := signIn(mail, "oauth_mail_files"); refusal(err) != grant.RefusalAccountPinnedElsewhere {
		t.Fatalf("a second connection to the account: %v", err)
	}
	if _, err := w.state.Check(w.ctx, mail, brokerlocal.SlotDefault); err == nil {
		t.Fatal("the refused sign-in left a credential")
	}
	allow := true
	if _, err := w.state.LocalEditConnection(w.ctx, mail, state.LocalEdit{AllowSharedAccount: &allow}); err != nil {
		t.Fatal(err)
	}
	if err := signIn(mail, "oauth_mail_files"); err != nil {
		t.Fatalf("after the operator allowed it: %v", err)
	}
	if err := signIn(third, "oauth_mail_files"); refusal(err) != grant.RefusalAccountPinnedElsewhere {
		t.Errorf("a connection the operator didn't allow: %v", err)
	}
	for _, c := range []struct {
		con, url string
		want     int32
	}{
		{calendar, googleCalList, http.StatusOK}, {calendar, googleMessages, http.StatusForbidden},
		{mail, googleMessages, http.StatusOK}, {mail, googleCalList, http.StatusForbidden},
	} {
		if got := status(c.con, c.url); got != c.want {
			t.Errorf("%s GET %s: %d, want %d", c.con, c.url, got, c.want)
		}
	}
}

// The calendar and sending sign-in holds no restricted scope, and one that names no variant runs the full one, as before.
func TestGoogleSignInScopes(t *testing.T) {
	w := newWorldManifests(t, googleManifest(t))
	con := w.connection("google", false)
	w.app(con, fakes.GoogleClient)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "oauth_calendar_send", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range googleRestricted {
		if slices.Contains(b.Scopes, s) {
			t.Errorf("oauth_calendar_send asks for the restricted scope %s", s)
		}
	}
	for _, scopes := range [][]string{nil, {fakes.ScopeCalendarEvents}} {
		b, err = w.oauth.Begin(w.ctx, con, "", scopes, "", state.SourceTunnel)
		if err != nil {
			t.Fatal(err)
		}
		if scopes == nil && !sameSet(b.Scopes, fakes.GoogleClient.Scopes) || scopes != nil && !sameSet(b.Scopes, scopes) {
			t.Errorf("without a variant, scopes %v: asked for %v", scopes, b.Scopes)
		}
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
