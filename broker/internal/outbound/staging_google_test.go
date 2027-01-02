package outbound_test

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

const googleFiles = "https://www.googleapis.com/drive/v3/files?pageSize=10"

// googleStagingWorld is a managed store whose product has its own Google app.
func googleStagingWorld(t *testing.T, opts ...option) *hostWorld {
	t.Helper()
	return googleStagingWorldOf(t, googleManifest(t), opts...)
}

func googleStagingWorldOf(t *testing.T, ms *state.Manifests, opts ...option) *hostWorld {
	t.Helper()
	w := newHostWorldManifests(t, ms, nil, nil, opts...)
	_, err := w.state.LocalEditSettings(w.ctx, func(settings *brokerlocal.BrokerSettings) bool {
		settings.CreationCap.Access = brokerlocal.AccessReadWrite
		return true
	})
	must(t, err)
	_, err = w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}})
	must(t, err)
	_, err = w.apps.SetSecret(w.ctx, "google", fakes.GoogleClient.ID, managingApp, []string{"https://" + fakes.HostOAuth}, []byte(fakes.GoogleClient.Secret))
	must(t, err)
	return w
}

func (w *hostWorld) googleAction(variant, session string) *brokerv1.CredentialAction {
	w.t.Helper()
	ceiling := brokerlocal.DefaultCreationCap()
	ceiling.Access = brokerlocal.AccessReadWrite
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "google", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Ceiling: &ceiling})
	must(w.t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Authorization = variant
	return a
}

func (w *hostWorld) googleReconnect(con, variant, session string) *brokerv1.CredentialAction {
	a := stageAction(con, session)
	a.StagingBegin.Reconnect, a.StagingBegin.Authorization = con, variant
	return a
}

// exchange lets the person consent and hands the code back, whatever the outcome. before runs between the two.
func (w *hostWorld) exchange(a *brokerv1.CredentialAction, before func()) *brokerv1.ExecResult {
	w.t.Helper()
	begun := stagedResult(w.t, w.stagingCall(a), "begun")
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	before()
	a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
	return w.stagingCall(a)
}

func (w *hostWorld) activated(a *brokerv1.CredentialAction) *brokerv1.StagingResult {
	w.t.Helper()
	return stagedResult(w.t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
}

func (w *hostWorld) googleGet(con, op, u string) verify.Result {
	return w.call(con, op, httpReq{method: http.MethodGet, url: u}, "read")
}

func (w *hostWorld) googleSend(con string) verify.Result {
	return w.call(con, "google.message.send@1", httpReq{method: http.MethodPost, url: googleSend, header: http.Header{"Content-Type": {"application/json"}},
		body: []byte(`{"raw":"` + base64.RawURLEncoding.EncodeToString([]byte("To: bob@example.com\r\nSubject: hi\r\n\r\nhello\r\n")) + `"}`)}, "write", grant.EffectOutward)
}

// answered requires that the service got the call and gave this status.
func answered(t *testing.T, what string, r verify.Result, status uint32) {
	t.Helper()
	if r.Frame.GetStatus() != brokerv1.ExecResult_OK || r.Frame.GetHttp().GetStatus() != status {
		t.Errorf("%s: %s %q, HTTP %d, want %d", what, r.Frame.GetStatus(), r.Frame.GetRefusal(), r.Frame.GetHttp().GetStatus(), status)
	}
}

func googleScopes(t *testing.T, variant string) []string {
	t.Helper()
	ms := googleManifest(t)
	m, ok := ms.Get("google", 1)
	if !ok {
		t.Fatal("no Google manifest")
	}
	for _, v := range m.Manifest.Auth.Variants {
		if v.ID == variant {
			return v.OAuth.Scopes
		}
	}
	t.Fatalf("no authorization %s", variant)
	return nil
}

var googleVariants = []struct {
	id           string
	works, fails []string // operations, by googleCalls
}{
	{"oauth_calendar_send", []string{"calendars", "send"}, []string{"messages", "files"}},
	{"oauth_mail_files", []string{"messages", "files", "send"}, []string{"calendars"}},
	{"oauth_app", []string{"calendars", "messages", "files", "send"}, nil},
}

func (w *hostWorld) googleCall(con, name string) verify.Result {
	w.t.Helper()
	switch name {
	case "calendars":
		return w.googleGet(con, "google.calendar.list@1", googleCalList)
	case "messages":
		return w.googleGet(con, "google.message.list@1", googleMessages)
	case "files":
		return w.googleGet(con, "google.drive.file.search@1", googleFiles)
	case "send":
		return w.googleSend(con)
	}
	w.t.Fatalf("no call %s", name)
	return verify.Result{}
}

// Each of Google's sign-ins gives nothing before its activation, and then exactly what it is for, also if the broker restarted
// in between.
func TestGoogleStagingIsUnusableUntilActivation(t *testing.T) {
	for _, v := range googleVariants {
		t.Run(v.id, func(t *testing.T) {
			w := googleStagingWorld(t)
			a := w.googleAction(v.id, "cse_google")
			con := a.Staging.Connection
			begun := stagedResult(t, w.stagingCall(a), "begun")
			u, err := url.Parse(begun.Oauth.AuthorizeUrl)
			must(t, err)
			q := u.Query()
			if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" || q.Has("include_granted_scopes") || !sameSet(strings.Fields(q.Get("scope")), googleScopes(t, v.id)) {
				t.Fatal("the authorization asks for something else than this sign-in with lasting access")
			}
			staged := w.stage(a)
			if staged.Account == nil || staged.Account.Id != fakes.GoogleSub(fakes.GmailAddress) || !staged.Account.GetSteady() || !sameSet(staged.Account.Scopes, googleScopes(t, v.id)) {
				t.Fatal("staging lost Google's sub or the granted rights")
			}
			n := len(w.env.Requests(""))
			for _, name := range append(v.works, v.fails...) {
				if r := w.googleCall(con, name); r.Frame.GetStatus() == brokerv1.ExecResult_OK {
					t.Errorf("%s before the activation", name)
				}
			}
			if _, err := w.st.Credential(w.ctx, con, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("staging stored a live credential: %v", err)
			}
			if len(w.env.Requests("")) != n {
				t.Fatal("a staged credential reached Google")
			}
			activate := nextStageAction(a, grant.OpStagingActivate)
			got, err := w.newStagingManager(nil, nil).ExecStaging(w.ctx, w.stagingUnsigned(activate), activate)
			must(t, err)
			if got.Status != "activated" || !proto.Equal(got.Account, staged.Account) {
				t.Fatal("a restart lost the staged account")
			}
			for _, name := range v.works {
				answered(t, name, w.googleCall(con, name), http.StatusOK)
			}
			for _, name := range v.fails {
				answered(t, name, w.googleCall(con, name), http.StatusForbidden)
			}
		})
	}
}

func TestGoogleStagingDropIsFinal(t *testing.T) {
	for _, v := range googleVariants {
		t.Run(v.id, func(t *testing.T) {
			w := googleStagingWorld(t)
			a := w.googleAction(v.id, "cse_google_drop")
			w.stage(a)
			stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingDrop)), "dropped")
			later := nextStageAction(a, grant.OpStagingActivate)
			got, err := w.newStagingManager(nil, nil).ExecStaging(w.ctx, w.stagingUnsigned(later), later)
			must(t, err)
			if got.Status != "dropped" || got.Account != nil {
				t.Fatal("a restart revived the dropped sign-in")
			}
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("drop left a live credential: %v", err)
			}
		})
	}
}

// An address can become somebody else's, so a reconnection compares the sub: the same one may come with a new address, and the
// same address with another one is another account.
func TestGoogleStagingReconnectGoesByTheSub(t *testing.T) {
	for _, v := range googleVariants {
		t.Run(v.id, func(t *testing.T) {
			w := googleStagingWorld(t)
			a := w.googleAction(v.id, "cse_google_first")
			con := a.Staging.Connection
			w.stage(a)
			w.activated(a)
			userinfo := func(sub, address string) func() {
				return func() {
					w.env.Inject(fakes.HostUserinfo, fakes.Fault{Status: http.StatusOK, Body: `{"sub":"` + sub + `","email":"` + address + `","email_verified":true}`})
				}
			}
			before, _ := stored(t, w.world, con)
			defer before.Secret.Clear()
			other := w.googleReconnect(con, v.id, "cse_google_other")
			refused := stagedResult(t, w.exchange(other, userinfo("1199999999999", fakes.GmailAddress)), "dropped")
			if refused.Code != "other_account" || refused.Account != nil {
				t.Fatalf("the same address with another sub: %s", refused.Code)
			}
			live, _ := stored(t, w.world, con)
			defer live.Secret.Clear()
			if live.Fingerprint != before.Fingerprint || live.Identity.ID != fakes.GoogleSub(fakes.GmailAddress) {
				t.Fatal("the refused account changed the connection")
			}
			same := w.googleReconnect(con, v.id, "cse_google_same")
			staged := stagedResult(t, w.exchange(same, userinfo(fakes.GoogleSub(fakes.GmailAddress), "renamed@example.com")), "staged")
			if staged.Account.Id != fakes.GoogleSub(fakes.GmailAddress) {
				t.Fatal("a new address changed the account")
			}
			if done := w.activated(same); done.Connection != con || !done.Reconnected {
				t.Fatal("the same account wasn't reconnected")
			}
			after, _ := stored(t, w.world, con)
			defer after.Secret.Clear()
			if after.Fingerprint == before.Fingerprint {
				t.Fatal("the reconnection kept the old credential")
			}
		})
	}
}

// At Google a person can untick single rights. What was granted is what the account says and can do; the rest is Google's plain
// refusal, and nobody is asked a second time.
func TestGoogleStagingKeepsOnlyTheTickedRights(t *testing.T) {
	for _, tc := range []struct {
		variant      string
		unticked     []string
		works, fails []string
	}{
		{"oauth_calendar_send", []string{fakes.ScopeGmailSend}, []string{"calendars"}, []string{"send"}},
		{"oauth_mail_files", []string{fakes.ScopeDriveRead, fakes.ScopeDrive}, []string{"messages", "send"}, []string{"files"}},
		{"oauth_app", []string{fakes.ScopeCalendarEvents, fakes.ScopeCalendarListRead, fakes.ScopeGmailModify, fakes.ScopeGmailSend}, []string{"messages", "files"}, []string{"calendars", "send"}},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			w := googleStagingWorld(t)
			ticked := slices.DeleteFunc(slices.Clone(googleScopes(t, tc.variant)), func(s string) bool { return slices.Contains(tc.unticked, s) })
			w.env.OAuth.GrantOnly(fakes.GoogleClient.ID, ticked...)
			a := w.googleAction(tc.variant, "cse_google_ticked")
			con := a.Staging.Connection
			if staged := w.stage(a); !sameSet(staged.Account.Scopes, ticked) {
				t.Fatalf("staged rights %v, want %v", staged.Account.Scopes, ticked)
			}
			if done := w.activated(a); !sameSet(done.Account.Scopes, ticked) {
				t.Fatalf("activated rights %v, want %v", done.Account.Scopes, ticked)
			}
			n := len(w.env.Requests(fakes.HostOAuth))
			for _, name := range tc.works {
				answered(t, name, w.googleCall(con, name), http.StatusOK)
			}
			for _, name := range tc.fails {
				answered(t, name, w.googleCall(con, name), http.StatusForbidden)
			}
			if len(w.env.Requests(fakes.HostOAuth)) != n {
				t.Error("a missing right started another authorization or renewal")
			}
			c, _ := stored(t, w.world, con)
			defer c.Secret.Clear()
			renewed, err := w.oauth.Refresh(w.ctx, con, "default", c.Version)
			must(t, err)
			renewed.Secret.Clear()
			if !sameSet(renewed.Scopes, ticked) {
				t.Errorf("the renewal claims %v", renewed.Scopes)
			}
		})
	}
}

// googleAnswer is a token answer of Google's without a refresh token, as it gives one for a renewal.
func googleAnswer(access string, scopes ...string) fakes.Fault {
	return fakes.Fault{Path: fakes.OAuthTokenPath, Status: http.StatusOK, Body: `{"access_token":"` + access +
		`","token_type":"Bearer","expires_in":3599,"scope":"` + strings.Join(scopes, " ") + `"}`}
}

// Without a refresh token the account would end after an hour without a word. The sign-in is refused for good, and a reconnection
// leaves the lasting credential in use.
func TestGoogleStagingRefusesAccessThatCannotBeRenewed(t *testing.T) {
	for _, v := range googleVariants {
		t.Run(v.id, func(t *testing.T) {
			w := googleStagingWorld(t)
			short := func() { w.env.Inject(fakes.HostOAuth, googleAnswer(fakes.GmailToken, googleScopes(t, v.id)...)) }
			refuse := func(a *brokerv1.CredentialAction) {
				t.Helper()
				probes := len(w.env.Requests(fakes.HostUserinfo))
				got := stagedResult(t, w.exchange(a, short), "dropped")
				if got.Code != "refresh_required" || got.FailureClass != "" || got.Account != nil {
					t.Fatalf("access without renewal: %s %q", got.Code, got.FailureClass)
				}
				if len(w.env.Requests(fakes.HostUserinfo)) != probes {
					t.Error("the refused token was used")
				}
				n := w.tokenRequests()
				again, err := w.newStagingManager(nil, nil).ExecStaging(w.ctx, w.stagingUnsigned(a), a)
				must(t, err)
				if !proto.Equal(again, got) || w.tokenRequests() != n {
					t.Fatal("the refusal didn't survive a restart")
				}
				later := stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "dropped")
				if later.Code != "refresh_required" {
					t.Fatalf("activating it: %s", later.Code)
				}
			}
			first := w.googleAction(v.id, "cse_google_short")
			refuse(first)
			if _, err := w.st.Credential(w.ctx, first.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the refused sign-in left a credential: %v", err)
			}

			a := w.googleAction(v.id, "cse_google_lasting")
			con := a.Staging.Connection
			w.stage(a)
			w.activated(a)
			before, _ := stored(t, w.world, con)
			defer before.Secret.Clear()
			refuse(w.googleReconnect(con, v.id, "cse_google_short_again"))
			after, _ := stored(t, w.world, con)
			defer after.Secret.Clear()
			if after.Fingerprint != before.Fingerprint || after.Version != before.Version {
				t.Fatal("the refused reconnection changed the live credential")
			}
			answered(t, v.works[0], w.googleCall(con, v.works[0]), http.StatusOK)
			renewed, err := w.oauth.Refresh(w.ctx, con, "default", before.Version)
			must(t, err)
			defer renewed.Secret.Clear()
			if renewed.Version == before.Version {
				t.Fatal("the live credential can't be renewed any more")
			}
		})
	}
}

// Outside a staged sign-in the operator decides, and such a token is kept as before.
func TestGoogleOrdinarySignInKeepsAccessWithoutRenewal(t *testing.T) {
	w := newWorldManifests(t, googleManifest(t))
	con := w.connection("google", false)
	w.app(con, fakes.GoogleClient)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "oauth_app", state.SourceTunnel)
	must(t, err)
	code, st := w.consent(b.AuthorizeURL)
	w.env.Inject(fakes.HostOAuth, googleAnswer(fakes.GmailToken, googleScopes(t, "oauth_app")...))
	_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
	must(t, err)
	c, tk := stored(t, w, con)
	defer c.Secret.Clear()
	defer tk.Clear()
	if len(tk.Refresh) != 0 {
		t.Fatal("a refresh token from nowhere")
	}
}

// Google's renewals bring no new refresh token. The one from the sign-in goes on, renewal after renewal. Once Google refuses it
// for good (revoked, or the seven days of an app in testing), only a new sign-in helps, and it isn't an outage.
func TestGoogleStagedCredentialRenewsUntilGoogleRefuses(t *testing.T) {
	w := googleStagingWorld(t)
	a := w.googleAction("oauth_mail_files", "cse_google_renewal")
	con := a.Staging.Connection
	w.stage(a)
	w.activated(a)
	cur, signedIn := stored(t, w.world, con)
	defer signedIn.Clear()
	version := cur.Version
	cur.Secret.Clear()
	sentRefresh := func() string {
		t.Helper()
		all := w.env.Requests(fakes.HostOAuth)
		form, err := url.ParseQuery(string(all[len(all)-1].Body))
		must(t, err)
		return form.Get("refresh_token")
	}
	for i := range 2 {
		w.env.Inject(fakes.HostOAuth, googleAnswer(fakes.GmailToken, googleScopes(t, "oauth_mail_files")...))
		c, err := w.oauth.Refresh(w.ctx, con, "default", version)
		must(t, err)
		next, err := oauth.DecodeTokens(c.SecretUnsent())
		must(t, err)
		if string(next.Refresh) != string(signedIn.Refresh) || string(next.Access) != fakes.GmailToken || sentRefresh() != string(signedIn.Refresh) {
			t.Fatalf("renewal %d lost the refresh token or the new access", i+1)
		}
		if c.Identity.ID != fakes.GoogleSub(fakes.GmailAddress) || c.Version != version+1 {
			t.Fatalf("renewal %d: account %s, version %d", i+1, c.Identity.ID, c.Version)
		}
		version = c.Version
		next.Clear()
		c.Secret.Clear()
	}

	w.env.Inject(fakes.HostOAuth, fakes.Fault{Path: fakes.OAuthTokenPath, Status: http.StatusBadRequest, Body: `{"error":"invalid_grant","error_description":"` + canary.New("google_words") + `"}`})
	_, err := w.oauth.Refresh(w.ctx, con, "default", version)
	var refused *state.RenewRefused
	if !errors.As(err, &refused) || refused.Code != grant.RefusalOAuthRefreshRejected {
		t.Fatalf("a definitive refusal: %v", err)
	}
	n := len(w.env.Requests(""))
	expect(t, w.googleCall(con, "messages"), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	if _, err := w.state.Check(w.ctx, con, "default"); state.Code(err) != grant.RefusalOAuthRefreshRejected {
		t.Fatalf("the check doesn't say to sign in again: %v", err)
	}
	if len(w.env.Requests("")) != n {
		t.Fatal("the refused refresh token was sent again, or the old access was used")
	}

	again := w.googleReconnect(con, "oauth_mail_files", "cse_google_again")
	w.stage(again)
	w.activated(again)
	answered(t, "after signing in again", w.googleCall(con, "messages"), http.StatusOK)
}

// A revocation at Google would end the person's whole grant to the project. Ending one store's access therefore sends none, and
// another store with the same app and person goes on and renews.
func TestEndingOneGoogleStoreKeepsTheOther(t *testing.T) {
	env := fakes.Start(t)
	var worlds []*hostWorld
	var cons []string
	for range 2 {
		w := googleStagingWorld(t, func(c *outbound.Config) { c.Dialer, c.RootCAs = dialer(env, nil), env.CA.Pool })
		w.env = env
		a := w.googleAction("oauth_app", "cse_google_shared")
		w.stage(a)
		w.activated(a)
		worlds, cons = append(worlds, w), append(cons, a.Staging.Connection)
	}
	first, _ := stored(t, worlds[0].world, cons[0])
	first.Secret.Clear()
	n := len(env.Requests(""))
	worlds[0].destroy(cons[0], first.Generation)
	worlds[0].empty(cons[0])
	if len(env.Requests("")) != n {
		t.Fatal("ending a store's access sent a request")
	}
	answered(t, "the other store", worlds[1].googleCall(cons[1], "messages"), http.StatusOK)
	second, _ := stored(t, worlds[1].world, cons[1])
	second.Secret.Clear()
	renewed, err := worlds[1].oauth.Refresh(worlds[1].ctx, cons[1], "default", second.Version)
	must(t, err)
	renewed.Secret.Clear()
	if time.Until(renewed.ExpiresAt) < time.Minute {
		t.Fatal("the other store's access wasn't renewed")
	}
}

// Google lets only an app that is marked for AI agents to its MCP servers, and kelso can't tell. So the account's sign-in isn't
// sent there on its own, and the pool has no app for a sign-in of the servers' own.
func TestGoogleStagedAccountStaysWithTheAPI(t *testing.T) {
	// The server resolves, so that only the missing sign-in can stop the call. The harness dials the fakes for every address.
	w := googleStagingWorld(t, func(c *outbound.Config) {
		c.Dialer.Resolver.(netguard.StaticResolver)["drivemcp.googleapis.com"] = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	})
	_, err := w.state.LocalEditSettings(w.ctx, func(settings *brokerlocal.BrokerSettings) bool {
		settings.CreationCap.MCP = brokerlocal.TierAllow
		return true
	})
	must(t, err)
	ceiling := brokerlocal.DefaultCreationCap()
	ceiling.MCP = brokerlocal.TierAllow
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "google", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Ceiling: &ceiling})
	must(t, err)
	a := stageAction(rec.ID, "cse_google_mcp")
	a.StagingBegin.Authorization = "oauth_app"
	w.stage(a)
	w.activated(a)
	n := len(w.env.Requests(""))
	expect(t, w.mcpExec(rec.ID, "google/drive", manifest.ToolsList, "read", nil, `{}`), brokerv1.ExecResult_REFUSED, grant.RefusalCredentialMissing)
	if _, err := w.oauth.Begin(w.ctx, rec.ID, brokerlocal.SlotMCP, nil, "", state.SourceTunnel); refusal(err) != grant.RefusalChangeRequired {
		t.Errorf("a sign-in of the servers' own: %v", err)
	}
	if len(w.env.Requests("")) != n {
		t.Error("something was sent")
	}
	answered(t, "the API", w.googleCall(rec.ID, "files"), http.StatusOK)
}

// Whether an account's one sign-in reaches Google's servers is the host's word about the very app that made it, as the pool has it at
// the activation. What the gateway says of it, which can be compromised or out of date, decides nothing.
func TestGoogleAccountGoesToTheServersByTheHostsStatement(t *testing.T) {
	const server = fakes.HostGitHubMCP // a fake server in the place of Drive's: what it gets is what counts here
	claimed := map[string]string{"one_app": manifest.OneClientStated}
	for name, c := range map[string]struct {
		proposed map[string]string
		stated   bool             // as the sign-in begins
		during   func(*hostWorld) // between the sign-in and its activation
		works    bool
	}{
		"stated":                        {stated: true, works: true},
		"stated, and the gateway knows": {proposed: claimed, stated: true, works: true},
		"stated during the sign-in":     {during: func(w *hostWorld) { w.markGoogleApp(true) }, works: true},
		"only the gateway claims it":    {proposed: claimed},
		"taken back during the sign-in": {proposed: claimed, stated: true, during: func(w *hostWorld) { w.markGoogleApp(false) }},
		"only another app's, not this one's": {proposed: claimed, during: func(w *hostWorld) {
			_, err := w.apps.SetSecret(w.ctx, "google", "another-app", managingApp, []string{"https://" + fakes.HostOAuth}, []byte(fakes.GoogleClient.Secret))
			must(w.t, err)
			must(w.t, w.apps.MarkForAgents("google", "another-app", true))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := googleStagingWorldOf(t, googleManifest(t, "https://drivemcp.googleapis.com/mcp/v1", "https://"+server+fakes.GitHubMCPPath))
			w.markGoogleApp(c.stated)
			a := w.googleSignIn(c.proposed, "", "cse_google_marked")
			con := a.Staging.Connection
			w.stage(a)
			if r := w.googleByTool(con); r.Frame.GetStatus() != brokerv1.ExecResult_REFUSED || len(w.env.Requests(server)) != 0 {
				t.Errorf("before the activation: %s, %d requests", r.Frame.GetStatus(), len(w.env.Requests(server)))
			}
			if c.during != nil {
				c.during(w)
			}
			w.activated(a)
			want := "Bearer " + w.accessOf(con, brokerlocal.SlotDefault) // the broker renews it once the fake server refuses it
			r := w.googleByTool(con)
			rs := w.env.Requests(server)
			if c.works {
				if len(rs) == 0 || rs[0].Header.Get("Authorization") != want || w.oneApp(con) != manifest.OneClientStated {
					t.Errorf("%d requests, the first without the account's sign-in: %s %q, one_app %q", len(rs), r.Frame.GetStatus(), r.Frame.GetRefusal(), w.oneApp(con))
				}
			} else if len(rs) != 0 || r.Frame.GetStatus() != brokerv1.ExecResult_REFUSED || w.oneApp(con) != "" {
				t.Errorf("%s with %d requests, one_app %q", r.Frame.GetStatus(), len(rs), w.oneApp(con))
			}
			answered(t, "the API", w.googleCall(con, "files"), http.StatusOK)
		})
	}
}

// markGoogleApp makes or takes back the host's statement at the pool about the product's Google app.
func (w *hostWorld) markGoogleApp(forAgents bool) {
	w.t.Helper()
	must(w.t, w.apps.MarkForAgents("google", fakes.GoogleClient.ID, forAgents))
}

// googleSignIn begins a connect session for an account that the gateway proposed with config; again is the connection to renew.
func (w *hostWorld) googleSignIn(config map[string]string, again, session string) *brokerv1.CredentialAction {
	w.t.Helper()
	ceiling := brokerlocal.DefaultCreationCap()
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "google", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA,
		Ceiling: &ceiling, Config: config})
	must(w.t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Reconnect, a.StagingBegin.Authorization = again, "oauth_app"
	return a
}

// googleByTool calls an operation of Drive by its tool.
func (w *hostWorld) googleByTool(con string) verify.Result {
	return w.mcpExecOp(con, "google.drive.file.search@1", "google/drive", "search_files", "read", nil, `{"pageSize":10}`)
}

func (w *hostWorld) oneApp(con string) string {
	w.t.Helper()
	rec, _, err := w.state.Record(con)
	must(w.t, err)
	return rec.Config["one_app"]
}

// An account that is connected already changes over by signing in again, and back in the same way: the same connection, each time by the
// host's statement about the app of the new sign-in. A sign-in from before the statement never reaches Google's servers, and
// somebody else's changes nothing.
func TestGoogleAccountChangesOverBySigningInAgain(t *testing.T) {
	const server = fakes.HostGitHubMCP // in the place of Drive's, as above
	w := googleStagingWorldOf(t, googleManifest(t, "https://drivemcp.googleapis.com/mcp/v1", "https://"+server+fakes.GitHubMCPPath))
	first := w.googleSignIn(nil, "", "cse_google_unmarked")
	w.stage(first)
	w.activated(first)
	con := first.Staging.Connection
	sent := 0 // requests at Google's server so far
	refused := func(when string) {
		t.Helper()
		if r := w.googleByTool(con); r.Frame.GetStatus() != brokerv1.ExecResult_REFUSED || len(w.env.Requests(server)) != sent || w.oneApp(con) != "" {
			t.Fatalf("%s: %s, %d requests, one_app %q", when, r.Frame.GetStatus(), len(w.env.Requests(server))-sent, w.oneApp(con))
		}
	}
	again := func(session string) {
		t.Helper()
		a := w.googleSignIn(nil, con, session)
		w.stage(a)
		if done := w.activated(a); done.Connection != con || !done.Reconnected {
			t.Fatalf("activated onto %s (reconnected %t)", done.Connection, done.Reconnected)
		}
	}
	refused("before the statement")
	before := w.accessOf(con, brokerlocal.SlotDefault)
	w.markGoogleApp(true)
	refused("by the statement alone")

	other := w.googleSignIn(nil, con, "cse_google_somebody")
	if r := stagedResult(t, w.exchange(other, func() {
		w.env.Inject(fakes.HostUserinfo, fakes.Fault{Status: http.StatusOK, Body: `{"sub":"1199999999999","email":"` + fakes.GmailAddress + `","email_verified":true}`})
	}), "dropped"); r.Account != nil {
		t.Fatalf("somebody else's sign-in: %s", r.Code)
	}
	refused("after somebody else's sign-in")

	again("cse_google_marked")
	want := w.accessOf(con, brokerlocal.SlotDefault)
	r := w.googleByTool(con)
	rs := w.env.Requests(server)
	if sent = len(rs); want == before || sent == 0 || rs[0].Header.Get("Authorization") != "Bearer "+want || w.oneApp(con) != manifest.OneClientStated {
		t.Fatalf("after signing in again: %s %q, %d requests, one_app %q", r.Frame.GetStatus(), r.Frame.GetRefusal(), sent, w.oneApp(con))
	}
	for _, q := range rs {
		if q.Header.Get("Authorization") == "Bearer "+before {
			t.Error("the sign-in from before reached the server")
		}
	}
	answered(t, "the API", w.googleCall(con, "files"), http.StatusOK)

	w.markGoogleApp(false)
	if w.oneApp(con) != manifest.OneClientStated {
		t.Error("taking the statement back changed an account that nobody touched")
	}
	again("cse_google_back")
	refused("after signing in again without the statement")
	answered(t, "the API after going back", w.googleCall(con, "files"), http.StatusOK)
}
