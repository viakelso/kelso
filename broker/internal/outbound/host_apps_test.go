package outbound_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap"
)

// hostWorld is a store of a broker pool whose host keeps OAuth apps.
type hostWorld struct {
	*world
	apps *pool.Apps
}

func newHostWorld(t *testing.T) *hostWorld {
	t.Helper()
	return newHostWorldClock(t, nil)
}

func newHostWorldClock(t *testing.T, now func() time.Time) *hostWorld {
	return newHostWorldSealing(t, now, nil)
}

func newHostWorldSealing(t *testing.T, now func() time.Time, sealing hpke.Opener, opts ...option) *hostWorld {
	t.Helper()
	ms := manifests(t)
	if sealing != nil {
		var err error
		ms, err = state.EmbeddedManifests()
		must(t, err)
	}
	return newHostWorldManifests(t, ms, now, sealing, opts...)
}

func newHostWorldManifests(t *testing.T, ms *state.Manifests, now func() time.Time, sealing hpke.Opener, opts ...option) *hostWorld {
	t.Helper()
	w := &hostWorld{}
	w.world = newWorldHostSealing(t, ms, now, true, func(kw keywrap.KeyWrapper) oauth.HostApps {
		reg, err := pool.OpenRegister(filepath.Join(t.TempDir(), "pool.db"), "brk_pool", true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reg.Close() })
		w.apps = reg.Apps(kw)
		return w.apps.Of(managingApp)
	}, sealing, opts...)
	return w
}

// enter gives the pool an app or its new secret.
func (w *hostWorld) enter(client, owner, secret string) {
	w.t.Helper()
	if _, err := w.apps.SetSecret(w.ctx, "github", client, owner, []string{"https://" + fakes.HostOAuth}, []byte(secret)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *hostWorld) allow(client string, allow bool) {
	w.t.Helper()
	if err := w.apps.Allow("github", client, managingApp, allow); err != nil {
		w.t.Fatal(err)
	}
}

// registered is another GitHub app at the service.
func (w *hostWorld) registered(id, secret string) fakes.Client {
	c := fakes.GitHubClient
	c.ID, c.Secret = id, secret
	w.env.OAuth.Register(c)
	return c
}

// signIn connects with a token that has to be renewed at once.
func (w *hostWorld) signIn(con string) {
	w.t.Helper()
	w.env.OAuth.AccessTTL = 30 * time.Second
	w.connectOAuth(con)
	w.env.OAuth.AccessTTL = time.Hour
}

func (w *hostWorld) madeWith(con string) string {
	w.t.Helper()
	c, _ := stored(w.t, w.world, con)
	if c.App == nil {
		return ""
	}
	return c.App.Client
}

func (w *hostWorld) tokenRequests() int { return len(w.env.Requests(fakes.HostOAuth)) }

// A product's people sign in with the app its host allows or with the product's own, and go on with the one they signed in with.
// Without one nobody is sent anywhere.
func TestSignInWithTheHostsApp(t *testing.T) {
	w := newHostWorld(t)
	con := w.connection("github", true)
	refused := func(when string) {
		t.Helper()
		n := w.tokenRequests()
		if b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel); refusal(err) != grant.RefusalChangeRequired || b.AuthorizeURL != "" ||
			!strings.Contains(err.Error(), "github") {
			t.Errorf("%s: %+v, %v", when, b, err)
		}
		if w.tokenRequests() != n {
			t.Errorf("%s: a token request was sent", when)
		}
	}
	refused("no app")
	shared := fakes.GitHubClient
	w.enter(shared.ID, "", shared.Secret)
	refused("an app that isn't allowed")
	w.allow(shared.ID, true)
	w.signIn(con)
	if got := w.madeWith(con); got != shared.ID {
		t.Fatalf("signed in with %q", got)
	}

	own := w.registered("kelso-test-own", canary.ClientSecret("own"))
	w.enter(own.ID, managingApp, own.Secret)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "") // renews
	if got := w.madeWith(con); got != shared.ID {
		t.Errorf("the renewal went to %q, and the sign-in was made with %q", got, shared.ID)
	}
	second := w.connection("github", true)
	w.signIn(second)
	if got := w.madeWith(second); got != own.ID {
		t.Errorf("the product has its own app, and signed in with %q", got)
	}

	// An app that is taken back renews nothing, and nothing is sent. It can be given back.
	third := w.connection("github", true)
	if err := w.apps.Remove(w.ctx, "github", own.ID); err != nil {
		t.Fatal(err)
	}
	w.signIn(third)
	w.allow(shared.ID, false)
	n := w.tokenRequests()
	expect(t, w.get(third), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	expect(t, w.get(second), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	if w.tokenRequests() != n {
		t.Error("an app that was taken back was used")
	}
	w.allow(shared.ID, true)
	expect(t, w.get(third), brokerv1.ExecResult_OK, "")
	expect(t, w.get(second), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected) // its app is gone
}

// A sign-in ends with the app the person was asked about, whatever the host enters meanwhile, and not at all once that is gone.
func TestAppsChangeDuringASignIn(t *testing.T) {
	w := newHostWorld(t)
	w.enter(fakes.GitHubClient.ID, "", fakes.GitHubClient.Secret)
	w.allow(fakes.GitHubClient.ID, true)
	next := w.registered("kelso-test-next", canary.ClientSecret("next"))
	for _, gone := range []bool{false, true} {
		con := w.connection("github", true)
		b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
		if err != nil {
			t.Fatal(err)
		}
		asked := b.ClientID
		code, st := w.consent(b.AuthorizeURL)
		if gone {
			if err := w.apps.Remove(w.ctx, "github", asked); err != nil {
				t.Fatal(err)
			}
		} else {
			w.enter(next.ID, managingApp, next.Secret)
		}
		n := w.tokenRequests()
		c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
		if gone {
			if refusal(err) != grant.RefusalChangeRequired || w.tokenRequests() != n {
				t.Errorf("the app is gone: %v, %d token requests", err, w.tokenRequests()-n)
			}
			continue
		}
		if err != nil || c.ClientID != asked || w.madeWith(con) != asked || asked != fakes.GitHubClient.ID {
			t.Errorf("asked about %q, signed in with %q (%q): %v", asked, w.madeWith(con), c.ClientID, err)
		}
	}
}

// While the host replaces a secret, the service may take only the old one or only the new one. Once both are refused the sign-in
// stays, is not tried again with the same secrets, and goes on when the right one is entered.
func TestReplacingAnAppsSecret(t *testing.T) {
	w := newHostWorld(t)
	var said bytes.Buffer
	w.apps.Log = slog.New(slog.NewTextHandler(&said, nil))
	told := func(when string, want bool) {
		t.Helper()
		if got := strings.Contains(said.String(), "the service refuses an OAuth app"); got != want {
			t.Errorf("%s: the host's log says %q", when, &said)
		}
	}
	c := fakes.GitHubClient
	w.enter(c.ID, "", c.Secret)
	w.allow(c.ID, true)
	con := w.connection("github", false)
	renew := func(when string, sent int, want brokerv1.ExecResult_Status, code string) {
		t.Helper()
		n := w.tokenRequests()
		r := w.get(con)
		if r.Frame.GetStatus() != want || r.Frame.GetRefusal() != code {
			t.Errorf("%s: %s %q", when, r.Frame.GetStatus(), r.Frame.GetRefusal())
		}
		if got := w.tokenRequests() - n; got != sent {
			t.Errorf("%s: %d token requests, want %d", when, got, sent)
		}
	}
	w.signIn(con)
	w.env.OAuth.AccessTTL = 30 * time.Second // each call renews
	second, third := canary.ClientSecret("second"), canary.ClientSecret("third")
	w.enter(c.ID, "", second)
	renew("the host is first", 2, brokerv1.ExecResult_OK, "")
	w.registered(c.ID, second)
	renew("the service follows", 1, brokerv1.ExecResult_OK, "")
	// A code is exchanged the same way.
	w.registered(c.ID, c.Secret)
	w.connectOAuth(w.connection("github", true))
	told("one of the two was taken", false)

	w.registered(c.ID, third)
	before, _ := stored(t, w.world, con)
	renew("the service is first", 2, brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	told("both were refused", true)
	renew("both were refused", 0, brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	if after, _ := stored(t, w.world, con); after.Version != before.Version {
		t.Error("the credential changed")
	}
	w.enter(c.ID, "", third)
	renew("the right one is entered", 1, brokerv1.ExecResult_OK, "")

	w.registered(c.ID, second)
	if err := w.apps.ForgetPrevious(w.ctx, "github", c.ID); err != nil {
		t.Fatal(err)
	}
	renew("the one before has ended", 1, brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
}

// The host learns from its log that an app's secret is for another server than the one that the connector names now: at a new
// sign-in, and at the end of one that was open.
func TestTheHostIsToldOfASecretForAnotherServer(t *testing.T) {
	c := fakes.GitHubClient
	for _, open := range []bool{false, true} {
		w := newHostWorld(t)
		var said bytes.Buffer
		w.apps.Log = slog.New(slog.NewTextHandler(&said, nil))
		con := w.connection("github", true)
		elsewhere := func() {
			if _, err := w.apps.SetSecret(w.ctx, "github", c.ID, "", []string{"https://elsewhere.example"}, []byte(c.Secret)); err != nil {
				t.Fatal(err)
			}
		}
		var code, st string
		if open {
			w.enter(c.ID, "", c.Secret)
		} else {
			elsewhere()
		}
		w.allow(c.ID, true)
		b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
		if open {
			if err != nil || said.Len() != 0 {
				t.Fatalf("%v, the host's log says %q", err, &said)
			}
			code, st = w.consent(b.AuthorizeURL)
			elsewhere()
			_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
		}
		if refusal(err) != grant.RefusalCredentialMoved || strings.Count(said.String(), "wasn't entered for the server") != 1 {
			t.Errorf("open %v: %v, the host's log says %q", open, err, &said)
		}
	}
}

// Another product's app with the same client id takes over neither a sign-in that is open nor what was signed in with before.
func TestAnotherProductsAppWithTheSameClientID(t *testing.T) {
	w := newHostWorld(t)
	c := fakes.GitHubClient
	w.enter(c.ID, "", c.Secret)
	w.allow(c.ID, true)
	signedIn := w.connection("github", true)
	w.signIn(signedIn)
	open := w.connection("github", true)
	b, err := w.oauth.Begin(w.ctx, open, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	if err := w.apps.Remove(w.ctx, "github", c.ID); err != nil {
		t.Fatal(err)
	}
	w.enter(c.ID, "app_bbbbbbbbbbbbbbbbbbbbbbbbbb", c.Secret)
	n := w.tokenRequests()
	if _, err := w.oauth.Complete(w.ctx, open, "", st, code, ""); refusal(err) != grant.RefusalChangeRequired {
		t.Errorf("the open sign-in: %v", err)
	}
	expect(t, w.get(signedIn), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	if w.tokenRequests() != n {
		t.Error("the other product's app was used")
	}
}

// Only a service that refuses the client is asked again with the secret before. Any other answer may have spent the refresh token,
// and says nothing about the secret.
func TestTheSecretBeforeIsOnlyForARefusedClient(t *testing.T) {
	w := newHostWorld(t)
	c := fakes.GitHubClient
	w.enter(c.ID, "", canary.ClientSecret("old"))
	w.allow(c.ID, true)
	w.enter(c.ID, "", c.Secret)
	for _, f := range []fakes.Fault{
		{Status: http.StatusServiceUnavailable},
		{Status: http.StatusTooManyRequests},
		{Status: http.StatusBadRequest, Body: `{"error":"invalid_grant"}`},
		{Drop: true},
	} {
		con := w.connection("github", true)
		w.signIn(con)
		n := w.tokenRequests()
		w.env.Inject(fakes.HostOAuth, f)
		r := w.get(con)
		if got := w.tokenRequests() - n; got != 1 || r.Frame.GetStatus() == brokerv1.ExecResult_OK || r.Frame.GetRefusal() == grant.RefusalOAuthClientRejected {
			t.Errorf("%+v: %d requests, %s %q", f, got, r.Frame.GetStatus(), r.Frame.GetRefusal())
		}
	}
}

// What was signed in with an older app goes on once that one has the right secret, whatever app is for new sign-ins.
func TestTheRightSecretForAnOlderApp(t *testing.T) {
	w := newHostWorld(t)
	c := fakes.GitHubClient
	w.enter(c.ID, "", c.Secret)
	w.allow(c.ID, true)
	con := w.connection("github", true)
	w.signIn(con)
	own := w.registered("kelso-test-own", canary.ClientSecret("own"))
	w.enter(own.ID, managingApp, own.Secret)
	changed := canary.ClientSecret("changed")
	w.registered(c.ID, changed)
	expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	w.enter(c.ID, "", changed)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// What a service repeats of the host's app reaches nobody: neither its present secret nor the one before, also after the host
// took the app back.
func TestAnswersShowNoSecretOfTheHostsApp(t *testing.T) {
	w := newHostWorld(t)
	c := fakes.GitHubClient
	first, second := canary.ClientSecret("old"), c.Secret
	w.enter(c.ID, "", first)
	w.allow(c.ID, true)
	w.enter(c.ID, "", second)
	con := w.connection("github", false)
	w.connectOAuth(con)
	echo := func(when string, secrets ...string) {
		t.Helper()
		w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: http.StatusOK, Body: `{"echo":"` + strings.Join(secrets, "|") + `"}`})
		r := w.get(con)
		expect(t, r, brokerv1.ExecResult_OK, "")
		for i, s := range secrets {
			if strings.Contains(string(r.Body), s) {
				t.Errorf("%s: secret %d is in the answer", when, i)
			}
		}
	}
	echo("two secrets", first, second)
	third := canary.ClientSecret("new")
	w.enter(c.ID, "", third)
	echo("after another one", second, third)
	w.allow(c.ID, false)
	echo("taken back", second, third)
}

// The store of a managed workspace takes no app of its own, not from its host either: it wouldn't be used.
func TestNoAppSlotInAManagedStore(t *testing.T) {
	w := newHostWorld(t)
	con := w.connection("github", false)
	for _, from := range []string{state.SourceLocal, state.SourceTunnel} {
		_, err := w.state.CommitCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotApp, Kind: "app",
			Secret: []byte(fakes.GitHubClient.Secret), ClientID: fakes.GitHubClient.ID, Source: from, Generation: 1})
		if state.Code(err) != brokerlocal.CodeAppSecretLocalOnly {
			t.Errorf("from %s: %v", from, err)
		}
	}
}
