package outbound_test

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func (w *world) signIn(con, variant, source string, scopes ...string) error {
	w.t.Helper()
	b, err := w.oauth.Begin(w.ctx, con, "", scopes, variant, source)
	if err != nil {
		return err
	}
	code, st := w.consent(b.AuthorizeURL)
	_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
	return err
}

func (w *world) credentialOf(con string) store.Credential {
	w.t.Helper()
	c, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A sign-in on the broker's host records the client the service accepted and the workspace's consent, with the scopes that
// were asked for. One that the gateway began records the app alone: nothing says yet for whom it is.
func TestSignInRecordsAppAndConsent(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	must(t, w.signIn(con, "", state.SourceLocal, "repo"))
	c := w.credentialOf(con)
	if c.App == nil || *c.App != (store.App{Client: fakes.GitHubClient.ID}) {
		t.Fatalf("app %+v", c.App)
	}
	if len(c.Consents) != 1 {
		t.Fatalf("consents %+v", c.Consents)
	}
	e := c.Consents[0]
	rec, _, err := w.state.Record(con)
	must(t, err)
	if e.Consumer != store.Workspace || e.App != *c.App || e.Account != rec.Account || e.Account == "" || e.Generation == 0 ||
		e.At == 0 || !slices.Equal(e.Scopes, []string{"repo"}) {
		t.Errorf("consent %+v", e)
	}
	must(t, w.signIn(con, "", state.SourceLocal, "repo"))
	if again := w.credentialOf(con).Consents; len(again) != 1 || again[0].Generation <= e.Generation {
		t.Errorf("a second sign-in has no newer consent: %+v after %+v", again, e)
	}
	must(t, w.signIn(con, "", state.SourceTunnel, "repo"))
	if c := w.credentialOf(con); c.App == nil || len(c.Consents) != 0 {
		t.Errorf("a sign-in through the gateway: app %+v, consents %+v", c.App, c.Consents)
	}
}

// A managed workspace's only consumer is its product, so an operator's sign-in there isn't the workspace's.
func TestManagedSignInIsNotTheWorkspaces(t *testing.T) {
	w := newWorldStore(t, manifests(t), nil, true)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	must(t, w.signIn(con, "", state.SourceLocal))
	if c := w.credentialOf(con); c.App == nil || len(c.Consents) != 0 {
		t.Errorf("app %+v, consents %+v", c.App, c.Consents)
	}
}

func TestPastedTokenHasNoApp(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	must(t, w.signIn(con, "", state.SourceLocal))
	_, err := w.token(con, fakes.GitHubToken)
	must(t, err)
	if c := w.credentialOf(con); c.App != nil || len(c.Consents) != 0 {
		t.Errorf("app %+v, consents %+v", c.App, c.Consents)
	}
}

// Another client in the app slot makes no difference to a stored credential, and a sign-in that began with the client
// before it ends without its code being sent.
func TestAnotherAppInheritsNothing(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	must(t, w.signIn(con, "", state.SourceLocal))
	other := fakes.GitHubClient
	other.ID = "another-client"
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	must(t, err)
	code, st := w.consent(b.AuthorizeURL)
	before := w.credentialOf(con)
	w.app(con, other)
	sent := len(w.env.Requests(fakes.HostOAuth))
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("a sign-in that began with another app: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostOAuth)); n != sent {
		t.Error("the code was sent with another client's secret")
	}
	if after := w.credentialOf(con); after.Fingerprint != before.Fingerprint || after.App.Client != fakes.GitHubClient.ID {
		t.Errorf("the credential changed: %+v", after.App)
	}
}

// A sign-in for another consumer is refused before the person is sent anywhere, and again when it ends, if the credential
// got its consent in between. The credential stays.
func TestOtherConsumersSignInRefused(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	begun, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	must(t, err)
	n, err := w.st.NewConsent()
	must(t, err)
	product := store.Consumer{Kind: store.ConsumerProduct, ID: "product-a"}
	app := store.App{Client: fakes.GitHubClient.ID}
	theirs, err := w.st.CommitRotated(w.ctx, store.Credential{Connection: con, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte("x")), App: &app, Consents: []store.Consent{{Consumer: product, App: app, Generation: n}}}, 0)
	must(t, err)

	refused := func(when string, err error) {
		t.Helper()
		var ge *grant.Error
		if refusal(err) != grant.RefusalRequestMismatch || !errors.As(err, &ge) || ge.Reason == "" {
			t.Errorf("%s: %v, want request_mismatch with a reason", when, err)
		}
		if c := w.credentialOf(con); c.Fingerprint != theirs.Fingerprint {
			t.Fatalf("%s: the credential was replaced", when)
		}
	}
	code, st := w.consent(begun.AuthorizeURL)
	_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
	refused("at the end", err)
	_, err = w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	refused("at the beginning", err)

	// Once it is withdrawn it is in nobody's way.
	must(t, w.st.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(con, brokerlocal.SlotDefault, product, n) }))
	must(t, w.signIn(con, "", state.SourceLocal))
}

// A renewal keeps the consents, and gives a credential from before apps were recorded its app, but no consent.
func TestRenewalKeepsConsents(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	must(t, w.signIn(con, "", state.SourceLocal))
	before := w.credentialOf(con)
	after, err := w.oauth.Refresh(w.ctx, con, brokerlocal.SlotDefault, before.Version)
	must(t, err)
	if after.Version == before.Version || after.App == nil || *after.App != *before.App || len(after.Consents) != 1 ||
		after.Consents[0].Generation != before.Consents[0].Generation {
		t.Fatalf("renewed: app %+v, consents %+v", after.App, after.Consents)
	}
	after.App, after.Consents = nil, nil
	old, err := w.st.CommitRotated(w.ctx, after, after.Version)
	must(t, err)
	got, err := w.oauth.Refresh(w.ctx, con, brokerlocal.SlotDefault, old.Version)
	must(t, err)
	if got.App == nil || got.App.Client != fakes.GitHubClient.ID || len(got.Consents) != 0 {
		t.Errorf("a credential from before: app %+v, consents %+v", got.App, got.Consents)
	}
}

// A sign-in through the gateway is for whom the gateway signed, and of an app only the host's list says whose it is. One
// that isn't signed, or whose app the list doesn't name, works as before and records no consent.
func TestSignedConsumerIsRecorded(t *testing.T) {
	w := newWorld(t)
	_, err := w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_listed"}}}})
	must(t, err)
	for signed, want := range map[string]store.Consumer{
		"":                     {},
		grant.ConsumerKelso:    store.Workspace,
		grant.ConsumerPrograms: store.Workspace,
		"app_listed":           {Kind: store.ConsumerProduct, ID: "planner"},
		"app_unlisted":         {},
	} {
		rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1, AllowSharedAccount: true})
		must(t, err)
		w.app(rec.ID, fakes.GitHubClient)
		r := w.credentialFor(t, rec.ID, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil, signed)
		if r.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("%q: begin: %s %s", signed, r.GetStatus(), r.GetRefusal())
		}
		code, st := w.consent(r.GetCredential().GetAuthorizeUrl())
		sh := sha256.Sum256([]byte(st))
		r = w.credential(t, rec.ID, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}, sh[:])
		if r.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("%q: complete: %s %s", signed, r.GetStatus(), r.GetRefusal())
		}
		var got store.Consumer
		c := w.credentialOf(rec.ID)
		if len(c.Consents) == 1 {
			got = c.Consents[0].Consumer
		}
		if got != want || len(c.Consents) > 1 || c.App == nil {
			t.Errorf("signed %q: consents %+v, app %+v, want %+v", signed, c.Consents, c.App, want)
		}
	}
}
