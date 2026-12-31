package outbound_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
)

// signInKind runs a sign-in to the end and returns the scopes it asked for and the kind the broker reports afterwards.
func (w *world) signInKind(con string, ask []string, variant string) (scope, kind string) {
	w.t.Helper()
	b, err := w.oauth.Begin(w.ctx, con, "", ask, variant, state.SourceTunnel)
	if err != nil {
		w.t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	code, st := w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); err != nil {
		w.t.Fatal(err)
	}
	return u.Query().Get("scope"), w.reportedKind(con)
}

func (w *world) reportedKind(con string) string {
	w.t.Helper()
	for _, r := range w.state.CredentialStates() {
		if r.GetConnectionId() == con && r.GetSlot() == "default" {
			return r.GetVariant()
		}
	}
	w.t.Fatal("no credential reported")
	return ""
}

// unrecorded rewrites the stored sign-in as a broker that recorded no kind left it, with these granted scopes.
func (w *world) unrecorded(con string, scopes []string) {
	w.t.Helper()
	c, _ := stored(w.t, w, con)
	c.Variant, c.Scopes = "", scopes
	if _, err := w.st.SealAndPut(w.ctx, c, c.Version, func(_ *store.Tx, put func() error) error { return put() }); err != nil {
		w.t.Fatal(err)
	}
}

// Signing in again without naming a kind keeps the one the connection has, also after a renewal: running the first kind
// would lead from a read-only sign-in back to one that may write. Another kind is only what the person asks for.
func TestSigningInAgainKeepsTheKind(t *testing.T) {
	w := newWorld(t)
	con := w.connection("linear", true)
	w.app(con, fakes.LinearClient)
	w.env.OAuth.AccessTTL = 30 * time.Second // inside the refresh skew: the call renews first
	for _, step := range []struct {
		name    string
		ask     []string
		variant string
		scope   string
		kind    string
	}{
		{"read-only, named", nil, "oauth_app_read", "read", "oauth_app_read"},
		{"again", nil, "", "read", "oauth_app_read"},
		{"again, with its scopes", []string{"read"}, "", "read", "oauth_app_read"},
		{"with more scopes", []string{"read", "write"}, "", "read,write", "oauth_app"},
		{"again after the change", nil, "", "read,write", "oauth_app"},
		{"the full kind, asked only to read", []string{"read"}, "oauth_app", "read", "oauth_app_read"},
		{"again after that", nil, "", "read", "oauth_app_read"},
	} {
		scope, kind := w.signInKind(con, step.ask, step.variant)
		if scope != step.scope || kind != step.kind {
			t.Fatalf("%s: asked for %q as %q, want %q as %q", step.name, scope, kind, step.scope, step.kind)
		}
		issued := w.env.OAuth.Issued()
		expect(t, w.call(con, "linear.team.list@1", linearTeams(t), "read"), brokerv1.ExecResult_OK, "")
		if w.env.OAuth.Issued() == issued {
			t.Fatalf("%s: the call renewed nothing", step.name)
		}
		if k := w.reportedKind(con); k != step.kind {
			t.Fatalf("%s: after a renewal the kind is %q", step.name, k)
		}
	}
}

// A sign-in from before the kind was recorded has the kind its scopes name. When they name none, the broker refuses to
// pick one and says which there are; a named kind, and a connection that isn't signed in, start as before.
func TestSignInWithoutARecordedKind(t *testing.T) {
	w := newWorld(t)
	con := w.connection("linear", true)
	w.app(con, fakes.LinearClient)
	w.signInKind(con, nil, "oauth_app_read")
	w.unrecorded(con, []string{"read"})
	if k := w.reportedKind(con); k != "oauth_app_read" {
		t.Fatalf("by its scopes: %q", k)
	}
	if scope, _ := w.signInKind(con, nil, ""); scope != "read" {
		t.Fatalf("asked for %q", scope)
	}

	for _, scopes := range [][]string{nil, {}, {"read", "others"}} {
		w.unrecorded(con, scopes)
		if k := w.reportedKind(con); k != "" {
			t.Fatalf("%v: reported as %q", scopes, k)
		}
		b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
		if refusal(err) != grant.RefusalRequestMismatch || b.AuthorizeURL != "" || !strings.HasSuffix(err.Error(), "oauth_app, oauth_app_read") {
			t.Fatalf("%v: %+v %v", scopes, b, err)
		}
	}
	if scope, kind := w.signInKind(con, nil, "oauth_app"); scope != "read,write" || kind != "oauth_app" {
		t.Fatalf("named: %q %q", scope, kind)
	}

	// A connector with one kind has nothing to ask about.
	hub := w.connection("github", true)
	w.app(hub, fakes.GitHubClient)
	w.signInKind(hub, nil, "")
	w.unrecorded(hub, nil)
	if _, kind := w.signInKind(hub, nil, ""); kind == "" {
		t.Fatal("github's one kind isn't known")
	}
}

// More scopes than a sign-in can have are refused as such, before they are compared with the manifest's.
func TestTooManyScopes(t *testing.T) {
	w := newWorld(t)
	con := w.connection("linear", true)
	w.app(con, fakes.LinearClient)
	ask := make([]string, 65)
	for i := range ask {
		ask[i] = "read"
	}
	if _, err := w.oauth.Begin(w.ctx, con, "", ask, "", state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch || !strings.HasSuffix(err.Error(), "too many scopes") {
		t.Fatalf("65 scopes: %v", err)
	}
	if _, err := w.oauth.Begin(w.ctx, con, "", ask[:64], "", state.SourceTunnel); err != nil {
		t.Fatalf("64 scopes: %v", err)
	}
}
