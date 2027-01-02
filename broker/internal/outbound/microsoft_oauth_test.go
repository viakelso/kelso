package outbound_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
)

// microsoftWorld is a broker with the first-party manifests and a Microsoft connection that has an OAuth app.
func microsoftWorld(t *testing.T) (*world, string) {
	t.Helper()
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.connection("microsoft", false)
	w.app(con, fakes.MicrosoftClient)
	return w, con
}

func microsoftInbox() httpReq {
	return httpReq{method: http.MethodGet, url: "https://" + fakes.HostMicrosoftGraph + "/v1.0/me/mailFolders/inbox/messages?%24select=id",
		header: http.Header{"Accept": {"application/json"}}}
}

// Microsoft answers with its scopes spelled differently from how they were asked for, and without offline_access. The
// sign-in is stored all the same, for the account's id and not its address, and reads with message ids that last.
func TestMicrosoftOAuthSignIn(t *testing.T) {
	w, con := microsoftWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	if q := u.Query(); u.Host != fakes.HostMicrosoftLogin || q.Get("scope") != "Mail.Read User.Read offline_access" || q.Get("prompt") != "select_account" {
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil || c.Account.ID != fakes.MicrosoftUserID || c.Account.Label != fakes.MicrosoftAddress {
		t.Fatalf("%+v %v", c, err)
	}
	cred, tk := stored(t, w, con)
	if !slices.Contains(cred.Scopes, "Mail.Read") || !slices.Contains(cred.Scopes, "User.Read") || len(tk.Refresh) == 0 {
		t.Fatalf("scopes %q, refresh token %t", cred.Scopes, len(tk.Refresh) != 0)
	}
	r := w.call(con, "microsoft.message.list@1", microsoftInbox(), "read")
	expect(t, r, brokerv1.ExecResult_OK, "")
	reqs := w.env.Requests(fakes.HostMicrosoftGraph)
	if got := reqs[len(reqs)-1].Header.Get("Prefer"); got != `IdType="ImmutableId"` {
		t.Errorf("Prefer %q: the ids would change when a message moves", got)
	}
}

// Microsoft's access tokens last about an hour: a call renews the one that lapses, and keeps the new refresh token.
func TestMicrosoftOAuthRenews(t *testing.T) {
	w, con := microsoftWorld(t)
	w.env.OAuth.AccessTTL = 30 * time.Second // inside the broker's refresh skew
	w.connectOAuth(con)
	for range 2 {
		_, old := stored(t, w, con)
		expect(t, w.call(con, "microsoft.message.list@1", microsoftInbox(), "read"), brokerv1.ExecResult_OK, "")
		cred, now := stored(t, w, con)
		if string(now.Refresh) == string(old.Refresh) || string(now.Access) == string(old.Access) {
			t.Fatal("the renewed tokens were not stored")
		}
		if !slices.Contains(cred.Scopes, "Mail.Read") {
			t.Fatalf("scopes after a renewal: %q", cred.Scopes)
		}
	}
}

// Another person's mailbox, which a company's admin can open to an account, is no route of this connector.
func TestMicrosoftOwnMailboxOnly(t *testing.T) {
	w, con := microsoftWorld(t)
	w.connectOAuth(con)
	n := len(w.env.Requests(fakes.HostMicrosoftGraph))
	r := microsoftInbox()
	r.url = strings.Replace(r.url, "/me/", "/users/bob@example.net/", 1)
	expect(t, w.call(con, "microsoft.message.list@1", r, "read"), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	if got := len(w.env.Requests(fakes.HostMicrosoftGraph)); got != n {
		t.Errorf("%d requests sent", got-n)
	}
}
