package outbound_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// notionOAuthWorld is a broker with the first-party manifests and a Notion connection that has an OAuth app.
func notionOAuthWorld(t *testing.T) (*world, string) {
	t.Helper()
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.connection("notion", false)
	w.app(con, fakes.NotionClient)
	return w, con
}

func (w *world) notionPage(con string) verify.Result {
	return w.call(con, "notion.page.get@1", httpReq{method: http.MethodGet,
		url: "https://" + fakes.HostNotion + "/v1/pages/" + fakes.NotionTask1, header: http.Header{"Accept": {"application/json"}}}, "read")
}

// notionTokenRequests are the requests the token endpoint got.
func (w *world) notionTokenRequests() []fakes.Recorded {
	var out []fakes.Recorded
	for _, r := range w.env.Requests(fakes.HostNotion) {
		if r.Path == fakes.NotionTokenPath {
			out = append(out, r)
		}
	}
	return out
}

// Notion has no scopes, requires owner=user, and its token endpoint takes JSON, client_secret_basic and the version
// header. A form, a scope parameter or a missing header fails the sign-in at the fake as it does at Notion.
func TestNotionOAuthSignIn(t *testing.T) {
	w, con := notionOAuthWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	q := u.Query()
	if u.Host != fakes.HostNotion || q.Get("owner") != "user" || q.Has("scope") || q.Has("user_scope") || len(b.Scopes) != 0 {
		t.Fatalf("authorize url %s, scopes %v", b.AuthorizeURL, b.Scopes)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Account.ID != fakes.NotionBotID || c.Account.Label != fakes.NotionWorkspace || len(c.Scopes) != 0 {
		t.Fatalf("committed %+v", c)
	}
	reqs := w.notionTokenRequests()
	if len(reqs) != 1 {
		t.Fatalf("%d token requests", len(reqs))
	}
	var body map[string]string
	if err := json.Unmarshal(reqs[0].Body, &body); err != nil {
		t.Fatalf("the token request is not a JSON object of strings: %v", err)
	}
	if body["grant_type"] != "authorization_code" || body["redirect_uri"] != redirectURI || body["code"] != code || body["code_verifier"] == "" {
		t.Fatal("a parameter of the code exchange is missing")
	}
	if strings.Contains(string(reqs[0].Body), fakes.NotionClient.Secret) {
		t.Fatal("the client secret is in the body: this variant sends it in the Basic header only")
	}
	_, tk := stored(t, w, con)
	expect(t, w.notionPage(con), brokerv1.ExecResult_OK, "")
	all := w.env.Requests(fakes.HostNotion)
	if all[len(all)-1].Header.Get("Authorization") != "Bearer "+string(tk.Access) {
		t.Fatal("the OAuth access token was not injected")
	}
}

// A pasted integration secret keeps working next to the OAuth variant and needs no app.
func TestNotionPastedSecretBesideOAuth(t *testing.T) {
	w, _ := notionOAuthWorld(t)
	con := w.connection("notion", false)
	if _, err := w.token(con, fakes.NotionToken); err != nil {
		t.Fatal(err)
	}
	expect(t, w.notionPage(con), brokerv1.ExecResult_OK, "")
	if n := len(w.notionTokenRequests()); n != 0 {
		t.Fatalf("%d token requests for a pasted secret", n)
	}
}

// Notion has no scopes, so a caller that names one is refused before anything is sent.
func TestNotionOAuthNamedScope(t *testing.T) {
	w, con := notionOAuthWorld(t)
	if _, err := w.oauth.Begin(w.ctx, con, "", []string{"read"}, "", state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("err = %v", err)
	}
}

// A cancelled consent comes back without a code: nothing is exchanged and nothing is stored.
func TestNotionOAuthDenied(t *testing.T) {
	w, con := notionOAuthWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	w.env.OAuth.DenyNext("access_denied")
	req, _ := http.NewRequestWithContext(w.ctx, http.MethodGet, b.AuthorizeURL, nil)
	resp, err := w.env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil || loc.Query().Get("error") != "access_denied" || loc.Query().Has("code") {
		t.Fatalf("callback %v %v", loc, err)
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", b.State, loc.Query().Get("code"), ""); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("complete without a code: %v", err)
	}
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
		t.Fatal("a credential was stored")
	}
	if n := len(w.notionTokenRequests()); n != 0 {
		t.Fatalf("%d token requests", n)
	}
}

// Notion's OAuth errors and its API's own error shape are refused by cause, and store nothing.
func TestNotionOAuthTokenErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{http.StatusBadRequest, `{"error":"invalid_grant"}`, grant.RefusalOAuthCodeRejected},
		{http.StatusUnauthorized, `{"error":"invalid_client"}`, grant.RefusalOAuthClientRejected},
		{http.StatusUnauthorized, `{"object":"error","status":401,"code":"unauthorized","message":"x"}`, grant.RefusalOAuthClientRejected},
		{http.StatusBadRequest, `{"object":"error","status":400,"code":"validation_error","message":"x"}`, grant.RefusalUpstreamError},
		{http.StatusServiceUnavailable, `{"object":"error","status":503,"code":"service_unavailable"}`, grant.RefusalUpstreamError},
	} {
		w, con := notionOAuthWorld(t)
		b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
		if err != nil {
			t.Fatal(err)
		}
		code, st := w.consent(b.AuthorizeURL)
		w.env.Inject(fakes.HostNotion, fakes.Fault{Status: tc.status, Body: tc.body})
		if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != tc.want {
			t.Errorf("%d %s: %v, want %s", tc.status, tc.body, err, tc.want)
		}
		if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
			t.Errorf("%s: a credential was stored", tc.body)
		}
	}
}

// Notion names no lifetime, so a token is renewed when the API refuses it. Calls that find it refused together renew
// it once: the refresh token rotates, and a second renewal with the spent one would end the connection.
func TestNotionOAuthRenewsOnce(t *testing.T) {
	w, con := notionOAuthWorld(t)
	w.connectOAuth(con)
	for round := range 2 { // the second round spends the rotated refresh token
		before, old := stored(t, w, con)
		if !before.ExpiresAt.IsZero() || len(old.Refresh) == 0 {
			t.Fatalf("stored expiry %v, refresh token %d bytes", before.ExpiresAt, len(old.Refresh))
		}
		n0 := len(w.notionTokenRequests())
		w.env.Tokens.Revoke(string(old.Access))
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() {
				if r := w.notionPage(con); r.Frame.GetStatus() != brokerv1.ExecResult_OK || r.Frame.GetHttp().GetStatus() != http.StatusOK {
					t.Errorf("round %d: %s %s %d", round, r.Frame.GetStatus(), r.Frame.GetRefusal(), r.Frame.GetHttp().GetStatus())
				}
			})
		}
		wg.Wait()
		if n := len(w.notionTokenRequests()) - n0; n != 1 {
			t.Fatalf("round %d: %d renewals", round, n)
		}
		after, now := stored(t, w, con)
		if after.Version != before.Version+1 || string(now.Refresh) == string(old.Refresh) || string(now.Access) == string(old.Access) {
			t.Fatalf("round %d: the rotated tokens were not stored", round)
		}
	}
}

// Notion names no lifetime, so only a refused call shows that a token is gone. When the service then refuses the renewal
// too (its answer was lost after it spent the refresh token), the connection asks for a new sign-in, on calls and on a
// check, instead of passing the service's 401 on for good.
func TestNotionOAuthRenewalLost(t *testing.T) {
	w, con := notionOAuthWorld(t)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	n0 := len(w.notionTokenRequests())
	w.env.Inject(fakes.HostNotion, fakes.Fault{Status: http.StatusUnauthorized, Body: `{"object":"error","status":401}`},
		fakes.Fault{LoseAnswer: true})
	for _, step := range []string{"the lost renewal", "the refused retry"} { // both calls reached Notion: its answer stands
		if r := w.notionPage(con); r.Frame.GetHttp().GetStatus() != http.StatusUnauthorized {
			t.Fatalf("%s: %s %s", step, r.Frame.GetStatus(), r.Frame.GetRefusal())
		}
	}
	for range 2 {
		expect(t, w.notionPage(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	}
	if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); state.Code(err) != grant.RefusalOAuthRefreshRejected {
		t.Fatalf("check: %v", err)
	}
	if n := len(w.notionTokenRequests()) - n0; n != 2 {
		t.Fatalf("%d renewals, want the lost one and one retry", n)
	}
	w.connectOAuth(con)
	expect(t, w.notionPage(con), brokerv1.ExecResult_OK, "")
}

// The tokens, the code's verifier and the client secret go to Notion's API host only.
func TestNotionOAuthStaysOnItsHost(t *testing.T) {
	w, con := notionOAuthWorld(t)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	expect(t, w.notionPage(con), brokerv1.ExecResult_OK, "")
	for _, h := range fakes.Hosts {
		if h == fakes.HostNotion {
			continue
		}
		if n := len(w.env.Requests(h)); n != 0 {
			t.Errorf("%d requests to %s", n, h)
		}
	}
	expect(t, w.call(con, "notion.page.get@1", httpReq{method: http.MethodGet,
		url: "https://" + fakes.HostNotionFiles + "/v1/pages/" + fakes.NotionTask1}, "read"), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	if n := len(w.env.Requests(fakes.HostNotionFiles)); n != 0 {
		t.Fatalf("%d requests to another host", n)
	}
	canary.AssertAbsent(t, "result", []byte(w.notionPage(con).Frame.String()))
}

// A connection made before the manifest had the sign-in holds no token endpoint in its fence: the code and the client
// secret are not sent.
func TestNotionOAuthOldFence(t *testing.T) {
	w, con := notionOAuthWorld(t)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	if err := w.st.Update(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		delete(rec.Fence, brokerlocal.SlotOAuth)
		return tx.PutRecord(rec)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalFenceViolation {
		t.Fatalf("err = %v", err)
	}
	if n := len(w.notionTokenRequests()); n != 0 {
		t.Fatalf("%d token requests", n)
	}
}
