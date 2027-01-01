package outbound_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
)

// linearTeams is linear.team.list's request: its one pinned document, as connectors/linear sends it.
func linearTeams(t *testing.T) httpReq {
	t.Helper()
	b, err := json.Marshal(map[string]any{"operationName": "Teams", "variables": map[string]any{"first": 50},
		"query": "query Teams($first: Int!, $after: String) {\nteams(first: $first, after: $after) { nodes { id key name description } pageInfo { hasNextPage endCursor } } }"})
	if err != nil {
		t.Fatal(err)
	}
	return httpReq{method: http.MethodPost, url: "https://" + fakes.HostLinear + "/graphql", body: b,
		header: http.Header{"Accept": {"application/json"}, "Content-Type": {"application/json"}}}
}

// TestLinearOAuthScopes: the manifest's scope entries are "read" and "read,write". With no scopes chosen the broker
// asks for "read,write" alone (manifest.RequestedScopes), never the space-joined "read read,write" that Linear, which splits
// its scope parameter on commas, refuses (the fake refuses it too); "read" alone is a read-only consent whose token
// can't write.
func TestLinearOAuthScopes(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		variant string
		ask     []string
		want    string
	}{
		{"", nil, "read,write"}, {"", []string{"read", "read,write"}, "read,write"}, {"", []string{"read"}, "read"},
		{"", []string{"read", "write"}, "read,write"}, {"oauth_app", []string{"read write"}, "read,write"},
		{"oauth_app_read", nil, "read"},
	} {
		con := w.connection("linear", true)
		w.app(con, fakes.LinearClient)
		b, err := w.oauth.Begin(w.ctx, con, "", tc.ask, tc.variant, state.SourceLocal)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(b.AuthorizeURL)
		if got := u.Query().Get("scope"); got != tc.want {
			t.Fatalf("%v: scope %q, want %q", tc.ask, got, tc.want)
		}
		code, st := w.consent(b.AuthorizeURL)
		c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
		if err != nil || c.Account.ID != fakes.LinearOrgID+":"+fakes.LinearAlice {
			t.Fatalf("%v: %+v %v", tc.ask, c, err)
		}
		expect(t, w.call(con, "linear.team.list@1", linearTeams(t), "read"), brokerv1.ExecResult_OK, "")
	}
}

// Scopes that mean no entry of the sign-in are refused before the person is sent anywhere, with what it can be asked
// for: never replaced by an entry that asks for more.
func TestLinearOAuthScopesRefused(t *testing.T) {
	w := newWorld(t)
	con := w.connection("linear", true)
	w.app(con, fakes.LinearClient)
	for _, tc := range []struct {
		variant string
		ask     []string
		says    string
	}{
		{"", []string{"write"}, "read or read,write"},
		{"", []string{"read", "write", "admin"}, "read or read,write"},
		{"", []string{","}, "read or read,write"},
		{"oauth_app_read", []string{"read", "write"}, "only read"},
	} {
		b, err := w.oauth.Begin(w.ctx, con, "", tc.ask, tc.variant, state.SourceLocal)
		if refusal(err) != grant.RefusalRequestMismatch || b.AuthorizeURL != "" || !strings.HasSuffix(err.Error(), tc.says) {
			t.Errorf("%s %q: %+v %v", tc.variant, tc.ask, b, err)
		}
	}
}

// TestLinearRefreshRotation: Linear rotates the refresh token on every refresh. Through the broker's
// own refresh path, with the Linear manifest against the fake, each expiring access token is renewed before the
// call and the rotated refresh token is committed before the new access token is used; after several rotations
// only the newest pair advances the authorization; its spent predecessor can recover that pair within the service window.
func TestLinearRefreshRotation(t *testing.T) {
	w := newWorld(t)
	con := w.connection("linear", false)
	w.app(con, fakes.LinearClient)
	w.env.OAuth.AccessTTL = 30 * time.Second // inside the refresh skew: every call renews first
	w.connectOAuth(con)
	_, first := stored(t, w, con)
	refreshes := [][]byte{first.Refresh}
	for range 3 {
		issued := w.env.OAuth.Issued()
		expect(t, w.call(con, "linear.team.list@1", linearTeams(t), "read"), brokerv1.ExecResult_OK, "")
		if n := w.env.OAuth.Issued() - issued; n != 1 {
			t.Fatalf("renewed %d times", n)
		}
		_, tk := stored(t, w, con)
		if bytes.Equal(tk.Refresh, refreshes[len(refreshes)-1]) {
			t.Fatal("the rotated refresh token was not stored")
		}
		reqs := w.env.Requests(fakes.HostLinear)
		if reqs[len(reqs)-1].Header.Get("Authorization") != "Bearer "+string(tk.Access) {
			t.Fatal("the call did not use the renewed access token")
		}
		refreshes = append(refreshes, tk.Refresh)
	}
	// Only the newest token advances the authorization; its spent predecessor can recover that exact pair.
	live := 0
	for i, r := range refreshes {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {string(r)},
			"client_id": {fakes.LinearClient.ID}, "client_secret": {fakes.LinearClient.Secret}}
		req, _ := http.NewRequestWithContext(w.ctx, http.MethodPost, "https://"+fakes.HostOAuth+fakes.OAuthTokenPath,
			bytes.NewBufferString(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		issued := w.env.OAuth.Issued()
		resp, err := w.env.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var response map[string]any
		decodeErr := json.NewDecoder(resp.Body).Decode(&response)
		_ = resp.Body.Close()
		must(t, decodeErr)
		if i == len(refreshes)-2 {
			if resp.StatusCode != http.StatusOK || response["refresh_token"] != string(refreshes[len(refreshes)-1]) || w.env.OAuth.Issued() != issued {
				t.Fatal("lost-answer replay changed or spent the retained pair")
			}
			continue
		}
		if i < len(refreshes)-2 && (resp.StatusCode != http.StatusBadRequest || response["error"] != "invalid_grant") {
			t.Fatal("an older pair advanced the authorization")
		}

		if resp.StatusCode == http.StatusOK {
			live++
			if i != len(refreshes)-1 {
				t.Fatalf("refresh token %d of %d is still live", i, len(refreshes))
			}
		}
	}
	if live != 1 {
		t.Fatalf("%d live refresh tokens, want 1", live)
	}
}
