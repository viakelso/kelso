package fakes_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
)

const linearGQL = "https://" + fakes.HostLinear + "/graphql"

// linearCall posts a GraphQL document to the Linear fake with an Authorization header as given (a Bearer token, or a
// bare API key) and returns the status and the decoded answer.
func linearCall(t *testing.T, c *caller, auth, query, op string, vars map[string]any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"query": query, "operationName": op, "variables": vars})
	req, err := http.NewRequest("POST", linearGQL, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, decode(t, out)
}

func linearCode(m map[string]any) string {
	errs, _ := m["errors"].([]any)
	if len(errs) == 0 {
		return ""
	}
	e, _ := errs[0].(map[string]any)
	ext, _ := e["extensions"].(map[string]any)
	code, _ := ext["code"].(string)
	return code
}

// TestLinearManifest: the test manifest is the first-party one with the OAuth endpoints moved to the generic
// authorization server, so the broker tests run the manifest the connector ships.
func TestLinearManifest(t *testing.T) {
	norm := func(b []byte) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		for _, v := range m["auth"].(map[string]any)["variants"].([]any) {
			if o, ok := v.(map[string]any)["oauth"].(map[string]any); ok {
				o["authorize_url"], o["token_url"] = "", ""
			}
		}
		m["fence"].(map[string]any)["oauth"] = nil
		return m
	}
	real, err := manifests.Get("linear", 1)
	if err != nil {
		t.Fatal(err)
	}
	test, err := fakes.ManifestJSON(fakes.ServiceLinear)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(norm(real.JSON), norm(test)) {
		t.Fatal("the test manifest differs from api/manifests/linear beyond the OAuth endpoints")
	}
	m, err := fakes.Manifest(fakes.ServiceLinear)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, v := range m.Auth.Variants {
		if v.OAuth == nil {
			continue
		}
		n++
		if v.OAuth.AuthorizeURL != "https://"+fakes.HostOAuth+fakes.OAuthAuthorizePath || v.OAuth.TokenURL != "https://"+fakes.HostOAuth+fakes.OAuthTokenPath {
			t.Fatalf("%s: oauth endpoints %s %s", v.ID, v.OAuth.AuthorizeURL, v.OAuth.TokenURL)
		}
	}
	if n != 2 {
		t.Fatalf("%d OAuth sign-ins, want both kinds", n)
	}
}

// TestLinearProbe: the manifest's identity probe (a POST of the fixed viewer query) answers the workspace and user
// ids with an OAuth token and with a personal API key (sent without a scheme). A GET is refused, as a
// CSRF-protected GraphQL server refuses one.
func TestLinearProbe(t *testing.T) {
	c := newCaller(t)
	m, err := fakes.Manifest(fakes.ServiceLinear)
	if err != nil {
		t.Fatal(err)
	}
	p := m.Account.Probe
	for name, auth := range map[string]string{"oauth": "Bearer " + fakes.LinearToken, "api_key": fakes.LinearAPIKey} {
		req, _ := http.NewRequest(p.Method, "https://"+fakes.HostLinear+p.Path, bytes.NewReader(p.Body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", auth)
		resp, err := c.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var v any
		_ = json.Unmarshal(b, &v)
		var parts []string
		for _, ptr := range m.Account.ID {
			parts = append(parts, pointer(v, ptr))
		}
		if got := strings.Join(parts, ":"); resp.StatusCode != 200 || got != fakes.LinearOrgID+":"+fakes.LinearAlice {
			t.Errorf("%s: %d %q", name, resp.StatusCode, got)
		}
		if pointer(v, m.Account.Label) != fakes.LinearOrgName {
			t.Errorf("%s: label %s", name, b)
		}
	}
	// A GET is refused, the viewer query included.
	if st, _, _ := c.do("GET", linearGQL+"?query="+url.QueryEscape("{viewer{id}}"), fakes.LinearToken, nil); st != 400 {
		t.Errorf("GET: %d", st)
	}
}

// TestLinearRefusals: the fake refuses what Linear refuses: no or a wrong credential (401), a read-only token on a
// mutation (403), an unknown operation, a document whose operation type or name differs from the operation name,
// and a rate-limited call (429 RATELIMITED with Retry-After and the reset time in epoch milliseconds).
func TestLinearRefusals(t *testing.T) {
	c := newCaller(t)
	teams := "query Teams($first: Int, $after: String) { teams(first: $first, after: $after) { nodes { id } } }"
	comment := "mutation CommentCreate($input: CommentCreateInput!) { commentCreate(input: $input) { success } }"
	in := map[string]any{"input": map[string]any{"issueId": fakes.LinearIssueEng1, "body": "x"}}
	for _, tc := range []struct {
		name, auth, query, op string
		vars                  map[string]any
		status                int
		code                  string
	}{
		{"ok", "Bearer " + fakes.LinearToken, teams, "Teams", nil, 200, ""},
		{"no_credential", "", teams, "Teams", nil, 401, "AUTHENTICATION_ERROR"},
		{"wrong_token", "Bearer lin_oauth_nothing", teams, "Teams", nil, 401, "AUTHENTICATION_ERROR"},
		{"read_only_mutation", "Bearer " + fakes.LinearReadToken, comment, "CommentCreate", in, 403, "FORBIDDEN"},
		{"read_only_query", "Bearer " + fakes.LinearReadToken, teams, "Teams", nil, 200, ""},
		{"unknown_op", "Bearer " + fakes.LinearToken, "query Nope { teams { nodes { id } } }", "Nope", nil, 400, "GRAPHQL_VALIDATION_FAILED"},
		{"name_mismatch", "Bearer " + fakes.LinearToken, teams, "Users", nil, 400, "GRAPHQL_VALIDATION_FAILED"},
		{"type_mismatch", "Bearer " + fakes.LinearToken, strings.Replace(comment, "mutation", "query", 1), "CommentCreate", in, 400, "GRAPHQL_VALIDATION_FAILED"},
		{"anonymous", "Bearer " + fakes.LinearToken, "{ teams { nodes { id } } }", "Teams", nil, 400, "GRAPHQL_VALIDATION_FAILED"},
	} {
		st, m := linearCall(t, c, tc.auth, tc.query, tc.op, tc.vars)
		if st != tc.status || linearCode(m) != tc.code {
			t.Errorf("%s: %d %q, want %d %q", tc.name, st, linearCode(m), tc.status, tc.code)
		}
	}
	if len(c.env.Linear.Comments(fakes.LinearIssueEng1)) != 2 {
		t.Error("a refused mutation wrote")
	}
	c.env.Linear.RateLimit(1)
	req, _ := http.NewRequest("POST", linearGQL, strings.NewReader(`{"query":"`+teams+`","operationName":"Teams"}`))
	req.Header.Set("Authorization", "Bearer "+fakes.LinearToken)
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "90" || resp.Header.Get("X-RateLimit-Requests-Reset") == "" {
		t.Errorf("rate limited: %d %v", resp.StatusCode, resp.Header)
	}
	if st, _ := linearCall(t, c, "Bearer "+fakes.LinearToken, teams, "Teams", nil); st != 200 {
		t.Errorf("after the limit: %d", st)
	}
}

// TestLinearRefreshRotation: Linear's OAuth app through the generic authorization server (PKCE, the one
// comma-separated scope). Each refresh rotates the refresh token; after several rotations exactly one refresh token
// is live, the newest, and its access token reads the fake as the consenting user. The immediate replacement can
// be recovered after a lost answer for 30 minutes, without extending the window or issuing another pair.
func TestLinearRefreshRotation(t *testing.T) {
	c := newCaller(t)
	var elapsed atomic.Int64
	start := time.Now()
	c.env.OAuth.RefreshNow = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	const redirect = "https://gateway.fakes.test/oauth/callback"
	verifier := "verifier-" + strings.Repeat("l", 40)
	cl := fakes.LinearClient
	tokenURL := "https://" + fakes.HostOAuth + fakes.OAuthTokenPath
	exchange := func(form url.Values) (int, map[string]any) {
		t.Helper()
		st, _, b := c.do("POST", tokenURL, "", form)
		return st, decode(t, b)
	}
	st, hdr, b := c.do("GET", fakes.AuthorizeURL(cl.ID, redirect, "s", fakes.S256(verifier), "read,write"), "", nil)
	if st != 302 {
		t.Fatalf("authorize: %d %s", st, b)
	}
	u, _ := url.Parse(hdr.Get("Location"))
	st, m := exchange(url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {redirect},
		"client_id": {cl.ID}, "client_secret": {cl.Secret}, "code_verifier": {verifier}})
	if st != 200 || m["scope"] != "read write" {
		t.Fatalf("exchange: %d %v", st, m)
	}
	// The scope parameter is comma-separated: the space-joined "read read,write" asks for "read read" and is
	// refused, "read" alone is a read-only consent.
	for scope, want := range map[string]string{"read read,write": "invalid_scope", "read write": "invalid_scope", "read": ""} {
		st, hdr, _ := c.do("GET", fakes.AuthorizeURL(cl.ID, redirect, "s", fakes.S256(verifier), scope), "", nil)
		loc, _ := url.Parse(hdr.Get("Location"))
		if st != 302 || loc == nil || loc.Query().Get("error") != want {
			t.Errorf("scope %q: %d %v, want error %q", scope, st, loc, want)
		}
	}
	refreshes := []string{m["refresh_token"].(string)}
	for range 4 {
		st, m := exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshes[len(refreshes)-1]},
			"client_id": {cl.ID}, "client_secret": {cl.Secret}})
		if st != 200 {
			t.Fatalf("refresh: %d %v", st, m)
		}
		refreshes = append(refreshes, m["refresh_token"].(string))
	}
	// A refresh with the wrong client secret is refused and doesn't spend the token.
	if st, m := exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshes[len(refreshes)-1]},
		"client_id": {cl.ID}, "client_secret": {"wrong"}}); st != 401 {
		t.Fatalf("wrong secret: %d %v", st, m)
	}
	live := 0
	var last map[string]any
	for i, r := range refreshes {
		st, m := exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r}, "client_id": {cl.ID}, "client_secret": {cl.Secret}})
		if i == len(refreshes)-2 {
			if st != 200 || m["refresh_token"] != refreshes[len(refreshes)-1] {
				t.Fatal("lost-answer retry did not recover its replacement pair")
			}
			issued := c.env.OAuth.Issued()
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r}, "client_id": {cl.ID}, "client_secret": {cl.Secret}}
			elapsed.Store(int64(29 * time.Minute))
			if status, again := exchange(form); status != 200 || !reflect.DeepEqual(m, again) || c.env.OAuth.Issued() != issued {
				t.Fatal("retry changed or spent the replacement pair")
			}
			elapsed.Store(int64(31 * time.Minute))
			if status, expired := exchange(form); status != 400 || expired["error"] != "invalid_grant" {
				t.Fatal("retry extended the recovery window")
			}
			continue
		}

		switch {
		case st == 200:
			live++
			last = m
		case st != 400 || m["error"] != "invalid_grant":
			t.Fatalf("old refresh token: %d %v", st, m)
		}
	}
	if live != 1 || last == nil {
		t.Fatalf("%d live refresh tokens, want 1", live)
	}
	st, v := linearCall(t, c, "Bearer "+last["access_token"].(string), "query Users { users { nodes { id } } }", "Users", nil)
	if st != 200 {
		t.Fatalf("the rotated access token: %d %v", st, v)
	}
	if st, _ := linearCall(t, c, "Bearer "+last["access_token"].(string), "mutation CommentCreate($input: CommentCreateInput!) { commentCreate(input: $input) { success } }",
		"CommentCreate", map[string]any{"input": map[string]any{"issueId": fakes.LinearIssueEng1, "body": "rotated"}}); st != 200 {
		t.Fatalf("the rotated token lost the write scope: %d", st)
	}
}

// TestLinearScriptFeed: the change script applies Linear changes (create, comment, a state change, delete) to the
// fixtures, and ignores a change in a team that does not exist.
func TestLinearScriptFeed(t *testing.T) {
	c := newCaller(t)
	s := c.env.Linear.Script
	s.At(
		fakes.Change{At: fakes.ScriptEpoch.Add(10e9), Kind: fakes.ChangeCreate, Target: "ENG", ID: "a", Data: map[string]any{"title": "From the script"}},
		fakes.Change{At: fakes.ScriptEpoch.Add(20e9), Kind: fakes.ChangeComment, Target: "ENG", ID: "a"},
		fakes.Change{At: fakes.ScriptEpoch.Add(30e9), Kind: fakes.ChangeUpdate, Target: "ENG", ID: "a", Data: map[string]any{"state": "completed"}},
		fakes.Change{At: fakes.ScriptEpoch.Add(40e9), Kind: fakes.ChangeDelete, Target: "ENG", ID: "ENG-3"},
		fakes.Change{At: fakes.ScriptEpoch.Add(50e9), Kind: fakes.ChangeUpdate, Target: "NOPE", ID: "ENG-1", Data: map[string]any{"title": "ignored"}},
	)
	s.Advance(60e9)
	id, ok := c.env.Linear.LinearScripted("a")
	if !ok {
		t.Fatal("no scripted issue")
	}
	is, ok := c.env.Linear.Issue(id)
	if !ok || is.Title != "From the script" || is.Completed.IsZero() {
		t.Fatalf("scripted issue: %+v", is)
	}
	if cid, ok := c.env.Linear.LinearScripted("comment:a"); !ok || len(c.env.Linear.Comments(id)) != 1 || c.env.Linear.Comments(id)[0].ID != cid {
		t.Fatalf("scripted comment %s", cid)
	}
	if is, _ := c.env.Linear.Issue("ENG-3"); !is.Trashed {
		t.Fatal("delete")
	}
	if is, _ := c.env.Linear.Issue("ENG-1"); is.Title == "ignored" {
		t.Fatal("a change in an unknown team applied")
	}
}
