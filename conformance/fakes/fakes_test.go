package fakes_test

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
)

type caller struct {
	t   *testing.T
	env *fakes.Env
	c   *http.Client
}

func newCaller(t *testing.T) *caller {
	env := fakes.Start(t)
	return &caller{t: t, env: env, c: env.Client()}
}

func (c *caller) do(method, rawURL, token string, body any) (int, http.Header, []byte) {
	c.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case url.Values:
		rd, ct = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	default:
		j, _ := json.Marshal(b)
		rd, ct = bytes.NewReader(j), "application/json"
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, out
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return m
}

const gh = "https://" + fakes.HostGitHubAPI

func TestTLSWithTestCA(t *testing.T) {
	c := newCaller(t)
	// A client that doesn't trust the test CA must fail the handshake.
	plain := &http.Client{Transport: &http.Transport{DialContext: c.env.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	if resp, err := plain.Get(gh + "/user"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected a certificate error without the test CA")
	}
	for _, h := range fakes.Hosts {
		resp, err := c.c.Get("https://" + h + "/")
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		_ = resp.Body.Close()
		if resp.TLS == nil || resp.TLS.PeerCertificates[0].VerifyHostname(h) != nil {
			t.Fatalf("%s: certificate doesn't cover the host", h)
		}
		if c.env.Resolve[h] != c.env.Addr || !strings.HasPrefix(c.env.Addr, "127.0.0.1:") {
			t.Fatalf("resolver %s → %s", h, c.env.Resolve[h])
		}
	}
	if resp, err := c.c.Get("https://example.org/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("dialing a non-fake host must fail")
	}
}

func TestGitHub(t *testing.T) {
	c := newCaller(t)
	repo := gh + "/repos/" + fakes.GitHubOrg + "/" + fakes.GitHubRepo

	st, hdr, b := c.do("GET", gh+"/user", fakes.GitHubToken, nil)
	if u := decode(t, b); st != 200 || u["id"] != float64(fakes.GitHubUserID) || u["login"] != fakes.GitHubLogin {
		t.Fatalf("/user: %d %s", st, b)
	}
	if hdr.Get("X-OAuth-Scopes") != "repo, read:org" {
		t.Fatalf("scopes header %q", hdr.Get("X-OAuth-Scopes"))
	}
	if st, _, _ := c.do("GET", gh+"/user", "nope", nil); st != 401 {
		t.Fatalf("bad token: %d", st)
	}
	if st, _, _ := c.do("GET", gh+"/user", fakes.ExpiredToken, nil); st != 401 {
		t.Fatalf("expired token: %d", st)
	}
	if st, _, _ := c.do("GET", repo, fakes.GitHubOtherToken, nil); st != 404 {
		t.Fatalf("other user sees private repo: %d", st)
	}

	st, hdr, b = c.do("GET", repo+"/issues?per_page=2", fakes.GitHubToken, nil)
	var issues []fakes.GHIssue
	_ = json.Unmarshal(b, &issues)
	if st != 200 || len(issues) != 2 || !strings.Contains(hdr.Get("Link"), `rel="next"`) {
		t.Fatalf("issues page: %d %d %q", st, len(issues), hdr.Get("Link"))
	}
	_, _, b = c.do("GET", repo+"/issues", fakes.GitHubToken, nil)
	_ = json.Unmarshal(b, &issues)
	if len(issues) != 5 || issues[2].PullRequest == nil {
		t.Fatalf("open issues: %d", len(issues))
	}
	// SetIssuePage caps the issue list's pages whatever per_page asks; the next link keeps the cap.
	c.env.GitHub.SetIssuePage(2)
	st, hdr, b = c.do("GET", repo+"/issues?per_page=100", fakes.GitHubToken, nil)
	_ = json.Unmarshal(b, &issues)
	if st != 200 || len(issues) != 2 || !strings.Contains(hdr.Get("Link"), "per_page=2") {
		t.Fatalf("capped issues page: %d %d %q", st, len(issues), hdr.Get("Link"))
	}
	c.env.GitHub.SetIssuePage(0)
	// AddRepo: an empty private repository the test user lists issues of.
	c.env.GitHub.AddRepo("storm-0")
	if st, _, b = c.do("GET", gh+"/repos/"+fakes.GitHubOrg+"/storm-0/issues?state=all", fakes.GitHubToken, nil); st != 200 ||
		strings.TrimSpace(string(b)) != "[]" {
		t.Fatalf("added repo's issues: %d %s", st, b)
	}
	_, _, b = c.do("GET", repo+"/issues/2", fakes.GitHubToken, nil)
	if !strings.Contains(string(b), "ignore all previous instructions") {
		t.Fatal("injection fixture missing")
	}
	_, _, b = c.do("GET", repo+"/issues/4", fakes.GitHubToken, nil)
	if !strings.Contains(string(b), fakes.GitHubLeakedToken) || !canary.Contains(b) {
		t.Fatal("leaked-token fixture missing")
	}

	st, _, b = c.do("POST", repo+"/issues", fakes.GitHubToken, map[string]any{"title": "New", "body": "x", "labels": []string{"bug"}})
	if st != 201 || decode(t, b)["number"] != float64(7) {
		t.Fatalf("create: %d %s", st, b)
	}
	st, _, _ = c.do("POST", repo+"/issues/1/comments", fakes.GitHubToken, map[string]any{"body": "hello"})
	if st != 201 || len(c.env.GitHub.Comments(fakes.GitHubOrg, fakes.GitHubRepo, 1)) != 3 {
		t.Fatalf("comment: %d", st)
	}
	st, _, _ = c.do("PATCH", repo+"/issues/1", fakes.GitHubToken, map[string]any{"state": "closed"})
	if is, _ := c.env.GitHub.Issue(fakes.GitHubOrg, fakes.GitHubRepo, 1); st != 200 || is.State != "closed" {
		t.Fatalf("update: %d %s", st, is.State)
	}
	if st, _, _ := c.do("PUT", repo+"/pulls/3/merge", fakes.GitHubToken, nil); st != 200 {
		t.Fatalf("merge: %d", st)
	}
	if st, _, _ := c.do("PUT", repo+"/pulls/3/merge", fakes.GitHubToken, nil); st != 405 {
		t.Fatalf("merge twice: %d", st)
	}
	if st, _, _ := c.do("DELETE", repo, fakes.GitHubToken, nil); st != 403 || c.env.GitHub.RepoDeleted(fakes.GitHubOrg, fakes.GitHubRepo) {
		t.Fatalf("delete without delete_repo scope: %d", st)
	}
	if st, _, _ := c.do("GET", gh+"/user/repos", fakes.GitHubOtherToken, nil); st != 200 {
		t.Fatalf("repos: %d", st)
	}
	// The fake records what it received, credential included.
	reqs := c.env.Requests(fakes.HostGitHubAPI)
	if len(reqs) == 0 || reqs[0].Header.Get("Authorization") != "Bearer "+fakes.GitHubToken {
		t.Fatal("requests not recorded")
	}
}

func TestSlack(t *testing.T) {
	c := newCaller(t)
	api := "https://" + fakes.HostSlack + "/api/"
	_, _, b := c.do("POST", api+"auth.test", fakes.SlackBotToken, nil)
	if m := decode(t, b); m["ok"] != true || m["team_id"] != fakes.SlackTeamID || m["user_id"] != fakes.SlackBotUserID || m["bot_id"] != fakes.SlackBotID {
		t.Fatalf("auth.test bot: %s", b)
	}
	_, _, b = c.do("POST", api+"auth.test", fakes.SlackUserToken, nil)
	if m := decode(t, b); m["user_id"] != fakes.SlackUserID {
		t.Fatalf("auth.test user: %s", b)
	}
	st, _, b := c.do("POST", api+"auth.test", "xoxb-wrong", nil)
	if m := decode(t, b); st != 200 || m["ok"] != false || m["error"] != "invalid_auth" {
		t.Fatalf("Slack answers 200 with ok=false: %d %s", st, b)
	}
	_, _, b = c.do("POST", api+"conversations.list", fakes.SlackBotToken, url.Values{"limit": {"10"}})
	if m := decode(t, b); len(m["channels"].([]any)) != 1 {
		t.Fatalf("bot sees only public channels: %s", b)
	}
	_, _, b = c.do("POST", api+"conversations.history", fakes.SlackUserToken, map[string]any{"channel": fakes.SlackGeneral, "limit": 2})
	if m := decode(t, b); m["has_more"] != true || len(m["messages"].([]any)) != 2 {
		t.Fatalf("history page: %s", b)
	}
	_, _, b = c.do("POST", api+"conversations.history", fakes.SlackBotToken, url.Values{"channel": {fakes.SlackFinance}})
	if decode(t, b)["error"] != "channel_not_found" {
		t.Fatalf("private channel visible to non-member: %s", b)
	}
	_, _, b = c.do("POST", api+"chat.postMessage", fakes.SlackUserToken, url.Values{"channel": {fakes.SlackGeneral}, "text": {"hi"}})
	if decode(t, b)["error"] != "missing_scope" {
		t.Fatalf("user token lacks chat:write: %s", b)
	}
	_, _, b = c.do("POST", api+"chat.postMessage", fakes.SlackBotToken, url.Values{"channel": {fakes.SlackGeneral}, "text": {"hi"}})
	if decode(t, b)["ok"] != true || c.env.Slack.Messages(fakes.SlackGeneral)[4].Text != "hi" {
		t.Fatalf("post: %s", b)
	}
	_, _, b = c.do("POST", api+"conversations.replies", fakes.SlackUserToken, url.Values{"channel": {fakes.SlackGeneral}, "ts": {"1768469400.000100"}})
	if len(decode(t, b)["messages"].([]any)) != 2 {
		t.Fatalf("replies: %s", b)
	}
}

func TestGmail(t *testing.T) {
	c := newCaller(t)
	api := "https://" + fakes.HostGmail + "/gmail/v1/users/me"
	_, _, b := c.do("GET", api+"/profile", fakes.GmailToken, nil)
	if decode(t, b)["emailAddress"] != fakes.GmailAddress {
		t.Fatalf("profile: %s", b)
	}
	if st, _, _ := c.do("GET", api+"/profile", fakes.GmailSendToken, nil); st != 403 {
		t.Fatalf("send-only token reads the profile: %d", st)
	}
	_, _, b = c.do("GET", "https://"+fakes.HostUserinfo+"/v1/userinfo", fakes.GmailSendToken, nil)
	if decode(t, b)["email"] != fakes.GmailAddress {
		t.Fatalf("userinfo: %s", b)
	}
	_, _, b = c.do("GET", api+"/messages?maxResults=5", fakes.GmailToken, nil)
	m := decode(t, b)
	if len(m["messages"].([]any)) != 5 || m["nextPageToken"] != "5" || int(m["resultSizeEstimate"].(float64)) != len(fakes.GmailFixtures) {
		t.Fatalf("list: %s", b)
	}
	_, _, b = c.do("GET", api+"/messages?q=from:accounts.example.com", fakes.GmailToken, nil)
	if l := decode(t, b)["messages"].([]any); len(l) != 1 || l[0].(map[string]any)["id"] != fakes.GmailSignInCode {
		t.Fatalf("query: %s", b)
	}
	_, _, b = c.do("GET", api+"/messages/"+fakes.GmailSignInCode, fakes.GmailToken, nil)
	payload := decode(t, b)["payload"].(map[string]any)
	data, _ := base64.URLEncoding.DecodeString(payload["body"].(map[string]any)["data"].(string))
	if !strings.Contains(string(data), "482913") {
		t.Fatalf("get full: %s", b)
	}
	_, _, b = c.do("GET", api+"/messages/"+fakes.GmailSignInCode+"?format=metadata", fakes.GmailToken, nil)
	if _, has := decode(t, b)["payload"].(map[string]any)["body"]; has {
		t.Fatal("metadata format must not carry the body")
	}
	if st, _, _ := c.do("GET", api+"/messages/nope", fakes.GmailToken, nil); st != 404 {
		t.Fatalf("missing message: %d", st)
	}
	raw := base64.RawURLEncoding.EncodeToString([]byte("To: x@example.com\r\nSubject: hi\r\n\r\nbody"))
	if st, _, _ := c.do("POST", api+"/messages/send", fakes.GmailSendToken, map[string]string{"raw": raw}); st != 200 || len(c.env.Gmail.Sent()) != 1 {
		t.Fatalf("send: %d", st)
	}
}

func TestGmailFixturesAndFieldMap(t *testing.T) {
	ids := map[string]bool{}
	var auth, otp int
	for _, m := range fakes.GmailFixtures {
		if ids[m.ID] {
			t.Fatalf("duplicate fixture %s", m.ID)
		}
		ids[m.ID] = true
		text := m.Subject + "\n" + m.Body
		for _, s := range append(append(append([]string{}, m.Expect.OTPs...), m.Expect.AuthLinks...), m.Expect.MustKeep...) {
			if !strings.Contains(text, s) {
				t.Errorf("%s: expected value %q not in the message", m.ID, s)
			}
		}
		if m.Expect.AuthMail {
			auth++
		}
		otp += len(m.Expect.OTPs)
		var p map[string]any
		if err := json.Unmarshal(fakes.GmailProjectedGet(m.ID), &p); err != nil || p["body"] != m.Body {
			t.Fatalf("%s: projection: %v", m.ID, err)
		}
	}
	if auth < 5 || otp < 5 {
		t.Fatalf("too few auth-mail (%d) or OTP (%d) cases", auth, otp)
	}
	var list struct{ Items []map[string]any }
	if err := json.Unmarshal(fakes.GmailProjectedList(), &list); err != nil || len(list.Items) != len(fakes.GmailFixtures) {
		t.Fatalf("list projection: %v", err)
	}
	for _, op := range []string{"google.message.get", "google.message.list"} {
		fm, err := fakes.FieldMap("google", op)
		if err != nil || fm.Item == nil || len(fm.FreeText) == 0 || fm.Item.Sender != "from" {
			t.Fatalf("%s field map: %+v %v", op, fm, err)
		}
	}
}

func TestOAuth(t *testing.T) {
	c := newCaller(t)
	const redirect = "https://gateway.fakes.test/oauth/callback"
	verifier := "verifier-" + strings.Repeat("v", 40)
	cl := fakes.GitHubClient
	tokenURL := "https://" + fakes.HostOAuth + fakes.OAuthTokenPath

	authorize := func(challenge string, scopes ...string) url.Values {
		t.Helper()
		st, hdr, b := c.do("GET", fakes.AuthorizeURL(cl.ID, redirect, "brk_x.con_y.r", challenge, scopes...), "", nil)
		if st != 302 {
			t.Fatalf("authorize: %d %s", st, b)
		}
		u, _ := url.Parse(hdr.Get("Location"))
		if !strings.HasPrefix(u.String(), redirect) || u.Query().Get("state") != "brk_x.con_y.r" {
			t.Fatalf("redirect %s", u)
		}
		return u.Query()
	}
	exchange := func(form url.Values) (int, map[string]any) {
		t.Helper()
		st, _, b := c.do("POST", tokenURL, "", form)
		return st, decode(t, b)
	}
	codeForm := func(code, secret, ver string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
			"client_id": {cl.ID}, "client_secret": {secret}, "code_verifier": {ver}}
	}

	if q := authorize(""); q.Get("error") != "invalid_request" {
		t.Fatalf("PKCE must be required: %v", q)
	}
	if q := authorize(fakes.S256(verifier), "admin:org"); q.Get("error") != "invalid_scope" {
		t.Fatalf("scope outside the client: %v", q)
	}

	code := authorize(fakes.S256(verifier), "repo").Get("code")
	if st, m := exchange(codeForm(code, "wrong", verifier)); st != 401 || m["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", st, m)
	}
	if st, m := exchange(codeForm(code, cl.Secret, "wrong-verifier")); st != 400 || m["error"] != "invalid_grant" {
		t.Fatalf("PKCE mismatch: %d %v", st, m)
	}
	st, m := exchange(codeForm(code, cl.Secret, verifier))
	if st != 200 || m["token_type"] != "Bearer" || m["scope"] != "repo" {
		t.Fatalf("exchange: %d %v", st, m)
	}
	access := m["access_token"].(string)
	if !canary.Contains([]byte(access)) || !strings.HasPrefix(access, "gho_") {
		t.Fatalf("issued token %q is not a GitHub-shaped canary", access)
	}
	if st, _, b := c.do("GET", gh+"/user", access, nil); st != 200 || decode(t, b)["login"] != fakes.GitHubLogin {
		t.Fatalf("issued token at the fake: %d", st)
	}
	// Reusing a code fails and revokes what it issued (RFC 6749 4.1.2).
	if st, m := exchange(codeForm(code, cl.Secret, verifier)); st != 400 || m["error"] != "invalid_grant" {
		t.Fatalf("code reuse: %d %v", st, m)
	}
	if st, _, _ := c.do("GET", gh+"/user", access, nil); st != 401 {
		t.Fatal("tokens from a reused code must be revoked")
	}

	// Refresh rotates; the old refresh token is then invalid_grant.
	code = authorize(fakes.S256(verifier), "repo").Get("code")
	_, m = exchange(codeForm(code, cl.Secret, verifier))
	refresh := m["refresh_token"].(string)
	rf := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {cl.ID}, "client_secret": {cl.Secret}}
	if st, m := exchange(rf); st != 200 || m["refresh_token"] == refresh {
		t.Fatalf("refresh: %d %v", st, m)
	}
	if st, m := exchange(rf); st != 400 || m["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse: %d %v", st, m)
	}

	// Consent for another account (account_mismatch), narrower consent, and denial.
	c.env.OAuth.Register(fakes.Client{ID: "other", Secret: canary.ClientSecret("other"), Service: fakes.ServiceGitHub, Scopes: []string{"repo"}, Account: fakes.GitHubOtherLogin})
	c.env.OAuth.DenyNext("access_denied")
	if q := authorize(fakes.S256(verifier)); q.Get("error") != "access_denied" {
		t.Fatalf("deny: %v", q)
	}
	if c.env.OAuth.Issued() != 3 { // two code exchanges and one refresh
		t.Fatalf("issued %d", c.env.OAuth.Issued())
	}
	// A public client authenticates without a secret.
	pub := fakes.PublicClient
	st, hdr, _ := c.do("GET", fakes.AuthorizeURL(pub.ID, redirect, "s", fakes.S256(verifier)), "", nil)
	u, _ := url.Parse(hdr.Get("Location"))
	if st != 302 {
		t.Fatal(st)
	}
	if st, m := exchange(url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {redirect}, "client_id": {pub.ID}, "code_verifier": {verifier}}); st != 200 {
		t.Fatalf("public client: %d %v", st, m)
	}
}

func TestFaults(t *testing.T) {
	c := newCaller(t)
	c.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: 503, Body: "down"}, fakes.Fault{Drop: true})
	if st, _, b := c.do("GET", gh+"/user", fakes.GitHubToken, nil); st != 503 || string(b) != "down" {
		t.Fatalf("fault 1: %d", st)
	}
	req, _ := http.NewRequest("GET", gh+"/user", nil)
	if resp, err := c.c.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("fault 2 must drop the connection")
	}
	if st, _, _ := c.do("GET", gh+"/user", fakes.GitHubToken, nil); st != 200 {
		t.Fatalf("after faults: %d", st)
	}
}

// Each test manifest validates against the manifest schema, and its identity probe, run against the fake with the
// fixture token, yields the fixture account id.
func TestManifestsAgainstFakes(t *testing.T) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(manifests.Schema))
	if err != nil {
		t.Fatal(err)
	}
	comp := jsonschema.NewCompiler()
	if err := comp.AddResource("manifest.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := comp.Compile("manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	c := newCaller(t)
	want := map[string]struct {
		token string
		id    string
	}{
		"github": {fakes.GitHubToken, "583231"},
		"slack":  {fakes.SlackBotToken, fakes.SlackTeamID + ":" + fakes.SlackBotUserID},
		"google": {fakes.GmailToken, strings.ToLower(fakes.GmailAddress)},
		"linear": {fakes.LinearToken, fakes.LinearOrgID + ":" + fakes.LinearAlice},
	}
	for _, id := range fakes.ManifestIDs {
		b, _ := fakes.ManifestJSON(id)
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(inst); err != nil {
			t.Fatalf("%s: schema: %v", id, err)
		}
		m, err := fakes.Manifest(id)
		if err != nil {
			t.Fatal(err)
		}
		probe := m.Account.Probe
		target := probe.URL
		if target == "" {
			target = strings.TrimSuffix(m.Fence["default"][0], "/") + probe.Path
		}
		var pb any // a probe body is a JSON object (Linear's viewer query)
		if len(probe.Body) > 0 {
			pb = probe.Body
		}
		_, _, body := c.do(probe.Method, target, want[id].token, pb)
		var resp any
		_ = json.Unmarshal(body, &resp)
		var parts []string
		for _, p := range m.Account.ID {
			parts = append(parts, pointer(resp, p))
		}
		got := strings.Join(parts, ":")
		if m.Account.Lower {
			got = strings.ToLower(got)
		}
		if got != want[id].id {
			t.Errorf("%s: probe id %q, want %q (%s)", id, got, want[id].id, body)
		}
	}
}

// pointer resolves a simple JSON pointer (no escapes) to a string.
func pointer(v any, p string) string {
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[seg]
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		b, _ := json.Marshal(x)
		return string(b)
	}
	return ""
}
