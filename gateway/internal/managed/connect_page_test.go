package managed_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"image"
	"image/png"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
)

const gatewayOrigin, returnURL = "https://gateway.test", "https://product.test/connected"

// connectSite is the page and the five operations over HTTP, with the real engine and connectPool.
type connectSite struct {
	*connectWorld
	h      http.Handler
	engine *standIn
}

// standIn lets a test break the checks the page makes.
type standIn struct {
	*managed.ConnectSessions
	broken error
	views  atomic.Int32
}

func (s *standIn) View(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (managed.ConnectPage, error) {
	s.views.Add(1)
	if s.broken != nil {
		return managed.ConnectPage{}, s.broken
	}
	return s.ConnectSessions.View(ctx, wsp, id, cookie)
}

type noAdmin struct{ httpapi.Admin }

func (noAdmin) OAuthStateBegun(context.Context, string) bool { return false }
func (noAdmin) OauthCallback(context.Context, gen.OauthCallbackRequestObject) (gen.OauthCallbackResponseObject, error) {
	return nil, kelso.New(problem.OAuthStateUnknown, "")
}

// appTokens takes a token's signature part for the id of the app.
type appTokens struct{}

func (appTokens) VerifyManaging(_ context.Context, _ core.WorkspaceID, req core.AccessRequest) (core.ManagingCaller, error) {
	app, err := base64.RawURLEncoding.DecodeString(req.Token[strings.LastIndex(req.Token, ".")+1:])
	return core.ManagingCaller{App: core.AppID(app), Kid: "m1"}, err
}

func newConnectSite(t *testing.T, opts ...func(*httpapi.Config)) *connectSite {
	t.Helper()
	w := newConnectWorld(t)
	s := &connectSite{connectWorld: w, engine: &standIn{ConnectSessions: w.engine}}
	cfg := httpapi.Config{Workspace: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), PublicOrigin: gatewayOrigin,
		Authenticator: &fakes.Authenticator{}, Tokens: &fakes.TokenService{}, Passkeys: &fakes.PasskeyService{}, AS: &fakes.AuthorizationServer{},
		TokenAdmin: &fakes.TokenAdmin{}, Policy: &fakes.PolicyEngine{}, PolicyStore: &fakes.PolicyStore{}, Approvals: &fakes.ApprovalService{},
		Audit: &fakes.AuditLog{}, AuditMembers: &fakes.Membership{}, Consents: fakes.NoConsents, Catalog: &fakes.Catalog{}, Pipeline: new(pipeline.Pipeline),
		Admin: noAdmin{}, Managing: appTokens{}, Clock: w.clock, CallbackLimit: &httpapi.RateLimit{Burst: 1000, Every: time.Second}, Connect: s.engine,
		ConnectSessionOf: func(_ context.Context, state string) (core.WorkspaceID, string, error) {
			w.pool.mu.Lock()
			defer w.pool.mu.Unlock()
			for id, f := range w.pool.sessions {
				if state == f.state || state == f.state+"-changed" { // the broker and the connection are in a state's open part
					return w.workspace.ID, id, nil
				}
			}
			return "", "", nil
		}}
	for _, o := range opts {
		o(&cfg)
	}
	srv, err := httpapi.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(httpapi.ConnectPagePath, srv.ConnectPage())
	mux.Handle(httpapi.ConnectLinkPath, srv.ConnectPage())
	mux.Handle("/", srv.Handler())
	s.h = httpapi.ProtectConnectPage(mux)
	return s
}

// api calls an operation as app.
func (s *connectSite) api(app core.AppID, method, path string, body any) (int, map[string]any) {
	s.Helper()
	raw, _ := json.Marshal(body)
	if body == nil {
		raw = nil
	}
	r := httptest.NewRequestWithContext(s.Context(), method, gatewayOrigin+"/v1/managed-workspaces"+path, bytes.NewReader(raw))
	b64 := base64.RawURLEncoding.EncodeToString
	r.Header.Set("Authorization", "DPoP "+b64([]byte(`{"alg":"ES256","typ":"kelso-app+jwt","kid":"m1"}`))+"."+b64([]byte(`{}`))+"."+b64([]byte(app)))
	r.Header.Set("Kelso-Client", "test")
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, r)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		s.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
	}
	return rec.Code, out
}

func (s *connectSite) sessions() string { return "/" + string(s.workspace.ID) + "/connect-sessions" }

// connectBrowser is one browser: it keeps the page's cookie, and sends what browsers send with a form. Its Origin follows
// from the referrer policy of the page it is on.
type connectBrowser struct {
	s      *connectSite
	cookie *http.Cookie
	policy string
}

type shown struct {
	code     int
	to, body string
	header   http.Header
}

func (b *connectBrowser) do(method, to string, form url.Values, header ...string) shown {
	b.s.Helper()
	if !strings.HasPrefix(to, "https://") {
		to = gatewayOrigin + to
	}
	r := httptest.NewRequestWithContext(b.s.Context(), method, to, strings.NewReader(form.Encode()))
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", gatewayOrigin)
		if b.policy == "no-referrer" {
			r.Header.Set("Origin", "null")
		}
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for h := range slices.Chunk(header, 2) {
		name, value := h[0], h[1]
		r.Header.Del(name)
		if value != "" {
			r.Header.Set(name, value)
		}
	}
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	rec := httptest.NewRecorder()
	b.s.h.ServeHTTP(rec, r)
	res := rec.Result()
	for _, c := range res.Cookies() {
		if c.Name != httpapi.ConnectCookie || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 0 || !c.Expires.IsZero() {
			b.s.Errorf("%s %s set the cookie %v", method, to, c)
		}
		b.cookie = c
	}
	b.policy = res.Header.Get("Referrer-Policy")
	raw, _ := io.ReadAll(res.Body)
	checkPageHeaders(b.s.T, method+" "+to, res.Header, string(raw))
	out := shown{res.StatusCode, res.Header.Get("Location"), string(raw), res.Header}
	if (out.to != "") != (out.code == http.StatusSeeOther) {
		b.s.Errorf("%s %s: %d to %q", method, to, out.code, out.to)
	}
	return out
}

func (b *connectBrowser) get(to string) shown { b.s.Helper(); return b.do(http.MethodGet, to, nil) }
func (b *connectBrowser) press(to, do string) shown {
	b.s.Helper()
	return b.do(http.MethodPost, to, url.Values{"do": {do}})
}
func (b *connectBrowser) callback(q url.Values) shown {
	b.s.Helper()
	return b.get("/oauth/callback?" + q.Encode())
}

var pageStyle = regexp.MustCompile(`(?s)<style>(.*?)</style>`)

var pageScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

// checkPageHeaders holds for every answer of the page, errors and redirects too, and for the page itself: nothing from
// elsewhere, a style sheet the policy allows, and a script only where a secret is typed, which the policy allows too.
func checkPageHeaders(t *testing.T, what string, h http.Header, body string) {
	t.Helper()
	for name, want := range map[string]string{"Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"} {
		if h.Get(name) != want {
			t.Errorf("%s: %s is %q", what, name, h.Get(name))
		}
	}
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "img-src data:"} {
		if !strings.Contains(csp, want) {
			t.Errorf("%s: no %s in %q", what, want, csp)
		}
	}
	typed := strings.Contains(body, `id="secret"`)
	if strings.Contains(csp, "script-src") != typed || strings.Contains(csp, "connect-src 'self'") != typed || strings.Contains(csp, "unsafe") {
		t.Errorf("%s: a secret is typed: %v, and the policy is %q", what, typed, csp)
	}
	if !strings.Contains(h.Get("Content-Type"), "text/html") {
		return
	}
	if typed {
		m := pageScript.FindAllStringSubmatch(body, -1)
		if len(m) != 1 {
			t.Fatalf("%s: %d scripts", what, len(m))
		}
		sum := sha256.Sum256([]byte(m[0][1]))
		if !strings.Contains(csp, "script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"';") {
			t.Errorf("%s: the policy doesn't allow the page's own script", what)
		}
		body = pageScript.ReplaceAllString(body, "")
	}
	m := pageStyle.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("%s: no style in %s", what, body)
	}
	sum := sha256.Sum256([]byte(m[1]))
	if !strings.Contains(csp, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Errorf("%s: the policy doesn't allow the page's own style", what)
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "style=") || regexp.MustCompile(`(src|srcset|action)="(?:[^d]|d[^a])`).MatchString(body) {
		t.Errorf("%s: the page loads or runs something: %s", what, body)
	}
	if !strings.Contains(body, "Secured by kelso") || !strings.Contains(body, `<html lang="en">`) || strings.Count(body, "<h1>") != 1 {
		t.Errorf("%s: an incomplete page: %s", what, body)
	}
}

func (s *connectSite) browser() *connectBrowser { return &connectBrowser{s: s} }

// link is the path of the session's link; page that of its page without the link.
func link(s managed.ConnectSession) string { return strings.TrimPrefix(s.URL, gatewayOrigin) }
func page(s managed.ConnectSession) string { return link(s)[:strings.LastIndex(link(s), "/")] }

func (s *connectSite) stateOf(id string) string {
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()
	return s.pool.sessions[id].state
}

// calls counts the orders the pool got.
func (s *connectSite) orders(op string) (n int) {
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()
	for _, a := range s.pool.calls {
		if a.Op == op {
			n++
		}
	}
	return n
}

// started is a browser that is at the service.
func (s *connectSite) started(c managed.ConnectSession) *connectBrowser {
	s.Helper()
	b := s.browser()
	b.get(link(c))
	if r := b.press(link(c), "start"); !strings.HasPrefix(r.to, "https://service.test/authorize?state=") {
		s.Fatalf("Start: %d to %q %s", r.code, r.to, r.body)
	}
	return b
}

// back checks a return to the product, and gives its code.
func (s *connectSite) back(c managed.ConnectSession, r shown) string {
	s.Helper()
	to, query, _ := strings.Cut(r.to, "?")
	q, err := url.ParseQuery(query)
	if err != nil || to != returnURL || q.Get("session") != c.ID || q.Get("state") != strings.Repeat("a", 24) {
		s.Fatalf("not the way back to the product: %d %q %s", r.code, r.to, r.body)
	}
	for name := range q {
		if !slices.Contains([]string{"session", "state", "code"}, name) {
			s.Errorf("the return says %s", name)
		}
	}
	return q.Get("code")
}

func (s *connectSite) is(id, state, reason string) {
	s.Helper()
	if got := s.get(id); got.State != state || got.Reason != reason {
		s.Fatalf("the session is %s %q, want %s %q", got.State, got.Reason, state, reason)
	}
}

func (r shown) has(t *testing.T, code int, words ...string) {
	t.Helper()
	_, text, _ := strings.Cut(html.UnescapeString(r.body), "</style>")
	if r.code != code {
		t.Errorf("answered %d, want %d: %q %s", r.code, code, r.to, text)
	}
	for _, w := range words {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in %s", w, text)
		}
	}
}

// From the link to the product's completion, with one code, and nobody named on the way.
func TestConnectPageWholeWay(t *testing.T) {
	s := newConnectSite(t)
	code, made := s.api(s.by.App, http.MethodPost, s.sessions(), map[string]any{"user": "u1", "connector": "github", "return_url": returnURL, "state": strings.Repeat("a", 24)})
	if code != http.StatusCreated || made["state"] != "created" || made["deadline"] == nil {
		t.Fatalf("create: %d %v", code, made)
	}
	c := managed.ConnectSession{ID: made["id"].(string), URL: made["url"].(string)}
	before := s.fix.Scalar(`SELECT xmin::text FROM connect_sessions WHERE id = $1`, c.ID)
	b := s.browser()
	first := b.get(link(c))
	first.has(t, http.StatusOK, "Connect your GITHUB account", "Board", "Continue to GITHUB", "Back to Board", `value="start"`, `value="back"`)
	cookie := b.cookie
	if cookie == nil {
		t.Fatal("no cookie")
	}
	if again := b.get(link(c)); again.header.Get("Set-Cookie") != "" {
		t.Error("the cookie is replaced")
	}
	b.do(http.MethodHead, link(c), nil)
	if s.fix.Scalar(`SELECT xmin::text FROM connect_sessions WHERE id = $1`, c.ID) != before {
		t.Fatal("a GET changed the session")
	}
	start := b.press(link(c), "start")
	if start.to != "https://service.test/authorize?state="+url.QueryEscape(s.stateOf(c.ID)) {
		t.Fatalf("Start leads to %q", start.to)
	}
	done := s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {canary.New("authorization_code")}}))
	if done == "" {
		t.Fatal("no code after a success")
	}
	status := b.get(page(c))
	status.has(t, http.StatusOK, "Almost done", `value="return"`)
	canary.AssertAbsent(t, "the page before completion", []byte(status.body))
	if strings.Contains(string(mustJSON(t, s.get(c.ID))), "account") {
		t.Fatal("the session names the account before completion")
	}
	path := s.sessions() + "/" + c.ID
	code, got := s.api(s.by.App, http.MethodPost, path+"/complete", map[string]any{"code": done, "user": "u1"})
	con, _ := got["connection"].(map[string]any)
	if code != http.StatusOK || got["state"] != "completed" || con["account_id"] != "account-1" || got["reconnected"] != false {
		t.Fatalf("complete: %d %v", code, got)
	}
	after := b.get(page(c))
	after.has(t, http.StatusOK, "Your GITHUB account is connected")
	canary.AssertAbsent(t, "the page after completion", []byte(after.body))
	if s.back(c, b.press(page(c), "return")) != "" {
		t.Error("a completed session gave another code")
	}
	if code, got = s.api(s.by.App, http.MethodGet, path, nil); code != http.StatusOK || got["state"] != "completed" {
		t.Errorf("get: %d %v", code, got)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Two clicks at once, a reload, the back button and a lost answer all go on with the one attempt.
func TestConnectPageSameBrowserGoesOn(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.browser()
	b.get(link(c))
	var wg sync.WaitGroup
	to := make([]string, 4)
	for i := range to {
		one := &connectBrowser{s: s, cookie: b.cookie}
		wg.Go(func() { to[i] = one.press(link(c), "start").to })
	}
	wg.Wait()
	want := "https://service.test/authorize?state=" + url.QueryEscape(s.stateOf(c.ID))
	for _, got := range append(to, b.press(link(c), "start").to) {
		if got != want {
			t.Errorf("a repeated Start leads to %q, want %q", got, want)
		}
	}
	if n := s.orders("staging.begin"); n != 1 {
		t.Errorf("%d sign-ins began", n)
	}
	if r := b.get(link(c)); r.to != page(c) {
		t.Errorf("the used link leads its own browser to %q", r.to)
	}
	b.get(page(c)).has(t, http.StatusOK, "Continue at GITHUB", `href="`+want+`"`, `value="back"`)
	if s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}})) == "" {
		t.Fatal("no code")
	}
	if r := b.get(link(c)); r.to != page(c) {
		t.Errorf("after the sign-in the link leads to %q", r.to)
	}
	if r := b.press(link(c), "start"); r.to != page(c) {
		t.Errorf("Start after the sign-in leads to %q", r.to)
	}
	if r := b.press(page(c), "start"); r.to != page(c) { // no such button there
		t.Errorf("Start without the link leads to %q", r.to)
	}
	s.is(c.ID, "awaiting_completion", "")
}

// Whoever gets the used link, the page's address or the callback's address has none of them in another browser.
func TestConnectPageOtherBrowser(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	passedOn := s.browser()
	passedOn.get(link(c)).has(t, http.StatusOK, `value="start"`) // nobody has used it yet
	own := s.started(c)
	state := s.stateOf(c.ID)
	for name, other := range map[string]*connectBrowser{"another browser": passedOn, "one without a cookie": s.browser()} {
		for _, r := range []shown{other.get(link(c)), other.press(link(c), "start"), other.press(link(c), "back"), other.press(link(c), "return")} {
			r.has(t, http.StatusGone, "This link doesn't work any more", "start again")
			if strings.Contains(r.body, "Nothing was connected") { // the browser that used it may have connected an account
				t.Errorf("%s is told what the page can't know", name)
			}
		}
		for _, r := range []shown{other.get(page(c)), other.press(page(c), "back"), other.press(page(c), "return"),
			other.callback(url.Values{"state": {state}, "code": {"stolen"}}), other.callback(url.Values{"state": {state}, "error": {"access_denied"}})} {
			r.has(t, http.StatusForbidden, "can't go on in this browser", "start again")
		}
		if other.cookie != passedOn.cookie && other.cookie != nil {
			t.Errorf("%s got a cookie for nothing", name)
		}
		s.is(c.ID, "started", "")
	}
	if s.orders("staging.stage") != 0 {
		t.Error("another browser's code reached the broker")
	}
	if s.back(c, own.callback(url.Values{"state": {state}, "code": {"c"}})) == "" {
		t.Error("the own browser can't finish")
	}
}

// One browser with two sessions: each knows it under another name, and neither's address works for the other.
func TestConnectPageTwoSessionsInOneBrowser(t *testing.T) {
	s := newConnectSite(t)
	one, two := s.create(), s.create()
	b := s.started(one)
	b.get(link(two))
	b.press(link(two), "start")
	if s.fix.Scalar(`SELECT count(DISTINCT cookie_hash) FROM connect_sessions WHERE id IN ($1, $2)`, one.ID, two.ID) != int64(2) {
		t.Error("the stored hashes show that it is one browser")
	}
	mixed := page(one) + link(two)[strings.LastIndex(link(two), "/"):]
	if r := b.get(mixed); r.to != page(one) {
		t.Errorf("the other session's link: %d %q", r.code, r.to)
	}
	for _, c := range []managed.ConnectSession{two, one} {
		if s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}})) == "" {
			t.Error("no code")
		}
	}
}

// Without the page's cookie nothing starts, and the page says so in place.
func TestConnectPageWithoutCookie(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	for _, do := range []string{"start", "back"} {
		b := s.browser()
		b.press(link(c), do).has(t, http.StatusOK, "didn't keep this page's cookie", "allow cookies", `value="start"`)
		if b.cookie == nil {
			t.Error("the next try has no cookie either")
		}
	}
	bad := s.browser()
	bad.cookie = &http.Cookie{Name: httpapi.ConnectCookie, Value: "short"} //nolint:gosec // G124: what a browser sends has no attributes
	bad.press(link(c), "start").has(t, http.StatusOK, "didn't keep this page's cookie")
	s.is(c.ID, "created", "")
	if r := bad.press(link(c), "start"); !strings.HasPrefix(r.to, "https://service.test/") {
		t.Errorf("the second press leads to %q %s", r.to, r.body)
	}
}

// Only this page's own form changes anything.
func TestConnectPageSameOrigin(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.browser()
	b.get(link(c))
	for name, h := range map[string][]string{
		"another site":             {"Origin", "https://evil.test", "Sec-Fetch-Site", "cross-site"},
		"another origin":           {"Origin", "https://evil.test", "Sec-Fetch-Site", ""},
		"another origin as same":   {"Origin", "https://evil.test"},
		"a sibling":                {"Sec-Fetch-Site", "same-site"},
		"no origin":                {"Origin", "", "Sec-Fetch-Site", ""},
		"an opaque origin":         {"Origin", "null", "Sec-Fetch-Site", ""},
		"the address bar's reload": {"Sec-Fetch-Site", "none"},
	} {
		for _, do := range []string{"start", "back"} {
			b.do(http.MethodPost, link(c), url.Values{"do": {do}}, h...).has(t, http.StatusForbidden, "Nothing was changed")
		}
		if t.Failed() {
			t.Fatal(name)
		}
	}
	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		b.do(method, link(c), nil).has(t, http.StatusMethodNotAllowed)
	}
	if r := b.press(link(c), "other"); r.to != page(c) {
		t.Errorf("an unknown button: %d %q", r.code, r.to)
	}
	s.is(c.ID, "created", "")
	// A browser without Sec-Fetch-Site has only the Origin that the page's own policy lets it send.
	if r := b.do(http.MethodPost, link(c), url.Values{"do": {"start"}}, "Sec-Fetch-Site", ""); !strings.HasPrefix(r.to, "https://service.test/") {
		t.Errorf("an older browser's form: %d %q", r.code, r.to)
	}
	if r := b.do(http.MethodPost, link(c), url.Values{"do": {"start"}}, "Origin", "null"); !strings.HasPrefix(r.to, "https://service.test/") {
		t.Errorf("a form under a stricter policy: %d %q", r.code, r.to)
	}
}

// A callback that comes again, or with another state or code, makes no second code and no second order.
func TestConnectPageReplayedCallback(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.started(c)
	state := s.stateOf(c.ID)
	for _, q := range []url.Values{{"state": {state + "-changed"}, "code": {"c"}}, {"state": {state}}, {"state": {state + "-changed"}, "error": {"access_denied"}}} {
		if r := b.callback(q); r.to != page(c) {
			t.Errorf("%v: %d %q", q, r.code, r.to)
		}
		s.is(c.ID, "started", "")
	}
	first := s.back(c, b.callback(url.Values{"state": {state}, "code": {"c"}}))
	for _, q := range []url.Values{{"state": {state}, "code": {"c"}}, {"state": {state}, "code": {"another"}}, {"state": {state}, "error": {"access_denied"}}} {
		if r := b.callback(q); r.to != page(c) {
			t.Errorf("a replay: %d %q", r.code, r.to)
		}
	}
	if n := s.orders("staging.stage"); n != 1 {
		t.Errorf("%d codes went to the broker", n)
	}
	s.is(c.ID, "awaiting_completion", "")
	// The first return got lost: the button makes a new code, and the old one is worth nothing.
	second := s.back(c, b.press(page(c), "return"))
	if second == "" || second == first {
		t.Fatal("no new code")
	}
	path := s.sessions() + "/" + c.ID + "/complete"
	if code, got := s.api(s.by.App, http.MethodPost, path, map[string]any{"code": first, "user": "u1"}); code != http.StatusForbidden || got["code"] != "connect_code_invalid" {
		t.Errorf("the replaced code: %d %v", code, got)
	}
	for range 2 { // the product's own lost answer
		if code, got := s.api(s.by.App, http.MethodPost, path, map[string]any{"code": second, "user": "u1"}); code != http.StatusOK || got["state"] != "completed" {
			t.Errorf("complete: %d %v", code, got)
		}
	}
	if r := b.callback(url.Values{"state": {state}, "code": {"c"}}); r.to != page(c) {
		t.Errorf("a replay after completion: %d %q", r.code, r.to)
	}
	s.is(c.ID, "completed", "")
}

// What the service says instead of a code goes to the product's session, never into the address.
func TestConnectPageServiceRefuses(t *testing.T) {
	s := newConnectSite(t)
	for said, want := range map[string][2]string{
		"access_denied":         {"declined", "Access wasn't allowed at GITHUB"},
		"admin_policy_enforced": {"service_refused", "An administrator of your organisation"},
		"redirect_uri_mismatch": {"setup_error", "isn't set up correctly"},
		"invalid_scope":         {"setup_error", "isn't set up correctly"},
		"server_error":          {"service_unavailable", "couldn't finish the sign-in"},
		"<b>odd</b>":            {"service_unavailable", "couldn't finish the sign-in"},
	} {
		c := s.create()
		b := s.started(c)
		if s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "error": {said}, "error_description": {"private"}})) != "" {
			t.Errorf("%s: a code", said)
		}
		s.is(c.ID, "failed", want[0])
		r := b.get(page(c))
		r.has(t, http.StatusOK, "wasn't connected", want[1], `value="return"`)
		if strings.Contains(r.body, "private") || strings.Contains(r.body, "odd") {
			t.Errorf("%s: the page repeats the service", said)
		}
	}
}

// Each ending, at each step, holds for everything the browser can still do.
func TestConnectPageAfterAnEnding(t *testing.T) {
	type step struct {
		name string
		to   func(*connectSite, managed.ConnectSession) *connectBrowser
	}
	steps := []step{
		{"created", func(s *connectSite, c managed.ConnectSession) *connectBrowser {
			b := s.browser()
			b.get(link(c))
			return b
		}},
		{"started", func(s *connectSite, c managed.ConnectSession) *connectBrowser { return s.started(c) }},
		{"staged", func(s *connectSite, c managed.ConnectSession) *connectBrowser {
			b := s.started(c)
			s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}))
			return b
		}},
	}
	endings := []struct {
		name, state, reason string
		words               string
		end                 func(*connectSite, managed.ConnectSession)
	}{
		{"cancelled by the product", "cancelled", "by_app", "This sign-in was ended", func(s *connectSite, c managed.ConnectSession) {
			if code, got := s.api(s.by.App, http.MethodDelete, s.sessions()+"/"+c.ID, nil); code != http.StatusOK || got["state"] != "cancelled" {
				s.Fatalf("cancel: %d %v", code, got)
			}
		}},
		{"expired", "expired", "", "The time for this sign-in is over", func(s *connectSite, _ managed.ConnectSession) { s.clock.Advance(11 * time.Minute) }},
		{"workspace suspended", "cancelled", "access_ended", "This sign-in was ended", func(s *connectSite, _ managed.ConnectSession) {
			if _, _, err := s.ws.Suspend(s.Context(), s.by, s.workspace.ID); err != nil {
				s.Fatal(err)
			}
		}},
		{"app stopped", "cancelled", "access_ended", "This sign-in was ended", func(s *connectSite, _ managed.ConnectSession) {
			if _, err := s.reg.Stop(s.Context(), s.by.App); err != nil {
				s.Fatal(err)
			}
		}},
		{"user disabled", "cancelled", "access_ended", "This sign-in was ended", func(s *connectSite, _ managed.ConnectSession) {
			s.fix.Exec(`UPDATE users SET status = 'disabled' WHERE id = $1`, string(s.user.ID))
		}},
	}
	for _, at := range steps {
		for _, e := range endings {
			t.Run(at.name+"/"+e.name, func(t *testing.T) {
				s := newConnectSite(t)
				c := s.create()
				b := at.to(s, c)
				e.end(s, c)
				if at.name == "created" {
					for _, r := range []shown{b.get(link(c)), b.press(link(c), "start"), b.press(link(c), "back")} {
						r.has(t, http.StatusGone, "This link doesn't work any more")
					}
					if len(s.pool.calls) != 0 {
						t.Error("an ended link reached the broker")
					}
					return
				}
				state := s.stateOf(c.ID)
				b.get(page(c)).has(t, http.StatusOK, e.words, "Nothing was connected", `value="return"`)
				if r := b.callback(url.Values{"state": {state}, "code": {"late"}}); r.to != page(c) && s.back(c, r) != "" {
					t.Errorf("a late callback: %d %q", r.code, r.to)
				}
				for _, do := range []string{"return", "back"} {
					if s.back(c, b.press(page(c), do)) != "" {
						t.Errorf("%s gave a code", do)
					}
				}
				var got, reason string
				if err := s.st.WithWorkspace(t.Context(), s.workspace.ID, func(q *store.Queries) error {
					r, err := q.ConnectSessionGet(t.Context(), string(s.workspace.ID), c.ID)
					got, reason = r.State, r.Reason
					return err
				}); err != nil || got != e.state || reason != e.reason {
					t.Errorf("the session ended %s %q, %v", got, reason, err)
				}
				if s.orders("staging.activate") != 0 {
					t.Error("activated")
				}
			})
		}
	}
}

// Back is the person's own way out, before and after Start, and the product hears of it.
func TestConnectPageBack(t *testing.T) {
	s := newConnectSite(t)
	for _, started := range []bool{false, true} {
		c := s.create()
		b := s.browser()
		b.get(link(c))
		from := link(c)
		if started {
			b.press(link(c), "start")
			from = page(c)
		}
		if s.back(c, b.press(from, "back")) != "" {
			t.Error("Back gave a code")
		}
		s.is(c.ID, "cancelled", "by_person")
		s.back(c, b.press(from, "back"))
		if r := b.press(link(c), "start"); r.to != page(c) {
			t.Errorf("Start after Back: %d %q", r.code, r.to)
		}
		s.is(c.ID, "cancelled", "by_person")
		s.browser().get(link(c)).has(t, http.StatusGone)
	}
}

// What the operator took back after the link was made holds at the click: nothing starts, and the service is never asked.
func TestConnectPageStartAsksAgain(t *testing.T) {
	settings := func(s *connectSite, returns string, connectors ...string) {
		s.Helper()
		if err := s.reg.SetConnectSettings(s.Context(), s.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: []string{returns}, Connectors: connectors}); err != nil {
			s.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		change func(*connectSite)
		code   int
	}{
		"the return address is removed": {func(s *connectSite) { settings(s, returnURL+"/other", "github") }, http.StatusGone},
		"the connector is turned off":   {func(s *connectSite) { settings(s, returnURL) }, http.StatusGone},
		"the sides name two apps": {func(s *connectSite) {
			_, other := s.keyed(managed.SetManage, "m1")
			s.fix.Exec(`UPDATE workspace_manager SET app_id = $2 WHERE workspace_id = $1`, string(s.workspace.ID), string(other.ID))
		}, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			s := newConnectSite(t)
			c := s.create()
			b := s.browser()
			b.get(link(c))
			tc.change(s)
			b.press(link(c), "start").has(t, tc.code)
			if got := s.fix.Scalar(`SELECT state FROM connect_sessions WHERE id = $1`, c.ID); got != "created" || len(s.pool.calls) != 0 {
				t.Errorf("the session is %v after %d orders", got, len(s.pool.calls))
			}
		})
	}
}

// The product reads a code in the return address as kelso's: one in its own registered address must not pass for it.
func TestConnectPageReturnAddressWithACode(t *testing.T) {
	s := newConnectSite(t)
	own := returnURL + "?code=theirs&tab=1"
	if err := s.reg.SetConnectSettings(t.Context(), s.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: []string{own}, Connectors: []string{"github"}}); err != nil {
		t.Fatal(err)
	}
	for _, refused := range []bool{true, false} {
		c, err := s.engine.Create(t.Context(), s.by, s.workspace.ID, managed.ConnectCreate{User: "u1", Connector: "github", ReturnURL: own, State: strings.Repeat("a", 24)})
		if err != nil {
			t.Fatal(err)
		}
		answer := url.Values{"state": {""}, "code": {"c"}}
		if refused {
			answer = url.Values{"error": {"access_denied"}}
		}
		b := s.started(c)
		answer.Set("state", s.stateOf(c.ID))
		u, err := url.Parse(b.callback(answer).to)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("tab") != "1" || q.Has("code") == refused || slices.Contains(q["code"], "theirs") || len(q["code"]) > 1 {
			t.Errorf("refused %v: back with %v", refused, q)
		}
	}
}

// A browser reads its ended session for as long as the product can, also where the cleanup hasn't removed it yet.
func TestConnectPageEndsWithTheSessionsRecord(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.started(c)
	b.press(page(c), "back")
	s.clock.Advance(7*24*time.Hour - time.Minute)
	b.get(page(c)).has(t, http.StatusOK, "This sign-in was ended")
	s.clock.Advance(2 * time.Minute)
	b.get(page(c)).has(t, http.StatusForbidden)
}

// A code or an issuer of any length would be stored and sent to the broker.
func TestConnectPageLongCallback(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.started(c)
	state := []string{s.stateOf(c.ID)}
	for _, q := range []url.Values{
		{"state": state, "code": {strings.Repeat("c", 8193)}},
		{"state": state, "code": {"c"}, "iss": {strings.Repeat("i", 2049)}},
	} {
		if r := b.callback(q); r.to != page(c) {
			t.Errorf("%d %q", r.code, r.to)
		}
		s.is(c.ID, "started", "")
	}
	if n := s.orders("staging.stage"); n != 0 {
		t.Errorf("%d went to the broker", n)
	}
	if s.back(c, b.callback(url.Values{"state": state, "code": {strings.Repeat("c", 8192)}, "iss": {strings.Repeat("i", 2048)}})) == "" {
		t.Error("the longest allowed ones are refused")
	}
}

// Broker and connection ids are no secret, so made-up callbacks for a session have a limit over all addresses. The person
// whose session it is gets through it.
func TestConnectPageStrangersCallbacks(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	own, stranger := s.started(c), s.browser()
	q := url.Values{"state": {s.stateOf(c.ID)}, "code": {"stolen"}}
	for range httpapi.DefaultCallbackGlobalLimit.Burst {
		stranger.callback(q).has(t, http.StatusForbidden)
	}
	r := stranger.callback(q)
	r.has(t, http.StatusTooManyRequests, "reload this page")
	if r.header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if s.back(c, own.callback(q)) == "" {
		t.Error("the flood keeps the session's own browser out")
	}
}

// A person who closes the tab while kelso talks to the broker doesn't break off the order: its answer would be lost.
func TestConnectSettleOutlivesItsCaller(t *testing.T) {
	w := newConnectWorld(t)
	c := w.create()
	cookie := browserCookie()
	if err := w.engine.Start(t.Context(), w.workspace.ID, c.ID, c.URL[strings.LastIndex(c.URL, "/")+1:], cookie); err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	w.pool.blocked = func(managed.StagingAction) { leave() }
	w.engine.Settle(ctx, w.workspace.ID, c.ID, time.Minute)
	p, err := w.engine.View(t.Context(), w.workspace.ID, c.ID, cookie)
	if err != nil || p.Waiting || p.AuthorizeURL == "" {
		t.Errorf("the answer got lost with its caller: %+v, %v", p, err)
	}
}

// A broker that never answers takes the order's whole time. That it failed is still recorded, or the next try wouldn't wait longer.
func TestConnectSettleRecordsATryThatTookAllItsTime(t *testing.T) {
	t.Parallel()
	w := newConnectWorld(t)
	c := w.create()
	if err := w.engine.Start(t.Context(), w.workspace.ID, c.ID, c.URL[strings.LastIndex(c.URL, "/")+1:], browserCookie()); err != nil {
		t.Fatal(err)
	}
	w.pool.blockedContext = func(ctx context.Context, _ managed.StagingAction) { <-ctx.Done() }
	w.engine.Settle(t.Context(), w.workspace.ID, c.ID, time.Millisecond)
	w.engine.Wait()
	if n := w.fix.Scalar(`SELECT failures::bigint FROM connect_sessions WHERE id = $1`, c.ID); n != int64(1) {
		t.Errorf("%v failures recorded", n)
	}
}

// A database that stops answering between an order and the look at what came of it doesn't keep the caller longer than they were to
// wait.
func TestConnectSettleEndsWhileTheDatabaseIsStuck(t *testing.T) {
	w := newConnectWorld(t)
	c := w.create()
	cookie, state := w.start(c)
	code := w.stage(c, cookie, state)
	if _, err := w.engine.Complete(t.Context(), w.by, w.workspace.ID, c.ID, code, "u1"); err != nil {
		t.Fatal(err)
	}
	stuck := make(chan struct{})
	w.pool.activating = func() { // the order's transaction has the table: whoever waits for it now gets it next
		go func() {
			defer close(stuck)
			w.fix.Exec(`DO $$ BEGIN LOCK TABLE connect_sessions IN ACCESS EXCLUSIVE MODE; PERFORM pg_sleep(8); END $$`)
		}()
		for w.fix.Count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	began := time.Now()
	w.engine.Settle(t.Context(), w.workspace.ID, c.ID, 2*time.Second)
	if took := time.Since(began); took > 6*time.Second {
		t.Errorf("waited %s", took)
	}
	<-stuck
	if got := w.get(c.ID); got.State != "completed" {
		t.Errorf("the session is %s", got.State)
	}
}

// A product that completes a session while the broker is slow learns soon that it is completing. Its order goes on and is sent
// once, however often the call is repeated.
func TestConnectCompletionAnswersBeforeASlowBroker(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.started(c)
	code := s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}))
	slow := make(chan struct{})
	s.pool.blocked = func(a managed.StagingAction) {
		if a.Op == "staging.activate" {
			<-slow
		}
	}
	path := s.sessions() + "/" + c.ID
	for range 2 {
		began := time.Now()
		status, got := s.api(s.by.App, http.MethodPost, path+"/complete", map[string]any{"code": code, "user": "u1"})
		if took := time.Since(began); status != http.StatusAccepted || got["state"] != "completing" || took > 10*time.Second {
			t.Errorf("after %s: %d %v", took, status, got)
		}
	}
	close(slow)
	s.connectWorld.engine.Wait()
	s.is(c.ID, "completed", "")
	if n := s.orders("staging.activate"); n != 1 {
		t.Errorf("%d activations", n)
	}
	if status, got := s.api(s.by.App, http.MethodPost, path+"/complete", map[string]any{"code": code, "user": "u1"}); status != http.StatusOK || got["state"] != "completed" {
		t.Errorf("afterwards: %d %v", status, got)
	}
}

// An address the operator removed gets no browser and no code any more, at whatever step the session is.
func TestConnectPageRemovedReturnAddress(t *testing.T) {
	s := newConnectSite(t)
	register := func(addresses ...string) {
		t.Helper()
		if err := s.reg.SetConnectSettings(t.Context(), s.by.App, managed.ConnectSettings{Name: "Board", ReturnURLs: addresses, Connectors: []string{"github"}}); err != nil {
			t.Fatal(err)
		}
	}
	stays := func(what string, c managed.ConnectSession, r shown) {
		t.Helper()
		if r.to != page(c) {
			t.Errorf("%s: %d %q", what, r.code, r.to)
		}
	}
	callback := func(c managed.ConnectSession) url.Values {
		return url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}
	}
	early, signing, leaving, refused, staged := s.create(), s.create(), s.create(), s.create(), s.create()
	unused := s.browser()
	unused.get(link(early))
	one, two, three, four := s.started(signing), s.started(leaving), s.started(refused), s.started(staged)
	s.back(staged, four.callback(callback(staged)))
	register(returnURL + "/other")

	stays("Back with the link", early, unused.press(link(early), "back"))
	s.is(early.ID, "cancelled", "by_person")
	stays("the callback", signing, one.callback(callback(signing)))
	s.is(signing.ID, "awaiting_completion", "")
	stays("Back", leaving, two.press(page(leaving), "back"))
	stays("a refusal", refused, three.callback(url.Values{"state": {s.stateOf(refused.ID)}, "error": {"access_denied"}}))
	stays("the button", staged, four.press(page(staged), "return"))
	stays("the button after an ending", refused, three.press(page(refused), "return"))
	for c, b := range map[managed.ConnectSession]*connectBrowser{signing: one, leaving: two, refused: three, staged: four} {
		r := b.get(page(c))
		r.has(t, http.StatusOK)
		if strings.Contains(r.body, "<button") {
			t.Errorf("a button that leads nowhere: %s", r.body)
		}
	}
	one.get(page(signing)).has(t, http.StatusOK, "can't be finished", "tell Board's support")

	register(returnURL)
	if s.back(staged, four.press(page(staged), "return")) == "" {
		t.Error("no code once the address is back")
	}
}

// A broker answer that got lost leaves a page that waits, and the background round carries on from there.
func TestConnectPageLostBrokerAnswers(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.browser()
	b.get(link(c))
	s.pool.lose = "staging.begin"
	if r := b.press(link(c), "start"); r.to != page(c) {
		t.Fatalf("Start with a lost answer: %d %q", r.code, r.to)
	}
	waits := func() {
		t.Helper()
		r := b.get(page(c))
		r.has(t, http.StatusOK, "One moment, please", `role="status"`)
		if r.header.Get("Refresh") != "2" {
			t.Errorf("the page doesn't look again: %q", r.header.Get("Refresh"))
		}
	}
	round := func() {
		t.Helper()
		s.clock.Advance(6 * time.Second)
		if err := s.engine.Round(t.Context(), s.workspace.ID); err != nil {
			t.Fatal(err)
		}
	}
	waits()
	round()
	b.get(page(c)).has(t, http.StatusOK, "Continue at GITHUB")
	s.pool.lose = "staging.stage"
	if r := b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}); r.to != page(c) {
		t.Fatalf("the callback with a lost answer: %d %q", r.code, r.to)
	}
	waits()
	round()
	// Looking makes no code; only the button does.
	b.get(page(c)).has(t, http.StatusOK, "Almost done", `value="return"`)
	code := s.back(c, b.press(page(c), "return"))
	path := s.sessions() + "/" + c.ID
	s.pool.lose = "staging.activate"
	if status, got := s.api(s.by.App, http.MethodPost, path+"/complete", map[string]any{"code": code, "user": "u1"}); status != http.StatusAccepted || got["state"] != "completing" {
		t.Fatalf("complete with a lost answer: %d %v", status, got)
	}
	b.get(page(c)).has(t, http.StatusOK, "Board is finishing the connection")
	// Cancelling too late: the broker has activated already, and says so.
	s.clock.Advance(6 * time.Second)
	if status, got := s.api(s.by.App, http.MethodDelete, path, nil); status != http.StatusOK || got["state"] != "completed" {
		t.Fatalf("cancel after the broker's decision: %d %v", status, got)
	}
}

// A workspace that is still being set up, a pool that hasn't reported and a failing check keep the link usable.
func TestConnectPageNotYet(t *testing.T) {
	s := newConnectSite(t)
	s.fix.Exec(`UPDATE `+s.fix.Ident("managed_workspaces")+` SET state = 'creating' WHERE workspace_id = $1`, string(s.workspace.ID))
	s.pool.known = false
	c := s.create()
	b := s.browser()
	r := b.get(link(c))
	r.has(t, http.StatusOK, "still being set up")
	if r.header.Get("Refresh") == "" || strings.Contains(r.body, "<button") {
		t.Error("the page offers what can't work yet")
	}
	if r := b.press(link(c), "start"); r.to != link(c) {
		t.Errorf("Start too early: %d %q", r.code, r.to)
	}
	s.fix.Exec(`UPDATE `+s.fix.Ident("managed_workspaces")+` SET state = 'active' WHERE workspace_id = $1`, string(s.workspace.ID))
	b.get(link(c)).has(t, http.StatusOK, "still being set up")
	b.press(link(c), "start").has(t, http.StatusServiceUnavailable, "can't answer right now", "reload")
	s.pool.known = true
	b.get(link(c)).has(t, http.StatusOK, "<button")
	s.engine.broken = core.CheckUnavailable(nil)
	b.get(link(c)).has(t, http.StatusServiceUnavailable, "reload")
	s.engine.broken = nil
	s.is(c.ID, "created", "")
	b.press(link(c), "start")
	state := s.stateOf(c.ID)
	s.engine.broken = core.CheckUnavailable(nil)
	b.callback(url.Values{"state": {state}, "code": {"c"}}).has(t, http.StatusServiceUnavailable, "reload")
	s.engine.broken = kelso.Wrap(problem.Internal, context.Canceled, canary.New("private_cause"))
	r = b.get(page(c))
	r.has(t, http.StatusServiceUnavailable, "reload")
	canary.AssertAbsent(t, "the error page", []byte(r.body))
	s.engine.broken = nil
	if s.back(c, b.callback(url.Values{"state": {state}, "code": {"c"}})) == "" { // the reload
		t.Error("the callback was used up by the failure")
	}
}

// Once a deleted workspace's rows go, its sessions can't be written any more. A person's late click is no fault to report.
func TestConnectPageSealedWorkspace(t *testing.T) {
	var log bytes.Buffer
	s := newConnectSite(t, func(c *httpapi.Config) { c.Log = slog.New(slog.NewTextHandler(&log, nil)) })
	signing, staged, unused := s.create(), s.create(), s.create()
	one, two, three := s.started(signing), s.started(staged), s.browser()
	s.back(staged, two.callback(url.Values{"state": {s.stateOf(staged.ID)}, "code": {"c"}}))
	three.get(link(unused))
	if err := s.st.CloseWorkspace(t.Context(), s.workspace.ID, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	s.fix.Exec(`UPDATE workspace_fences SET state = 'sealed', sealed_at = now() WHERE workspace_id = $1`, string(s.workspace.ID))
	for what, r := range map[string]shown{
		"the callback": one.callback(url.Values{"state": {s.stateOf(signing.ID)}, "code": {"c"}}), "Back": one.press(page(signing), "back"),
		"the button": two.press(page(staged), "return"), "Start": three.press(link(unused), "start"),
	} {
		r.has(t, http.StatusGone, "This link doesn't work any more")
		if t.Failed() {
			t.Fatal(what)
		}
	}
	if log.Len() != 0 {
		t.Errorf("logged: %s", &log)
	}
}

// What a service or a proxy makes of the callback's address: an empty error is none, and parameters that come twice are
// answered by a page, with the page's headers.
func TestConnectPageOddCallbacks(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.started(c)
	q := url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}
	for _, name := range []string{"state", "code", "error", "iss"} {
		twice := maps.Clone(q)
		twice[name] = []string{"a", "b"}
		b.callback(twice).has(t, http.StatusBadRequest, "This sign-in can't go on", "start again")
		if r := s.browser().callback(twice); r.to != "/oauth-done?reason=invalid_input&result=error" {
			t.Errorf("%s twice, in a browser of no product: %d %q %s", name, r.code, r.to, r.body)
		}
	}
	b.callback(url.Values{"code": {"c"}}).has(t, http.StatusBadRequest, "start again")
	s.is(c.ID, "started", "")
	q.Set("error", "")
	if s.back(c, b.callback(q)) == "" {
		t.Error("an empty error ended the sign-in")
	}
}

// An address that names nothing says no more than a used link.
func TestConnectPageUnknownAddresses(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	elsewhere := strings.Replace(link(c), string(s.workspace.ID), ids.New(ids.PrefixWorkspace), 1)
	b := s.browser()
	for _, p := range []string{elsewhere, "/connect/x/y/z", "/connect/" + string(s.workspace.ID) + "/" + ids.New(ids.PrefixConnectSession) + "/link", page(c) + "/wrong",
		"/connect/" + url.PathEscape("<b>") + "/%00/x"} {
		b.get(p).has(t, http.StatusGone, "This link doesn't work any more")
		b.press(p, "start").has(t, http.StatusGone)
	}
	s.is(c.ID, "created", "")
}

// The product's settings are the host's text, and the page never lets it be more.
func TestConnectPageBrand(t *testing.T) {
	s := newConnectSite(t)
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	set := managed.ConnectSettings{Name: `<script>alert(1)</script> & "Sons"`, Accent: "#ffee00", Privacy: "https://product.test/privacy?a=1&b=2", Support: "mailto:help@product.test",
		Logo: logo.Bytes(), ReturnURLs: []string{returnURL}, Connectors: []string{"github"}}
	if err := s.reg.SetConnectSettings(t.Context(), s.by.App, set); err != nil {
		t.Fatal(err)
	}
	c := s.create()
	b := s.browser()
	r := b.get(link(c))
	r.has(t, http.StatusOK, set.Name, `src="data:image/png;base64,`, `href="https://product.test/privacy?a=1&b=2"`, `href="mailto:help@product.test"`)
	if !strings.Contains(r.body, "--accent: #ffee00; --on-accent: #000000;") {
		t.Error("not the product's colour")
	}
	b.press(link(c), "start")
	b.get(page(c)).has(t, http.StatusOK, set.Name)
	set.Accent, set.Logo = "#102030", nil
	if err := s.reg.SetConnectSettings(t.Context(), s.by.App, set); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.get(page(c)).body, "--accent: #102030; --on-accent: #ffffff;") {
		t.Error("unreadable on a dark colour")
	}
}

// Sentences only the page can say keep the person there first; everything else goes straight back.
func TestConnectPageNotices(t *testing.T) {
	dropped := func(code string) func(*managed.StagingResult) {
		return func(v *managed.StagingResult) { v.Status, v.Code, v.Account = "dropped", code, nil }
	}
	for name, tc := range map[string]struct {
		answer         func(*managed.StagingResult)
		connector, way string
		state, reason  string
		words          []string
	}{
		"wider rights": {func(v *managed.StagingResult) { v.Wider = true }, "slack", "oauth_user_read", "awaiting_completion", "",
			[]string{"SLACK gave more than you chose; kelso uses only reading."}},
		"refresh required": {dropped("refresh_required"), "github", "", "failed", "refresh_required",
			[]string{"GITHUB gave only short access. Please connect again and agree to lasting access."}},
		"bot taken": {dropped("already_connected"), "slack", "oauth_app", "failed", "bot_already_connected",
			[]string{"This SLACK bot is already connected by somebody else in this workspace.", "If Board lets you choose, sign in as yourself instead."}},
		"bot taken without a choice": {dropped("already_connected"), "slack", "", "failed", "bot_already_connected",
			[]string{"This SLACK bot is already connected by somebody else in this workspace."}},
		"person taken": {dropped("already_connected"), "slack", "oauth_user", "failed", "already_connected", nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := newConnectSite(t)
			s.offersSlack()
			c := s.choose(tc.connector, tc.way)
			b := s.started(c)
			s.pool.answer = tc.answer
			r := b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}})
			if tc.words == nil {
				s.back(c, r)
			} else if r.to != page(c) {
				t.Fatalf("the person isn't told: %d %q", r.code, r.to)
			}
			s.is(c.ID, tc.state, tc.reason)
			b.get(page(c)).has(t, http.StatusOK, append(tc.words, `value="return"`)...)
			if code := s.back(c, b.press(page(c), "return")); (code != "") != (tc.state == "awaiting_completion") {
				t.Errorf("the code after the sentence: %v", code != "")
			}
		})
	}
}

// Every reason a session can fail for has words, and says what to do next.
func TestConnectPageReasons(t *testing.T) {
	for _, code := range []string{"other_account", "already_connected", "account_busy", "account_limited", "oauth_failed", "unheard_of"} {
		s := newConnectSite(t)
		c := s.create()
		b := s.started(c)
		s.pool.answer = func(v *managed.StagingResult) { v.Status, v.Code, v.Account = "dropped", code, nil }
		s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}))
		r := b.get(page(c))
		r.has(t, http.StatusOK, "Your GITHUB account wasn't connected", "Board")
		if code == "already_connected" && strings.Contains(r.body, "u1") {
			t.Error("the page names somebody")
		}
		if code != "unheard_of" && strings.Contains(r.body, "Something went wrong") {
			t.Errorf("no words for %s", code)
		}
	}
}

// The five operations over HTTP: each looks only into the calling app's own workspaces.
func TestConnectOperationsBelongToTheApp(t *testing.T) {
	s := newConnectSite(t)
	_, other := s.keyed(managed.SetManage, "m1")
	c := s.create()
	path := s.sessions() + "/" + c.ID
	for _, call := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, s.sessions(), map[string]any{"user": "u1", "connector": "github", "return_url": returnURL, "state": strings.Repeat("a", 24)}},
		{http.MethodGet, path, nil}, {http.MethodDelete, path, nil},
		{http.MethodPost, path + "/complete", map[string]any{"code": "x", "user": "u1"}},
		{http.MethodGet, "/connectors?workspace=" + string(s.workspace.ID), nil},
	} {
		unknown := strings.ReplaceAll(call.path, string(s.workspace.ID), ids.New(ids.PrefixWorkspace))
		theirs, one := s.api(other.ID, call.method, call.path, call.body)
		nobodys, two := s.api(other.ID, call.method, unknown, call.body)
		if theirs != nobodys || one["code"] != string(problem.WorkspaceUnknown) || string(mustJSON(t, one)) != string(mustJSON(t, two)) {
			t.Errorf("%s %s: %d %v, an unknown one: %d %v", call.method, call.path, theirs, one, nobodys, two)
		}
	}
	for _, id := range []string{"x", "%00", ids.New(ids.PrefixWorkspace), c.ID + "a"} {
		for _, call := range []struct {
			method, path string
			body         any
		}{{http.MethodGet, "", nil}, {http.MethodDelete, "", nil}, {http.MethodPost, "/complete", map[string]any{"code": "x", "user": "u1"}}} {
			if code, got := s.api(s.by.App, call.method, s.sessions()+"/"+id+call.path, call.body); code != http.StatusNotFound || got["code"] != string(problem.NotFound) {
				t.Errorf("%s %s%s: %d %v", call.method, id, call.path, code, got)
			}
		}
	}
	s.is(c.ID, "created", "")
}

func TestListManagedConnectors(t *testing.T) {
	s := newConnectSite(t)
	row := func(query string) map[string]any {
		t.Helper()
		code, got := s.api(s.by.App, http.MethodGet, "/connectors"+query, nil)
		if code != http.StatusOK {
			t.Fatalf("%d %v", code, got)
		}
		for _, v := range got["items"].([]any) {
			if m := v.(map[string]any); m["connector"] == "github" {
				return m
			}
		}
		t.Fatal("no github")
		return nil
	}
	in := "?workspace=" + string(s.workspace.ID)
	if m := row(""); m["offered"] != nil || m["not_offered"] != nil || m["name"] != "GITHUB" || len(m["sign_ins"].([]any)) != 1 {
		t.Errorf("without a workspace: %v", m)
	}
	if m := row(in); m["offered"] != true || m["oauth_app"] != "host" || len(m["sign_ins"].([]any)) != 1 {
		t.Errorf("the host's app: %v", m)
	}
	s.pool.offers[0].App = "product"
	if m := row(in); m["oauth_app"] != "own" {
		t.Errorf("the product's app: %v", m)
	}
	for reason, want := range map[string]string{"no_oauth_app": "no_oauth_app", "app_needs_servers": "needs_operator", "destination_not_admitted": "needs_operator", "staging_unsupported": "unsupported", "new": "unsupported"} {
		s.pool.offers[0].App, s.pool.offers[0].Reason = "", reason
		if m := row(in); m["offered"] != false || m["not_offered"] != want || m["oauth_app"] != nil || m["sign_ins"] != nil {
			t.Errorf("%s: %v", reason, m)
		}
	}
	s.pool.offers = nil
	if m := row(in); m["not_offered"] != "unsupported" {
		t.Errorf("no row: %v", m)
	}
	s.pool.known = false
	if m := row(in); m["offered"] != nil || len(m["sign_ins"].([]any)) != 1 {
		t.Errorf("before the pool reports: %v", m)
	}
	if err := s.reg.SetConnectSettings(t.Context(), s.by.App, managed.ConnectSettings{Name: "Board"}); err != nil {
		t.Fatal(err)
	}
	if m := row(""); m["offered"] != false || m["not_offered"] != "turned_off" || m["sign_ins"] != nil {
		t.Errorf("turned off: %v", m)
	}
	if code, got := s.api(s.by.App, http.MethodGet, "/connectors?workspace=", nil); code != http.StatusBadRequest {
		t.Errorf("an empty workspace: %d %v", code, got)
	}
}

// Too many callbacks from one address: a customer reads the page's own words, and the reload still works.
func TestConnectPageCallbackLimit(t *testing.T) {
	s := newConnectSite(t, func(c *httpapi.Config) { c.CallbackLimit = &httpapi.RateLimit{Burst: 1, Every: time.Minute} })
	c := s.create()
	b := s.started(c)
	b.s.h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, gatewayOrigin+"/oauth/callback?state=made-up", nil))
	q := url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}
	r := b.callback(q)
	r.has(t, http.StatusTooManyRequests, "reload this page")
	if r.header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	s.clock.Advance(time.Minute)
	if s.back(c, b.callback(q)) == "" {
		t.Error("the reload doesn't work")
	}
}

// Made-up ids stop costing lookups, and only they do that: people with valid links at one address never use it up.
func TestConnectPageMissLimit(t *testing.T) {
	s := newConnectSite(t, func(c *httpapi.Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")} })
	c := s.create()
	most := httpapi.DefaultConnectMissLimit.Burst
	from := func(b *connectBrowser, addr, to string) shown {
		t.Helper()
		return b.do(http.MethodGet, to, nil, "X-Forwarded-For", addr)
	}
	const office, elsewhere = "198.51.100.1", "198.51.100.2"
	own := s.started(s.create())
	for range most + 5 {
		from(s.browser(), office, link(c)).has(t, http.StatusOK, `value="start"`)
	}
	own.do(http.MethodPost, link(c), url.Values{"do": {"start"}}, "X-Forwarded-For", office, "Sec-Fetch-Site", "cross-site").has(t, http.StatusForbidden)
	for i := range most {
		p := "/connect/" + ids.New(ids.PrefixWorkspace) + "/" + ids.New(ids.PrefixConnectSession)
		switch i % 3 {
		case 0:
			from(own, office, p).has(t, http.StatusForbidden)
		case 1:
			from(own, office, p+"/link").has(t, http.StatusGone)
		case 2:
			own.do(http.MethodPost, p+"/link", url.Values{"do": {"start"}}, "X-Forwarded-For", office).has(t, http.StatusGone)
		}
	}
	looked := s.engine.views.Load()
	r := from(s.browser(), office, link(c))
	r.has(t, http.StatusTooManyRequests, "links that don't work were opened from your network", "reload this page")
	if r.header.Get("Retry-After") == "" || s.engine.views.Load() != looked {
		t.Errorf("Retry-After %q after %d lookups", r.header.Get("Retry-After"), s.engine.views.Load()-looked)
	}
	own.do(http.MethodPost, link(c), url.Values{"do": {"start"}}, "X-Forwarded-For", office).has(t, http.StatusTooManyRequests)
	s.is(c.ID, "created", "")
	from(s.browser(), elsewhere, link(c)).has(t, http.StatusOK)
	s.clock.Advance(httpapi.DefaultConnectMissLimit.Every)
	from(s.browser(), office, link(c)).has(t, http.StatusOK)
}

// The broker's answer to an activation overtakes its report of the record now and then. The product gets its account with the
// first answer, and the broker no second order.
func TestConnectCompletesBeforeTheRecordIsReported(t *testing.T) {
	s := newConnectSite(t)
	c := s.create()
	b := s.started(c)
	code := s.back(c, b.callback(url.Values{"state": {s.stateOf(c.ID)}, "code": {"c"}}))
	s.pool.mu.Lock()
	s.pool.unreported = 2
	s.pool.mu.Unlock()
	status, got := s.api(s.by.App, http.MethodPost, s.sessions()+"/"+c.ID+"/complete", map[string]any{"code": code, "user": "u1"})
	if status != http.StatusOK || got["state"] != "completed" || s.orders("staging.activate") != 1 {
		t.Fatalf("complete: %d %v after %d orders", status, got, s.orders("staging.activate"))
	}
}
