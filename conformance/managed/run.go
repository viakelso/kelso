package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Credentials are an app's keys, as the product holds them.
type Credentials struct {
	ClientID    string
	Manage, Act *Key
	Spare       *Key // a second key of the act set, which the suite retires
}

// Target is a gateway under test. The suite changes the operator's settings as it likes, so it needs one for itself.
type Target struct {
	URL       string // the issuer
	HTTP      *http.Client
	App       Credentials
	Other     Credentials // a second managing app
	ReturnURL string      // registered for both; nothing has to answer there
	Operator  func(Order) (Reply, error)
}

// Case is one test of a suite.
type Case struct {
	Name string
	run  func(*run)
}

// Failure is what a case found.
type Failure struct{ Case, Text string }

func (f Failure) String() string { return f.Case + ": " + f.Text }

// runCases runs them one after the other: they share the operator's settings and the clock.
func runCases(ctx context.Context, cases []Case, start func(*run)) []Failure {
	var all []Failure
	for _, c := range cases {
		r := &run{ctx: ctx}
		var wg sync.WaitGroup
		wg.Go(func() {
			start(r)
			c.run(r)
		})
		wg.Wait()
		for _, f := range r.failures {
			all = append(all, Failure{c.Name, f})
		}
		if ctx.Err() != nil {
			return append(all, Failure{c.Name, ctx.Err().Error()})
		}
	}
	return all
}

// run is one case at work.
type run struct {
	ctx context.Context
	Target
	contract *Contract
	driver   string             // of a product
	subjects map[string]subject // of its people with an account, in all cases of the run
	ordered  string             // the person the last write was ordered for
	seen     []Entry            // read from the log and still to be looked at
	dpop     *Key
	nonces   map[string]string
	failures []string
	lenient  bool // for a client that has to live with any answer
}

// fail records a finding and ends the case.
func (r *run) fail(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
	runtime.Goexit()
}

func (r *run) check(ok bool, format string, args ...any) {
	if !ok {
		r.fail(format, args...)
	}
}

func (r *run) must(err error, what string) {
	if err != nil {
		r.fail("%s: %v", what, err)
	}
}

func (r *run) order(o Order) Reply {
	reply, err := r.Operator(o)
	r.must(err, "order "+o.Do)
	return reply
}

func (r *run) operator(do string) { r.order(Order{Do: do}) }

// answer is a response that was found to fit the contract.
type answer struct {
	what   string
	status int
	header http.Header
	body   map[string]any
	raw    string
	token  bool // of the token endpoint
}

func (a answer) text(k string) string { s, _ := a.body[k].(string); return s }

func (a answer) object(k string) map[string]any { m, _ := a.body[k].(map[string]any); return m }

func (a answer) items() []map[string]any {
	var out []map[string]any
	list, _ := a.body["items"].([]any)
	for _, v := range list {
		m, _ := v.(map[string]any)
		out = append(out, m)
	}
	return out
}

// is checks the status of a success.
func (r *run) is(a answer, status int) answer {
	r.check(a.status == status, "%s: status %d %s, want %d", a.what, a.status, a.text("code")+a.text("error"), status)
	return a
}

// refused checks a refusal in its whole form (37 Refusals). Detail "" isn't checked.
func (r *run) refused(a answer, code, detail string) answer {
	row, known := Refusals[code]
	if !known {
		row.Status = a.status
	}
	status := row.Status
	if a.token {
		status = row.TokenStatus
		r.check(a.text("error") == row.Error, "%s: error %q, want %q", a.what, a.text("error"), row.Error)
	}
	r.check(a.text("code") == code, "%s: status %d code %q, want %s", a.what, a.status, a.text("code"), code)
	r.check(a.status == status, "%s: %s with status %d, want %d", a.what, code, a.status, status)
	r.check(detail == "" || a.text("detail") == detail, "%s: %s with detail %q, want %q", a.what, code, a.text("detail"), detail)
	can, given := a.body["can_pass"].(bool)
	r.check(given == (row.CanPass != nil), "%s: %s: can_pass given: %v", a.what, code, given)
	r.check(!given || code == "workspace_deleting" || can == *row.CanPass, "%s: %s: can_pass %v", a.what, code, can)
	r.check(!slices.Contains(WithHistory, code) || a.text("history") != "", "%s: %s without a history", a.what, code)
	if known {
		kind := "refusal"
		if a.token {
			kind = "token_refusal"
		}
		r.must(r.contract.Managed(kind, []byte(a.raw)), a.what+": "+code)
	}
	if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		r.check(a.header.Get("Retry-After") != "", "%s: %s without Retry-After", a.what, code)
	}
	return a
}

// send sends a request built by make, again when the gateway demands a nonce, and checks the answer against the contract.
func (r *run) send(what, op, method string, u *url.URL, make func(nonce string) (http.Header, []byte)) answer {
	class := "api"
	if op == "oauthToken" {
		class = "token"
	}
	for attempt := 0; ; attempt++ {
		h, body := make(r.nonces[class])
		req, err := http.NewRequestWithContext(r.ctx, method, u.String(), bytes.NewReader(body)) // #nosec G704 -- the caller names the gateway
		r.must(err, what)
		maps.Copy(req.Header, h)
		res, err := r.HTTP.Do(req) // #nosec G704 -- as above
		r.must(err, what)
		raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		_ = res.Body.Close()
		r.must(err, what)
		nonce := res.Header.Get("DPoP-Nonce")
		if nonce != "" {
			r.nonces[class] = nonce
		}
		demanded := strings.Contains(res.Header.Get("WWW-Authenticate"), "use_dpop_nonce") || strings.Contains(string(raw), `"use_dpop_nonce"`)
		if attempt == 0 && nonce != "" && demanded {
			continue
		}
		a := answer{what: what, status: res.StatusCode, header: res.Header, raw: string(raw), token: class == "token"}
		if len(raw) > 0 {
			err := json.Unmarshal(raw, &a.body)
			r.check(err == nil || r.lenient, "%s: the body isn't a JSON object", what)
		}
		if op != "" && !r.lenient {
			if err := r.contract.Answer(op, res.StatusCode, res.Header.Get("Content-Type"), raw); err != nil {
				r.fail("%s: status %d doesn't fit the contract: %v", what, res.StatusCode, err)
			}
			kind := map[string]string{"oauthToken 200": "token_answer", "getDiscovery 200": "discovery",
				"getManagedOutcome 404": "outcome_not_found"}[op+" "+strconv.Itoa(res.StatusCode)]
			if kind == "token_answer" && a.body["issued_token_type"] != nil { // an agent's, which has a form of its own
				kind = ""
			}
			if kind != "" && (kind != "outcome_not_found" || a.text("code") == "not_found") {
				r.must(r.contract.Managed(kind, raw), what)
			}
		}
		return a
	}
}

func jti() string { return "suite-" + Random(32) }

// proofFor makes a DPoP proof; edit makes it wrong.
func (r *run) proofFor(key *Key, method string, u *url.URL, access, nonce string, edit func(c map[string]any)) string {
	c := map[string]any{"jti": jti(), "htm": method, "htu": u.Scheme + "://" + u.Host + u.EscapedPath(), "iat": time.Now().Unix()}
	if access != "" {
		c["ath"] = Hash(access)
	}
	if nonce != "" {
		c["nonce"] = nonce
	}
	if edit != nil {
		edit(c)
	}
	jwk := key.Public
	jwk.Kid = ""
	p, err := key.Sign(map[string]any{"typ": "dpop+jwt", "alg": key.Alg, "jwk": jwk}, c)
	r.must(err, "proof")
	return p
}

func (r *run) url(path string) *url.URL {
	u, err := url.Parse(r.URL + path)
	r.must(err, "url")
	return u
}

// clientJWT is the app's client authentication.
func (r *run) clientJWT(app Credentials, key *Key, edit func(c map[string]any)) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": app.ClientID, "sub": app.ClientID, "aud": r.URL, "iat": now, "exp": now + 60, "jti": jti()}
	if edit != nil {
		edit(c)
	}
	s, err := key.Sign(map[string]any{"typ": "JWT", "alg": key.Alg, "kid": key.Public.Kid}, c)
	r.must(err, "client assertion")
	return s
}

// token asks the token endpoint. Form is made anew for each attempt, because each signature is used once. There is no
// Kelso-Client header: a gateway must not ask a product's server for it.
func (r *run) token(what string, form func() url.Values) answer {
	u := r.url("/oauth2/token")
	return r.send(what, "oauthToken", http.MethodPost, u, func(nonce string) (http.Header, []byte) {
		h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"},
			"Dpop": {r.proofFor(r.dpop, http.MethodPost, u, "", nonce, nil)}}
		return h, []byte(form().Encode())
	})
}

func (r *run) manageForm(app Credentials, key *Key) url.Values {
	return url.Values{"grant_type": {"client_credentials"}, "scope": {"workspaces:manage"}, "client_id": {app.ClientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {r.clientJWT(app, key, nil)}}
}

// assertion signs a user assertion; edit makes it wrong.
func (r *run) assertion(app Credentials, key *Key, ws, user, scope string, edit func(h, c map[string]any)) string {
	now := time.Now().Unix()
	h := map[string]any{"typ": "kelso-user-assertion-v1+jwt", "alg": key.Alg, "kid": key.Public.Kid}
	c := map[string]any{"iss": app.ClientID, "sub": user, "aud": r.URL, "wsp": ws, "scope": scope, "iat": now, "exp": now + 60, "jti": jti()}
	if edit != nil {
		edit(h, c)
	}
	s, err := key.Sign(h, c)
	r.must(err, "assertion")
	return s
}

func (r *run) userForm(app Credentials, key *Key, assertion string) url.Values {
	f := r.manageForm(app, key)
	f.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	f.Del("scope")
	f.Set("assertion", assertion)
	return f
}

const allScopes = "catalog:read ops:read ops:write events:read events:watch"

// exchange asks for a user's token.
func (r *run) exchange(app Credentials, ws, user, scope string) answer {
	return r.token("token for "+user, func() url.Values {
		return r.userForm(app, app.Act, r.assertion(app, app.Act, ws, user, scope, nil))
	})
}

// acting returns a user's access token.
func (r *run) acting(ws, user string) string {
	return r.is(r.exchange(r.App, ws, user, allScopes), http.StatusOK).text("access_token")
}

func (r *run) managing(app Credentials) string {
	return r.is(r.token("management token", func() url.Values { return r.manageForm(app, app.Manage) }), http.StatusOK).text("access_token")
}

// api sends a request with a token.
func (r *run) api(token, method, path string, body any, headers ...string) answer {
	u := r.url(path)
	op, _ := r.contract.Match(method, u)
	return r.send(method+" "+path, op, method, u, func(nonce string) (http.Header, []byte) {
		h := http.Header{"Authorization": {"DPoP " + token}, "Dpop": {r.proofFor(r.dpop, method, u, token, nonce, nil)}, "Kelso-Client": {"conformance"}}
		for i := 0; i+1 < len(headers); i += 2 {
			h.Set(headers[i], headers[i+1])
		}
		var raw []byte
		if body != nil {
			h.Set("Content-Type", "application/json")
			raw, _ = json.Marshal(body)
		}
		return h, raw
	})
}

// manage sends a management request with a new token.
func (r *run) manage(method, path string, body any, headers ...string) answer {
	return r.api(r.managing(r.App), method, "/v1/managed-workspaces"+path, body, headers...)
}

type object = map[string]any

// workspace makes one that is active, with the users u1 and u2.
func (r *run) workspace() string {
	a := r.is(r.manage(http.MethodPost, "", object{"external_id": "suite-" + Random(12)}), http.StatusAccepted)
	id := a.text("id")
	for i := 0; a.text("state") != "active"; i++ {
		r.check(i < 1800, "the workspace doesn't become active")
		if i > 0 {
			r.pause()
		}
		a = r.is(r.manage(http.MethodGet, "/"+id, nil), http.StatusOK)
	}
	for _, u := range []string{"u1", "u2"} {
		r.is(r.manage(http.MethodPut, "/"+id+"/users/"+u, nil), http.StatusCreated)
	}
	return id
}

func (r *run) pause() {
	select {
	case <-r.ctx.Done():
	case <-time.After(100 * time.Millisecond):
	}
}

// --- A person's browser ---------------------------------------------------------------------------------------------

// browser follows redirects inside the gateway and stops at every other address, which it keeps in Left.
type browser struct {
	r    *run
	http *http.Client
	at   *url.URL
	page string
	left *url.URL
	code int
	wait bool // the page reloads by itself
}

func (r *run) browser() *browser {
	jar, err := cookiejar.New(nil)
	r.must(err, "browser")
	b := &browser{r: r}
	own := r.url("/").Host
	c := *r.HTTP
	c.Jar = jar
	c.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != own {
			b.left = req.URL
			return http.ErrUseLastResponse
		}
		return nil
	}
	b.http = &c
	return b
}

func (b *browser) do(method string, u string, form url.Values, origin string) {
	req, err := http.NewRequestWithContext(b.r.ctx, method, u, strings.NewReader(form.Encode()))
	b.r.must(err, "browser")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
	}
	b.left = nil
	res, err := b.http.Do(req)
	b.r.must(err, "browser")
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	b.r.must(err, "browser")
	b.at, b.page, b.code, b.wait = res.Request.URL, string(raw), res.StatusCode, res.Header.Get("Refresh") != ""
}

func (b *browser) open(u string) { b.do(http.MethodGet, u, nil, "") }

// press sends the form of the connect page with the button do.
func (b *browser) press(do string) {
	b.r.check(strings.Contains(b.page, `value="`+do+`"`), "the page has no button %q: status %d: %s", do, b.code, b.page)
	b.do(http.MethodPost, b.at.String(), url.Values{"do": {do}}, b.r.URL)
}

// start goes on to the service. Until the workspace's pool has reported, the page waits and reloads by itself.
func (b *browser) start() {
	for until := time.Now().Add(2 * time.Minute); b.wait && time.Now().Before(until); b.open(b.at.String()) {
		b.r.pause()
	}
	b.press("start")
}

// connect creates a session for a user and goes through it as this browser. It returns the id and where the browser ends.
func (b *browser) connect(ws, user string, in SignIn, extra ...string) (id string, back url.Values) {
	s := b.r.session(ws, user, extra...)
	b.open(s.text("url"))
	return s.text("id"), b.signIn(in)
}

const sessionState = "suite-state-0123456789"

// session creates one; extra is a connection to sign in to again.
func (r *run) session(ws, user string, extra ...string) answer {
	body := object{"user": user, "connector": "github", "return_url": r.ReturnURL, "state": sessionState}
	if len(extra) > 0 {
		body["connection"] = extra[0]
	}
	return r.is(r.manage(http.MethodPost, "/"+ws+"/connect-sessions", body), http.StatusCreated)
}

// signIn clicks, signs in at the service and returns what the browser brings back.
func (b *browser) signIn(in SignIn) url.Values {
	b.r.order(Order{Do: NextSignIn, SignIn: &in})
	b.start()
	return b.returned()
}

// atService creates a session for u1 and clicks: the browser waits at the service.
func (r *run) atService(ws string) (id string, b *browser) {
	s, b := r.session(ws, "u1"), r.browser()
	b.open(s.text("url"))
	b.start() // no sign-in was prepared: the service asks
	return s.text("id"), b
}

// signInLate goes on from atService.
func (b *browser) signInLate(in SignIn) url.Values {
	b.r.order(Order{Do: NextSignIn, SignIn: &in})
	b.open(b.at.String())
	return b.returned()
}

func (b *browser) returned() url.Values {
	b.r.check(b.left != nil, "the browser doesn't return to the product: status %d", b.code)
	base := *b.left
	base.RawQuery = ""
	b.r.check(base.String() == b.r.ReturnURL, "the browser is sent to %s", base.String())
	q := b.left.Query()
	b.r.check(q.Get("state") == sessionState && q.Get("session") != "", "the browser returns without session and state")
	for k := range q {
		b.r.check(slices.Contains([]string{"session", "state", "code"}, k), "the return address says %q", k)
	}
	return q
}

var octocat = SignIn{Result: "ok", Account: "583231", Label: "octocat"}

func (r *run) complete(ws, session, code, user string) answer {
	return r.manage(http.MethodPost, "/"+ws+"/connect-sessions/"+session+"/complete", object{"code": code, "user": user})
}

func (r *run) read(ws, session string) answer {
	return r.is(r.manage(http.MethodGet, "/"+ws+"/connect-sessions/"+session, nil), http.StatusOK)
}

// ended checks a session's state and reason, and that it says nothing else.
func (r *run) ended(a answer, state, reason string) {
	r.check(a.text("state") == state && a.text("reason") == reason, "%s: the session is %s (%s), want %s (%s)", a.what,
		a.text("state"), a.text("reason"), state, reason)
	if state != "completed" {
		r.check(a.body["connection"] == nil, "%s: a session that isn't completed names a connection", a.what)
	}
}

// connected connects the user's account and returns the connection.
func (r *run) connected(ws, user string, in SignIn) string {
	id, back := r.browser().connect(ws, user, in)
	a := r.is(r.complete(ws, id, back.Get("code"), user), http.StatusOK)
	r.ended(a, "completed", "")
	con, _ := a.object("connection")["id"].(string)
	r.check(con != "", "completed without a connection")
	return con
}

// ran counts how often an op reached the service since the last count.
func (r *run) ran(op string) int {
	n := 0
	for _, e := range r.operatorLog() {
		if e.Ran == op {
			n++
		}
	}
	return n
}

// operatorLog returns what the gateway got since the last look.
func (r *run) operatorLog() []Entry {
	got := r.order(Order{Do: ReadLog}).Log
	for _, e := range got {
		r.check(!r.unordered(e), "the product carried out a write that nobody ordered, for another person than the one who was asked for")
	}
	log := append(r.seen, got...)
	r.seen = nil
	return log
}

// peek is operatorLog and leaves the entries for the next look.
func (r *run) peek() []Entry {
	r.seen = r.operatorLog()
	return r.seen
}

// unordered reports a write for one of the suite's people, other than the last one the suite ordered one for.
func (r *run) unordered(e Entry) bool {
	for p, s := range r.subjects {
		if e.Ran == writeOp && p != r.ordered && s == (subject{e.Workspace, e.User}) {
			return true
		}
	}
	return false
}
