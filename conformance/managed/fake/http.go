package fake

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

const maxBody = 1 << 20

// ServeHTTP is the gateway. Serve it over HTTP/1.1 and TLS: a lost answer is a connection that ends.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "body", http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tick()
	form := func() url.Values { f, _ := url.ParseQuery(string(body)); return f }
	switch p := r.URL.Path; {
	case p == "/.well-known/kelso" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, "application/json", map[string]any{"version": "fake", "api_versions": []string{"v1"}, "mcp_revision": "none",
			"audit_origin": "fake", "issuer": g.origin, "history": g.s.History,
			"features": []string{"managed_workspaces", "connect_sessions", "user_assertion_v1"}})
	case p == "/.well-known/oauth-authorization-server" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, "application/json", map[string]any{"issuer": g.origin, "token_endpoint": g.origin + "/oauth2/token",
			"grant_types_supported": []string{grantUser, grantManage}, "token_endpoint_auth_methods_supported": []string{"private_key_jwt"}})
	case p == "/oauth2/token" && r.Method == http.MethodPost:
		g.serveToken(w, r, form())
	case strings.HasPrefix(p, "/connect/"):
		g.connect(w, r, form())
	case strings.HasPrefix(p, "/fake-service/"):
		g.service(w, r, form())
	case p == "/connect-callback" && r.Method == http.MethodGet:
		g.callback(w, r)
	default:
		g.serveAPI(w, r, body)
	}
}

// note adds to the log.
func (g *Gateway) note(e *managed.Entry, status int, bad *refusal) {
	e.At, e.Status = g.now(), status
	if bad != nil {
		e.Code = string(bad.code)
		if bad.nonce {
			return // the client's next request is the one that counts
		}
	}
	g.log = append(g.log, *e)
}

func (g *Gateway) serveToken(w http.ResponseWriter, r *http.Request, f url.Values) {
	w.Header().Set("DPoP-Nonce", g.nonce)
	if r.Header.Get("Kelso-Client") == "" {
		no(problem.Unauthenticated, "the Kelso-Client header is required").writeProblem(w)
		return
	}
	e := &managed.Entry{Operation: "oauthToken"}
	if f.Get("grant_type") == grantUser {
		e.Operation = managed.UserToken
	}
	// A scripted answer comes after the caller has proven itself, as every cause does.
	var script *managed.Answer
	if _, _, _, bad := g.peek(r, f); bad == nil {
		script = g.scripted(e.Operation)
	}
	if script != nil && !script.Lost {
		if script.Code == "" {
			g.note(e, script.Status, nil)
			raw(w, script)
			return
		}
		bad := g.script(script)
		g.note(e, bad.writeOAuth(w), bad)
		return
	}
	m, bad := g.issue(r, f, e)
	if script != nil {
		g.note(e, 0, nil)
		drop(w)
		return
	}
	if bad != nil {
		if bad.oauth == "" {
			bad = g.finish(bad)
		}
		g.note(e, bad.writeOAuth(w), bad)
		return
	}
	g.note(e, http.StatusOK, nil)
	writeJSON(w, http.StatusOK, "application/json", m)
}

// peek checks the caller without spending anything.
func (g *Gateway) peek(r *http.Request, f url.Values) (*app, string, string, *refusal) {
	used := g.s.Used
	g.s.Used = map[string]bool{}
	defer func() { g.s.Used = used }()
	a, kid, set, bad := g.client(f)
	if bad == nil {
		_, bad = g.proof(r, "")
	}
	return a, kid, set, bad
}

// scripted takes the next prepared answer for one of the names of an operation.
func (g *Gateway) scripted(names ...string) *managed.Answer {
	for i := range g.answers {
		if slices.Contains(names, g.answers[i].Operation) {
			a := g.answers[i]
			if g.answers[i].Times--; g.answers[i].Times <= 0 {
				g.answers = slices.Delete(g.answers, i, i+1)
			}
			return &a
		}
	}
	return nil
}

func (g *Gateway) script(a *managed.Answer) *refusal {
	bad := &refusal{code: problem.Code(a.Code), detail: a.Detail, canPass: a.CanPass}
	if bad.detail == "" { // these always have one
		bad.detail = map[problem.Code]string{problem.AssertionInvalid: "exp", problem.WorkspaceSuspended: "by_operator",
			problem.WorkspaceDeleting: "by_operator", problem.CeilingDenied: "ops:write", problem.AppLimitReached: "users"}[bad.code]
	}
	switch a.History {
	case "":
	case "current":
		bad.history = g.s.History
	case "previous":
		if len(g.pasts) > 0 {
			bad.history = g.pasts[len(g.pasts)-1]
			break
		}
		fallthrough
	case "unseen":
		bad.history = "hst_" + managed.Random(26)
	default:
		bad.history = "none"
	}
	return g.finish(bad)
}

func raw(w http.ResponseWriter, a *managed.Answer) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(max(a.Status, 200))
	_, _ = io.WriteString(w, a.Body)
}

// drop ends the connection without an answer.
func drop(w http.ResponseWriter) {
	if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
		_ = c.Close()
	}
}

func (g *Gateway) serveAPI(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("DPoP-Nonce", g.nonce)
	id, params := g.contract.Match(r.Method, r.URL)
	e := &managed.Entry{Operation: id}
	refuse := func(bad *refusal) { g.note(e, g.finish(bad).writeProblem(w), bad) }
	if id == "" {
		refuse(no(problem.NotFound, "no such route"))
		return
	}
	manage, isManage := g.manageRoutes()[id]
	own, isUser := g.userRoutes()[id]
	if !isManage && !isUser {
		refuse(no(problem.NotImplemented, "the fake doesn't have this operation"))
		return
	}
	c := &call{r: r, params: params, raw: body, body: decode(body), e: e, header: w.Header()}
	if bad := g.authenticate(c); bad != nil {
		refuse(bad)
		return
	}
	names := []string{id}
	if isUser {
		names = append(names, managed.UserRequest)
	}
	script := g.scripted(names...)
	if script != nil && !script.Lost {
		if script.Code != "" {
			bad := g.script(script)
			g.note(e, bad.writeProblem(w), bad)
			return
		}
		g.note(e, script.Status, nil)
		raw(w, script)
		return
	}
	var status int
	var answer any
	var bad *refusal
	if isManage {
		status, answer, bad = g.manage(c, id, manage)
	} else {
		status, answer, bad = g.asUser(c, id, own.scopes, own.do)
	}
	if id == "listSubscriptionEvents" && bad == nil {
		status, answer, bad = g.wait(c, answer)
	}
	switch {
	case script != nil:
		g.note(e, 0, nil)
		drop(w)
	case bad != nil:
		refuse(bad)
	case answer == nil:
		g.note(e, status, nil)
		w.WriteHeader(status)
	default:
		g.note(e, status, nil)
		writeJSON(w, status, "application/json", answer)
	}
}

// authenticate finds the token and checks its proof.
func (g *Gateway) authenticate(c *call) *refusal {
	bad := no(problem.Unauthenticated, "")
	access, ok := strings.CutPrefix(c.r.Header.Get("Authorization"), "DPoP ")
	if !ok {
		return bad
	}
	jkt, refused := g.proof(c.r, access)
	if refused != nil {
		return refused
	}
	c.t = g.s.Tokens[managed.Hash(access)]
	if c.t == nil || (c.t.JKT != jkt && g.has("proof key")) {
		return bad
	}
	c.a = g.app(c.t.App)
	return nil
}

func (g *Gateway) manage(c *call, id string, route manageRoute) (int, any, *refusal) {
	if !slices.Contains(c.t.Scopes, scopeManage) && g.has("key set") {
		return 0, nil, no(problem.InsufficientScope, scopeManage)
	}
	if route.states != "" {
		w, bad := g.owned(c.a, c.params["ws"])
		if bad != nil {
			return 0, nil, bad
		}
		c.w, c.e.Workspace, c.e.User = w, w.ID, c.params["external_id"]
	}
	if bad := g.live(c.a); bad != nil {
		return 0, nil, bad
	}
	if c.w != nil && !slices.Contains(strings.Fields(route.states), c.w.State) {
		return 0, nil, g.refuseState(c.w)
	}
	if err := g.contract.Request(id, c.raw); err != nil {
		return 0, nil, no(problem.InvalidInput, "the body doesn't match the contract")
	}
	return route.do(c)
}

func (g *Gateway) asUser(c *call, id string, scopes []string, do handler) (int, any, *refusal) {
	if c.t.User == "" {
		return 0, nil, no(problem.InsufficientScope, "a user's token")
	}
	w, bad := g.owned(c.a, c.t.Workspace)
	if bad != nil {
		return 0, nil, bad
	}
	u := w.userByID(c.t.User)
	if u != nil {
		c.e.User = u.ExternalID
	}
	c.w, c.u, c.e.Workspace = w, u, w.ID
	if bad := g.live(c.a); bad != nil {
		return 0, nil, bad
	}
	if bad := g.usable(w); bad != nil {
		return 0, nil, bad
	}
	switch {
	case u == nil, !u.Removed.IsZero() && g.has("user removed"):
		return 0, nil, no(problem.UserUnknown, "")
	case u.Disabled && g.has("user disabled"):
		return 0, nil, no(problem.UserDisabled, "")
	}
	if len(scopes) > 0 && !slices.ContainsFunc(scopes, func(s string) bool { return slices.Contains(c.t.Scopes, s) }) {
		return 0, nil, no(problem.InsufficientScope, scopes[0])
	}
	if err := g.contract.Request(id, c.raw); err != nil {
		return 0, nil, no(problem.InvalidInput, "the body doesn't match the contract")
	}
	return do(c)
}

// wait keeps an empty answer open until an event comes, and lets go of the gateway meanwhile.
func (g *Gateway) wait(c *call, answer any) (int, any, *refusal) {
	seconds, _ := strconv.Atoi(c.r.URL.Query().Get("wait"))
	until := time.Now().Add(time.Duration(min(seconds, 60)) * time.Second)
	own := g.userRoutes()["listSubscriptionEvents"]
	for {
		if m := answer.(map[string]any); m["cursor"] != nil || !time.Now().Before(until) || c.r.Context().Err() != nil {
			return http.StatusOK, answer, nil
		}
		g.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		g.mu.Lock()
		g.tick()
		// Everything is checked again: a suspension ends a waiting request too.
		status, next, bad := g.asUser(c, "listSubscriptionEvents", own.scopes, own.do)
		if bad != nil {
			return status, nil, bad
		}
		answer = next
	}
}
