package fake

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// Work keys and the agents that work under them (37 Which work session a token has). The fake has no taint: it shows which
// requests share a session and what a product is told about a key, and not what a session has read.

const (
	grantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	typeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	scopeMint     = "agents:mint"

	sessionIdle = 24 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
	workKeep    = 90 * 24 * time.Hour
)

var workKey = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)

// work is what one user does under one key, "" for none.
type work struct {
	UserID, Key string // the key's hash
	Own, Agents workSession
	Begun       bool // an agent's token was derived
	Used        time.Time
}

type workSession struct {
	ID          string
	Began, Used time.Time
}

// session goes on in a session, or begins the next one when it has ended. The id changes then, and the work stays the same.
func (g *Gateway) session(s *workSession) string {
	now := g.now()
	if s.ID == "" || !now.Before(s.Used.Add(sessionIdle)) || !now.Before(s.Began.Add(sessionMax)) {
		*s = workSession{ID: "ws_" + managed.Random(26), Began: now}
	}
	s.Used = now
	return s.ID
}

// work finds or begins a piece of work. Of a key only its hash is kept.
func (g *Gateway) work(w *workspace, u *user, key string) *work {
	now := g.now()
	w.Work = slices.DeleteFunc(w.Work, func(x *work) bool {
		return x.Key != "" && !now.Before(x.Used.Add(workKeep)) && g.has("work key forgotten")
	})
	if key != "" {
		key = managed.Hash(key)
	}
	i := slices.IndexFunc(w.Work, func(x *work) bool {
		return x.Key == key && (x.UserID == u.ID || !g.has("work key of a user"))
	})
	if i < 0 || !g.has("work key remembered") {
		i, w.Work = len(w.Work), append(w.Work, &work{UserID: u.ID, Key: key})
	}
	w.Work[i].Used = now
	return w.Work[i]
}

// badWork refuses a malformed key, and one beside another grant, where it would promise a separation that isn't there.
func (g *Gateway) badWork(f url.Values) *refusal {
	key := f.Get("kelso_work")
	if key == "" || (f.Get("grant_type") == grantUser || !g.has("work key beside an assertion")) && (workKey.MatchString(key) || !g.has("work key form")) {
		return nil
	}
	return refuseParameter("kelso_work")
}

func refuseParameter(name string) *refusal {
	never := false
	return &refusal{code: problem.InvalidInput, detail: name, canPass: &never}
}

// startWork adds to the answer for an assertion which session its token has, and whether the product begins the work.
func (g *Gateway) startWork(w *workspace, u *user, t *token, key string, e *managed.Entry, m map[string]any) {
	x := g.work(w, u, key)
	t.Work = x.Key
	m["kelso_session"] = g.session(&x.Own)
	if key == "" && g.has("work state only with a key") {
		return
	}
	m["kelso_work_state"] = "new"
	if x.Begun && g.has("work state") {
		m["kelso_work_state"] = "continued"
	}
	if key != "" {
		e.Work, _ = m["kelso_work_state"].(string)
	}
}

// --- Agents ---------------------------------------------------------------------------------------------------------

type agent struct {
	ID, UserID, Name, JKT string
	Created               time.Time
}

func (g *Gateway) createAgent(c *call) (int, any, *refusal) {
	for _, a := range c.w.Agents {
		if a.UserID == c.u.ID && a.Name == c.text("name") {
			return 0, nil, no(problem.Conflict, "an agent with this name exists under this parent")
		}
	}
	a := &agent{ID: "agt_" + managed.Random(26), UserID: c.u.ID, Name: c.text("name"), JKT: c.text("jkt"), Created: g.now()}
	c.w.Agents = append(c.w.Agents, a)
	return http.StatusCreated, map[string]any{"id": a.ID, "name": a.Name, "parent": a.UserID, "jkt": a.JKT, "created_at": stamp(a.Created)}, nil
}

// derive exchanges a user's token for an agent's (RFC 8693). All agents of a piece of work share one session, also over several
// exchanges. The fake checks the caller and the key, and gives no refresh token.
func (g *Gateway) derive(r *http.Request, f url.Values, e *managed.Entry) (map[string]any, *refusal) {
	a, kid, set, jti, bad := g.client(f)
	if bad != nil {
		return nil, bad
	}
	if set != "act" || !g.spend("client", a.ClientID, jti, true) {
		return nil, no(problem.InvalidClient, "")
	}
	if f.Get("resource") != g.origin+"/v1" {
		return nil, &refusal{oauth: "invalid_target"}
	}
	access := f.Get("subject_token")
	jkt, bad := g.proof(r, access)
	if bad != nil {
		if !bad.nonce {
			bad.oauth = "invalid_dpop_proof"
		}
		return nil, bad
	}
	t := g.s.Tokens[managed.Hash(access)]
	if t == nil || t.App != a.ClientID || t.JKT != jkt || t.User == "" || t.Agent != "" || f.Get("subject_token_type") != typeAccess {
		return nil, &refusal{oauth: "invalid_grant"}
	}
	w, bad := g.owned(a, t.Workspace)
	if bad != nil {
		return nil, bad
	}
	u := w.userByID(t.User)
	if bad := g.live(a); bad != nil {
		return nil, bad
	}
	if bad := g.usable(w); bad != nil {
		return nil, bad
	}
	if u == nil {
		return nil, no(problem.UserUnknown, "")
	}
	if _, bad := g.member(w, u.ExternalID); bad != nil {
		return nil, bad
	}
	e.Workspace, e.User = w.ID, u.ExternalID
	actor, key := g.actor(f.Get("actor_token"))
	i := slices.IndexFunc(w.Agents, func(x *agent) bool {
		return actor != nil && x.ID == actor.Text("sub") && x.UserID == u.ID && x.JKT == key
	})
	if i < 0 || f.Get("actor_token_type") != typeJWT || !g.spend("actor", w.Agents[i].ID, actor.Text("jti"), true) {
		return nil, &refusal{oauth: "invalid_request"}
	}
	scopes := strings.Fields(f.Get("scope"))
	if len(scopes) == 0 {
		scopes = slices.DeleteFunc(slices.Clone(t.Scopes), func(s string) bool { return s == scopeMint })
	}
	if !slices.Contains(t.Scopes, scopeMint) || slices.Contains(scopes, scopeMint) || len(scopes) == 0 ||
		slices.ContainsFunc(scopes, func(s string) bool { return !slices.Contains(t.Scopes, s) }) {
		return nil, &refusal{oauth: "invalid_scope"}
	}
	if s := f.Get("kelso_session"); s != "" && s != "child" && g.has("agents in the work's session") {
		never := false
		return nil, &refusal{code: problem.InsufficientScope, detail: "kelso_session", canPass: &never}
	}
	x := w.workOf(t)
	if x == nil {
		return nil, &refusal{oauth: "invalid_grant"}
	}
	x.Begun, x.Used = true, g.now()
	if !g.has("agents share a session") {
		x.Agents = workSession{}
	}
	session := g.session(&x.Agents)
	return g.give(&token{App: a.ClientID, Kid: kid, JKT: key, Workspace: w.ID, User: u.ID, Agent: w.Agents[i].ID, Work: t.Work, Scopes: scopes,
		Until: g.now().Add(tokenLife)}, map[string]any{"issued_token_type": typeAccess, "kelso_session": session}), nil
}

func (w *workspace) workOf(t *token) *work {
	for _, x := range w.Work {
		if x.UserID == t.User && x.Key == t.Work {
			return x
		}
	}
	return nil
}

// actor checks an agent's proof of its own key and returns the key's thumbprint.
func (g *Gateway) actor(s string) (*managed.JWS, string) {
	j, err := managed.ParseJWS(s)
	if err != nil {
		return nil, ""
	}
	k := headerKey(j)
	cnf, _ := j.Claims["cnf"].(map[string]any)
	real := g.real().Unix()
	if j.Header["typ"] != "kelso-actor+jwt" || !j.Verified(k) || j.Claims["aud"] != g.origin+"/oauth2/token" || cnf["jkt"] != k.Thumbprint() ||
		j.Text("jti") == "" || j.Seconds("exp") <= real || j.Seconds("exp") > real+60 {
		return nil, ""
	}
	return j, k.Thumbprint()
}
