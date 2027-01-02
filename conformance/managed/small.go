package managed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// product is a small correct product with the test routes. The suite's own tests make it wrong, or right in another way.
type product struct {
	r       run
	wrong   string
	policy  map[string]string     // of each new workspace; nil: what kelso sets by itself
	write   func() map[string]any // the input of a new write
	mu      sync.Mutex
	people  map[string]*person
	browser map[string]*visitor // by cookie
	history string
	settled bool // reconciled
}

type person struct {
	ws, sub, id string
	connections []string
	deleted     bool   // ordered by the product
	gone        bool   // ended by a refusal
	token       answer // kept, if the product does that
	unsure      bool   // the last write's answer was lost
	called      bool   // the suite ordered a write
}

type visitor struct{ user, session, state string }

// SmallProduct is a correct product with the test routes, for running the suite against a gateway. Its workspaces get the
// policy, and write makes the input of each github.issue.update that the suite orders.
func SmallProduct(t Target, policy map[string]string, write func() map[string]any) (http.Handler, error) {
	p, err := newProduct(t, "", write)
	if err != nil {
		return nil, err
	}
	p.policy = policy
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		served := false
		defer func() {
			if !served { // the product gave up, which ends this goroutine
				http.Error(w, strings.Join(p.r.failures, "; "), http.StatusInternalServerError)
			}
		}()
		p.r.failures = nil
		p.ServeHTTP(w, req)
		served = true
	}), nil
}

func newProduct(t Target, wrong string, write func() map[string]any) (*product, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	return &product{wrong: wrong, write: write, people: map[string]*person{}, browser: map[string]*visitor{},
		r: run{Target: t, contract: contract, dpop: key, nonces: map[string]string{}, lenient: true}}, nil
}

// meanwhile lets another customer connect an account, write something and leave.
func (p *product) meanwhile() {
	if p.wrong != "serves others" {
		return
	}
	user := "other-" + Random(8)
	p.people[user] = &person{}
	x := p.open(user)
	x.connections = []string{p.r.connected(x.ws, x.sub, SignIn{Result: "ok", Account: "account-" + user, Label: user})}
	p.call(user)
	x.deleted = true
	p.manage(del, "/"+x.ws, nil)
}

// keepsToken says whether the product uses a token until it is refused.
func (p *product) keepsToken() bool {
	return p.wrong == "keeps its token" || strings.HasSuffix(p.wrong, ", with token")
}

func (p *product) once() bool { return p.wrong == "never repeats" || p.wrong == "keeps its token" }

func (p *product) note(a answer) (ended bool) {
	h := a.text("history")
	current := h != "" && h == p.history
	if h != "" && !current {
		now := p.discover()
		if p.wrong == "adopts at once" {
			now = h
		}
		if now != p.history {
			first := p.history == ""
			p.history, p.settled = now, first || p.wrong == "no reconciling"
			if p.wrong == "no reconciling" || p.wrong == "adopts at once" {
				current, p.settled = true, true
			}
		}
	}
	code := a.text("code")
	switch {
	case a.status < 400:
		return false
	case p.wrong == "every refusal ends":
		return true
	case p.wrong == "can_pass ends" && a.body["can_pass"] == false:
		return true
	case code != "workspace_deleted" && code != "user_unknown":
		return false
	case p.wrong == "no history" && h == "", p.wrong == "any history":
		return true
	}
	return current && p.settled
}

func (p *product) discover() string {
	return p.r.send("discovery", "", get, p.r.url("/.well-known/kelso"), func(string) (http.Header, []byte) { return nil, nil }).text("history")
}

func (p *product) manage(method, path string, body any, headers ...string) answer {
	t := p.r.token("manage", func() url.Values { return p.r.manageForm(p.r.App, p.r.App.Manage) })
	p.note(t)
	a := p.r.api(t.text("access_token"), method, "/v1/managed-workspaces"+path, body, headers...)
	p.note(a)
	return a
}

func (p *product) open(user string) *person {
	x := p.people[user]
	x.sub = user
	if p.wrong == "serves others" {
		x.sub = "member"
	}
	in := object{"external_id": "customer-" + user}
	if p.policy != nil {
		in["policy"] = p.policy
	}
	a := p.manage(post, "", in)
	for a.text("state") == "creating" {
		a = p.manage(get, "/"+a.text("id"), nil)
	}
	x.ws = a.text("id")
	x.id = p.manage(put, "/"+x.ws+"/users/"+x.sub, nil).text("id")
	return x
}

func (p *product) call(user string) bool {
	x := p.people[user]
	if x.gone || len(x.connections) == 0 {
		return false
	}
	if x.unsure && p.wrong == "sends it again later" {
		x.unsure = false
		p.call(user)
	}
	key, input := jti(), p.write()
	t := x.token
	for attempt := 0; attempt < 2 || (strings.HasPrefix(p.wrong, "never stops") && attempt < 5); attempt++ {
		if t.status == 0 || (attempt > 0 && p.wrong != "old token") {
			t = p.token(x)
		}
		x.token = answer{}
		if p.note(t) {
			x.gone = true
		}
		if t.status != http.StatusOK {
			return false
		}
		if p.wrong == "new key" {
			key = jti()
		}
		a, lost := p.try(t.text("access_token"), "/v1/connections/"+x.connections[0]+"/ops/"+writeOp, input, key)
		if p.keepsToken() && !lost && a.text("code") != "unauthenticated" {
			x.token = t
		}
		if lost {
			switch p.wrong {
			case "ends without an answer":
				x.gone = true
				return false
			case "drops without an answer":
				x.connections = nil
				return false
			case "sends it again later":
				x.unsure = true
				return false
			case "looks up without end":
				for range 200 {
					p.manage(get, "/"+x.ws+"/outcome?user="+x.id, nil, "Idempotency-Key", key)
				}
				return false
			}
			if p.once() {
				return false
			}
		}
		if p.wrong == "assertions without end" && a.text("code") == "unauthenticated" {
			for range 5 {
				p.token(x)
			}
		}
		if strings.HasPrefix(p.wrong, "asks ") && (lost || a.text("code") == "unauthenticated") {
			return p.outcome(x, key)
		}
		if lost {
			continue // the same key: it runs once
		}
		if p.note(a) {
			x.gone = true
		}
		if a.text("code") != "unauthenticated" || p.once() {
			return a.status == http.StatusOK
		}
	}
	return p.wrong == "says it ran"
}

// token asks for a person's token. All the product does for one person is one piece of work here, as in one chat.
func (p *product) token(x *person) answer {
	key := "chat-" + x.id
	switch p.wrong {
	case "names no work":
		key = ""
	case "names work badly":
		key = "chat/" + x.id
	}
	return p.r.worked(x.ws, x.sub, allScopes, key)
}

// outcome asks what became of a call, once more when it is unauthenticated.
func (p *product) outcome(x *person, key string) bool {
	tries := 2
	if p.wrong == "asks without end" {
		tries = 5
	}
	for range tries {
		t := p.token(x)
		if t.status != http.StatusOK {
			return false
		}
		a := p.r.api(t.text("access_token"), get, "/v1/idempotency-key", nil, "Idempotency-Key", key)
		if a.text("code") != "unauthenticated" {
			return a.status == http.StatusOK
		}
	}
	return false
}

// try is api for a request whose answer may be lost.
func (p *product) try(token, path string, input map[string]any, key string) (a answer, lost bool) {
	r := p.r
	r.failures = nil
	done := make(chan struct{})
	go func() {
		defer close(done)
		a = r.api(token, post, path, input, "Idempotency-Key", key)
	}()
	<-done
	return a, len(r.failures) > 0
}

func (p *product) reconcile() {
	p.history = p.discover()
	for user, x := range p.people {
		if x.deleted {
			p.delete(x, true)
			if p.wrong == "deletes again" {
				p.delete(x, true)
			}
			continue
		}
		a := p.manage(get, "/"+x.ws, nil)
		if p.wrong == "deletes the lost" {
			p.manage(del, "/"+x.ws, nil)
		} else if p.wrong == "deletes the unconnected" && len(x.connections) == 0 {
			p.manage(del, "/"+x.ws, nil)
		} else if p.wrong == "removes the unconnected" && len(x.connections) == 0 {
			p.manage(del, "/"+x.ws+"/users/"+x.sub, nil)
		} else if p.wrong == "suspends the kept" {
			p.manage(post, "/"+x.ws+"/suspend", nil)
		} else if p.wrong == "disconnects the kept" && len(x.connections) > 0 {
			p.manage(del, "/"+x.ws+"/connections/"+x.connections[0], nil)
		} else if a.text("code") == "workspace_unknown" {
			x.connections = nil
			p.open(user)
		}
	}
	p.settled = true
}

// delete carries out a customer's order to delete all they have, or repeats it.
func (p *product) delete(x *person, again bool) {
	if again && p.wrong == "forgets deletions" {
		return
	}
	if p.wrong == "deletes the user too" || p.wrong == "repeats half" || (p.wrong == "repeats the other half" && !again) {
		p.manage(del, "/"+x.ws+"/users/"+x.sub, nil)
	}
	if !again || p.wrong != "repeats half" {
		p.manage(del, "/"+x.ws, nil)
	}
}

func (p *product) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.r.ctx = context.WithoutCancel(req.Context())
	part := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	var v *visitor
	if c, err := req.Cookie("product"); err == nil {
		v = p.browser[c.Value]
	}
	reply := func(m any) { _ = json.NewEncoder(w).Encode(m) }
	switch {
	case part[0] == "people" && len(part) == 2 && req.Method == post:
		p.people[part[1]] = &person{}
		p.open(part[1])
	case part[0] == "people" && len(part) == 2 && req.Method == get:
		x := p.people[part[1]]
		reply(object{"kept": !x.gone, "connections": append([]string{}, x.connections...)})
	case part[0] == "people" && len(part) == 2 && req.Method == del:
		x := p.people[part[1]]
		x.deleted = true
		p.delete(x, false)
		p.meanwhile()
	case part[0] == "people" && part[2] == "call":
		if x := p.people[part[1]]; !x.called { // before each of the suite's many writes it takes minutes
			x.called = true
			p.meanwhile()
		}
		ok := false
		for user, x := range p.people {
			switch {
			case user == part[1] && p.wrong != "writes for another":
				ok = p.call(user)
			case user != part[1] && strings.HasPrefix(p.wrong, "writes for ") && !x.deleted:
				ok = p.call(user) || ok
			}
		}
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
		}
	case part[0] == "reconcile":
		p.reconcile()
		p.meanwhile()
	case part[0] == "sign-in":
		if v == nil {
			id := Random(20)
			v = &visitor{}
			p.browser[id] = v
			http.SetCookie(w, &http.Cookie{Name: "product", Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		}
		v.user = part[1]
	case part[0] == "connect" && v != nil:
		p.meanwhile()
		v.state = Random(32)
		a := p.manage(post, "/"+p.people[v.user].ws+"/connect-sessions", object{"user": p.people[v.user].sub, "connector": "github", "return_url": p.r.ReturnURL, "state": v.state})
		v.session = a.text("id")
		http.Redirect(w, req, a.text("url"), http.StatusSeeOther)
	case part[0] == "connected" && v != nil:
		p.meanwhile()
		p.connected(w, req.URL.Query(), v)
		p.meanwhile()
	default:
		http.NotFound(w, req)
	}
}

func (p *product) connected(w http.ResponseWriter, q url.Values, v *visitor) {
	session := q.Get("session")
	if p.wrong == "any code" { // completes the browser's own session, with a code from elsewhere
		session = v.session
	} else if (q.Get("state") != v.state || session != v.session) && p.wrong != "no state check" {
		http.Error(w, "this browser didn't begin the session", http.StatusForbidden)
		return
	}
	user := v.user
	if u := q.Get("user"); u != "" && (p.wrong == "user from the address" || p.wrong == "completes and drops") {
		user = u
	}
	if !q.Has("code") {
		return
	}
	path := "/" + p.people[user].ws + "/connect-sessions/" + session
	a := p.manage(post, path+"/complete", object{"code": q.Get("code"), "user": p.people[user].sub})
	for a.text("state") == "completing" {
		p.r.pause()
		a = p.manage(get, path, nil)
	}
	if id, _ := a.object("connection")["id"].(string); id != "" && (p.wrong != "completes and drops" || user == v.user) {
		x := p.people[user]
		x.connections = append(x.connections, id)
		if p.keepsToken() {
			x.token = p.token(x)
			p.r.api(x.token.text("access_token"), get, "/v1/connections", nil)
		}
	}
}
