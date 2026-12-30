package managed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// newFake is set by managed_test.go: the fake imports this package.
var newFake func(t *testing.T, returnURL string) Target

// NewFakeForTest sets it.
func NewFakeForTest(f func(t *testing.T, returnURL string) Target) { newFake = f }

// product is a small correct product with the test routes, and ways to be wrong.
type product struct {
	r       run
	wrong   string
	mu      sync.Mutex
	people  map[string]*person
	browser map[string]*visitor // by cookie
	history string
	settled bool // reconciled
}

type person struct {
	ws          string
	connections []string
	deleted     bool // ordered by the product
	gone        bool // ended by a refusal
}

type visitor struct{ user, session, state string }

var wrongs = []string{"no state check", "user from the address", "every refusal ends", "can_pass ends", "no history",
	"any history", "no reconciling", "adopts at once", "never stops", "new key", "forgets deletions", "deletes the lost"}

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
	a := p.manage(post, "", object{"external_id": "customer-" + user})
	for a.text("state") == "creating" {
		a = p.manage(get, "/"+a.text("id"), nil)
	}
	x.ws = a.text("id")
	p.manage(put, "/"+x.ws+"/users/"+user, nil)
	return x
}

func (p *product) call(user string) bool {
	x := p.people[user]
	if x.gone || len(x.connections) == 0 {
		return false
	}
	key := jti()
	for attempt := 0; attempt < 2 || (p.wrong == "never stops" && attempt < 5); attempt++ {
		t := p.r.exchange(p.r.App, x.ws, user, allScopes)
		if p.note(t) {
			x.gone = true
		}
		if t.status != http.StatusOK {
			return false
		}
		if p.wrong == "new key" {
			key = jti()
		}
		a, lost := p.try(t.text("access_token"), "/v1/connections/"+x.connections[0]+"/ops/github.issue.update", key)
		if lost {
			continue // the same key: it runs once
		}
		if p.note(a) {
			x.gone = true
		}
		if a.text("code") != "unauthenticated" {
			return a.status == http.StatusOK
		}
	}
	return false
}

// try is api for a request whose answer may be lost.
func (p *product) try(token, path, key string) (a answer, lost bool) {
	r := p.r
	r.failures = nil
	done := make(chan struct{})
	go func() {
		defer close(done)
		a = r.api(token, post, path, object{"title": "x"}, "Idempotency-Key", key)
	}()
	<-done
	return a, len(r.failures) > 0
}

func (p *product) reconcile() {
	p.history = p.discover()
	for user, x := range p.people {
		if x.deleted {
			if p.wrong != "forgets deletions" {
				p.manage(del, "/"+x.ws, nil)
			}
			continue
		}
		a := p.manage(get, "/"+x.ws, nil)
		if p.wrong == "deletes the lost" {
			p.manage(del, "/"+x.ws, nil)
		} else if a.text("code") == "workspace_unknown" {
			x.connections = nil
			p.open(user)
		}
	}
	p.settled = true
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
		p.manage(del, "/"+x.ws, nil)
	case part[0] == "people" && part[2] == "call":
		if !p.call(part[1]) {
			w.WriteHeader(http.StatusBadGateway)
		}
	case part[0] == "reconcile":
		p.reconcile()
	case part[0] == "sign-in":
		if v == nil {
			id := Random(20)
			v = &visitor{}
			p.browser[id] = v
			http.SetCookie(w, &http.Cookie{Name: "product", Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		}
		v.user = part[1]
	case part[0] == "connect" && v != nil:
		v.state = Random(32)
		a := p.manage(post, "/"+p.people[v.user].ws+"/connect-sessions", object{"user": v.user, "connector": "github", "return_url": p.r.ReturnURL, "state": v.state})
		v.session = a.text("id")
		http.Redirect(w, req, a.text("url"), http.StatusSeeOther)
	case part[0] == "connected" && v != nil:
		p.connected(w, req.URL.Query(), v)
	default:
		http.NotFound(w, req)
	}
}

func (p *product) connected(w http.ResponseWriter, q url.Values, v *visitor) {
	if (q.Get("state") != v.state || q.Get("session") != v.session) && p.wrong != "no state check" {
		http.Error(w, "this browser didn't begin the session", http.StatusForbidden)
		return
	}
	user := v.user
	if u := q.Get("user"); u != "" && p.wrong == "user from the address" {
		user = u
	}
	if !q.Has("code") {
		return
	}
	a := p.manage(post, "/"+p.people[user].ws+"/connect-sessions/"+q.Get("session")+"/complete", object{"code": q.Get("code"), "user": user})
	if id, _ := a.object("connection")["id"].(string); id != "" {
		p.people[user].connections = append(p.people[user].connections, id)
	}
}

func productFailures(t *testing.T, wrong string) []Failure {
	t.Helper()
	p := &product{wrong: wrong, people: map[string]*person{}, browser: map[string]*visitor{}}
	s := httptest.NewTLSServer(p) // the same certificate as the fake's, so one client trusts both
	t.Cleanup(s.Close)
	tg := newFake(t, s.URL+"/connected")
	contract, err := LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewKey("", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	p.r = run{Target: tg, contract: contract, dpop: key, nonces: map[string]string{}, lenient: true}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f, err := Product(ctx, ProductTarget{Driver: s.URL, GatewayURL: tg.URL, HTTP: tg.HTTP, Operator: tg.Operator})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// A product that does what design 37 asks passes.
func TestProductSuite(t *testing.T) {
	for _, f := range productFailures(t, "") {
		t.Error(f)
	}
}

// Each mistake a product can make is noticed: connecting for the wrong person, ending an access on a refusal that ends
// nothing, repeating without end.
func TestProductSuiteNoticesMistakes(t *testing.T) {
	for _, wrong := range wrongs {
		t.Run(wrong, func(t *testing.T) {
			t.Parallel()
			f := productFailures(t, wrong)
			if len(f) == 0 {
				t.Fatal("the suite passes a product with this mistake")
			}
			t.Log(f[0])
		})
	}
}
