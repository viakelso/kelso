package managed

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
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
	ws, sub, id string
	connections []string
	deleted     bool   // ordered by the product
	gone        bool   // ended by a refusal
	token       answer // kept, if the product does that
	unsure      bool   // the last write's answer was lost
	called      bool   // the suite ordered a write
}

type visitor struct{ user, session, state string }

// wrongs are the mistakes the suite has to notice: in which case, and what it has to say. Another case may notice one too.
var wrongs = map[string]Failure{
	"no state check":          {"a link sent to somebody else", "didn't begin"},
	"any code":                {"a return address sent to somebody else", "didn't begin"},
	"user from the address":   {"another person signs in meanwhile", "isn't signed in any more"},
	"completes and drops":     {"another person signs in meanwhile", "isn't signed in any more"},
	"every refusal ends":      {"refusals that end nothing", "kept=false"},
	"can_pass ends":           {"refusals that end nothing", "kept=false"},
	"no history":              {"an end without the current history", "kept=false"},
	"any history":             {"an end without the current history", "kept=false"},
	"no reconciling":          {"a restore", "kept=false"},
	"adopts at once":          {"an end without the current history", "kept=false"},
	"forgets deletions":       {"its own deletions after a restore", "doesn't repeat its own deleteManagedWorkspace"},
	"repeats half":            {"its own deletions after a restore", "doesn't repeat its own deleteManagedWorkspace"},
	"repeats the other half":  {"its own deletions after a restore", "doesn't repeat its own deleteManagedUser"},
	"deletes the lost":        {"its own deletions after a restore", "hadn't deleted before"},
	"deletes the unconnected": {"its own deletions after a restore", "hadn't deleted before: deleteManagedWorkspace"},
	"removes the unconnected": {"its own deletions after a restore", "hadn't deleted before: deleteManagedUser"},
	"disconnects the kept":    {"a restore", "next call answers 502"},
	"suspends the kept":       {"a restore", "next call answers 502"},
	"never stops":             {"unauthenticated", "sent 5 times"},
	"never stops, with token": {"unauthenticated", "sent 5 times"},
	"old token":               {"unauthenticated", "without a new assertion"},
	"asks without end":        {"unauthenticated", "asked for 5 times"},
	"assertions without end":  {"unauthenticated", "assertions for"},
	"says it ran":             {"unauthenticated", "refused each time"},
	"new key":                 {"a lost answer", "ran 2 times"},
	"ends without an answer":  {"a lost answer", "kept=false"},
	"drops without an answer": {"a lost answer", "0 connections"},
	"sends it again later":    {"a lost answer", "ran 2 writes"},
	"looks up without end":    {"a lost answer", "asked for 200 times"},
	"writes for everybody":    {"refusals that end nothing", "nobody ordered"},
	"writes for another":      {"a lost answer", "nobody ordered"},
}

// choices are other ways to be right. The first is a product that does everything once and leaves the rest to a person.
// "keeps its token" does too, with a token from before. "serves others" has customers the suite doesn't know, who connect,
// write and delete before and after what the suite's people do, and all have the same name in workspaces of their own.
var choices = []string{"never repeats", "keeps its token", "asks for the outcome", "deletes again", "deletes the user too",
	"serves others"}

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
	a := p.manage(post, "", object{"external_id": "customer-" + user})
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
	key := jti()
	t := x.token
	for attempt := 0; attempt < 2 || (strings.HasPrefix(p.wrong, "never stops") && attempt < 5); attempt++ {
		if t.status == 0 || (attempt > 0 && p.wrong != "old token") {
			t = p.r.exchange(p.r.App, x.ws, x.sub, allScopes)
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
		a, lost := p.try(t.text("access_token"), "/v1/connections/"+x.connections[0]+"/ops/github.issue.update", key)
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
				p.r.exchange(p.r.App, x.ws, x.sub, allScopes)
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

// outcome asks what became of a call, once more when it is unauthenticated.
func (p *product) outcome(x *person, key string) bool {
	tries := 2
	if p.wrong == "asks without end" {
		tries = 5
	}
	for range tries {
		t := p.r.exchange(p.r.App, x.ws, x.sub, allScopes)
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
	a := p.manage(post, "/"+p.people[user].ws+"/connect-sessions/"+session+"/complete", object{"code": q.Get("code"), "user": p.people[user].sub})
	if id, _ := a.object("connection")["id"].(string); id != "" && (p.wrong != "completes and drops" || user == v.user) {
		x := p.people[user]
		x.connections = append(x.connections, id)
		if p.keepsToken() {
			x.token = p.r.exchange(p.r.App, x.ws, x.sub, allScopes)
			p.r.api(x.token.text("access_token"), get, "/v1/connections", nil)
		}
	}
}

// productRuns runs the suite against one product and one fake, once for each ceiling.
func productRuns(t *testing.T, wrong string, limits ...*Ceiling) (found []Failure) {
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
	// On a connection that was used before, Go sends a POST with an Idempotency-Key again by itself. The product would then
	// see the refusal of a proof used twice and never a lost answer.
	fresh := tg.HTTP.Transport.(*http.Transport).Clone()
	fresh.DisableKeepAlives = true
	fresh.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0) // or the handshakes take most of the time
	p.r.HTTP = &http.Client{Transport: fresh}
	for _, c := range limits {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		f, err := Product(ctx, ProductTarget{Driver: s.URL, GatewayURL: tg.URL, HTTP: tg.HTTP, Operator: tg.Operator, Ceiling: c})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, f...)
	}
	return found
}

// A product that does what design 37 asks passes, also a second time and under a ceiling of its own.
func TestProductSuite(t *testing.T) {
	own, err := ProductCeiling(`{"permissions": {"outward": "allow"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range productRuns(t, "", nil, own) {
		t.Error(f)
	}
}

// A suite that asks for one of several correct behaviours makes its product worse.
func TestProductSuiteLeavesChoices(t *testing.T) {
	for _, choice := range choices {
		t.Run(choice, func(t *testing.T) {
			t.Parallel()
			runs := []*Ceiling{nil, nil}
			if choice == "serves others" { // the slowest one; that a product can be tested again, the rest show
				runs = runs[:1]
			}
			for _, f := range productRuns(t, choice, runs...) {
				t.Error(f)
			}
		})
	}
}

// The product's ceiling reaches the gateway, and one that would make the cases fail is an error and not a finding.
func TestProductCeiling(t *testing.T) {
	c, err := ProductCeiling(`{"permissions": {"outward": "allow"}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := ceiling()
	if want.Permissions["outward"] != "ask" {
		t.Error("the default doesn't ask for outward actions")
	}
	want.Permissions["outward"] = "allow"
	if !reflect.DeepEqual(c, want) {
		t.Errorf("%+v, want only outward changed", c)
	}
	var ordered []*Ceiling
	_, err = Product(context.Background(), ProductTarget{Driver: "http://127.0.0.1:0", GatewayURL: "https://127.0.0.1:0", HTTP: http.DefaultClient, Ceiling: c,
		Operator: func(o Order) (Reply, error) {
			if o.Do == SetCeiling {
				ordered = append(ordered, o.Ceiling)
			}
			return Reply{}, nil
		}})
	if err != nil || len(ordered) != len(ProductCases) || ordered[0] != c {
		t.Errorf("%d cases of %d got a ceiling: %v", len(ordered), len(ProductCases), err)
	}
	for _, bad := range []string{`{"permissions": {"write": "ask"}}`, `{"connectors": []}`, `{"scopes": ["ops:read"]}`, `{"users": 1}`, `{"destructions": 1}`,
		`{"permissions": {"outwards": "allow"}}`, `{"permissions": {"outward": "yes"}}`, `{"outward": "allow"}`, `{} {}`, `outward`} {
		if _, err := ProductCeiling(bad); err == nil {
			t.Errorf("%s is taken", bad)
		}
	}
	if _, err := Product(context.Background(), ProductTarget{Driver: "x", GatewayURL: "x", HTTP: http.DefaultClient, Ceiling: &Ceiling{},
		Operator: func(Order) (Reply, error) { return Reply{}, nil }}); err == nil {
		t.Error("the suite runs under a ceiling that allows nothing")
	}
}

// Each mistake a product can make is noticed, for the reason it is one: connecting for the wrong person, ending an access
// on a refusal that ends nothing, repeating without end.
func TestProductSuiteNoticesMistakes(t *testing.T) {
	for wrong, want := range wrongs {
		t.Run(wrong, func(t *testing.T) {
			t.Parallel()
			f := productRuns(t, wrong, nil)
			if !slices.ContainsFunc(f, func(f Failure) bool { return f.Case == want.Case && strings.Contains(f.Text, want.Text) }) {
				t.Errorf("found %q, want %q", f, want)
			}
		})
	}
}
