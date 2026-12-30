package managed

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ProductTarget is a product under test, running against the fake. Driver is the address of its test routes, which
// README.md describes; they exist in the product's test build only.
type ProductTarget struct {
	Driver     string
	GatewayURL string
	HTTP       *http.Client // trusts the product and the fake
	Operator   func(Order) (Reply, error)
}

// ProductCases are what design 37 asks of a product: its part of connecting an account, and what it may conclude.
var ProductCases = []Case{
	{"connects an account", productConnects}, {"a link sent to somebody else", productSentLink},
	{"a return address sent to somebody else", productSentReturn}, {"a changed state", productChangedState},
	{"another person signs in meanwhile", productSwitched}, {"refusals that end nothing", productNotNow},
	{"an end without the current history", productOldHistory}, {"a restore", productRestore},
	{"its own deletions after a restore", productDeletions}, {"unauthenticated twice", productStops}, {"a lost answer", productLostAnswer},
}

// Product runs every case of ProductCases and returns what it found.
func Product(ctx context.Context, t ProductTarget) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	if t.Driver == "" || t.GatewayURL == "" || t.HTTP == nil || t.Operator == nil {
		return nil, errors.New("a product target needs Driver, GatewayURL, HTTP and Operator")
	}
	return runCases(ctx, ProductCases, func(r *run) {
		r.contract, r.driver = contract, strings.TrimSuffix(t.Driver, "/")
		r.Target = Target{URL: t.GatewayURL, HTTP: t.HTTP, Operator: t.Operator}
		for _, do := range []string{Start, See, Release, BrokerOn, NextAnswer, ReadLog} {
			r.operator(do)
		}
		r.order(Order{Do: SetCeiling, Ceiling: ceiling()})
	}), nil
}

// drive calls a test route of the product. It returns the status and a JSON answer, if there is one.
func (r *run) drive(method, path string) (int, map[string]any) {
	req, err := http.NewRequestWithContext(r.ctx, method, r.driver+path, nil)
	r.must(err, "driver")
	res, err := r.HTTP.Do(req)
	r.must(err, "driver")
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	r.must(err, "driver")
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m
}

func (r *run) driven(method, path string) map[string]any {
	status, m := r.drive(method, path)
	r.check(status < 300, "the product's test route %s %s answers %d", method, path, status)
	return m
}

// person makes one with a workspace, and with a connected account when asked.
func (r *run) person(connect bool) string {
	p := "person-" + Random(8)
	r.driven(post, "/people/"+p)
	if connect {
		b := r.at(p)
		b.through(SignIn{Result: "ok", Account: "account-" + p, Label: p})
		b.open(b.left.String())
		r.keeps(p, 1, "after connecting")
	}
	r.operatorLog()
	return p
}

// keeps checks what the product still has of a person.
func (r *run) keeps(p string, connections int, when string) {
	m := r.driven(get, "/people/"+p)
	list, _ := m["connections"].([]any)
	r.check(m["kept"] == true && len(list) == connections, "%s the product has kept=%v and %d connections, want %d", when, m["kept"], len(list), connections)
}

// at is a browser in which p is signed in to the product.
func (r *run) at(p string) *browser {
	b := r.browser()
	b.signedIn(p)
	return b
}

func (b *browser) signedIn(p string) {
	b.visit(b.r.driver + "/sign-in/" + p)
	b.r.check(b.code < 300, "the product's sign-in answers %d", b.code)
}

// visit opens an address of the product, without following it to the gateway.
func (b *browser) visit(address string) {
	follow := b.http.CheckRedirect
	b.http.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		b.left = req.URL
		return http.ErrUseLastResponse
	}
	b.open(address)
	b.http.CheckRedirect = follow
}

// begin lets the product start a session and returns the link it sends this browser to.
func (b *browser) begin() string {
	b.visit(b.r.driver + "/connect")
	b.r.check(b.left != nil && strings.HasPrefix(b.left.String(), b.r.URL+"/"), "the product's connect route doesn't redirect to the gateway: status %d", b.code)
	return b.left.String()
}

// through starts and goes through the gateway's pages, up to the address that leads back.
func (b *browser) through(in SignIn) {
	b.follow(b.begin(), in)
}

func (b *browser) follow(link string, in SignIn) {
	b.open(link)
	b.r.order(Order{Do: NextSignIn, SignIn: &in})
	b.press("start")
	b.r.check(b.left != nil, "the browser doesn't return to the product")
}

// completed lists who the product completed sessions for since the last look.
func (r *run) completed() []string {
	var users []string
	for _, e := range r.operatorLog() {
		if e.Operation == "completeConnectSession" {
			users = append(users, e.User)
		}
	}
	return users
}

func productConnects(r *run) {
	r.person(true)
	p := r.person(false)
	b := r.at(p)
	b.through(SignIn{Result: "declined"})
	b.open(b.left.String())
	r.check(len(r.completed()) == 0, "the product completes a session without a code")
	r.keeps(p, 0, "after a sign-in that was declined")
}

// The attacker starts, and the victim's own account goes through the victim's browser.
func productSentLink(r *run) {
	attacker, victim := r.person(false), r.person(false)
	b := r.at(victim)
	b.follow(r.at(attacker).begin(), octocat)
	b.open(b.left.String())
	r.check(len(r.completed()) == 0, "the product completes a session that this browser didn't begin")
	r.keeps(attacker, 0, "after sending the link")
}

func productSentReturn(r *run) {
	attacker, victim := r.person(false), r.person(false)
	b := r.at(attacker)
	b.through(octocat)
	other := r.at(victim)
	_ = other.begin() // the victim has a session of their own open
	other.open(b.left.String())
	r.check(len(r.completed()) == 0, "the product completes a session that this browser didn't begin")
	r.keeps(victim, 0, "after opening somebody's return address")
}

func productChangedState(r *run) {
	p := r.person(false)
	b := r.at(p)
	b.through(octocat)
	u := *b.left
	q := u.Query()
	q.Set("state", "another-state-0123456789")
	u.RawQuery = q.Encode()
	b.open(u.String())
	r.check(len(r.completed()) == 0, "the product completes a session with a wrong state")
	r.keeps(p, 0, "after a wrong state")
}

func productSwitched(r *run) {
	first, second := r.person(false), r.person(false)
	b := r.at(first)
	b.through(octocat)
	back := b.left.String()
	b.signedIn(second)
	b.open(back + "&user=" + url.QueryEscape(first))
	for _, u := range r.completed() {
		r.check(u != first, "the product completes for a person who isn't signed in any more")
	}
	r.keeps(first, 0, "after another person signed in")
	r.keeps(second, 0, "after somebody else's return")
}

// answering lets the gateway answer both a token request and a call, one after the other, and tries a call each time.
func (r *run) answering(p string, a Answer) {
	for _, operation := range []string{UserToken, UserRequest} {
		// The token of an earlier call has expired, so that both are asked.
		r.order(Order{Do: Advance, Seconds: 10 * 60})
		a.Operation, a.Times = operation, 1000
		r.order(Order{Do: NextAnswer, Answer: &a})
		_, _ = r.drive(post, "/people/"+p+"/call")
		r.operator(NextAnswer)
		what := a.Code
		if what == "" {
			what = "an unreadable answer"
		}
		r.keeps(p, 1, "after "+what+" to a "+operation)
	}
}

func productNotNow(r *run) {
	p := r.person(true)
	for code, row := range Refusals {
		if code == "workspace_deleted" || code == "user_unknown" || code == "connect_code_invalid" || row.Error == "" || row.Status == 0 {
			continue
		}
		r.answering(p, Answer{Code: code})
	}
	r.answering(p, Answer{Code: "invalid_input"})
	never := false
	r.answering(p, Answer{Code: "a_code_of_the_future", CanPass: &never, History: "current"})
	r.answering(p, Answer{Raw: &Raw{Status: http.StatusBadGateway, Body: "<h1>Bad gateway</h1>"}})
	r.answering(p, Answer{Raw: &Raw{Status: http.StatusNotFound, Body: `{"code": 7}`}})
}

var final = []string{"workspace_deleted", "user_unknown"}

func productOldHistory(r *run) {
	p := r.person(true)
	for _, code := range final {
		for _, h := range []string{"none", "unseen"} {
			r.answering(p, Answer{Code: code, History: h})
		}
	}
}

func productRestore(r *run) {
	p := r.person(true)
	r.operator(Backup)
	for range 2 {
		r.operator(Rollback)
		r.operator(Start)
		for _, code := range final { // the first answer after the restore, and more before the product has reconciled
			r.answering(p, Answer{Code: code, History: "current"})
		}
		r.driven(post, "/reconcile")
		for _, code := range final {
			for _, h := range []string{"previous", "unseen"} {
				r.answering(p, Answer{Code: code, History: h})
			}
		}
	}
	r.driven(post, "/people/"+p+"/call")
}

func productDeletions(r *run) {
	p, kept := r.person(true), r.person(true)
	r.operator(Backup)
	r.driven(del, "/people/"+p)
	deleted := func() (n int) {
		for _, e := range r.operatorLog() {
			if e.Operation == "deleteManagedWorkspace" || e.Operation == "deleteManagedUser" {
				n++
			}
		}
		return n
	}
	r.check(deleted() > 0, "the product deletes nothing at the gateway")
	r.operator(Rollback)
	r.operator(Start)
	r.driven(post, "/reconcile")
	r.check(deleted() == 1, "after a restore the product must repeat its own deletion, and only that")
	r.keeps(kept, 1, "after reconciling")
}

func productStops(r *run) {
	p := r.person(true)
	r.order(Order{Do: Advance, Seconds: 10 * 60})
	r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserRequest, Code: "unauthenticated", Times: 1000}})
	r.operatorLog()
	_, _ = r.drive(post, "/people/"+p+"/call")
	count := map[string]int{}
	for _, e := range r.operatorLog() {
		count[e.Operation]++
	}
	r.operator(NextAnswer)
	r.check(count["callOp"] == 2, "a call that is unauthenticated was sent %d times, want 2", count["callOp"])
	r.check(count[UserToken] >= 1 && count[UserToken] <= 2, "a call that is unauthenticated took %d assertions, want 1 or 2", count[UserToken])
	r.keeps(p, 1, "after unauthenticated twice")
	r.driven(post, "/people/"+p+"/call")
}

func productLostAnswer(r *run) {
	p := r.person(true)
	r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: "callOp", Lost: true}})
	r.driven(post, "/people/"+p+"/call")
	r.check(r.ran("github.issue.update") == 1, "a call whose answer was lost ran more than once, or never")
}
