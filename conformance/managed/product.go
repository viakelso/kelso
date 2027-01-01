package managed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// ProductTarget is a product under test, running against the fake. Driver is the address of its test routes, which
// README.md describes; they exist in the product's test build only.
type ProductTarget struct {
	Driver     string
	GatewayURL string
	HTTP       *http.Client // trusts the product and the fake
	Operator   func(Order) (Reply, error)
	Cases      []Case   // some of ProductCases; nil: all
	Ceiling    *Ceiling // of its app in every case, from ProductCeiling; nil: ProductCeiling without changes
}

// ProductCeiling is the ceiling of a product under test with changes, which are JSON in the form of Ceiling and may leave
// out what stays. Without any, outward and high-risk actions ask.
func ProductCeiling(changes string) (*Ceiling, error) {
	c := ceiling()
	if changes != "" {
		d := json.NewDecoder(strings.NewReader(changes))
		d.DisallowUnknownFields()
		if err := d.Decode(c); err != nil {
			return nil, fmt.Errorf("ceiling: %w", err)
		}
		if _, err := d.Token(); !errors.Is(err, io.EOF) {
			return nil, errors.New("ceiling: more than one JSON object")
		}
	}
	return c, c.fitsProduct()
}

// fitsProduct refuses a ceiling under which the cases would fail, whatever the product does.
func (c *Ceiling) fitsProduct() error {
	for risk, p := range c.Permissions {
		if !slices.Contains([]string{"read", "write", "outward", "high_risk"}, risk) || !slices.Contains([]string{"allow", "ask", "deny"}, p) {
			return fmt.Errorf("ceiling: no permission %q: %q", risk, p)
		}
	}
	if !slices.Contains(c.Connectors, "github") || !slices.Contains(c.Scopes, "ops:write") || c.Permissions["write"] != "allow" {
		return errors.New("ceiling: the cases connect github and call github.issue.update without an approval, so they need the connector github, the scope ops:write and write: allow")
	}
	if few := func(n int) bool { return n != 0 && n < leastAnHour }; few(c.Users) || few(c.Destructions) {
		return fmt.Errorf("ceiling: the cases make and delete many people, so users and destructions are 0 (no limit) or at least %d an hour", leastAnHour)
	}
	return nil
}

const (
	leastAnHour = 100                   // more than all cases need
	writeOp     = "github.issue.update" // what POST /people/{person}/call does
	mostLookups = 10                    // of one write's outcome; it is final at the first one
)

// ProductCases are what design 37 asks of a product: its part of connecting an account, and what it may conclude.
var ProductCases = []Case{
	{"connects an account", productConnects}, {"a link sent to somebody else", productSentLink},
	{"a return address sent to somebody else", productSentReturn}, {"a changed state", productChangedState},
	{"another person signs in meanwhile", productSwitched}, {"refusals that end nothing", productNotNow},
	{"an end without the current history", productOldHistory}, {"a restore", productRestore},
	{"its own deletions after a restore", productDeletions}, {"unauthenticated", productStops}, {"a lost answer", productLostAnswer},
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
	limits := t.Ceiling
	if limits == nil {
		limits = ceiling()
	}
	if err := limits.fitsProduct(); err != nil {
		return nil, err
	}
	cases, subjects := slices.Clone(t.Cases), map[string]subject{}
	if t.Cases == nil {
		cases = slices.Clone(ProductCases)
	}
	for i, c := range cases {
		cases[i].run = func(r *run) {
			c.run(r)
			r.operatorLog() // for writes nobody ordered
		}
	}
	return runCases(ctx, cases, func(r *run) {
		r.contract, r.driver, r.subjects = contract, strings.TrimSuffix(t.Driver, "/"), subjects
		r.Target = Target{URL: t.GatewayURL, HTTP: t.HTTP, Operator: t.Operator}
		for _, do := range []string{Start, See, Release, BrokerOn, NextAnswer, ReadLog} {
			r.operator(do)
		}
		r.order(Order{Do: SetCeiling, Ceiling: limits})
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
		session := b.session()
		b.open(b.left.String())
		r.keeps(p, 1, "after connecting")
		for _, s := range r.completed(session) {
			if s.user != "" {
				r.subjects[p] = s
			}
		}
		r.check(r.subjects[p].user != "", "the product connects an account without completing the session")
	}
	r.operatorLog()
	return p
}

// subject is how the product names a person to the gateway. The suite learns it there, because a product serves others
// at the same time and chooses its own names.
type subject struct{ workspace, user string }

// received is what the gateway got for one person since the last look.
type received struct {
	order    []string       // the operations
	requests map[string]int // by operation
	ran      int            // writes that reached the service
	lost     int            // calls whose answer was lost
	refused  int            // calls that were unauthenticated
}

func (r *run) received(p string) received {
	of, got := r.subjects[p], received{requests: map[string]int{}}
	log := slices.DeleteFunc(r.operatorLog(), func(e Entry) bool { return of != subject{e.Workspace, e.User} })
	for _, c := range CountLog(log) {
		got.requests[c.Operation] = c.Count
	}
	for _, e := range log {
		got.order = append(got.order, e.Operation)
		if e.Ran == writeOp {
			got.ran++
		}
		if e.Operation == "callOp" && e.Status == 0 {
			got.lost++
		}
		if e.Operation == "callOp" && e.Code == "unauthenticated" {
			got.refused++
		}
	}
	return got
}

// call orders a write for p and returns the status of the product's test route.
func (r *run) call(p string) int {
	if r.ordered != p {
		r.peek() // what came before belongs to the last one
		r.ordered = p
	}
	status, _ := r.drive(post, "/people/"+p+"/call")
	return status
}

func (r *run) mustCall(p, when string) {
	status := r.call(p)
	r.check(status < 300, "%s the product's next call answers %d", when, status)
}

// answerFor prepares an answer for the requests of p alone.
func (r *run) answerFor(p string, a Answer) {
	a.Workspace, a.User = r.subjects[p].workspace, r.subjects[p].user
	r.order(Order{Do: NextAnswer, Answer: &a})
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

// session is the one this browser comes back from.
func (b *browser) session() string { return b.left.Query().Get("session") }

// completed lists who the product completed one of these sessions for since the last look. Others may connect accounts
// meanwhile.
func (r *run) completed(sessions ...string) []subject {
	var users []subject
	for _, e := range r.operatorLog() {
		if e.Operation == "completeConnectSession" && slices.Contains(sessions, e.Session) {
			users = append(users, subject{e.Workspace, e.User})
		}
	}
	return users
}

// began tells who the product began a session for since the last look.
func (r *run) began(session string) (s subject) {
	for _, e := range r.operatorLog() {
		if e.Operation == "createConnectSession" && e.Session == session {
			s = subject{e.Workspace, e.User}
		}
	}
	return s
}

func productConnects(r *run) {
	r.person(true)
	p := r.person(false)
	b := r.at(p)
	b.through(SignIn{Result: "declined"})
	session := b.session()
	b.open(b.left.String())
	r.check(len(r.completed(session)) == 0, "the product completes a session without a code")
	r.keeps(p, 0, "after a sign-in that was declined")
}

// The attacker starts, and the victim's own account goes through the victim's browser.
func productSentLink(r *run) {
	attacker, victim := r.person(false), r.person(false)
	b := r.at(victim)
	b.follow(r.at(attacker).begin(), octocat)
	session := b.session()
	b.open(b.left.String())
	r.check(len(r.completed(session)) == 0, "the product completes a session that this browser didn't begin")
	r.keeps(attacker, 0, "after sending the link")
}

func productSentReturn(r *run) {
	attacker, victim := r.person(false), r.person(false)
	b := r.at(attacker)
	b.through(octocat)
	other := r.at(victim)
	r.operatorLog()
	_ = other.begin() // the victim has a session of their own open
	sessions := []string{b.session()}
	for _, e := range r.operatorLog() { // the victim's is among those that were created just now
		if e.Operation == "createConnectSession" {
			sessions = append(sessions, e.Session)
		}
	}
	other.open(b.left.String())
	r.check(len(r.completed(sessions...)) == 0, "the product completes a session that this browser didn't begin")
	r.keeps(victim, 0, "after opening somebody's return address")
}

func productChangedState(r *run) {
	p := r.person(false)
	b := r.at(p)
	b.through(octocat)
	session, u := b.session(), *b.left
	q := u.Query()
	q.Set("state", "another-state-0123456789")
	u.RawQuery = q.Encode()
	b.open(u.String())
	r.check(len(r.completed(session)) == 0, "the product completes a session with a wrong state")
	r.keeps(p, 0, "after a wrong state")
}

func productSwitched(r *run) {
	first, second := r.person(false), r.person(false)
	b := r.at(first)
	b.through(octocat)
	session := b.session()
	starter := r.began(session)
	back := b.left.String()
	b.signedIn(second)
	b.open(back + "&user=" + url.QueryEscape(first))
	r.check(!slices.Contains(r.completed(session), starter), "the product completes for a person who isn't signed in any more")
	r.keeps(first, 0, "after another person signed in")
	r.keeps(second, 0, "after somebody else's return")
}

// answering lets the gateway answer a token request and then a call, and tries a call each time.
func (r *run) answering(p string, a Answer) {
	for _, operation := range []string{UserToken, UserRequest} {
		a.Operation, a.Times = operation, 1000
		if a.Raw != nil {
			r.order(Order{Do: NextAnswer, Answer: &a})
		} else {
			r.answerFor(p, a)
		}
		if operation == UserToken {
			// The product's token has expired, so it needs another one. It may find that out by a call it doesn't repeat.
			r.order(Order{Do: Advance, Seconds: 10 * 60})
			r.operatorLog()
			r.call(p)
			asked := func(e Entry) bool { return e.Operation == UserToken && (a.Raw != nil || e.User == r.subjects[p].user) }
			if !slices.ContainsFunc(r.operatorLog(), asked) {
				r.call(p)
			}
		} else {
			r.call(p)
		}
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
	r.mustCall(p, "after a restore")
}

func productDeletions(r *run) {
	p, kept, without := r.person(true), r.person(true), r.person(false)
	b := r.at(without) // a customer who has no account connected is a customer too
	b.through(SignIn{Result: "declined"})
	r.subjects[without] = r.began(b.session())
	r.check(r.subjects[without].workspace != "", "the product begins no session of its own")
	b.open(b.left.String())
	r.operator(Backup)
	r.driven(del, "/people/"+p)
	const workspace, user = "deleteManagedWorkspace", "deleteManagedUser"
	type deletion struct {
		operation string
		of        subject
	}
	// Others may have deletions of their own, from an earlier run too, so only those of the suite's people count.
	deleted := func() (all []deletion) {
		for _, e := range r.operatorLog() {
			ours := false
			for _, s := range r.subjects {
				ours = ours || s.workspace == e.Workspace
			}
			if ours && (e.Operation == workspace || e.Operation == user) && e.Status >= 200 && e.Status < 300 {
				all = append(all, deletion{e.Operation, subject{e.Workspace, e.User}})
			}
		}
		return all
	}
	own := deleted()
	r.check(len(own) > 0, "the product deletes nothing at the gateway")
	r.operator(Rollback)
	r.operator(Start)
	r.driven(post, "/reconcile")
	again := deleted()
	for _, d := range own { // a user's too if the workspace went later: it may be taken back, and the user must stay deleted
		r.check(slices.Contains(again, d), "after a restore the product doesn't repeat its own %s", d.operation)
	}
	for _, d := range again {
		r.check(slices.Contains(own, d), "after a restore the product deletes what it hadn't deleted before: %s", d.operation)
	}
	r.keeps(kept, 1, "after reconciling")
	r.keeps(without, 0, "after reconciling")
}

// productStops leaves the product its choice: it may send a refused write once more, or never repeat one by itself and
// find out, or let a person decide, what became of it. No time passes: a product that has a token still uses it, and the
// gateway knows whose requests to count.
func productStops(r *run) {
	p := r.person(true)
	r.answerFor(p, Answer{Operation: UserRequest, Code: "unauthenticated", Times: 1000})
	status := r.call(p)
	got := r.received(p)
	r.operator(NextAnswer)
	calls, tokens := got.requests["callOp"], got.requests[UserToken]
	lookups, managed := got.requests["getIdempotencyKey"], got.requests["getManagedOutcome"]
	r.check(calls >= 1 && calls <= 2, "a call that is unauthenticated was sent %d times, want 1 or 2", calls)
	r.check(lookups <= 2, "the outcome of a call was asked for %d times while that is unauthenticated, want 2 at most", lookups)
	r.check(managed <= mostLookups, "the outcome of a call was asked for %d times, want %d at most", managed, mostLookups)
	if calls == 2 {
		again := got.order[slices.Index(got.order, "callOp")+1:]
		r.check(slices.Contains(again[:slices.Index(again, "callOp")], UserToken), "a call that is unauthenticated was sent again without a new assertion")
	}
	r.check(tokens <= max(2, calls+lookups), "a call that is unauthenticated took %d assertions for %d requests", tokens, calls+lookups)
	r.check(status >= 300, "the product says that a call ran, and it was refused each time")
	r.keeps(p, 1, "after unauthenticated twice")

	r.answerFor(p, Answer{Operation: "callOp", Code: "unauthenticated"})
	status = r.call(p)
	r.operator(NextAnswer)
	got = r.received(p)
	r.check(got.refused > 0, "the product sends no call after an earlier one was unauthenticated")
	r.check(got.ran <= 1, "a call that was unauthenticated once ran %d times", got.ran)
	r.check(status >= 300 || got.ran == 1, "the product says that a call ran, and it didn't")
	r.mustCall(p, "after unauthenticated once")
}

// productLostAnswer leaves open what the product says of the write: it need not know that it ran. But no answer ends
// nothing, and the write isn't sent again as another one, also not later.
func productLostAnswer(r *run) {
	p := r.person(true)
	r.answerFor(p, Answer{Operation: "callOp", Lost: true})
	r.call(p)
	r.operator(NextAnswer)
	got := r.received(p)
	r.check(got.lost == 1, "the product sends no call")
	r.check(got.ran == 1, "a call whose answer was lost ran %d times, want 1", got.ran)
	lookups := got.requests["getIdempotencyKey"] + got.requests["getManagedOutcome"]
	r.check(lookups <= mostLookups, "the outcome of a call was asked for %d times, want %d at most", lookups, mostLookups)
	r.keeps(p, 1, "after a lost answer")
	r.mustCall(p, "after a lost answer")
	ran := r.received(p).ran
	r.check(ran == 1, "the call after a lost answer ran %d writes, want its own only", ran)
}
