// Package fake is a kelso gateway for products that build on managed workspaces: the contract of
// docs/design/37-managed-workspaces.md in memory, with a service whose sign-in it plays itself. It checks what a gateway
// has to check about its caller, so a product that works here isn't refused later. It protects nothing: no credential
// exists, and the control address obeys everybody.
package fake

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// App is a managing app as the operator registered it: the public keys of both sets.
type App struct {
	ClientID   string        `json:"client_id"`
	Manage     []managed.JWK `json:"manage"`
	Act        []managed.JWK `json:"act"`
	ReturnURLs []string      `json:"return_urls"`
}

// Options configure a Gateway.
type Options struct {
	Origin string // https origin, the issuer
	Apps   []App
	// Without leaves checks out (Checks), to show that a suite notices.
	Without []string
}

// Gateway is the fake.
type Gateway struct {
	origin   string
	real     func() time.Time // the clock signatures are checked against
	contract *managed.Contract
	without  map[string]bool

	mu     sync.Mutex
	s      state
	backup []byte
	// What no backup brings back.
	pasts       []string // earlier histories, oldest first
	ahead       time.Duration
	blind       bool
	hold        bool
	offline     bool
	newAccounts string // what the pool's host lets a new account do
	signIns     []managed.SignIn
	answers     Script
	log         []managed.Entry
	nonce       string
}

// state is what a backup holds. It is copied through JSON.
type state struct {
	History    string
	Apps       []*app
	Workspaces []*workspace
	Tokens     map[string]*token
	Used       map[string]bool // spent jti, with whose and what for
	Clicks     int             // sign-ins begun, for their order
	Limited    []string        // accounts the operator refuses sign-ins to
	Users      []counted       // for the hourly limits
	Destroyed  []counted
}

type app struct {
	App
	Ceiling managed.Ceiling
	Stopped bool
	Added   time.Time
	Retired map[string]time.Time // by kid
}

type counted struct {
	App, What string
	At        time.Time
}

type workspace struct {
	ID, App, ExternalID string
	State               string
	Before              string // the state a restore returns to
	Policy              map[string]string
	Created             time.Time
	ByApp, ByOperator   bool   // who suspended it
	DeletedBy           string // by_app or by_operator
	GraceUntil          time.Time
	LogUntil            time.Time // how long the audit log stays, also without a grace period
	CredentialsGone     time.Time
	RowsGone            time.Time
	Users               []*user
	Sessions            []*session
	Connections         []*connection
	Requests            []*request
	Watches             []*watch
	Queues              []*queue
	Work                []*work
	Agents              []*agent
}

type user struct {
	ID, ExternalID   string
	Created, Removed time.Time
	Disabled         bool
}

type token struct {
	App, Kid, JKT   string
	Workspace, User string // empty for a management token; User is the usr_ id
	Scopes          []string
	Until           time.Time
	Work            string // the hash of the work key
	Agent           string // whose token it is, when it was derived
}

// Checks are the names Options.Without takes: each a rule a gateway could forget.
var Checks = []string{
	"client signature", "client audience", "client replay", "key set", "retired key", "one act key",
	"proof signature", "proof request", "proof token", "proof replay", "proof key",
	"assertion type", "assertion signature", "assertion key set", "assertion issuer", "assertion audience",
	"assertion unknown claim", "assertion lifetime", "assertion clock", "assertion replay", "scope beside",
	"token expiry", "ownership", "ownership first", "stop", "blind", "workspace state", "user removed", "user disabled",
	"ceiling scope", "ceiling connector", "unknown sign-in", "chosen sign-in", "sign-ins without a workspace", "way kept", "no way to keep", "bot told apart",
	"read-only way", "read-only way lasts", "new accounts only read", "account keeps its limit", "ceiling policy", "policy", "grace", "limit users", "limit from the last token", "limit destructions",
	"operator suspension", "operator deletion", "history", "new history", "tokens after a restore",
	"link once", "link deadline", "cookie", "origin", "return address", "code hidden", "code", "code deadline", "other person",
	"accepted user", "final state", "account hidden", "account id steady", "other account", "other user's account", "limited account", "limited account at activation", "limited account first", "same account", "superseded",
	"account at activation", "account after a wait", "newer sign-in", "newer sign-in that waits", "newer sign-in that ended",
	"waiting sign-in taken over", "click not taken over", "disconnect ends sign-ins", "disconnect while completing", "named connection",
	"cancelled by suspension", "destroy order", "backup days", "outcome while suspended", "outcome of another", "idempotency",
	"key of another request", "ack", "external id forgotten", "external id not found", "deletion by id",
	"work key form", "work key beside an assertion", "work key of a user", "work key remembered", "work key forgotten", "work state",
	"work state only with a key", "agents in the work's session", "agents share a session", "work after a restore",
}

// New makes a gateway. The ceiling of each app allows everything the fake has, outward actions ask.
func New(o Options) (*Gateway, error) {
	c, err := managed.LoadContract()
	if err != nil {
		return nil, err
	}
	g := &Gateway{real: time.Now, origin: strings.TrimSuffix(o.Origin, "/"), contract: c, without: map[string]bool{}, nonce: managed.Random(20), newAccounts: changes}
	for _, w := range o.Without {
		if !slices.Contains(Checks, w) {
			return nil, fmt.Errorf("no check %q", w)
		}
		g.without[w] = true
	}
	g.s = state{History: "hst_" + managed.Random(26), Tokens: map[string]*token{}, Used: map[string]bool{}}
	for _, a := range o.Apps {
		g.s.Apps = append(g.s.Apps, &app{App: a, Added: time.Now(), Retired: map[string]time.Time{}, Ceiling: DefaultCeiling()})
	}
	return g, nil
}

// DefaultCeiling is the ceiling an app starts with.
func DefaultCeiling() managed.Ceiling {
	return managed.Ceiling{Scopes: []string{"catalog:read", "ops:read", "ops:write", "events:read", "events:watch", "approvals:read", scopeMint}, Connectors: []string{"github", "slack"},
		Permissions: map[string]string{"read": "allow", "write": "allow", "outward": "ask", "high_risk": "ask"}}
}

// has says whether a check is in force.
func (g *Gateway) has(check string) bool { return !g.without[check] }

// now is the clock of everything but signatures.
func (g *Gateway) now() time.Time { return time.Now().Add(g.ahead) }

// tick brings everything up to now. It runs before each request and each order, under the lock.
func (g *Gateway) tick() {
	now := g.now()
	for id, t := range g.s.Tokens {
		if g.has("token expiry") && !now.Before(t.Until) {
			delete(g.s.Tokens, id)
		}
	}
	for _, w := range g.s.Workspaces {
		if w.State == "creating" && !g.hold {
			w.State = "active"
		}
		for _, s := range w.Sessions {
			g.tickSession(w, s, now)
		}
		g.tickDestruction(w, now)
		if w.State == "deleting" && !now.Before(w.GraceUntil) && !w.CredentialsGone.IsZero() {
			w.State, w.RowsGone = "deleted", now
			w.Users, w.Sessions, w.Connections, w.Requests, w.Queues, w.Work, w.Agents = nil, nil, nil, nil, nil, nil, nil
		}
	}
}

// Do carries out an order.
func (g *Gateway) Do(o managed.Order) (managed.Reply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tick()
	r, err := g.do(o)
	g.tick()
	return r, err
}

func (g *Gateway) do(o managed.Order) (managed.Reply, error) {
	var r managed.Reply
	a := g.s.Apps[0]
	if o.App != "" {
		if a = g.app(o.App); a == nil {
			return r, fmt.Errorf("no app %q", o.App)
		}
	}
	w := g.workspace(o.Workspace)
	needs := func(what string, ok bool) error {
		if !ok {
			return fmt.Errorf("order %q: no such %s", o.Do, what)
		}
		return nil
	}
	switch o.Do {
	case managed.Stop:
		a.Stopped = true
		for _, w := range g.s.Workspaces {
			if w.App == a.ClientID {
				g.endWork(w, "")
			}
		}
	case managed.Start:
		a.Stopped = false
	case managed.SetCeiling:
		if o.Ceiling == nil {
			return r, needs("ceiling", false)
		}
		a.Ceiling = *o.Ceiling
	case managed.Suspend, managed.Resume, managed.Delete, managed.Restore:
		if err := needs("workspace", w != nil); err != nil {
			return r, err
		}
		switch o.Do {
		case managed.Suspend:
			g.suspend(w, "by_operator")
		case managed.Resume:
			w.ByOperator = false
			g.resume(w)
		case managed.Delete:
			g.remove(w, "by_operator", false)
		case managed.Restore:
			if w.State == "deleting" {
				w.State = w.Before
			}
		}
	case managed.Disable, managed.Enable:
		if err := needs("workspace", w != nil); err != nil {
			return r, err
		}
		u := w.user(o.User)
		if err := needs("user", u != nil); err != nil {
			return r, err
		}
		u.Disabled = o.Do == managed.Disable
	case managed.Limit, managed.Unlimit:
		if err := needs("account", o.Account != ""); err != nil {
			return r, err
		}
		g.s.Limited = slices.DeleteFunc(g.s.Limited, func(a string) bool { return a == o.Account })
		if o.Do == managed.Limit {
			g.s.Limited = append(g.s.Limited, o.Account)
		}
	case managed.PasteToken:
		found := false
		for _, w := range g.s.Workspaces {
			for _, k := range w.Connections {
				if k.State == "active" && k.Account == o.Account {
					k.SignIn, k.Wider, found = "", false, true
				}
			}
		}
		if err := needs("account", found); err != nil {
			return r, err
		}
	case managed.Blind, managed.See:
		g.blind = o.Do == managed.Blind
	case managed.Hold, managed.Release:
		g.hold = o.Do == managed.Hold
	case managed.BrokerOff, managed.BrokerOn:
		g.offline = o.Do == managed.BrokerOff
	case managed.NewAccounts:
		if !slices.Contains([]string{readOnly, changes, notKnown}, o.NewAccounts) {
			return r, fmt.Errorf("new_accounts is %s, %s or %s", readOnly, changes, notKnown)
		}
		g.newAccounts = o.NewAccounts
	case managed.Advance:
		g.ahead += time.Duration(o.Seconds) * time.Second
	case managed.Backup:
		b, err := json.Marshal(g.s)
		if err != nil {
			return r, err
		}
		g.backup = b
	case managed.Rollback:
		return r, g.rollback()
	case managed.NextSignIn:
		if o.SignIn == nil {
			return r, needs("sign_in", false)
		}
		g.signIns = append(g.signIns, *o.SignIn)
	case managed.NextAnswer:
		if o.Answer == nil {
			g.answers = nil
			break
		}
		n := *o.Answer
		if n.Operation != managed.UserToken && n.Operation != managed.UserRequest && !g.contract.Has(n.Operation) {
			return r, fmt.Errorf("the contract has no operation %q", n.Operation)
		}
		given := 0
		for _, is := range []bool{n.Code != "", n.Lost, n.Raw != nil} {
			if is {
				given++
			}
		}
		if given != 1 {
			return r, errors.New("an answer is a code, lost or raw")
		}
		if n.Raw != nil && (n.Raw.Status < 200 || n.Raw.Status > 599) {
			return r, errors.New("a raw answer needs a status from 200 to 599")
		}
		if (n.User == "") != (n.Workspace == "") {
			return r, errors.New("an answer for one user needs workspace and user")
		}
		if _, isUser := g.userRoutes()[n.Operation]; n.User != "" && (n.Raw != nil || (!isUser && n.Operation != managed.UserToken && n.Operation != managed.UserRequest)) {
			return r, errors.New("an answer for one user is one to their token or assertion, and not raw")
		}
		n.Times = max(n.Times, 1)
		g.answers = append(g.answers, n)
	case managed.Decide, managed.Refuse:
		return r, needs("approval", g.decide(o.Approval, o.Do == managed.Decide))
	case managed.Deliver:
		if err := needs("workspace", w != nil); err != nil {
			return r, err
		}
		return r, g.deliver(w, o.User, o.Event)
	case managed.ReadLog:
		r.Log, r.Counts, g.log = g.log, managed.CountLog(g.log), nil
	default:
		return r, fmt.Errorf("no order %q", o.Do)
	}
	return r, nil
}

// rollback is the operator restoring a backup and running `kelso-gateway admin restored`.
func (g *Gateway) rollback() error {
	if g.backup == nil {
		return fmt.Errorf("no backup")
	}
	past := g.s.History
	var s state
	if err := json.Unmarshal(g.backup, &s); err != nil {
		return err
	}
	g.s = s
	if g.has("new history") {
		g.pasts = append(g.pasts, past)
		g.s.History = "hst_" + managed.Random(26)
	}
	if g.has("tokens after a restore") {
		g.s.Tokens = map[string]*token{}
	}
	for _, a := range g.s.Apps {
		a.Stopped = true
	}
	for _, w := range g.s.Workspaces {
		g.endWork(w, "")
		for _, x := range w.Work { // what a key had read since the backup is lost, so its product has to name a taint again
			if g.has("work after a restore") {
				x.Begun = false
			}
		}
	}
	return nil
}

func (g *Gateway) app(id string) *app {
	for _, a := range g.s.Apps {
		if a.ClientID == id {
			return a
		}
	}
	return nil
}

func (g *Gateway) workspace(id string) *workspace {
	for _, w := range g.s.Workspaces {
		if w.ID == id {
			return w
		}
	}
	return nil
}

// user returns the user who has the id now, not a removed one.
func (w *workspace) user(external string) *user {
	for _, u := range w.Users {
		if u.ExternalID == external && u.Removed.IsZero() {
			return u
		}
	}
	return nil
}

func (w *workspace) userByID(id string) *user {
	for _, u := range w.Users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

// Control is the control address: POST an Order, get a Reply. It has no authentication and refuses browsers.
func (g *Gateway) Control() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Origin") != "" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "POST an order as application/json", http.StatusBadRequest)
			return
		}
		var o managed.Order
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		d.DisallowUnknownFields()
		err := d.Decode(&o)
		var reply managed.Reply
		if err == nil {
			reply, err = g.Do(o)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, "application/json", reply)
	})
}

func writeJSON(w http.ResponseWriter, status int, contentType string, v any) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// counts says whether what still fits into an hourly limit, and takes its place or keeps it for another hour.
func (g *Gateway) counts(list *[]counted, a *app, what string, limit int) bool {
	hour := g.now().Add(-time.Hour)
	*list = slices.DeleteFunc(*list, func(c counted) bool { return !c.At.After(hour) })
	taken := 0
	for i := range *list {
		c := &(*list)[i]
		if c.App == a.ClientID && c.What == what {
			if g.has("limit from the last token") {
				c.At = g.now()
			}
			return true
		}
		if c.App == a.ClientID {
			taken++
		}
	}
	if limit != 0 && taken >= limit {
		return false
	}
	*list = append(*list, counted{a.ClientID, what, g.now()})
	return true
}

// refusal is an answer other than a success.
type refusal struct {
	code    problem.Code
	detail  string
	canPass *bool
	history string
	retry   int
	nonce   bool // not a refusal of the caller: the proof lacks the server's nonce
	oauth   string
	reason  string
}

func (r *refusal) Error() string { return string(r.code) + " " + r.detail }

func no(code problem.Code, detail string) *refusal { return &refusal{code: code, detail: detail} }

// finish adds what a code always carries.
func (g *Gateway) finish(r *refusal) *refusal {
	history := g.s.History
	if !g.has("history") {
		history = ""
	}
	return r.finish(history)
}

func (r *refusal) finish(history string) *refusal {
	if r.canPass == nil {
		r.canPass = managed.Refusals[string(r.code)].CanPass
	}
	if r.retry == 0 && (r.code == problem.AppLimitReached || r.code == problem.CheckUnavailable) {
		r.retry = 5
	}
	if slices.Contains(managed.WithHistory, string(r.code)) && r.history == "" {
		r.history = history
	}
	if r.history == "none" {
		r.history = ""
	}
	return r
}

func (r *refusal) members() map[string]any {
	m := map[string]any{}
	if r.canPass != nil {
		m["can_pass"] = *r.canPass
	}
	for k, v := range map[string]string{"detail": r.detail, "history": r.history, "reason": r.reason, "code": string(r.code)} {
		if v != "" {
			m[k] = v
		}
	}
	if r.retry > 0 {
		m["retry_after"] = r.retry
	}
	return m
}

// writeProblem answers a request. It returns the status.
func (r *refusal) writeProblem(w http.ResponseWriter) int {
	info, ok := problem.Lookup(r.code)
	if !ok { // a code of the future, which a product has to live with
		info = problem.Info{Status: http.StatusForbidden, Title: "Refused"}
	}
	m := r.members()
	maps.Copy(m, map[string]any{"type": "https://viakelso.com/errors/" + string(r.code), "title": info.Title, "status": info.Status})
	if info.Status == http.StatusUnauthorized {
		e := "invalid_token"
		if r.nonce {
			e = "use_dpop_nonce"
		}
		w.Header().Set("WWW-Authenticate", `DPoP error="`+e+`", algs="ES256 EdDSA"`)
	}
	r.retryAfter(w)
	writeJSON(w, info.Status, "application/problem+json", m)
	return info.Status
}

// writeOAuth answers at the token endpoint. It returns the status.
func (r *refusal) writeOAuth(w http.ResponseWriter) int {
	row := managed.Refusals[string(r.code)]
	status, name, m := row.TokenStatus, row.Error, r.members()
	switch {
	case r.oauth != "": // a standard error without a code of its own
		status, name, m = http.StatusBadRequest, r.oauth, map[string]any{}
		if r.nonce {
			status = http.StatusUnauthorized
		}
	case r.code == problem.InvalidInput:
		status, name = http.StatusBadRequest, "invalid_request"
	case r.code == problem.InsufficientScope:
		status, name = http.StatusBadRequest, "invalid_scope"
	case name == "": // a code of the future
		status, name = http.StatusBadRequest, "unauthorized_client"
	}
	m["error"] = name
	m["error_description"] = "Refused by the fake gateway."
	r.retryAfter(w)
	writeJSON(w, status, "application/json", m)
	return status
}

func (r *refusal) retryAfter(w http.ResponseWriter) {
	if r.retry > 0 {
		w.Header().Set("Retry-After", fmt.Sprint(r.retry))
	}
}
