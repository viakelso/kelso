package fake

import (
	"cmp"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/canary"
)

type session struct {
	ID, User, Connector, ReturnURL, State string // User is the external_id, State the product's own value
	SignIn                                string // the chosen way to sign in
	Wanted                                string // the connection to sign in to again
	Phase, Reason                         string // Phase is the session's state
	Deadline, Ended                       time.Time
	Link, Cookie, OAuthState, Code        string // hashes, but for Link and OAuthState
	Account, Label                        string // staged
	Target                                string // the connection the account belongs to already
	Generation                            int    // counts the clicks: the newer sign-in to an account wins
	Accepted                              bool
	Waited                                bool // its activation waited for the broker
	AcceptedUser                          string
	Connection                            string
	Reconnected, Limited                  bool
	Refused                               int  // tokens that the service refused
	Wider                                 bool // the service gave more than the chosen way asked for
}

type connection struct {
	ID, UserID, User, Connector string
	State                       string // as ManagedConnection.state
	Account, Label              string
	Generation, Newest          int       // of the sign-in in use, and the newest ever staged for it
	Created, Destroyed          time.Time // Destroyed: the first confirmation
	Repeated                    bool      // ordered destroyed again since, and not confirmed yet
	SignIn                      string    // the way of the sign-in in use; empty: a pasted token
	Wider                       bool      // the service gave that sign-in more than was chosen
	ReadOnly                    bool      // no sign-in makes it write
	Unended                     string    // why nothing ended the access at the service, as ManagedServiceAccess.reason
}

func (s *session) final() bool {
	return s.Phase == "completed" || s.Phase == "failed" || s.Phase == "expired" || s.Phase == "cancelled"
}

// end moves a session to a final state, once.
func (g *Gateway) end(s *session, phase, reason string) {
	if s.final() && g.has("final state") {
		return
	}
	s.Phase, s.Reason, s.Ended = phase, reason, g.now()
}

func (g *Gateway) tickSession(w *workspace, s *session, now time.Time) {
	late := !s.Deadline.IsZero() && !now.Before(s.Deadline)
	switch s.Phase {
	case "created":
		if late && g.has("link deadline") {
			g.end(s, "expired", "")
		}
	case "started":
		if late {
			g.end(s, "expired", "")
		}
	case "awaiting_completion":
		if late && g.has("code deadline") {
			g.end(s, "expired", "")
		}
	case "completing":
		if !g.offline {
			g.activate(w, s)
		}
	}
}

// activate makes the staged account a connection, or gives an old one its new sign-in.
func (g *Gateway) activate(w *workspace, s *session) {
	c := w.connection(s.Target)
	if g.has("account at activation") && (g.has("account after a wait") || !s.Waited) { // another session may have connected it since
		var phase, reason string
		if c, phase, reason = g.holder(w, s, s.Account, g.has("limited account at activation")); phase != "" {
			g.end(s, phase, reason)
			return
		}
	}
	signedIn, _ := wayOf(s.Connector, s.SignIn)
	switch {
	case c != nil && c.State == "active":
		s.Connection, s.Reconnected, c.Generation, c.SignIn, c.Wider = c.ID, true, s.Generation, signedIn.id, s.Wider
	case s.Wanted != "" && g.has("named connection"):
		g.end(s, "cancelled", "access_ended")
		return
	default:
		id := ""
		if u := w.user(s.User); u != nil {
			id = u.ID
		}
		n := &connection{ID: "con_" + managed.Random(26), UserID: id, User: s.User, Connector: s.Connector, State: "active",
			Account: s.Account, Label: s.Label, Generation: s.Generation, Newest: s.Generation, Created: g.now(), SignIn: signedIn.id, Wider: s.Wider, ReadOnly: g.startsReadOnly(w, s)}
		for _, o := range w.Sessions { // what is staged for the account already counts as staged for the connection
			waits := o.staged() && o.Account == s.Account && g.has("waiting sign-in taken over")
			clicked := o.Phase == "started" && !g.has("click not taken over")
			if (waits || clicked) && o.User == s.User && o.Connector == s.Connector {
				n.Newest = max(n.Newest, o.Generation)
			}
		}
		w.Connections = append(w.Connections, n)
		c, s.Connection = n, n.ID
	}
	s.Limited = c.limited()
	g.end(s, "completed", "")
}

// holder finds the connection of the session's user to an account, or says how the session ends instead.
func (g *Gateway) holder(w *workspace, s *session, account string, limits bool) (k *connection, phase, reason string) {
	limited := limits && slices.Contains(g.s.Limited, account)
	if limited && g.has("limited account first") { // or the answer would tell that somebody has it connected
		return nil, "failed", "account_limited"
	}
	for _, k := range w.Connections {
		if k.Connector != s.Connector || k.Account != account || k.State == "destroyed" {
			continue
		}
		switch {
		case k.User != s.User:
			if g.has("other user's account") {
				if chosen, _ := wayOf(s.Connector, s.SignIn); chosen.bot && !chosen.sealed && g.has("bot told apart") {
					return nil, "failed", botTaken
				}
				return nil, "failed", "already_connected"
			}
		case k.State != "active":
			return nil, "failed", "account_busy"
		case k.Generation > s.Generation && g.has("newer sign-in"), w.newerStaged(s, k) && g.has("newer sign-in that waits"),
			k.Newest > s.Generation && k.Generation < s.Generation && !w.newerStaged(s, k) && g.has("newer sign-in that ended"):
			return nil, "cancelled", "superseded"
		case g.has("same account"):
			return k, "", ""
		}
	}
	if limited {
		return nil, "failed", "account_limited"
	}
	return nil, "", ""
}

// staged says whether the session holds a credential that isn't in use yet.
func (s *session) staged() bool { return s.Phase == "awaiting_completion" || s.Phase == "completing" }

// newerStaged says whether a newer sign-in to the account of a connection waits to be activated.
func (w *workspace) newerStaged(s *session, k *connection) bool {
	return slices.ContainsFunc(w.Sessions, func(o *session) bool {
		return o.staged() && o.User == k.User && o.Connector == k.Connector && o.Account == k.Account && o.Generation > s.Generation
	})
}

// endSignIns ends the open sessions that could bring a disconnected account back.
func (g *Gateway) endSignIns(w *workspace, k *connection) {
	for _, s := range w.Sessions {
		if s.final() || s.Phase == "completing" && !g.has("disconnect while completing") {
			continue
		}
		if s.Wanted != "" {
			if s.Wanted == k.ID && g.has("named connection") {
				g.end(s, "cancelled", "access_ended")
			}
		} else if s.staged() && s.User == k.User && s.Connector == k.Connector && s.Account == k.Account && g.has("disconnect ends sign-ins") {
			g.end(s, "cancelled", "access_ended")
		}
	}
}

func (w *workspace) connection(id string) *connection {
	for _, c := range w.Connections {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (w *workspace) session(id string) *session {
	for _, s := range w.Sessions {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// endWork cancels open sessions and approvals, of one user or of all.
func (g *Gateway) endWork(w *workspace, external string) {
	if !g.has("cancelled by suspension") {
		return
	}
	for _, s := range w.Sessions {
		if external == "" || s.User == external {
			g.end(s, "cancelled", "access_ended")
		}
	}
	for _, r := range w.Requests {
		if r.State == "held" && (external == "" || r.User == external) {
			r.State, r.Status = "done", "cancelled"
		}
	}
}

func (g *Gateway) tickDestruction(w *workspace, now time.Time) {
	open := false
	for _, c := range w.Connections {
		if c.State == "destruction_pending" && !g.offline {
			c.State, c.Destroyed = "destroyed", now
		}
		c.Repeated = c.Repeated && g.offline
		open = open || c.State != "destroyed" || c.Repeated
	}
	if w.State == "deleting" && !open && w.CredentialsGone.IsZero() {
		w.CredentialsGone = now
	}
}

// destroy orders the destruction, again when it was confirmed before: then the app goes on reading the first confirmation.
func (g *Gateway) destroy(c *connection) {
	switch {
	case !g.has("destroy order"):
	case c.State == "destroyed":
		c.Repeated = true
	default:
		c.State = "destruction_pending"
	}
}

func (g *Gateway) viewSession(w *workspace, s *session, withURL bool) map[string]any {
	m := map[string]any{"id": s.ID, "state": s.Phase, "user": s.User, "connector": s.Connector}
	if s.SignIn != "" && g.has("chosen sign-in") {
		m["sign_in"] = s.SignIn
	}
	if slices.Contains([]string{"created", "started", "awaiting_completion"}, s.Phase) {
		m["deadline"] = stamp(s.Deadline)
	}
	if withURL {
		m["url"] = g.origin + "/connect/" + s.Link
		if s.Wanted == "" {
			g.sayNewAccounts(m)
		}
	}
	if s.Reason != "" {
		m["reason"] = s.Reason
	}
	if s.Phase == "completed" {
		m["reconnected"] = s.Reconnected
		m["connection"] = map[string]any{"id": s.Connection, "account_id": s.Account, "account_label": s.Label, "limited": s.Limited}
		g.sayAccount(m["connection"].(map[string]any), s.Connector, s.Account)
	}
	if s.Phase == "awaiting_completion" && !g.has("account hidden") {
		m["account_label"] = s.Label
	}
	if s.Phase == "awaiting_completion" && !g.has("code hidden") {
		m["code"] = canary.New("code-" + s.ID)
	}
	return m
}

// code is the session's code. It is derived, so that Without "code hidden" can show it.
func code(s *session) string { return canary.New("code-" + s.ID) }

func (g *Gateway) createSession(c *call) (int, any, *refusal) {
	c.e.User = c.text("user")
	if _, bad := g.member(c.w, c.text("user")); bad != nil {
		return 0, nil, bad
	}
	if reason := g.notOffered(c.a, c.text("connector")); reason != "" && g.has("ceiling connector") {
		return 0, nil, no(problem.CeilingDenied, c.text("connector"))
	}
	if !slices.Contains(c.a.ReturnURLs, c.text("return_url")) && g.has("return address") {
		return 0, nil, no(problem.InvalidInput, "return_url")
	}
	chosen := c.text("sign_in")
	again := c.w.connection(c.text("connection"))
	if undecided(c.text("connector"), chosen) && (again == nil || chosen != "") {
		return 0, nil, no(problem.CeilingDenied, strings.TrimSpace(c.text("connector")+" "+cmp.Or(chosen, noApp[c.text("connector")][0])))
	}
	if _, given := c.body["sign_in"]; given && g.has("unknown sign-in") {
		if _, known := wayOf(c.text("connector"), chosen); !known || chosen == "" {
			return 0, nil, no(problem.InvalidInput, "sign_in")
		}
	}
	if id := c.text("connection"); id != "" {
		k := c.w.connection(id)
		if k == nil || k.User != c.text("user") || k.Connector != c.text("connector") || k.State != "active" {
			return 0, nil, no(problem.NotFound, "connection")
		}
		if chosen == "" && g.has("way kept") {
			if chosen = k.SignIn; chosen == "" && g.has("no way to keep") {
				return 0, nil, no(problem.InvalidInput, "sign_in")
			}
		}
	}
	s := &session{ID: "cse_" + managed.Random(26), User: c.text("user"), Connector: c.text("connector"), ReturnURL: c.text("return_url"),
		State: c.text("state"), SignIn: chosen, Wanted: c.text("connection"), Phase: "created", Deadline: g.now().Add(10 * time.Minute), Link: managed.Random(52)}
	c.w.Sessions, c.e.Session = append(c.w.Sessions, s), s.ID
	return http.StatusCreated, g.viewSession(c.w, s, true), nil
}

// getSession finds the session of a request; it is readable for 7 days after its end.
func (g *Gateway) getSession(c *call) (*session, *refusal) {
	s := c.w.session(c.params["session"])
	if s == nil || (s.final() && g.now().After(s.Ended.Add(7*24*time.Hour))) {
		return nil, no(problem.NotFound, "session")
	}
	c.e.User = s.User
	return s, nil
}

func (g *Gateway) answerSession(w *workspace, s *session) (int, any, *refusal) {
	if s.Phase == "completing" {
		return http.StatusAccepted, g.viewSession(w, s, false), nil
	}
	return http.StatusOK, g.viewSession(w, s, false), nil
}

func (g *Gateway) complete(c *call) (int, any, *refusal) {
	s, bad := g.getSession(c)
	if bad != nil {
		return 0, nil, bad
	}
	user := c.text("user")
	c.e.User = user
	refused := no(problem.ConnectCodeInvalid, "")
	if s.Code == "" || (managed.Hash(c.text("code")) != s.Code && g.has("code")) {
		return 0, nil, refused
	}
	switch {
	case s.Accepted:
		if user != s.AcceptedUser && g.has("accepted user") {
			return 0, nil, refused
		}
	case s.Phase == "awaiting_completion":
		s.Accepted, s.AcceptedUser = true, user
		if user != s.User && g.has("other person") {
			g.end(s, "failed", "other_person")
			break
		}
		s.Phase, s.Waited = "completing", g.offline
		g.tickSession(c.w, s, g.now())
	case user != s.User:
		return 0, nil, refused
	}
	return g.answerSession(c.w, s)
}

func (g *Gateway) cancel(c *call) (int, any, *refusal) {
	s, bad := g.getSession(c)
	if bad != nil {
		return 0, nil, bad
	}
	if s.Phase != "completing" { // the activation is on its way: the broker decides
		g.end(s, "cancelled", "by_app")
	}
	return g.answerSession(c.w, s)
}

// --- The browser's side ---------------------------------------------------------------------------------------------

var pages = template.Must(template.New("").Parse(`
{{define "page"}}<!doctype html><meta charset="utf-8"><title>{{.Title}}</title><h1>{{.Title}}</h1>{{range .Text}}<p>{{.}}</p>{{end}}
{{if .List}}<ul>{{range .List}}<li>{{.}}</li>{{end}}</ul>{{end}}{{range .Buttons}}<form method="post" action="{{.Action}}">
{{range $k, $v := .Fields}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}<button name="do" value="{{.Do}}">{{.Label}}</button></form>
{{end}}<p>Fake gateway for tests. Secured by nothing.</p>{{end}}`))

type button struct {
	Action, Do, Label string
	Fields            map[string]string
}

type shown struct {
	Title      string
	Text, List []string
	Buttons    []button
}

func page(w http.ResponseWriter, status int, title, text string) {
	show(w, status, shown{Title: title, Text: []string{text}})
}

func show(w http.ResponseWriter, status int, p shown) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin") // under no-referrer a browser sends Origin: null with the page's own form
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, "page", p)
}

// bySession finds what a browser came with.
func (g *Gateway) bySession(match func(*session) bool) (*workspace, *session) {
	for _, w := range g.s.Workspaces {
		for _, s := range w.Sessions {
			if match(s) {
				return w, s
			}
		}
	}
	return nil, nil
}

func cookieName(s *session) string { return "__Host-kelso-connect-" + strings.TrimPrefix(s.ID, "cse_") }

func (g *Gateway) holdsCookie(r *http.Request, s *session) bool {
	c, err := r.Cookie(cookieName(s))
	return (err == nil && s.Cookie != "" && managed.Hash(c.Value) == s.Cookie) || !g.has("cookie")
}

// back sends the browser to the product. Only a success adds a code.
func back(w http.ResponseWriter, r *http.Request, s *session, withCode bool) {
	u, err := url.Parse(s.ReturnURL)
	if err != nil {
		http.Error(w, "return address", http.StatusInternalServerError)
		return
	}
	q := u.Query()
	q.Set("session", s.ID)
	q.Set("state", s.State)
	if withCode {
		q.Set("code", code(s))
	}
	u.RawQuery = q.Encode()
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// ownPage says whether a form comes from a page of the gateway: browsers name the origin on every POST.
func (g *Gateway) ownPage(r *http.Request) bool {
	return r.Header.Get("Origin") == g.origin || !g.has("origin")
}

// connect is the page behind a session's url.
func (g *Gateway) connect(w http.ResponseWriter, r *http.Request, form url.Values) {
	link := strings.TrimPrefix(r.URL.Path, "/connect/")
	ws, s := g.bySession(func(s *session) bool { return s.Link == link })
	if s == nil || (s.Phase != "created" && (g.has("link once") || s.final())) {
		page(w, http.StatusGone, "This link doesn't work any more", "Go back to the app and start again.")
		return
	}
	if ws.State == "creating" {
		w.Header().Set("Refresh", "2")
		page(w, http.StatusOK, "One moment", "The workspace is being prepared.")
		return
	}
	if r.Method != http.MethodPost {
		show(w, http.StatusOK, g.firstPage(s, r.URL.Path))
		return
	}
	if !g.ownPage(r) {
		page(w, http.StatusForbidden, "Refused", "The request didn't come from this page.")
		return
	}
	if form.Get("do") == "back" {
		g.end(s, "cancelled", "by_person")
		back(w, r, s, false)
		return
	}
	cookie := managed.Random(52)
	g.s.Clicks++
	s.Generation = g.s.Clicks
	length := 10 * time.Minute
	if chosen, _ := wayOf(s.Connector, s.SignIn); chosen.sealed {
		length = 30 * time.Minute
	}
	s.Phase, s.Deadline, s.Cookie, s.OAuthState = "started", g.now().Add(length), managed.Hash(cookie), managed.Random(32)
	http.SetCookie(w, &http.Cookie{Name: cookieName(s), Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/fake-service/"+s.Connector+"?state="+s.OAuthState, http.StatusSeeOther)
}

// tokenRejected is the one answer after which the person goes on in the same session.
const tokenRejected = "token_rejected"

// service plays the service's sign-in, or where a token is pasted kelso's page for that: a page with a button for each way it can end, or at once what NextSignIn said.
func (g *Gateway) service(w http.ResponseWriter, r *http.Request, form url.Values) {
	state := r.URL.Query().Get("state")
	_, s := g.bySession(func(s *session) bool { return s.OAuthState != "" && s.OAuthState == state })
	if s == nil {
		page(w, http.StatusNotFound, "Fake service", "Nobody was sent here with this address.")
		return
	}
	chosen, _ := wayOf(s.Connector, s.SignIn)
	callback := func(in managed.SignIn) {
		if in.Result == passwordUnavailable && s.Connector == mailbox && s.Phase == "started" {
			show(w, http.StatusOK, tokenPage(s, r.URL.RequestURI(), noMicrosoft))
			return
		}
		if in.Result == tokenRejected && chosen.sealed && s.Phase == "started" {
			note, over := g.refusedToken(s)
			if !over {
				show(w, http.StatusOK, tokenPage(s, r.URL.RequestURI(), note))
				return
			}
			in.Result = "tries_exhausted"
		}
		if chosen.bot && !chosen.sealed && in.Result == "ok" {
			in = theBot
		}
		q := url.Values{"state": {state}, "result": {in.Result}, "account": {in.Account}, "label": {in.Label}}
		if in.Wider {
			q.Set("wider", "yes")
		}
		http.Redirect(w, r, "/connect-callback?"+q.Encode(), http.StatusSeeOther)
	}
	if r.Method == http.MethodPost {
		callback(managed.SignIn{Result: form.Get("do"), Account: form.Get("account"), Label: form.Get("label"), Wider: form.Get("wider") != ""})
		return
	}
	if len(g.signIns) > 0 {
		in := g.signIns[0]
		g.signIns = g.signIns[1:]
		callback(in)
		return
	}
	if chosen.sealed {
		show(w, http.StatusOK, tokenPage(s, r.URL.RequestURI(), ""))
		return
	}
	show(w, http.StatusOK, shown{Title: "Fake service", Text: []string{"Who are you here, and what happens?"}, Buttons: serviceButtons(s, r.URL.RequestURI())})
}

// callback takes the service's answer, from the browser that clicked and only once. Where it shows a page first, that page's button
// comes back here.
func (g *Gateway) callback(w http.ResponseWriter, r *http.Request, form url.Values) {
	q := r.URL.Query()
	ws, s := g.bySession(func(s *session) bool { return s.OAuthState != "" && s.OAuthState == q.Get("state") })
	if s == nil || !g.holdsCookie(r, s) {
		page(w, http.StatusForbidden, "This doesn't belong to this browser", "Go back to the app and start again.")
		return
	}
	if r.Method == http.MethodPost {
		if !g.ownPage(r) {
			page(w, http.StatusForbidden, "Refused", "The request didn't come from this page.")
			return
		}
		chosen, _ := wayOf(s.Connector, s.SignIn)
		if form.Get("do") == "back" && chosen.sealed && s.Phase == "awaiting_completion" {
			g.end(s, "cancelled", "by_person")
		}
		back(w, r, s, s.Phase == "awaiting_completion" && (s.Wider || chosen.sealed))
		return
	}
	if s.Phase != "started" {
		g.leave(w, r, s, false)
		return
	}
	if result := q.Get("result"); result != "ok" {
		if result == "back" {
			g.end(s, "cancelled", "by_person")
			back(w, r, s, false)
			return
		}
		if !slices.Contains([]string{"declined", "service_refused", "service_unavailable", "refresh_required", "setup_error", "tries_exhausted"}, result) {
			result = "kelso_error"
		}
		g.end(s, "failed", result)
		back(w, r, s, false)
		return
	}
	if phase, reason := g.stage(ws, s, q.Get("account"), q.Get("label")); phase != "" {
		g.end(s, phase, reason)
		g.leave(w, r, s, false)
		return
	}
	chosen, _ := wayOf(s.Connector, s.SignIn)
	s.Wider = q.Get("wider") != "" && !chosen.writes
	g.leave(w, r, s, true)
}

// stage keeps the account until the product completes the session. It returns how the session ends when it can't.
func (g *Gateway) stage(w *workspace, s *session, account, label string) (phase, reason string) {
	if k := w.connection(s.Wanted); k != nil {
		if k.State != "active" && g.has("named connection") {
			return "cancelled", "access_ended"
		}
		if k.Account != account && g.has("other account") {
			return "failed", "other_account"
		}
		s.Target = k.ID
	}
	k, phase, reason := g.holder(w, s, account, g.has("limited account"))
	if phase != "" {
		return phase, reason
	}
	if k != nil {
		s.Target, k.Newest = k.ID, max(k.Newest, s.Generation)
	}
	if s.Target != "" && g.has("superseded") {
		for _, o := range w.Sessions {
			if o != s && o.User == s.User && o.Connector == s.Connector && o.Account == account && o.staged() {
				g.end(o, "cancelled", "superseded")
			}
		}
	}
	s.Account, s.Label, s.Code = account, label, managed.Hash(code(s))
	s.Phase, s.Deadline = "awaiting_completion", g.now().Add(5*time.Minute)
	return "", ""
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
