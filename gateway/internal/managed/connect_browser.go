package managed

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// ConnectPage is what the browser page shows of one session. It never names the account of an
// OAuth sign-in: who is signed in at the service may not be the product's user (37 Connect). The account of a typed secret is
// in Form, for the browser in which it was typed.
type ConnectPage struct {
	Brand     ConnectSettings
	Connector string
	Service   string // the connector's name for people
	State     string
	Reason    string
	Chosen    *SignInWay // before Start: the way to sign in, if one was chosen or the person types a secret in it
	Sealed    bool       // after Start: the person types a secret here, and doesn't sign in at the service
	Before    []string   // before Start: what to know beforehand, also where no way was chosen
	ReadsOnly bool       // before Start: the pool's host lets a new account only be read
	// Notice is what the person has to read before going back: NoticeWiderRights, NoticeRefreshRequired or NoticeBotTaken.
	Notice       string
	Waiting      bool // kelso is at work; look again in a moment
	AuthorizeURL string
	ReturnURL    string
	Form         *ConnectForm // of a sealed way, after Start
	// CanReturn is false once the operator has removed the session's return address: the person then stays on the page.
	CanReturn bool
}

// What the page says beyond a session's state and public reason.
const (
	NoticeRefreshRequired = "refresh_required"      // the service gave access that can't be renewed
	NoticeWiderRights     = "wider_rights"          // a read-only choice, and the service granted more
	NoticeBotTaken        = "bot_already_connected" // the app's one bot belongs to another user's connection in this workspace
)

func connectLinkInvalid() error { return kelso.New(problem.NotFound, "") }

// Page is a read-only link check: previews, expired links and used links cannot change a session.
func (s *ConnectSessions) Page(ctx context.Context, wsp core.WorkspaceID, id, link string) (out ConnectPage, err error) {
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil && st.Refusal.Code != problem.WorkspaceCreating {
		return out, connectLinkInvalid()
	}
	var app core.AppID
	var again bool
	err = s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		r, e := q.ConnectSessionGet(ctx, string(wsp), id)
		if e != nil && !store.IsNotFound(e) {
			return e
		}
		if e != nil || !connectMatches(r.LinkHash, link) {
			return connectLinkInvalid()
		}
		if e = s.enforce(ctx, q, st, &r); e != nil {
			return e
		}
		if r.State != "created" {
			return connectLinkInvalid()
		}
		b, e := connectBinding(r)
		if e != nil {
			return e
		}
		if way, ok := ConnectWay(r.Connector, b.Authorization); ok {
			if out.Before = way.Before; b.Authorization != "" || way.Sealed() {
				out.Chosen = &way
			}
		}
		app, again = core.AppID(r.AppID), b.Reconnect != ""
		out.Connector, out.State = r.Connector, r.State
		out.Waiting = st.Refusal != nil
		return nil
	})
	if err != nil {
		return out, err
	}
	if !out.Waiting {
		offers, e := s.cfg.Port.Offers(ctx, wsp)
		if e != nil {
			return out, e
		}
		out.Waiting = !offers.Known
		out.ReadsOnly = offers.NewAccounts == NewAccountsReadOnly && !again
	}
	out.Service = s.cfg.Port.Service(out.Connector)
	out.Brand, err = s.cfg.Workspaces.r.ConnectSettings(ctx, app)
	return out, err
}

// View shows a session to the browser that started it. It writes nothing, and says already what a passed deadline or a
// stopped workspace will make of the session.
func (s *ConnectSessions) View(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (out ConnectPage, err error) {
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil && st.Refusal.Code == problem.CheckUnavailable {
		return out, st.Refusal
	}
	var app core.AppID
	var address string
	var again bool
	err = s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		r, e := q.ConnectSessionGet(ctx, string(wsp), id)
		if store.IsNotFound(e) || e == nil && (!connectMatches(r.CookieHash, cookie) ||
			r.EndedAt != nil && s.now().After(r.EndedAt.Add(connectRetention))) {
			return connectLinkInvalid()
		}
		if e != nil {
			return e
		}
		p, e := s.open(ctx, q, r)
		if e != nil {
			return e
		}
		if e = s.enforce(ctx, q, st, &r); e != nil {
			return e
		}
		app, address = core.AppID(r.AppID), p.ReturnURL
		out.Connector, out.State, out.Reason, out.Notice = r.Connector, r.State, r.Reason, p.Notice
		if r.Reason == NoticeRefreshRequired || r.Reason == NoticeBotTaken {
			out.Notice = r.Reason
		}
		out.Waiting = r.State == "started" && r.Action != ""
		b, e := connectBinding(r)
		if e != nil {
			return e
		}
		way, _ := ConnectWay(r.Connector, b.Authorization)
		out.Sealed, again = way.Sealed(), b.Reconnect != ""
		if r.State == "started" || r.State == "awaiting_completion" {
			out.Form = connectForm(r, p)
		}
		if r.State == "started" && !out.Waiting {
			out.AuthorizeURL = p.AuthorizeURL
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if out.Form != nil {
		out.Form.Unverified = out.Form.Unverified && again
		// What the host allows is a note beside the account: without the pool's answer the page does without it.
		if offers, e := s.cfg.Port.Offers(ctx, wsp); e == nil {
			out.Form.ReadsOnly = offers.NewAccounts == NewAccountsReadOnly && !again
			out.Form.Provider = mailProviderOf(out.Form.Config, mailProviders(offers.List))
		}
	}
	out.Service = s.cfg.Port.Service(out.Connector)
	out.Brand, err = s.cfg.Workspaces.r.ConnectSettings(ctx, app)
	out.CanReturn = slices.Contains(out.Brand.ReturnURLs, address)
	return out, err
}

var connectBrowserCookie = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// Start consumes the link and binds the session to cookie, which the browser had before this request. With that cookie
// it can be repeated, also after a lost answer; the used link alone never takes the session to another browser.
func (s *ConnectSessions) Start(ctx context.Context, wsp core.WorkspaceID, id, link, cookie string) error {
	if !connectBrowserCookie.MatchString(cookie) {
		return connectLinkInvalid()
	}
	if _, err := s.View(ctx, wsp, id, cookie); err == nil || kelso.CodeOf(err) != problem.NotFound {
		return err
	}
	st := s.cfg.Standings.Standing(ctx, wsp)
	switch {
	case st.Refusal == nil:
	case st.Refusal.Code == problem.WorkspaceCreating || st.Refusal.Code == problem.CheckUnavailable:
		return st.Refusal
	default:
		return connectLinkInvalid()
	}
	settings, err := s.cfg.Workspaces.r.ConnectSettings(ctx, st.App)
	if err != nil {
		return err
	}
	offers, err := s.cfg.Port.Offers(ctx, wsp)
	if err != nil {
		return err
	}
	return s.edit(ctx, wsp, id, func(q *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		// Two POSTs from the same browser may both have read the unconsumed link.
		if r.State != "created" && connectMatches(r.CookieHash, cookie) {
			return nil
		}
		if !connectMatches(r.LinkHash, link) || r.State != "created" || connectFinal(r) {
			return connectLinkInvalid()
		}
		side, e := q.GetManagedSide(ctx, string(wsp))
		if e != nil {
			return e
		}
		if side.Manager != r.AppID {
			return connectLinkInvalid()
		}
		if !offers.Known {
			return core.CheckUnavailable(nil)
		}
		b, e := connectBinding(*r)
		if e != nil {
			return e
		}
		offer := connectOffer(offers.List, r.Connector, b.Authorization)
		if offer == nil || !slices.Contains(settings.Connectors, r.Connector) || !slices.Contains(settings.ReturnURLs, p.ReturnURL) {
			return connectLinkInvalid()
		}
		b.Major = offer.Major
		fixed, e := s.cfg.Port.Prepare(ctx, q, wsp, &b)
		if e != nil {
			return e
		}
		if b.Broker == "" || b.Session != r.ID || b.Owner != core.UserID(r.UserID) {
			return connectLinkInvalid()
		}
		r.Binding, e = json.Marshal(b)
		if e != nil {
			return e
		}
		// The binding's broker is fixed once, before the first order. Save has a dedicated query for that immutable choice.
		if e = q.ConnectSessionSetBinding(ctx, r.Binding, string(wsp), id); e != nil {
			return e
		}
		r.CookieHash = connectHash(cookie)
		r.State, r.Action, r.RetryAt, r.Deadline = "started", "begin", s.now(), s.now().Add(connectSignInTime)
		if way, _ := ConnectWay(r.Connector, b.Authorization); way.Sealed() {
			r.Deadline = s.now().Add(connectInputTime)
			p.Input = &connectInput{Fixed: len(way.Form.Fields) == 0 || len(fixed) > 0, Config: fixed}
			if p.Input.Fixed {
				p.Input.Try = connectTryID()
			} else {
				r.Action = "" // the broker admits a server, and there is none yet
			}
		}
		return nil
	})
}

// returning is edit for what may send the browser back to the product. Just before, it asks the operator's settings again: an
// address they removed since the session began gets nobody any more, and no code.
func (s *ConnectSessions) returning(ctx context.Context, wsp core.WorkspaceID, id string, fn func(*store.ConnectSession, *connectPrivate, *ConnectPage) error) (out ConnectPage, err error) {
	var app core.AppID
	var address string
	err = s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		app, address = core.AppID(r.AppID), p.ReturnURL
		return fn(r, p, &out)
	})
	if err != nil || out.ReturnURL == "" {
		return out, err
	}
	settings, err := s.cfg.Workspaces.r.ConnectSettings(ctx, app)
	if err != nil || !slices.Contains(settings.ReturnURLs, address) {
		out.ReturnURL = ""
	}
	return out, err
}

// Browser is where the browser goes next, after the provider's callback or a press of the button. The code is made once,
// on the first return after a success, and kept as a hash only; afterwards ReturnURL is empty until RetryReturn.
func (s *ConnectSessions) Browser(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (ConnectPage, error) {
	return s.returning(ctx, wsp, id, func(r *store.ConnectSession, p *connectPrivate, out *ConnectPage) error {
		if !connectMatches(r.CookieHash, cookie) {
			return connectLinkInvalid()
		}
		out.Connector = r.Connector
		switch r.State {
		case "started":
			out.Waiting = p.AuthorizeURL == "" || r.Action != ""
			if !out.Waiting {
				out.AuthorizeURL = p.AuthorizeURL
			}
		case "awaiting_completion":
			if len(r.CodeHash) != 0 {
				return nil
			}
			code, err := connectSecret()
			if err != nil {
				return err
			}
			r.CodeHash = connectHash(code)
			out.ReturnURL = connectReturn(*r, *p, code)
		case "created":
			return connectLinkInvalid()
		default:
			out.ReturnURL = connectReturn(*r, *p, "")
		}
		return nil
	})
}

// RetryReturn replaces a code the product hasn't accepted yet, when the person presses the button after a lost return.
// The staged credential and the deadline stay.
func (s *ConnectSessions) RetryReturn(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (ConnectPage, error) {
	return s.returning(ctx, wsp, id, func(r *store.ConnectSession, p *connectPrivate, out *ConnectPage) error {
		if !connectMatches(r.CookieHash, cookie) {
			return connectLinkInvalid()
		}
		if r.State != "awaiting_completion" || connectFinal(r) || r.AcceptedUser != nil {
			return kelso.New(problem.ConnectCodeInvalid, "")
		}
		code, e := connectSecret()
		if e != nil {
			return e
		}
		r.CodeHash = connectHash(code)
		out.ReturnURL = connectReturn(*r, *p, code)
		return nil
	})
}

// Callback records the one-use exchange inputs only after both browser cookie and the broker's exact OAuth state match.
// refused is the session's reason when the service sent an error instead of a code. A background retry may finish staging.
func (s *ConnectSessions) Callback(ctx context.Context, wsp core.WorkspaceID, id, cookie, state, code, issuer, refused string) error {
	return s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if !connectMatches(r.CookieHash, cookie) || p.OAuthState == "" || !connectMatches(connectHash(p.OAuthState), state) {
			return connectLinkInvalid()
		}
		if r.State != "started" || r.Action != "" {
			return nil
		}
		if refused != "" {
			connectEnd(r, "failed", refused, s.now())
			return nil
		}
		if code == "" || len(code) > 8192 || len(issuer) > 2048 {
			return connectLinkInvalid()
		}
		p.CallbackCode, p.CallbackIssuer = code, issuer
		r.Action, r.RetryAt = "stage", s.now()
		return nil
	})
}

// Back is the person's cancellation. Before Start the link decides, and is used up by it; afterwards only the cookie does.
func (s *ConnectSessions) Back(ctx context.Context, wsp core.WorkspaceID, id, link, cookie string) (ConnectPage, error) {
	if !connectBrowserCookie.MatchString(cookie) {
		return ConnectPage{}, connectLinkInvalid()
	}
	return s.returning(ctx, wsp, id, func(r *store.ConnectSession, p *connectPrivate, out *ConnectPage) error {
		if r.State == "created" && connectMatches(r.LinkHash, link) {
			r.CookieHash = connectHash(cookie)
		}
		if !connectMatches(r.CookieHash, cookie) {
			return connectLinkInvalid()
		}
		s.cancel(r, p, "by_person")
		out.ReturnURL = connectReturn(*r, *p, "")
		return nil
	})
}

// Settle carries out what the session waits for now, so that a person or a product seldom has to ask again. It ends with
// the order's answer, its first failure or after wait; the background round goes on from there. Neither the end of the wait
// nor a caller that goes away stops an order on its way to the broker.
func (s *ConnectSessions) Settle(ctx context.Context, wsp core.WorkspaceID, id string, wait time.Duration) {
	ctx = context.WithoutCancel(ctx)
	waiting, done := context.WithTimeout(ctx, wait)
	defer done()
	for {
		ran := make(chan error, 1)
		s.running.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, connectTryTime+connectReportTime) // a try that took all its time is still recorded
			defer cancel()
			ran <- s.Run(ctx, wsp, id)
		})
		select {
		case err := <-ran:
			if err != nil { // kept with the session, and reported by the round
				return
			}
		case <-waiting.Done():
			return
		}
		var action string
		err := s.cfg.Workspaces.st.WithWorkspace(waiting, wsp, func(q *store.Queries) error {
			r, e := q.ConnectSessionGet(waiting, string(wsp), id)
			action = r.Action
			return e
		})
		if err != nil || action == "" {
			return
		}
		// The round or another request has the order.
		select {
		case <-waiting.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Wait returns when no order is under way any more whose caller Settle didn't keep. It is for the end of the process, once
// no request can begin another.
func (s *ConnectSessions) Wait() { s.running.Wait() }

func connectReturn(r store.ConnectSession, p connectPrivate, code string) string {
	u, _ := url.Parse(p.ReturnURL)
	q := u.Query()
	q.Set("session", r.ID)
	q.Set("state", p.State)
	q.Del("code")
	if code != "" {
		q.Set("code", code)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
