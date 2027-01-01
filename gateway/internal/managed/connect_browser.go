package managed

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// ConnectPage is private browser state. The HTTP adapter must enforce same-origin POSTs, a Secure HttpOnly
// SameSite=Lax session cookie, no-store, no-referrer, frame-ancestors 'none' and locally served assets.
// None of these methods is a product API route; those routes continue to answer 501 until the adapter exists.
type ConnectPage struct {
	Brand        ConnectSettings
	Connector    string
	Waiting      bool
	AuthorizeURL string
	ReturnURL    string
	Cookie       string // only Start returns a new secret; the adapter owns Set-Cookie
}

func connectLinkInvalid() error { return kelso.New(problem.NotFound, "") }

// Page is a read-only link check: previews, expired links and used links cannot change a session.
func (s *ConnectSessions) Page(ctx context.Context, wsp core.WorkspaceID, id, link string) (out ConnectPage, err error) {
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil && st.Refusal.Code != problem.WorkspaceCreating {
		return out, connectLinkInvalid()
	}
	var app core.AppID
	err = s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		r, e := q.ConnectSessionGet(ctx, string(wsp), id)
		if e != nil {
			return connectLinkInvalid()
		}
		if !connectMatches(r.LinkHash, link) || r.State != "created" || !s.now().Before(r.Deadline) || st.App != core.AppID(r.AppID) || r.Epoch != st.Epoch || r.Narrowings != st.Narrowings {
			return connectLinkInvalid()
		}
		app = core.AppID(r.AppID)
		out.Connector = r.Connector
		out.Waiting = st.Refusal != nil
		return nil
	})
	if err == nil {
		out.Brand, err = s.cfg.Workspaces.r.ConnectSettings(ctx, app)
	}
	return
}

// Start consumes the link once. A lost answer requires a new session; neither GET nor a repeat can take over its cookie.
func (s *ConnectSessions) Start(ctx context.Context, wsp core.WorkspaceID, id, link string) (out ConnectPage, err error) {
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil {
		return out, st.Refusal
	}
	settings, err := s.cfg.Workspaces.r.ConnectSettings(ctx, st.App)
	if err != nil {
		return out, err
	}
	offers, known, err := s.cfg.Port.Offers(ctx, wsp)
	if err != nil {
		return out, err
	}
	cookie, err := connectSecret()
	if err != nil {
		return out, err
	}
	err = s.edit(ctx, wsp, id, func(q *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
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
		offer := connectOffer(offers, r.Connector)
		if !known {
			return core.CheckUnavailable(nil)
		}
		if offer == nil || !slices.Contains(settings.Connectors, r.Connector) || !slices.Contains(settings.ReturnURLs, p.ReturnURL) {
			return connectLinkInvalid()
		}
		b, e := connectBinding(*r)
		if e != nil {
			return e
		}
		b.Major = offer.Major
		if e = s.cfg.Port.Prepare(ctx, q, wsp, &b); e != nil {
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
		return nil
	})
	if err == nil {
		out.Cookie = cookie
		out.Waiting = true
	}
	return
}

// Browser reads a started session only for its cookie. A code is made on this browser's first successful return,
// stored as a hash only and never recoverable through a product's reads or a background retry.
func (s *ConnectSessions) Browser(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (out ConnectPage, err error) {
	err = s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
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
				out.ReturnURL = connectReturn(*r, *p, "")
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
	return
}

// RetryReturn deliberately replaces an unaccepted code for this browser. A normal load never issues a second code.
// The HTTP adapter admits this only as a same-origin POST; the staged credential and deadline do not change.
func (s *ConnectSessions) RetryReturn(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (out ConnectPage, err error) {
	err = s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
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
	return
}

// Callback records the one-use exchange inputs only after both browser cookie and the broker's exact OAuth state match.
// A background retry may then finish staging without any browser secret in its public result.
func (s *ConnectSessions) Callback(ctx context.Context, wsp core.WorkspaceID, id, cookie, state, code, issuer, providerError string) error {
	return s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if !connectMatches(r.CookieHash, cookie) || p.OAuthState == "" || !connectMatches(connectHash(p.OAuthState), state) {
			return connectLinkInvalid()
		}
		if r.State != "started" || r.Action != "" {
			return nil
		}
		if providerError != "" {
			reason := "service_unavailable"
			if providerError == "access_denied" {
				reason = "declined"
			}
			connectEnd(r, "failed", reason, s.now())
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

// Back is the person's cancellation; only a session cookie can send them back to the product.
func (s *ConnectSessions) Back(ctx context.Context, wsp core.WorkspaceID, id, cookie string) (out ConnectPage, err error) {
	err = s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if !connectMatches(r.CookieHash, cookie) {
			return connectLinkInvalid()
		}
		s.cancel(r, p, "by_person")
		out.ReturnURL = connectReturn(*r, *p, "")
		return nil
	})
	return
}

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
