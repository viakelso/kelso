package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/hpke"
)

// The page of a connect session (37 Connect): a managing app sends its customer's browser here, and gets it back. The
// workspace in the address only says where to look; the link, and after Start the browser's cookie, decide. A GET changes
// nothing, except the service's own redirect to /oauth/callback, which needs the cookie and the broker's state.
const (
	ConnectPagePath = "/connect/{ws}/{session}"
	ConnectLinkPath = ConnectPagePath + "/{link}"
	connectPrefix   = "/connect/"

	// ConnectCookie names one browser to this page. Nothing is stored for it, and no session keeps it: see connectBrowser.
	ConnectCookie = "__Host-kelso-connect"
)

// connectWait is how soon a page that waits for kelso looks again.
const connectWait = 2 * time.Second

// connectPageWait is how long a person's click or return waits for the broker and the service before they see such a page.
const connectPageWait = 20 * time.Second

var (
	//go:embed connect_page.html
	connectHTML string
	//go:embed connect_page.css
	connectCSS string
	// connectJS seals a typed secret in the browser. Its source is web/apps/admin/src/connect-page (make gen-connect).
	//go:embed connect_page.js
	connectJS string

	connectTemplate   = template.Must(template.New("connect").Parse(connectHTML))
	connectScriptHash = func() string {
		sum := sha256.Sum256([]byte(connectJS))
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}()
	connectBrowserID = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// ProtectConnectPage sets the page's headers before anything else can answer a request for it, such as the guard of the
// request bodies. The OAuth callback gets them too: its address carries a code.
func ProtectConnectPage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, connectPrefix) || r.URL.Path == oauthCallbackPath {
			connectHeaders(w.Header(), "'none'", "")
		}
		next.ServeHTTP(w, r)
	})
}

// The referrer policy tells no other site this page's address, and still lets a browser name its origin with the page's
// own form: under no-referrer it sends Origin: null, and sameOrigin refuses a browser without Sec-Fetch-Site.
//
// form-action has to allow every https address: browsers apply it to where the answer to a form leads as well, and Start
// leads to the service, Back to the product.
//
// Only the page on which a secret is typed runs a script, its own, and that asks only this origin.
func connectHeaders(h http.Header, style, script string) {
	if script != "" {
		script = " script-src " + script + "; connect-src 'self';"
	}
	h.Set("Content-Security-Policy", "default-src 'none';"+script+" style-src "+style+"; img-src data:; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
}

// connectTry is one request's session, and the browser as that session knows it; cookie is empty for a browser without one.
type connectTry struct {
	wsp      core.WorkspaceID
	id, link string
	cookie   string
}

func (t connectTry) path() string { return connectPrefix + string(t.wsp) + "/" + t.id }

// connectBrowser is what a session learns of the browser's cookie: enough to know it again, never that another session has
// the same browser.
func connectBrowser(r *http.Request, wsp core.WorkspaceID, id string) string {
	c, err := r.Cookie(ConnectCookie)
	if err != nil || !connectBrowserID.MatchString(c.Value) {
		return ""
	}
	h := sha256.Sum256([]byte("kelso connect browser\n" + c.Value + "\n" + string(wsp) + "\n" + id))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// sameOrigin reports a form sent from this origin. Sec-Fetch-Site decides where there is one, also beside Origin: null,
// which a browser sends when an extension or a setting makes the page's referrer policy stricter.
func (s *Server) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" && (origin == "" || origin == "null" || origin == s.cfg.PublicOrigin)
	}
	return origin == s.cfg.PublicOrigin
}

// ConnectPage serves ConnectPagePath and ConnectLinkPath.
func (s *Server) ConnectPage() http.Handler {
	return s.capture(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := connectTry{wsp: core.WorkspaceID(r.PathValue("ws")), id: r.PathValue("session"), link: r.PathValue("link")}
		if s.cfg.Connect == nil || ids.Check(ids.PrefixWorkspace, string(t.wsp)) != nil || ids.Check(ids.PrefixConnectSession, t.id) != nil {
			connectGone.write(w)
			return
		}
		t.cookie = connectBrowser(r, t.wsp, t.id)
		answer := s.connectGet
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			answer = s.connectPost
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Before anything is looked up: made-up ids cost the database as much as real ones.
		addr := info(r.Context()).clientAddr
		if ok, wait := s.connectMisses.left(addr, s.now()); !ok {
			connectBusy(wait, "Too many links that don't work were opened from your network.").write(w)
			return
		}
		shown := answer(r, t)
		if shown.missed {
			s.connectMisses.spend(addr, s.now())
		}
		shown.write(w)
	}))
}

func (s *Server) connectGet(r *http.Request, t connectTry) connectShown {
	ctx := r.Context()
	p, err := s.cfg.Connect.View(ctx, t.wsp, t.id, t.cookie)
	switch {
	case err == nil && t.link != "": // the same browser with the used link: a reload, or the back button
		return connectTo(t.path())
	case err == nil:
		q := r.URL.Query()
		view := ""
		for _, v := range []string{"server", "address"} {
			if q.Has(v) {
				view = v
			}
		}
		return connectStatus(p, view, q.Has("again"))
	case kelso.CodeOf(err) != problem.NotFound:
		return s.connectFailed(ctx, r, err)
	case t.link == "":
		return connectStranger
	}
	return s.connectStart(r, t, "")
}

// connectStart is the page of a link nobody used yet.
func (s *Server) connectStart(r *http.Request, t connectTry, note string) connectShown {
	p, err := s.cfg.Connect.Page(r.Context(), t.wsp, t.id, t.link)
	if kelso.CodeOf(err) == problem.NotFound {
		return connectGone
	}
	if err != nil {
		return s.connectFailed(r.Context(), r, err)
	}
	return connectShown{status: http.StatusOK, newCookie: t.cookie == "", page: connectFirst(p, note)}
}

func (s *Server) connectPost(r *http.Request, t connectTry) connectShown {
	ctx := r.Context()
	if !s.sameOrigin(r) {
		return connectShown{status: http.StatusForbidden, page: connectPage{Title: "Nothing was changed",
			Text: []string{"This request didn't come from this page. Go back to the product you came from and start again there."}}}
	}
	do := r.PostFormValue("do")
	if t.cookie == "" {
		if t.link == "" {
			return connectStranger
		}
		return s.connectStart(r, t, "Your browser didn't keep this page's cookie, so nothing was started. Please press the button again. If you see this again, allow cookies for this page first.")
	}
	var p managed.ConnectPage
	var err error
	switch do {
	case "start":
		if t.link == "" {
			return connectTo(t.path())
		}
		if err = s.cfg.Connect.Start(ctx, t.wsp, t.id, t.link, t.cookie); err != nil {
			break
		}
		s.cfg.Connect.Settle(ctx, t.wsp, t.id, connectPageWait)
		if p, err = s.cfg.Connect.View(ctx, t.wsp, t.id, t.cookie); err == nil && p.AuthorizeURL != "" {
			return connectTo(p.AuthorizeURL)
		}
	case "server":
		typed := map[string]string{}
		for name := range r.PostForm { // the session knows which of them it asked for
			typed[name] = r.PostForm.Get(name)
		}
		if err = s.cfg.Connect.Server(ctx, t.wsp, t.id, t.cookie, typed); err == nil {
			s.cfg.Connect.Settle(ctx, t.wsp, t.id, connectPageWait)
		}
	case "prepare":
		return s.connectPrepare(r, t)
	case "submit":
		var taken bool
		sealed, e := base64.RawURLEncoding.DecodeString(r.PostFormValue("sealed"))
		if e != nil {
			sealed = nil
		}
		if taken, err = s.cfg.Connect.Submit(ctx, t.wsp, t.id, t.cookie, r.PostFormValue("try"), sealed); err == nil && !taken {
			return connectTo(t.path() + "?again") // the page says it only where it still waits for a secret
		}
		if err == nil {
			s.cfg.Connect.Settle(ctx, t.wsp, t.id, connectPageWait)
		}
	case "back":
		p, err = s.cfg.Connect.Back(ctx, t.wsp, t.id, t.link, t.cookie)
	case "return":
		p, err = s.cfg.Connect.RetryReturn(ctx, t.wsp, t.id, t.cookie)
		if kelso.CodeOf(err) == problem.ConnectCodeInvalid { // ended, or the product has the code already
			p, err = s.cfg.Connect.Browser(ctx, t.wsp, t.id, t.cookie)
		}
	}
	switch {
	case err == nil && p.ReturnURL != "":
		return connectTo(p.ReturnURL)
	case err == nil:
		return connectTo(t.path())
	case kelso.CodeOf(err) == problem.WorkspaceCreating: // the link's page waits for it
		return connectTo(t.path() + "/" + url.PathEscape(t.link))
	case kelso.CodeOf(err) != problem.NotFound:
		return s.connectFailed(ctx, r, err)
	case t.link == "":
		return connectStranger
	}
	return connectGone
}

// connectTarget is what the page's script seals for. It checks all of it: the broker's id and signature, and the destination
// against the one that the person read.
type connectTarget struct {
	Suite       string   `json:"suite"`
	Broker      string   `json:"broker"`
	IdentityPub string   `json:"identity_pub"`
	SealingPub  string   `json:"sealing_pub"`
	SealingSig  string   `json:"sealing_pub_sig"`
	Workspace   string   `json:"workspace"`
	Connection  string   `json:"connection"`
	Slot        string   `json:"slot"`
	Number      string   `json:"number"`
	Destination []string `json:"destination"`
}

// connectPrepare answers the page's script, just before it seals, with a fresh number of the broker's. 409 says that the session
// waits for something else by now, and the page has to be read again; 503 that the broker doesn't answer, and the page can ask again.
func (s *Server) connectPrepare(r *http.Request, t connectTry) connectShown {
	ctx, try := r.Context(), r.PostFormValue("try")
	c := s.cfg.Connect
	err := c.Renew(ctx, t.wsp, t.id, t.cookie, try)
	var to managed.SealTarget
	var ok bool
	if err == nil {
		c.Settle(ctx, t.wsp, t.id, connectPageWait)
		to, ok, err = c.Target(ctx, t.wsp, t.id, t.cookie, try)
	}
	switch {
	case kelso.CodeOf(err) == problem.NotFound:
		return connectShown{status: http.StatusNotFound, missed: true, data: struct{}{}}
	case err != nil:
		out := s.connectFailed(ctx, r, err)
		out.data = struct{}{}
		return out
	case !ok:
		return connectShown{status: http.StatusConflict, data: struct{}{}}
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return connectShown{status: http.StatusOK, data: connectTarget{Suite: hpke.SuiteName, Broker: string(to.Broker), IdentityPub: b64(to.Keys.Identity), SealingPub: b64(to.Keys.Sealing),
		SealingSig: b64(to.Keys.Signature), Workspace: string(to.Workspace), Connection: string(to.Connection), Slot: to.Slot, Number: b64(to.Number), Destination: to.Destination}}
}

// connectReturned takes the service's redirect for a connect session: on to the product, or to the session's page when the
// person has to read something first.
func (s *Server) connectReturned(ctx context.Context, wsp core.WorkspaceID, id string, in gen.OauthCallbackParams) connectShown {
	ri := info(ctx)
	t := connectTry{wsp: wsp, id: id, cookie: connectBrowser(ri.r, wsp, id)}
	c := s.cfg.Connect
	_, err := c.View(ctx, t.wsp, t.id, t.cookie)
	if kelso.CodeOf(err) == problem.NotFound {
		// Broker and connection ids are no secret: a made-up state is limited like any other.
		if ok, wait := s.callbacksAll.allow(netip.Addr{}, s.now()); !ok {
			return connectBusy(wait, connectCallbacksBusy)
		}
		return connectStranger
	}
	if err != nil {
		return s.connectFailed(ctx, ri.r, err)
	}
	refused := ""
	if str(in.Error) != "" { // an empty one beside a code is no refusal
		refused = connectRefused(*in.Error)
	}
	// Not found: no answer to what the session waits for now, such as a reload of an earlier one. The page says where it stands.
	if err = c.Callback(ctx, t.wsp, t.id, t.cookie, in.State, str(in.Code), str(in.Iss), refused); kelso.CodeOf(err) == problem.NotFound {
		return connectTo(t.path())
	}
	if err != nil {
		return s.connectFailed(ctx, ri.r, err)
	}
	c.Settle(ctx, t.wsp, t.id, connectPageWait)
	p, err := c.View(ctx, t.wsp, t.id, t.cookie)
	if err == nil && p.Notice == "" {
		p, err = c.Browser(ctx, t.wsp, t.id, t.cookie)
	}
	if err != nil {
		return s.connectFailed(ctx, ri.r, err)
	}
	if p.ReturnURL != "" {
		return connectTo(p.ReturnURL)
	}
	return connectTo(t.path())
}

// connectRefused is the session's reason for an error the service sent instead of a code.
func connectRefused(code string) string {
	switch ProviderErrorReason(code) {
	case ReasonAccessDenied:
		return "declined"
	case ReasonAppBlocked:
		return "service_refused"
	case ReasonRedirectMismatch, ReasonInvalidScope, ReasonClientUnknown:
		return "setup_error"
	}
	return "service_unavailable"
}

// connectShown is what the page answers: a redirect, or a page.
type connectShown struct {
	status    int
	to        string
	page      connectPage
	data      any // for the page's script, instead of a page
	newCookie bool
	missed    bool // no session was found for the request
}

func connectTo(to string) connectShown { return connectShown{status: http.StatusSeeOther, to: to} }

// VisitOauthCallbackResponse lets the OAuth callback answer with the page.
func (a connectShown) VisitOauthCallbackResponse(w http.ResponseWriter) error {
	a.write(w)
	return nil
}

func (a connectShown) write(w http.ResponseWriter) {
	h := w.Header()
	style := connectStyle(a.page.Brand.Accent)
	sum := sha256.Sum256([]byte(style))
	script := ""
	if a.page.Secret != nil && a.to == "" && a.data == nil {
		script, a.page.Script = connectScriptHash, template.JS(connectJS) //nolint:gosec // our own script
	}
	connectHeaders(h, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'", script)
	if a.data != nil {
		raw, _ := json.Marshal(a.data)
		h.Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write(raw)
		return
	}
	if a.to != "" {
		h.Set("Location", a.to)
		w.WriteHeader(a.status)
		return
	}
	a.page.Style = template.CSS(style) //nolint:gosec // our own sheet and a checked colour
	if len(a.page.Brand.Logo) > 0 {
		a.page.Logo = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(a.page.Brand.Logo)) //nolint:gosec // our own PNG
	}
	var b bytes.Buffer
	if err := connectTemplate.Execute(&b, a.page); err != nil {
		http.Error(w, "page unavailable", http.StatusInternalServerError)
		return
	}
	if a.newCookie {
		var id [32]byte
		if _, err := rand.Read(id[:]); err == nil {
			http.SetCookie(w, &http.Cookie{Name: ConnectCookie, Value: base64.RawURLEncoding.EncodeToString(id[:]), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
	}
	if a.page.Wait {
		h.Set("Refresh", strconv.Itoa(int(connectWait/time.Second)))
	}
	if a.page.retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(*seconds(a.page.retryAfter)))
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(a.status)
	_, _ = b.WriteTo(w)
}

var accentValue = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// connectStyle is the page's sheet with the product's colour, under white or dark text, whichever is easier to read on it.
func connectStyle(accent string) string {
	if !accentValue.MatchString(accent) {
		accent = "#1f4e8c"
	}
	rgb, _ := strconv.ParseUint(accent[1:], 16, 32)
	on := "#ffffff"
	if 299*(rgb>>16)+587*(rgb>>8&0xff)+114*(rgb&0xff) > 140*1000 {
		on = "#000000"
	}
	return ":root { color-scheme: light dark; --accent: " + accent + "; --on-accent: " + on + "; }\n" + connectCSS
}

// connectFailed is the page for a moment in which kelso can't say; nothing was used up. A workspace whose rows are being
// deleted refuses every write for good: its links are as invalid as any other, and no fault of the gateway's.
func (s *Server) connectFailed(ctx context.Context, r *http.Request, err error) connectShown {
	if store.IsDeleting(err) {
		return connectGone
	}
	if kelso.CodeOf(err) != problem.CheckUnavailable {
		s.cfg.Log.ErrorContext(ctx, "internal error", "method", r.Method, "path", connectPrefix+"…", "err", err)
	}
	return connectShown{status: http.StatusServiceUnavailable, page: connectPage{Title: "This page can't answer right now",
		Text: []string{"Please reload this page in a moment. If it stays like this, go back to the product you came from and start again there."}}}
}
