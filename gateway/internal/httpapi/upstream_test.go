package httpapi_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	corefakes "viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// upSignIn stands in for authn: it records the accepted callbacks and signs in.
type upSignIn struct {
	got []upstream.Result
	err error // set: the sign-in is refused
}

func (u *upSignIn) UpstreamBindKey(context.Context, core.ClientInfo) (string, error) { return "", nil }
func (u *upSignIn) UpstreamEnrolCode(context.Context, string, core.ClientInfo) (core.UserID, string, error) {
	return "", "", nil
}
func (u *upSignIn) CompleteUpstream(_ context.Context, res upstream.Result, _ core.ClientInfo) (*core.SignedIn, error) {
	u.got = append(u.got, res)
	if u.err != nil {
		return nil, u.err
	}
	return &core.SignedIn{Cookie: "session-cookie"}, nil
}

// The HTTP side of an upstream round trip: begin needs Kelso-Request and sets the binder cookie, the callback is a
// query response bound to that cookie and redirects back with the session cookie. upHTTP is a migrated schema with an
// instance, the workspace's provider at the fake, and its relying party.
type upHTTP struct {
	st   *store.Store
	idn  *store.Identity
	boot authn.InitResult
	op   *fakes.OIDC
	up   *upstream.Service
}

func newUpHTTP(t *testing.T) upHTTP {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	km := keys.New(st, corefakes.NewKeyWrapper())
	boot, err := authn.InitInstance(ctx, st, idn, "gw.test", "https://gw.test", store.BootstrapParams{WorkspaceName: "T",
		Slug: store.DefaultSlug, OwnerHandle: "owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	op := fakes.StartOIDC(t, fakes.OIDCOptions{})
	audit := &corefakes.AuditLog{}
	up, err := upstream.New(upstream.Config{Workspace: core.WorkspaceID(boot.WorkspaceID), Store: st, Keys: km,
		Audit: audit, PublicOrigin: "https://gw.test", Confirmer: &corefakes.Confirmer{}, RootCAs: op.CA.Pool})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Create(ctx, upstream.ProviderInput{Issuer: op.Issuer, ClientID: "kelso", ClientAuth: upstream.ClientSecretBasic,
		ClientSecret: ptrTo("s"), AllowPrivateNetwork: ptrTo(true)}, upstream.ChangeOptions{By: core.UserID(boot.OwnerID), Host: true}); err != nil {
		t.Fatal(err)
	}
	op.Register(fakes.OIDCClient{ID: "kelso", Secret: "s", RedirectURIs: []string{up.RedirectURI()}})
	return upHTTP{st: st, idn: idn, boot: boot, op: op, up: up}
}

func TestUpstreamBeginAndCallbackOverHTTP(t *testing.T) {
	h := newUpHTTP(t)
	boot, op, up := h.boot, h.op, h.up
	si := &upSignIn{}
	w := newWorld(t, func(c *httpapi.Config) {
		c.Workspace, c.Upstream, c.UpstreamSignIn = core.WorkspaceID(boot.WorkspaceID), up, si
	})
	w.wsp = core.WorkspaceID(boot.WorkspaceID)
	w.authn.Principal = w.principal()
	unauth := []string{"X-Fake-Unauthenticated", "1", "Kelso-Client", "web-admin", "Origin", "https://gw.test"}
	begin := func(body map[string]any, extra ...string) resp {
		return w.do(http.MethodPost, "/v1/auth/upstream/begin", body, append(append([]string{}, unauth...), extra...)...)
	}
	signIn := map[string]any{"purpose": "sign_in", "return_to": "/connections?x=1"}

	// Without Kelso-Request (a cross-site form), begin is refused.
	if r := begin(signIn); r.code != http.StatusUnauthorized {
		t.Fatalf("begin without Kelso-Request: %d %s", r.code, r.body)
	}
	// return_to stays on this origin.
	for _, bad := range []string{"//evil.example/", "https://evil.example/", "/\\evil", "relative"} {
		if r := begin(map[string]any{"purpose": "sign_in", "return_to": bad}, "Kelso-Request", "1"); r.code != http.StatusBadRequest {
			t.Fatalf("return_to %q: %d %s", bad, r.code, r.body)
		}
	}
	r := begin(signIn, "Kelso-Request", "1")
	if r.code != http.StatusOK {
		t.Fatalf("begin: %d %s", r.code, r.body)
	}
	var b struct {
		URL string `json:"url"`
	}
	r.json(&b)
	cookie := r.h.Get("Set-Cookie")
	if !strings.HasPrefix(cookie, upstream.BinderCookie+"=") || !strings.Contains(cookie, "Secure") ||
		!strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=Lax") || !strings.Contains(cookie, "Path=/") ||
		strings.Contains(cookie, "Domain=") {
		t.Fatalf("binder cookie %q", cookie)
	}
	binder := strings.SplitN(strings.SplitN(cookie, ";", 2)[0], "=", 2)[1]
	// A second begin from the same browser keeps the binder.
	r2 := begin(signIn, "Kelso-Request", "1", "Cookie", upstream.BinderCookie+"="+binder)
	if !strings.HasPrefix(r2.h.Get("Set-Cookie"), upstream.BinderCookie+"="+binder+";") {
		t.Fatalf("binder replaced: %q", r2.h.Get("Set-Cookie"))
	}

	callback := func(u string) string {
		t.Helper()
		op.SignIn(fakes.OIDCLogin{Subject: "alice"})
		res, err := op.Client().Get(u)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil || !strings.HasPrefix(loc.String(), up.RedirectURI()+"?") {
			t.Fatalf("authorize: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
		return upstream.CallbackPath + "?" + loc.RawQuery
	}
	// Without the binder cookie the callback is refused, and its state is spent.
	path := callback(b.URL)
	if r := w.do(http.MethodGet, path, nil, "X-Fake-Unauthenticated", "1"); r.code == http.StatusSeeOther || len(si.got) != 0 {
		t.Fatalf("callback without the binder: %d %s", r.code, r.body)
	}
	// With it: back to return_to with the session cookie.
	r = begin(signIn, "Kelso-Request", "1", "Cookie", upstream.BinderCookie+"="+binder)
	r.json(&b)
	path = callback(b.URL)
	// A POST to the callback (a form_post response) is refused.
	if r := w.do(http.MethodPost, path, "", "X-Fake-Unauthenticated", "1", "Content-Type", "application/x-www-form-urlencoded",
		"Cookie", upstream.BinderCookie+"="+binder); r.code == http.StatusSeeOther || r.code < 400 {
		t.Fatalf("form_post callback: %d", r.code)
	}
	r = w.do(http.MethodGet, path, nil, "X-Fake-Unauthenticated", "1", "Cookie", upstream.BinderCookie+"="+binder)
	if r.code != http.StatusSeeOther || r.h.Get("Location") != "https://gw.test/connections?x=1" || len(si.got) != 1 ||
		si.got[0].Subject != "alice" || !strings.Contains(strings.Join(r.h.Values("Set-Cookie"), "\n"), "session-cookie") {
		t.Fatalf("callback: %d %v %s %+v", r.code, r.h, r.body, si.got)
	}
}

// Callbacks with states the gateway never handed out, from many addresses, don't keep out a person who comes back
// from the provider.
func TestUpstreamCallbackDuringAFlood(t *testing.T) {
	h := newUpHTTP(t)
	si := &upSignIn{}
	w := newWorld(t, func(c *httpapi.Config) {
		c.Workspace, c.Upstream, c.UpstreamSignIn = core.WorkspaceID(h.boot.WorkspaceID), h.up, si
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
	})
	w.wsp = core.WorkspaceID(h.boot.WorkspaceID)
	jar := []string{"X-Fake-Unauthenticated", "1", "Cookie", upstream.BinderCookie + "=" + upstream.NewBinder(),
		"X-Forwarded-For", "203.0.113.1"}
	r := w.do(http.MethodPost, "/v1/auth/upstream/begin", map[string]any{"purpose": "sign_in", "return_to": "/"},
		append([]string{"Kelso-Client", "web-admin", "Origin", "https://gw.test", "Kelso-Request", "1"}, jar...)...)
	var b struct {
		URL string `json:"url"`
	}
	r.json(&b)
	h.op.SignIn(fakes.OIDCLogin{Subject: "alice"})
	res, err := h.op.Client().Get(b.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	limited := false
	for i := range httpapi.DefaultCallbackGlobalLimit.Burst + 1 {
		r := w.do(http.MethodGet, upstream.CallbackPath+"?state=idp_x.unknown&code=c", nil, "X-Fake-Unauthenticated", "1",
			"X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		limited = r.code == http.StatusTooManyRequests
	}
	if !limited {
		t.Fatal("the flood is not limited")
	}
	if r := w.do(http.MethodGet, upstream.CallbackPath+"?"+loc.RawQuery, nil, jar...); r.code != http.StatusSeeOther || len(si.got) != 1 {
		t.Fatalf("callback during the flood: %d %s", r.code, r.body)
	}
}

// A browser the provider sends back with a failure gets a page, not a problem document: the callback redirects a
// navigation to the web admin's failure page with the failure's kind and the path the round trip would have returned
// to, which the page uses to go back (or, for a popup's return page, to tell the waiting page and close). A client
// that is not navigating still reads the problem.
func TestUpstreamCallbackFailurePages(t *testing.T) {
	h := newUpHTTP(t)
	si := &upSignIn{}
	w := newWorld(t, func(c *httpapi.Config) {
		c.Workspace, c.Upstream, c.UpstreamSignIn = core.WorkspaceID(h.boot.WorkspaceID), h.up, si
	})
	w.wsp = core.WorkspaceID(h.boot.WorkspaceID)
	binder := upstream.NewBinder()
	jar := []string{"X-Fake-Unauthenticated", "1", "Cookie", upstream.BinderCookie + "=" + binder}
	begin := func(returnTo string) string {
		t.Helper()
		r := w.do(http.MethodPost, "/v1/auth/upstream/begin", map[string]any{"purpose": "sign_in", "return_to": returnTo},
			append([]string{"Kelso-Client", "web-admin", "Origin", "https://gw.test", "Kelso-Request", "1"}, jar...)...)
		var b struct {
			URL string `json:"url"`
		}
		r.json(&b)
		h.op.SignIn(fakes.OIDCLogin{Subject: "alice"})
		res, err := h.op.Client().Get(b.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return upstream.CallbackPath + "?" + loc.RawQuery
	}
	nav := []string{"Sec-Fetch-Mode", "navigate", "Accept", "text/html"}
	failed := func(name string, r resp, reason, to string) {
		t.Helper()
		want := "https://gw.test" + httpapi.FailedPath + "?" + url.Values{"reason": {reason}, "to": {to}}.Encode()
		if to == "" {
			want = "https://gw.test" + httpapi.FailedPath + "?" + url.Values{"reason": {reason}}.Encode()
		}
		if r.code != http.StatusSeeOther || r.h.Get("Location") != want {
			t.Fatalf("%s: %d %q, want %q", name, r.code, r.h.Get("Location"), want)
		}
		if strings.Contains(strings.Join(r.h.Values("Set-Cookie"), "\n"), "session-cookie") {
			t.Fatalf("%s: a failure set the session cookie", name)
		}
	}

	// Another browser (no binder): back to where it began, with the kind.
	path := begin("/upstream/return?challenge=cch_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	failed("other browser", w.do(http.MethodGet, path, nil, append([]string{"X-Fake-Unauthenticated", "1"}, nav...)...),
		"other_browser", "/upstream/return?challenge=cch_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	// A spent state: the round trip is unknown, so no path to go back to.
	failed("spent state", w.do(http.MethodGet, path, nil, append(append([]string{}, jar...), nav...)...), "expired", "")
	// The provider's error answer (the person cancelled there).
	path = begin("/connections")
	u, _ := url.Parse(path)
	q := u.Query()
	q.Del("code")
	q.Set("error", "access_denied")
	failed("provider error", w.do(http.MethodGet, upstream.CallbackPath+"?"+q.Encode(), nil, append(append([]string{}, jar...), nav...)...),
		"provider", "/connections")
	// kelso refuses the account the provider signed in.
	si.err = kelso.New(problem.Unauthenticated, "")
	path = begin("/connections")
	failed("not accepted", w.do(http.MethodGet, path, nil, append(append([]string{}, jar...), "Sec-Fetch-Mode", "navigate")...),
		"not_accepted", "/connections")
	// Without Sec-Fetch-Mode, Accept: text/html is a navigation; a client asking for JSON reads the problem.
	path = begin("/connections")
	failed("Accept html", w.do(http.MethodGet, path, nil, append(append([]string{}, jar...), "Accept", "text/html,*/*")...),
		"not_accepted", "/connections")
	path = begin("/connections")
	if r := w.do(http.MethodGet, path, nil, append(append([]string{}, jar...), "Sec-Fetch-Mode", "cors", "Accept", "text/html")...); r.code != http.StatusUnauthorized {
		t.Fatalf("a fetch: %d %s", r.code, r.body)
	}
}

func ptrTo[T any](v T) *T { return &v }

// A new account joins by invite through the provider: begin takes the invite and a display name without a session,
// checks the invite and names its link challenge; the callback goes to Config.UpstreamInvite, which joins.
func TestUpstreamInviteOverHTTP(t *testing.T) {
	ctx := context.Background()
	h := newUpHTTP(t)
	wsp, owner := core.WorkspaceID(h.boot.WorkspaceID), core.UserID(h.boot.OwnerID)
	logs := &syncBuf{}
	ts, err := team.New(team.Config{Store: h.st, Identity: h.idn, Audit: &corefakes.AuditLog{}, Origin: "https://gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := ts.Invite(ctx, core.Principal{Workspace: wsp, ID: core.PrincipalID(owner), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(owner)}}}, "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	var joined []core.TeamUser
	w := newWorld(t, func(c *httpapi.Config) {
		c.Workspace, c.Upstream, c.UpstreamSignIn, c.Team = wsp, h.up, &upSignIn{}, ts
		c.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		c.UpstreamInvite = func(ctx context.Context, res upstream.Result, _ core.ClientInfo) (*core.SignedIn, error) {
			u, err := ts.JoinByInviteLink(ctx, wsp, res.Challenge, core.AccountID(ids.New(ids.PrefixAccount)), nil)
			if err != nil {
				return nil, err
			}
			joined = append(joined, u)
			return &core.SignedIn{Cookie: "invite-session"}, nil
		}
	})
	w.wsp = wsp
	w.authn.Principal = w.principal()
	unauth := []string{"X-Fake-Unauthenticated", "1", "Kelso-Client", "web-admin", "Origin", "https://gw.test", "Kelso-Request", "1"}
	begin := func(body map[string]any) resp {
		return w.do(http.MethodPost, "/v1/auth/upstream/begin", body, unauth...)
	}
	for name, body := range map[string]map[string]any{
		"sign_in with an invite":      {"purpose": "sign_in", "invite": inv.Token, "display_name": "Pat"},
		"an invite and an enrol code": {"purpose": "link", "invite": inv.Token, "display_name": "Pat", "enrol_code": "ABCD-EFGH"},
	} {
		if r := begin(body); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := begin(map[string]any{"purpose": "link", "invite": inv.Token}); r.code != http.StatusBadRequest {
		t.Fatalf("no display name: %d %s", r.code, r.body)
	}
	if r := begin(map[string]any{"purpose": "link", "invite": inv.Token + "x", "display_name": "Pat"}); r.code != http.StatusGone {
		t.Fatalf("a bad invite: %d %s", r.code, r.body)
	}
	r := begin(map[string]any{"purpose": "link", "invite": inv.Token, "display_name": "Pat", "return_to": "/welcome"})
	if r.code != http.StatusOK {
		t.Fatalf("begin: %d %s", r.code, r.body)
	}
	var b struct {
		URL string `json:"url"`
	}
	r.json(&b)
	binder := strings.SplitN(strings.SplitN(r.h.Get("Set-Cookie"), ";", 2)[0], "=", 2)[1]
	h.op.SignIn(fakes.OIDCLogin{Subject: "pat"})
	res, err := h.op.Client().Get(b.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	r = w.do(http.MethodGet, upstream.CallbackPath+"?"+loc.RawQuery, nil, "X-Fake-Unauthenticated", "1", "Cookie", upstream.BinderCookie+"="+binder)
	if r.code != http.StatusSeeOther || r.h.Get("Location") != "https://gw.test/welcome" || len(joined) != 1 || joined[0].DisplayName != "Pat" ||
		!strings.Contains(strings.Join(r.h.Values("Set-Cookie"), "\n"), "invite-session") {
		t.Fatalf("callback: %d %v %s %+v", r.code, r.h, r.body, joined)
	}
	if _, secret, err := team.ParseInvite(inv.Token); err != nil || strings.Contains(logs.String(), secret) {
		t.Fatalf("the invite secret is in the request log (%v)", err)
	}
}
