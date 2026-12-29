package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
)

// provider is the workspace's upstream OpenID provider in an end-to-end world (ADR-0026, ADR-0027): the
// fake of conformance/fakes with kelso registered as its client (client_secret_basic), its CA trusted by the
// browsers here and given to the gateway as a file (KELSO_UPSTREAM_CA_FILE), and the client secret as a file, the
// way an operator hands both to the installer. It runs in this process (oidc), or in a container next to a
// gateway's (control: conformance/cmd/kelso-fake-oidc's control address).
type provider struct {
	Issuer     string
	oidc       *fakes.OIDC
	control    string
	clientID   string
	secret     string
	secretFile string
	caFile     string
}

// providerClientID is kelso's client id at the fake provider.
const providerClientID = "kelso-e2e"

// startProvider starts the fake provider in this process for w's gateway (its callback registered as the redirect
// URI).
func (w *world) startProvider(opt fakes.OIDCOptions) *provider {
	w.t.Helper()
	o := fakes.StartOIDC(w.t, opt)
	p := &provider{Issuer: o.Issuer, oidc: o}
	p.setUp(w, o.CA.PEM, func(c fakes.OIDCControlClient) {
		o.Register(fakes.OIDCClient{ID: c.ID, Secret: c.Secret, RedirectURIs: c.RedirectURIs})
	})
	return p
}

// setUp registers kelso at p and writes its CA and the client secret as the operator's files.
func (p *provider) setUp(w *world, caPEM []byte, register func(fakes.OIDCControlClient)) {
	w.t.Helper()
	p.clientID, p.secret = providerClientID, canary.New("upstream-client-secret")
	register(fakes.OIDCControlClient{ID: p.clientID, Secret: p.secret, RedirectURIs: []string{w.origin + "/auth/upstream/callback"}})
	if !w.roots.AppendCertsFromPEM(caPEM) {
		w.t.Fatal("the provider's CA is not PEM")
	}
	p.caFile = w.file("upstream-ca.pem", caPEM)
	p.secretFile = w.file("upstream-client-secret", []byte(p.secret+"\n"))
}

// signIn sets the login the provider's next authorize request answers with.
func (p *provider) signIn(t testing.TB, l fakes.OIDCLogin) {
	t.Helper()
	if p.oidc != nil {
		p.oidc.SignIn(l)
		return
	}
	p.post(t, "/signin", l)
}

// post sends v as JSON to the control address of a provider in a container.
func (p *provider) post(t testing.TB, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(p.control+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("the provider's control %s: %v", path, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		rb, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		t.Fatalf("the provider's control %s: %d %s", path, res.StatusCode, rb)
	}
}

// atProvider makes b a browser whose person signs in at p as subject (no passkey: confirmations are fresh sign-ins
// there).
func (b *browser) atProvider(p *provider, subject string) *browser {
	b.idp, b.subject = p, subject
	return b
}

// login is what the provider's sign-in page answers for b's person: a fresh, interactive sign-in with a second
// factor (amr "mfa"). auth_time has whole seconds, and the gateway takes a confirmation only from a sign-in strictly
// after the last one it saw (ADR-0027 §2.4); a person takes longer than a second between two sign-ins, the test
// doesn't, so each auth_time is at least a second after the previous one.
func (b *browser) login() fakes.OIDCLogin {
	at := time.Now().Truncate(time.Second)
	if !at.After(b.lastAuth) {
		at = b.lastAuth.Add(time.Second)
	}
	b.lastAuth = at
	return fakes.OIDCLogin{Subject: b.subject, AMR: []string{"mfa", "pwd"}, Email: b.subject + "@example.test", AuthTime: at}
}

// roundTrip is the browser's round trip to the provider as the web admin makes it: the page begins it (POST
// /v1/auth/upstream/begin, DPoP-proofed, which sets the binder cookie), the browser goes to the provider's
// authorization URL, the person signs in afresh, and the provider sends the browser back to the gateway's callback
// with the binder cookie. It returns the callback's answer (a redirect back to the page).
func (b *browser) roundTrip(begin map[string]any) resp {
	b.t.Helper()
	if b.idp == nil {
		b.t.Fatal("this browser has no upstream provider (atProvider)")
	}
	var r struct {
		URL string `json:"url"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/upstream/begin", body: begin}).decode(b.t, &r)
	if !strings.HasPrefix(r.URL, b.idp.Issuer+"/authorize?") {
		b.t.Fatalf("begin sent the browser to %q, not the provider %s", r.URL, b.idp.Issuer)
	}
	b.idp.signIn(b.t, b.login())
	at := b.get(r.URL)
	back := at.header.Get("Location")
	if at.status != http.StatusFound || !strings.HasPrefix(back, b.origin+"/auth/upstream/callback?") {
		b.t.Fatalf("the provider answered %d, Location %q: %s", at.status, back, at.body)
	}
	cb := b.get(back)
	if cb.status != http.StatusSeeOther {
		b.t.Fatalf("the gateway's callback answered %d: %s", cb.status, cb.body)
	}
	if u, err := url.Parse(cb.header.Get("Location")); err != nil || (u.Host != "" && u.Scheme+"://"+u.Host != b.origin) ||
		u.Query().Get("error") != "" {
		b.t.Fatalf("the callback sent the browser to %q", cb.header.Get("Location"))
	}
	return cb
}

// linkWithEnrolCode is the first run without a passkey: the enrol page links the owner's identity at the provider
// with the code init printed (purpose link), and the callback signs the owner in. The session is bound to this
// page's DPoP key.
func (b *browser) linkWithEnrolCode(code string) map[string]any {
	b.t.Helper()
	b.roundTrip(map[string]any{"purpose": "link", "enrol_code": code, "return_to": "/approvals"})
	return b.must(http.StatusOK, request{method: "GET", route: "/v1/me"}).m(b.t)
}

// signInUpstream starts a new web session at the provider in a fresh browser profile (a new DPoP key, no cookies).
func (b *browser) signInUpstream() map[string]any {
	b.t.Helper()
	key, err := dpop.Generate()
	if err != nil {
		b.t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		b.t.Fatal(err)
	}
	// A new browser profile: no session cookie bound to the previous key, no binder cookie.
	b.key, b.nonce, b.hc.Jar = key, "", jar
	b.roundTrip(map[string]any{"purpose": "sign_in", "return_to": "/"})
	return b.must(http.StatusOK, request{method: "GET", route: "/v1/me"}).m(b.t)
}

// confirmUpstream completes confirmation challenge id with a fresh sign-in at the provider, and checks the gateway
// counts it confirmed.
func (b *browser) confirmUpstream(id string) {
	b.t.Helper()
	b.roundTrip(map[string]any{"purpose": "confirm", "challenge_id": id, "return_to": "/upstream/return?challenge=" + url.QueryEscape(id)})
	var st struct {
		Status string `json:"status"`
		Method string `json:"method"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/confirm/{challenge_id}",
		params: map[string]string{"challenge_id": id}}).decode(b.t, &st)
	if st.Status != "confirmed" || st.Method != "upstream" {
		b.t.Fatalf("confirmation %s after the provider: %+v", id, st)
	}
}

// stepUpUpstream is the step-up of a workspace that confirms at its provider (the web admin's MethodSigners): a
// confirmation challenge bound to the request's hash (POST /v1/confirm), a fresh sign-in at the provider, and the
// upstream form of the Kelso-Step-Up header, which the gateway spends against the request.
func (b *browser) stepUpUpstream(r kelso.StepUpRequest, hash string) string {
	b.t.Helper()
	var ev any
	if r.ExpectedVersion != "" {
		ev = r.ExpectedVersion
	}
	var c struct {
		ChallengeID string `json:"challenge_id"`
		Method      string `json:"method"`
		Floor       bool   `json:"floor"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/confirm", body: map[string]any{"purpose": "step_up",
		"reference": hash, "request": map[string]any{"workspace": r.Workspace, "method": r.Method, "route": r.Route,
			"params": r.Params, "body": r.Body, "expected_version": ev}}}).decode(b.t, &c)
	if c.Method != "upstream" || c.Floor {
		b.t.Fatalf("the confirmation of %s %s: method %s floor %v, want upstream without the passkey half", r.Method, r.Route, c.Method, c.Floor)
	}
	b.confirmUpstream(c.ChallengeID)
	raw, err := json.Marshal(map[string]string{"challenge_id": c.ChallengeID, "method": "upstream"})
	if err != nil {
		b.t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// approveUpstream decides an approval in the provider method: the statement names its confirmation challenge, and
// the callback of the fresh sign-in at the provider records the decision (08, ADR-0027 §2.5).
func (b *browser) approveUpstream(id string, st approvalStatement) {
	b.t.Helper()
	if st.Method != "upstream" || st.ChallengeID == "" {
		b.t.Fatalf("approval %s: the statement's method %q, challenge %q", id, st.Method, st.ChallengeID)
	}
	b.roundTrip(map[string]any{"purpose": "confirm", "challenge_id": st.ChallengeID,
		"return_to": "/upstream/return?challenge=" + url.QueryEscape(st.ChallengeID)})
	var a struct {
		Status string `json:"status"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": id}}).decode(b.t, &a)
	if a.Status == "pending" {
		b.t.Fatalf("approval %s is still pending after the confirmation at the provider", id)
	}
}

// noPasskeys fails the test if b's person has a passkey: the upstream install has none anywhere.
func (b *browser) noPasskeys(t testing.TB) {
	t.Helper()
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/me/passkeys"}).decode(t, &page)
	if len(page.Items) != 0 {
		t.Fatalf("the owner has %d passkeys, want none", len(page.Items))
	}
}
