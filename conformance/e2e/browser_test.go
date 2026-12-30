package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
	"viakelso.com/kelso/sdk/go/jcs"

	"viakelso.com/kelso/conformance/testkit/stack"
)

// browser is the owner's browser as the web admin drives it: a cookie jar for the web session, a DPoP key the
// session is bound to (a proof on every request, with the server's nonce), the Kelso-Client header, and a virtual
// passkey for enrolment, sign-in, step-up and approvals. Requests to the services' OAuth pages go to the fakes.
type browser struct {
	t      testing.TB
	origin string
	hc     *http.Client
	key    *dpop.Key
	nonce  string
	pk     *stack.Passkey
	// idp and subject: a person who confirms at the workspace's upstream provider instead of with a passkey
	// (atProvider); nil in the passkey method.
	idp      *provider
	subject  string
	lastAuth time.Time // the auth_time of the person's last sign-in at the provider
}

// newHTTPClient returns a client that trusts roots and sends the hosts in hosts to their address.
var newHTTPClient = stack.NewHTTPClient

func newBrowser(t testing.TB, w *world) *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(w.origin)
	pk, err := stack.NewPasskey(w.origin, u.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	hosts := w.front.Hosts()
	maps.Copy(hosts, w.browserHosts)
	return &browser{t: t, origin: w.origin, hc: newHTTPClient(w.roots, hosts, jar), key: key, pk: pk}
}

// resp is an answer.
type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) decode(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %d %s: %v", r.status, r.body, err)
	}
}

func (r resp) m(t testing.TB) map[string]any {
	t.Helper()
	var m map[string]any
	r.decode(t, &m)
	return m
}

// request is one API call.
type request struct {
	method, route string
	params        map[string]string // path parameters
	query         url.Values
	body          any
	stepUp        bool   // send a fresh passkey step-up bound to this request
	summary       string // the step-up summary
	ifMatch       string
	hdr           map[string]string
}

func fill(route string, params map[string]string) string {
	for k, v := range params {
		route = strings.ReplaceAll(route, "{"+k+"}", url.PathEscape(v))
	}
	return route
}

// call sends r as the web admin would and returns the answer.
func (b *browser) call(r request) resp {
	b.t.Helper()
	var body []byte
	if r.body != nil {
		var err error
		if body, err = json.Marshal(r.body); err != nil {
			b.t.Fatal(err)
		}
	}
	hdr := map[string]string{}
	for k, v := range r.hdr {
		hdr[k] = v
	}
	if r.ifMatch != "" {
		hdr["If-Match"] = r.ifMatch
	}
	if r.stepUp {
		params := map[string]string{}
		for k, v := range r.params {
			params[k] = v
		}
		for k := range r.query {
			params[k] = r.query.Get(k)
		}
		var decoded any
		if body != nil {
			_ = json.Unmarshal(body, &decoded)
		}
		hdr["Kelso-Step-Up"] = b.stepUp(kelso.StepUpRequest{Method: r.method, Route: r.route, Params: params,
			Body: decoded, ExpectedVersion: r.ifMatch}, r.summary)
	}
	path := fill(r.route, r.params)
	if len(r.query) > 0 {
		path += "?" + r.query.Encode()
	}
	return b.raw(r.method, path, body, hdr)
}

// raw sends one request with the session's DPoP proof, retrying once with a fresh server nonce.
func (b *browser) raw(method, path string, body []byte, hdr map[string]string) resp {
	b.t.Helper()
	for attempt := 0; ; attempt++ {
		u, err := url.Parse(b.origin + path)
		if err != nil {
			b.t.Fatal(err)
		}
		req, err := http.NewRequest(method, u.String(), bytes.NewReader(body))
		if err != nil {
			b.t.Fatal(err)
		}
		req.Header.Set("Accept", "application/json, application/problem+json")
		req.Header.Set("Kelso-Client", "web-admin")
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("Origin", b.origin)   // as a browser does for every non-GET fetch
			req.Header.Set("Kelso-Request", "1") // as the web admin's client does (authn.RequestHeader)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		proof, err := b.key.Proof(method, u, "", b.nonce, time.Now())
		if err != nil {
			b.t.Fatal(err)
		}
		req.Header.Set("DPoP", proof)
		res, err := b.hc.Do(req)
		if err != nil {
			b.t.Fatalf("%s %s: %v", method, path, err)
		}
		rb, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		_ = res.Body.Close()
		if err != nil {
			// The client's timeout covers the body too. Without this a body it cuts reads as a truncated answer.
			b.t.Fatalf("%s %s: %d, the body broke off after %d bytes: %v", method, path, res.StatusCode, len(rb), err)
		}
		if os.Getenv("E2E_TRACE") != "" {
			b.t.Logf("%s %s -> %d %s", method, path, res.StatusCode, tail(string(rb), 300))
		}
		if n := res.Header.Get("DPoP-Nonce"); n != "" {
			b.nonce = n
		}
		if attempt == 0 && res.StatusCode == http.StatusUnauthorized && res.Header.Get("DPoP-Nonce") != "" &&
			strings.Contains(res.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
			continue
		}
		return resp{status: res.StatusCode, header: res.Header, body: rb}
	}
}

// must calls r and fails the test unless the status is want.
func (b *browser) must(want int, r request) resp {
	b.t.Helper()
	res := b.call(r)
	if res.status != want {
		b.t.Fatalf("%s %s: %d %s, want %d", r.method, fill(r.route, r.params), res.status, res.body, want)
	}
	return res
}

// enrol registers the passkey with an enrol code and starts a web session.
func (b *browser) enrol(code string) map[string]any {
	b.t.Helper()
	var opts struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/enrol/options",
		body: map[string]any{"enrol_code": code, "display_name": "Owner"}}).decode(b.t, &opts)
	cred, err := b.pk.Register(opts.PublicKey)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/enrol",
		body: map[string]any{"challenge_id": opts.ChallengeID, "name": "virtual", "credential": cred}}).m(b.t)
}

// assertFor answers a WebAuthn request (challenge id and options).
func (b *browser) assertFor(publicKey json.RawMessage) stack.Assertion {
	b.t.Helper()
	a, err := b.pk.Assert(publicKey)
	if err != nil {
		b.t.Fatal(err)
	}
	return a
}

// signIn starts a new web session with the passkey (a new DPoP key, as a fresh page load would make).
func (b *browser) signIn() map[string]any {
	b.t.Helper()
	key, err := dpop.Generate()
	if err != nil {
		b.t.Fatal(err)
	}
	b.key, b.nonce = key, ""
	var opts struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/sign-in/options", body: map[string]any{}}).decode(b.t, &opts)
	a := b.assertFor(opts.PublicKey)
	return b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/sign-in",
		body: map[string]any{"challenge_id": opts.ChallengeID, "credential": a.JSON()}}).m(b.t)
}

// stepUp returns a Kelso-Step-Up header value bound to the request.
func (b *browser) stepUp(r kelso.StepUpRequest, summary string) string {
	b.t.Helper()
	if r.Workspace == "" {
		// The hash binds the request's workspace: the session's, as GET /v1/me names it.
		var me struct{ Workspace string }
		b.must(http.StatusOK, request{method: "GET", route: "/v1/me"}).decode(b.t, &me)
		r.Workspace = me.Workspace
	}
	h, err := kelso.StepUpRequestHash(r)
	if err != nil {
		b.t.Fatal(err)
	}
	if b.idp != nil {
		return b.stepUpUpstream(r, h)
	}
	if summary == "" {
		summary = r.Method + " " + r.Route
	}
	params := r.Params
	var ev any
	if r.ExpectedVersion != "" {
		ev = r.ExpectedVersion
	}
	var opts struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/auth/step-up/options", body: map[string]any{
		"request": map[string]any{"workspace": r.Workspace, "method": r.Method, "route": r.Route, "params": params,
			"body": r.Body, "expected_version": ev},
		"request_hash": h, "summary": summary}}).decode(b.t, &opts)
	return b.stepUpHeader(opts.ChallengeID, opts.PublicKey)
}

// completeHandOff is the web admin's /step-up/{id} page for a step-up another client of the same user (the CLI)
// opened: it reads what is asked, makes the passkey assertion and deposits it. It returns who asked.
func (b *browser) completeHandOff(id string) map[string]any {
	b.t.Helper()
	var h struct {
		RequestHash string `json:"request_hash"`
		Request     struct {
			Workspace       string            `json:"workspace"`
			Method          string            `json:"method"`
			Route           string            `json:"route"`
			Params          map[string]string `json:"params"`
			Body            any               `json:"body"`
			ExpectedVersion *string           `json:"expected_version"`
		} `json:"request"`
		Options struct {
			PublicKey json.RawMessage `json:"public_key"`
			Method    string          `json:"method"`
		} `json:"options"`
		RequestedBy map[string]any `json:"requested_by"`
	}
	params := map[string]string{"challenge_id": id}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/auth/step-up/{challenge_id}/hand-off", params: params}).decode(b.t, &h)
	// As the page does: the request it shows must hash to the request hash the challenge is bound to.
	r := kelso.StepUpRequest{Workspace: h.Request.Workspace, Method: h.Request.Method, Route: h.Request.Route,
		Params: h.Request.Params, Body: h.Request.Body}
	if h.Request.ExpectedVersion != nil {
		r.ExpectedVersion = *h.Request.ExpectedVersion
	}
	if got, err := kelso.StepUpRequestHash(r); err != nil || got != h.RequestHash {
		b.t.Fatalf("the hand-off shows %+v, which hashes to %s, not the bound %s (%v)", h.Request, got, h.RequestHash, err)
	}
	if h.Options.Method == "upstream" {
		// The provider method (ADR-0027 §2.6): the page confirms the CLI's challenge with a fresh sign-in there.
		if b.idp == nil {
			b.t.Fatalf("the hand-off %s asks for the provider, and this browser has none", id)
		}
		b.confirmUpstream(id)
		return h.RequestedBy
	}
	a := b.assertFor(h.Options.PublicKey)
	b.must(http.StatusNoContent, request{method: "POST", route: "/v1/auth/step-up/{challenge_id}/hand-off", params: params,
		body: map[string]any{"challenge_id": id, "credential_id": stack.B64u(a.CredentialID),
			"authenticator_data": stack.B64u(a.AuthenticatorData), "client_data_json": stack.B64u(a.ClientDataJSON),
			"signature": stack.B64u(a.Signature)}})
	return h.RequestedBy
}

// stepUpHeader answers a step-up challenge with the passkey and encodes the Kelso-Step-Up header.
func (b *browser) stepUpHeader(challengeID string, publicKey json.RawMessage) string {
	b.t.Helper()
	a := b.assertFor(publicKey)
	doc, err := jcs.Canonical(map[string]any{"challenge_id": challengeID, "credential_id": stack.B64u(a.CredentialID),
		"authenticator_data": stack.B64u(a.AuthenticatorData), "client_data_json": stack.B64u(a.ClientDataJSON),
		"signature": stack.B64u(a.Signature)})
	if err != nil {
		b.t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(doc)
}

// get fetches a URL outside the API (OAuth pages, callbacks) without session proofs, following no redirects.
func (b *browser) get(rawURL string) resp {
	b.t.Helper()
	res, err := b.hc.Get(rawURL) //nolint:gosec // G704: the test's own loopback stack
	if err != nil {
		b.t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return resp{status: res.StatusCode, header: res.Header, body: rb}
}
