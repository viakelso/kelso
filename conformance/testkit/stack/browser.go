package stack

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
	"viakelso.com/kelso/sdk/go/jcs"
)

// Browser is a user's browser as the web admin drives it: a cookie jar for the web session, a DPoP key the session
// is bound to (a proof on every request, with the server's nonce), the Kelso-Client header, and a virtual passkey
// for enrolment, sign-in, step-up and approvals. Requests to the services' OAuth pages go to the fakes (Hosts).
// It is safe for concurrent use; requests are sent one at a time.
type Browser struct {
	Origin string
	HC     *http.Client
	PK     *Passkey
	// Trace, when set, gets one line per API call (status and the start of the body).
	Trace func(string)
	// Resign makes Call sign in again with the passkey when the web session ended (401 unauthenticated: idle or
	// absolute timeout, a gateway that lost it) and send the request once more. A long-running dev stack sets it.
	Resign bool

	mu    sync.Mutex
	key   *dpop.Key
	nonce string

	signIn  sync.Mutex    // one renewal at a time
	session atomic.Uint64 // counts sign-ins, so concurrent calls that all saw the session end sign in once
}

// NewHTTPClient returns a client that trusts roots, sends the hosts in hosts to their address and follows no
// redirects.
func NewHTTPClient(roots *x509.CertPool, hosts map[string]string, jar http.CookieJar) *http.Client {
	var d net.Dialer
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if a, ok := hosts[host]; ok {
				addr = a
			}
			return d.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2: true,
	}
	return &http.Client{Transport: tr, Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// NewBrowser returns a browser for the gateway at origin with a new passkey; hosts are dialled as Front.Hosts says.
func NewBrowser(origin string, roots *x509.CertPool, hosts map[string]string) (*Browser, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	key, err := dpop.Generate()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	pk, err := NewPasskey(origin, u.Hostname())
	if err != nil {
		return nil, err
	}
	return &Browser{Origin: origin, HC: NewHTTPClient(roots, hosts, jar), key: key, PK: pk}, nil
}

// Response is an answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Decode decodes the body into v.
func (r Response) Decode(v any) error {
	if err := json.Unmarshal(r.Body, v); err != nil {
		return fmt.Errorf("decode %d %s: %w", r.Status, Tail(string(r.Body), 500), err)
	}
	return nil
}

// Request is one API call.
type Request struct {
	Method, Route string
	Params        map[string]string // path parameters
	Query         url.Values
	Body          any
	StepUp        bool   // send a fresh passkey step-up bound to this request
	Summary       string // the step-up summary
	IfMatch       string
	Header        map[string]string
}

// Fill replaces {name} in route with the escaped parameter.
func Fill(route string, params map[string]string) string {
	for k, v := range params {
		route = strings.ReplaceAll(route, "{"+k+"}", url.PathEscape(v))
	}
	return route
}

// Call sends r as the web admin would and returns the answer. With Resign, an ended web session is renewed once.
func (b *Browser) Call(r Request) (Response, error) {
	gen := b.session.Load()
	res, err := b.call(r)
	if err != nil || !b.Resign || res.Status != http.StatusUnauthorized || strings.HasPrefix(r.Route, "/v1/auth/") {
		return res, err
	}
	var p struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(res.Body, &p) != nil || p.Code != "unauthenticated" {
		return res, nil
	}
	b.signIn.Lock()
	if b.session.Load() == gen {
		if _, err := b.SignIn(); err != nil {
			b.signIn.Unlock()
			return res, fmt.Errorf("the web session ended and signing in again failed: %w", err)
		}
	}
	b.signIn.Unlock()
	return b.call(r)
}

func (b *Browser) call(r Request) (Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = json.Marshal(r.Body); err != nil {
			return Response{}, err
		}
	}
	hdr := map[string]string{}
	for k, v := range r.Header {
		hdr[k] = v
	}
	if r.IfMatch != "" {
		hdr["If-Match"] = r.IfMatch
	}
	path := Fill(r.Route, r.Params)
	if len(r.Query) > 0 {
		path += "?" + r.Query.Encode()
	}
	if !r.StepUp {
		return b.Raw(r.Method, path, body, hdr)
	}
	params := map[string]string{}
	for k, v := range r.Params {
		params[k] = v
	}
	for k := range r.Query {
		params[k] = r.Query.Get(k)
	}
	var decoded any
	if body != nil {
		_ = json.Unmarshal(body, &decoded)
	}
	opts, err := b.stepUpOptions(kelso.StepUpRequest{Method: r.Method, Route: r.Route, Params: params, Body: decoded,
		ExpectedVersion: r.IfMatch}, r.Summary)
	if err != nil {
		return Response{}, err
	}
	// The assertion goes out with the request it guards, before the passkey makes another.
	var res Response
	err = b.PK.Ceremony(func() error {
		h, err := b.StepUpHeader(opts.ChallengeID, opts.PublicKey)
		if err != nil {
			return err
		}
		hdr["Kelso-Step-Up"] = h
		res, err = b.Raw(r.Method, path, body, hdr)
		return err
	})
	return res, err
}

// Must calls r and fails unless the status is want.
func (b *Browser) Must(want int, r Request) (Response, error) {
	res, err := b.Call(r)
	if err != nil {
		return res, err
	}
	if res.Status != want {
		return res, fmt.Errorf("%s %s: %d %s, want %d", r.Method, Fill(r.Route, r.Params), res.Status, Tail(string(res.Body), 2000), want)
	}
	return res, nil
}

// mustOnce is Must without renewing an ended web session: inside a passkey ceremony a sign-in would wait for the
// ceremony itself.
func (b *Browser) mustOnce(want int, r Request) (Response, error) {
	res, err := b.call(r)
	if err != nil {
		return res, err
	}
	if res.Status != want {
		return res, fmt.Errorf("%s %s: %d %s, want %d", r.Method, Fill(r.Route, r.Params), res.Status, Tail(string(res.Body), 2000), want)
	}
	return res, nil
}

// Raw sends one request with the session's DPoP proof, retrying once with a fresh server nonce.
func (b *Browser) Raw(method, path string, body []byte, hdr map[string]string) (Response, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for attempt := 0; ; attempt++ {
		u, err := url.Parse(b.Origin + path)
		if err != nil {
			return Response{}, err
		}
		req, err := http.NewRequest(method, u.String(), bytes.NewReader(body)) //nolint:noctx // bounded by the client's timeout
		if err != nil {
			return Response{}, err
		}
		req.Header.Set("Accept", "application/json, application/problem+json")
		req.Header.Set("Kelso-Client", "web-admin")
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("Origin", b.Origin) // as a browser does for every non-GET fetch
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		proof, err := b.key.Proof(method, u, "", b.nonce, time.Now())
		if err != nil {
			return Response{}, err
		}
		req.Header.Set("DPoP", proof)
		res, err := b.HC.Do(req)
		if err != nil {
			return Response{}, fmt.Errorf("%s %s: %w", method, path, err)
		}
		rb, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		_ = res.Body.Close()
		if b.Trace != nil {
			b.Trace(fmt.Sprintf("%s %s -> %d %s", method, path, res.StatusCode, Tail(string(rb), 300)))
		}
		if n := res.Header.Get("DPoP-Nonce"); n != "" {
			b.nonce = n
		}
		if attempt == 0 && res.StatusCode == http.StatusUnauthorized && res.Header.Get("DPoP-Nonce") != "" &&
			strings.Contains(res.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
			continue
		}
		return Response{Status: res.StatusCode, Header: res.Header, Body: rb}, nil
	}
}

type webauthnChallenge struct {
	ChallengeID string          `json:"challenge_id"`
	PublicKey   json.RawMessage `json:"public_key"`
}

// Enrol registers the passkey with an enrol code and starts a web session.
func (b *Browser) Enrol(code string) (map[string]any, error) {
	var opts webauthnChallenge
	r, err := b.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/auth/enrol/options",
		Body: map[string]any{"enrol_code": code, "display_name": "Owner"}})
	if err != nil {
		return nil, err
	}
	if err := r.Decode(&opts); err != nil {
		return nil, err
	}
	err = b.PK.Ceremony(func() error {
		cred, err := b.PK.Register(opts.PublicKey)
		if err != nil {
			return err
		}
		r, err = b.mustOnce(http.StatusOK, Request{Method: "POST", Route: "/v1/auth/enrol",
			Body: map[string]any{"challenge_id": opts.ChallengeID, "name": "virtual", "credential": cred}})
		return err
	})
	if err != nil {
		return nil, err
	}
	var me map[string]any
	err = r.Decode(&me)
	return me, err
}

// SignIn starts a new web session with the passkey (a new DPoP key, as a fresh page load would make).
func (b *Browser) SignIn() (map[string]any, error) {
	key, err := dpop.Generate()
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.key, b.nonce = key, ""
	b.mu.Unlock()
	var opts webauthnChallenge
	r, err := b.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/auth/sign-in/options", Body: map[string]any{}})
	if err != nil {
		return nil, err
	}
	if err := r.Decode(&opts); err != nil {
		return nil, err
	}
	err = b.PK.Ceremony(func() error {
		a, err := b.PK.Assert(opts.PublicKey)
		if err != nil {
			return err
		}
		r, err = b.mustOnce(http.StatusOK, Request{Method: "POST", Route: "/v1/auth/sign-in",
			Body: map[string]any{"challenge_id": opts.ChallengeID, "credential": a.JSON()}})
		return err
	})
	if err != nil {
		return nil, err
	}
	var me map[string]any
	if err = r.Decode(&me); err == nil {
		b.session.Add(1)
	}
	return me, err
}

// StepUp returns a Kelso-Step-Up header value bound to the request. The caller sends it, so another ceremony of
// the passkey may overtake it; Call with Request.StepUp sends the header inside the ceremony.
func (b *Browser) StepUp(r kelso.StepUpRequest, summary string) (string, error) {
	opts, err := b.stepUpOptions(r, summary)
	if err != nil {
		return "", err
	}
	var h string
	err = b.PK.Ceremony(func() error {
		h, err = b.StepUpHeader(opts.ChallengeID, opts.PublicKey)
		return err
	})
	return h, err
}

// stepUpOptions opens a step-up challenge bound to the request.
func (b *Browser) stepUpOptions(r kelso.StepUpRequest, summary string) (webauthnChallenge, error) {
	var opts webauthnChallenge
	if r.Workspace == "" {
		// The hash binds the request's workspace: the session's, as GET /v1/me names it.
		res, err := b.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/me"})
		if err != nil {
			return opts, err
		}
		var me struct{ Workspace string }
		if err := res.Decode(&me); err != nil {
			return opts, err
		}
		r.Workspace = me.Workspace
	}
	h, err := kelso.StepUpRequestHash(r)
	if err != nil {
		return opts, err
	}
	if summary == "" {
		summary = r.Method + " " + r.Route
	}
	var ev any
	if r.ExpectedVersion != "" {
		ev = r.ExpectedVersion
	}
	res, err := b.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/auth/step-up/options", Body: map[string]any{
		"request": map[string]any{"workspace": r.Workspace, "method": r.Method, "route": r.Route, "params": r.Params,
			"body": r.Body, "expected_version": ev},
		"request_hash": h, "summary": summary}})
	if err != nil {
		return opts, err
	}
	err = res.Decode(&opts)
	return opts, err
}

// CompleteHandOff is the web admin's /step-up/{id} page for a step-up another client of the same user (the CLI)
// opened: it reads what is asked, makes the passkey assertion and deposits it. It returns who asked.
func (b *Browser) CompleteHandOff(id string) (map[string]any, error) {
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
		} `json:"options"`
		RequestedBy map[string]any `json:"requested_by"`
	}
	params := map[string]string{"challenge_id": id}
	res, err := b.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/auth/step-up/{challenge_id}/hand-off", Params: params})
	if err != nil {
		return nil, err
	}
	if err := res.Decode(&h); err != nil {
		return nil, err
	}
	// As the page does: the request it shows, in its bound form, must hash to the request hash the challenge is bound to.
	r := kelso.StepUpRequest{Workspace: h.Request.Workspace, Method: h.Request.Method, Route: h.Request.Route,
		Params: h.Request.Params, Body: h.Request.Body}
	if h.Request.ExpectedVersion != nil {
		r.ExpectedVersion = *h.Request.ExpectedVersion
	}
	if got, err := kelso.StepUpBoundHash(r); err != nil || got != h.RequestHash {
		return nil, fmt.Errorf("the hand-off shows %+v, which hashes to %s, not the bound %s (%w)", h.Request, got, h.RequestHash, err)
	}
	err = b.PK.Ceremony(func() error {
		a, err := b.PK.Assert(h.Options.PublicKey)
		if err != nil {
			return err
		}
		_, err = b.mustOnce(http.StatusNoContent, Request{Method: "POST", Route: "/v1/auth/step-up/{challenge_id}/hand-off", Params: params,
			Body: map[string]any{"challenge_id": id, "credential_id": B64u(a.CredentialID),
				"authenticator_data": B64u(a.AuthenticatorData), "client_data_json": B64u(a.ClientDataJSON),
				"signature": B64u(a.Signature)}})
		return err
	})
	return h.RequestedBy, err
}

// StepUpHeader answers a step-up challenge with the passkey and encodes the Kelso-Step-Up header. Call it inside
// b.PK.Ceremony and send the header there, so no later assertion of the passkey reaches the gateway first.
func (b *Browser) StepUpHeader(challengeID string, publicKey json.RawMessage) (string, error) {
	a, err := b.PK.Assert(publicKey)
	if err != nil {
		return "", err
	}
	doc, err := jcs.Canonical(map[string]any{"challenge_id": challengeID, "credential_id": B64u(a.CredentialID),
		"authenticator_data": B64u(a.AuthenticatorData), "client_data_json": B64u(a.ClientDataJSON),
		"signature": B64u(a.Signature)})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(doc), nil
}

// Get fetches a URL outside the API (OAuth pages, callbacks) without session proofs, following no redirects.
func (b *Browser) Get(rawURL string) (Response, error) {
	res, err := b.HC.Get(rawURL) //nolint:noctx // bounded by the client's timeout
	if err != nil {
		return Response{}, fmt.Errorf("GET %s: %w", rawURL, err)
	}
	defer func() { _ = res.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return Response{Status: res.StatusCode, Header: res.Header, Body: rb}, nil
}

// Approve decides an approval: the approver opens it, the gateway builds the approval statement the passkey signs
// (08 Approval statement), and the decision carries the assertion over it. verdict is approve or deny; wantOp, when
// set, must be the approval's op (or its op@version).
func (b *Browser) Approve(id, wantOp, verdict string) error {
	var a struct {
		ID     string `json:"id"`
		Op     string `json:"op"`
		Status string `json:"status"`
	}
	res, err := b.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/approvals/{approval}",
		Params: map[string]string{"approval": id}})
	if err != nil {
		return err
	}
	if err := res.Decode(&a); err != nil {
		return err
	}
	if wantOp != "" && a.Op != wantOp && !strings.HasPrefix(a.Op, wantOp+"@") {
		return fmt.Errorf("approval %s is for %s, want %s", id, a.Op, wantOp)
	}
	if a.Status != "pending" {
		return fmt.Errorf("approval %s is %s, not pending", id, a.Status)
	}
	var st struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
		Fields      map[string]any  `json:"fields"`
	}
	res, err = b.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/approvals/statements",
		Body: map[string]any{"approvals": []string{id}}})
	if err != nil {
		return err
	}
	if err := res.Decode(&st); err != nil {
		return err
	}
	if fj, _ := json.Marshal(st.Fields); !strings.Contains(string(fj), a.Op) && !strings.Contains(string(fj), strings.SplitN(a.Op, "@", 2)[0]) {
		return fmt.Errorf("the statement's fields don't name %s: %s", a.Op, fj)
	}
	return b.PK.Ceremony(func() error {
		asr, err := b.PK.Assert(st.PublicKey)
		if err != nil {
			return err
		}
		_, err = b.mustOnce(http.StatusOK, Request{Method: "POST", Route: "/v1/approvals/{approval}/decision",
			Params: map[string]string{"approval": id}, Body: map[string]any{"verdict": verdict,
				"challenge_id": st.ChallengeID, "credential": asr.JSON(), "preview_opened": true, "preview_ms": 1500}})
		return err
	})
}
