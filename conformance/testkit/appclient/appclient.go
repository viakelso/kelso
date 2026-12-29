// Package appclient is a test app for the conformance kit and the e2e tests (05
// Registered apps, 13 Subscriptions): a confidential client that authenticates with private_key_jwt (RFC 7523),
// binds its tokens to a DPoP key (RFC 9449), runs the authorization code flow with PKCE against the test gateway,
// and consumes a subscription by long poll and by SSE, acking explicitly.
//
// Register the app with JWKS() as its key set, set ClientID to the registered client id, and drive the code flow:
//
//	f := app.Authorize("ops:read events:watch")
//	// … the user consents in the browser (tests call the decision API) and the redirect carries code and state …
//	err := app.Exchange(ctx, f, callbackQuery)
//	page, err := app.Poll(ctx, sub, "", 100, 30)
//	err = app.Ack(ctx, sub, *page.Cursor)
package appclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
)

// AssertionType is the client_assertion_type of private_key_jwt.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

var b64 = base64.RawURLEncoding

// App is a registered app's client side. Its exported fields may be set before the first request.
type App struct {
	Issuer      string // the gateway origin: iss of its tokens and aud of the client assertions
	ClientID    string
	RedirectURI string
	HTTP        *http.Client
	Now         func() time.Time

	sign *ecdsa.PrivateKey // client authentication key
	kid  string
	key  *dpop.Key // DPoP key

	mu      sync.Mutex
	access  string
	refresh string
	nonces  map[string]string // DPoP-Nonce by origin+path class
}

// New returns an app for the gateway at issuer with fresh keys; hc carries the test CA (http.DefaultClient when
// nil).
func New(issuer, redirectURI string, hc *http.Client) (*App, error) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	k, err := dpop.Generate()
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	a := &App{Issuer: strings.TrimRight(issuer, "/"), RedirectURI: redirectURI, HTTP: hc, Now: time.Now, sign: sk,
		key: k, nonces: map[string]string{}}
	a.kid = thumbprint(&sk.PublicKey)
	return a, nil
}

// DPoPKey returns the key the app's tokens are bound to.
func (a *App) DPoPKey() *dpop.Key { return a.key }

// Kid is the key id of the client authentication key in JWKS.
func (a *App) Kid() string { return a.kid }

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

func pub(k *ecdsa.PublicKey) jwk {
	b, _ := k.Bytes() // uncompressed point: 0x04 || X || Y
	return jwk{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(b[1:33]), Y: b64.EncodeToString(b[33:65])}
}

// thumbprint is the RFC 7638 thumbprint of an EC P-256 key.
func thumbprint(k *ecdsa.PublicKey) string {
	j := pub(k)
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + j.X + `","y":"` + j.Y + `"}`))
	return b64.EncodeToString(sum[:])
}

// JWKS returns the app's public key set for its registration.
func (a *App) JWKS() json.RawMessage {
	j := pub(&a.sign.PublicKey)
	j.Kid, j.Use, j.Alg = a.kid, "sig", "ES256"
	b, _ := json.Marshal(map[string][]jwk{"keys": {j}})
	return b
}

func randomString() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return b64.EncodeToString(b[:])
}

// Assertion returns a fresh client assertion: iss = sub = ClientID, aud = Issuer, a random jti, valid 60 s.
func (a *App) Assertion() (string, error) {
	if a.ClientID == "" {
		return "", errors.New("appclient: no client id")
	}
	now := a.Now()
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": a.kid})
	p, err := json.Marshal(map[string]any{"iss": a.ClientID, "sub": a.ClientID, "aud": a.Issuer, "jti": randomString(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, a.sign, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig), nil
}

// VerifyAssertion checks an assertion against a JWKS as a gateway would (signature, kid, iss, sub, aud, exp), for
// tests of the app itself and of fakes. It does not check jti replay.
func VerifyAssertion(jwks json.RawMessage, assertion, clientID, aud string, now time.Time) error {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return errors.New("appclient: malformed assertion")
	}
	var h struct{ Alg, Kid string }
	var c struct {
		Iss, Sub, Aud, Jti string
		Exp                int64
	}
	hb, err1 := b64.DecodeString(parts[0])
	pb, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if errors.Join(err1, err2, err3) != nil || json.Unmarshal(hb, &h) != nil || json.Unmarshal(pb, &c) != nil ||
		len(sig) != 64 || h.Alg != "ES256" {
		return errors.New("appclient: malformed assertion")
	}
	var set struct{ Keys []jwk }
	if err := json.Unmarshal(jwks, &set); err != nil {
		return err
	}
	for _, k := range set.Keys {
		if k.Kid != h.Kid || k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		x, errX := b64.DecodeString(k.X)
		y, errY := b64.DecodeString(k.Y)
		if errX != nil || errY != nil {
			return errors.New("appclient: bad key")
		}
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(pk, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("appclient: bad signature")
		}
		if c.Iss != clientID || c.Sub != clientID || c.Aud != aud || c.Jti == "" || now.Unix() >= c.Exp {
			return errors.New("appclient: bad claims")
		}
		return nil
	}
	return errors.New("appclient: unknown kid")
}

// Flow is a pending authorization request.
type Flow struct {
	URL      string
	state    string
	verifier string
	resource string
}

// Authorize builds an authorization request for the gateway's API with PKCE S256 and dpop_jkt.
func (a *App) Authorize(scope string) *Flow {
	f := &Flow{state: randomString(), verifier: randomString(), resource: a.Issuer + "/v1"}
	sum := sha256.Sum256([]byte(f.verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {a.ClientID}, "redirect_uri": {a.RedirectURI},
		"code_challenge": {b64.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "state": {f.state},
		"resource": {f.resource}, "dpop_jkt": {a.key.Thumbprint()}}
	if scope != "" {
		q.Set("scope", scope)
	}
	f.URL = a.Issuer + "/oauth2/authorize?" + q.Encode()
	return f
}

// Params returns the flow's request parameters (what the consent page posts back).
func (f *Flow) Params() url.Values {
	u, _ := url.Parse(f.URL)
	return u.Query()
}

// OAuthError is an error answer of the token endpoint.
type OAuthError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *OAuthError) Error() string { return "oauth: " + e.Code + ": " + e.Description }

// Exchange checks the callback (state, iss, error) and redeems its code with a client assertion and a DPoP proof.
func (a *App) Exchange(ctx context.Context, f *Flow, callback url.Values) error {
	if subtle.ConstantTimeCompare([]byte(callback.Get("state")), []byte(f.state)) != 1 || callback.Get("iss") != a.Issuer {
		return errors.New("appclient: the callback does not match the request")
	}
	if e := callback.Get("error"); e != "" {
		return &OAuthError{Code: e, Description: callback.Get("error_description")}
	}
	return a.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {callback.Get("code")},
		"code_verifier": {f.verifier}, "redirect_uri": {a.RedirectURI}, "resource": {f.resource}})
}

// Refresh rotates the refresh token.
func (a *App) Refresh(ctx context.Context) error {
	a.mu.Lock()
	rt := a.refresh
	a.mu.Unlock()
	if rt == "" {
		return errors.New("appclient: no refresh token")
	}
	return a.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
}

func (a *App) token(ctx context.Context, form url.Values) error {
	form.Set("client_id", a.ClientID)
	form.Set("client_assertion_type", AssertionType)
	var aerr error
	// Every attempt gets a fresh assertion: the gateway spends a jti even on an answer that demands a DPoP nonce.
	body := func() io.Reader {
		as, err := a.Assertion()
		if err != nil {
			aerr = err
			return strings.NewReader("")
		}
		f := url.Values{}
		for k, v := range form {
			f[k] = v
		}
		f.Set("client_assertion", as)
		return strings.NewReader(f.Encode())
	}
	resp, err := a.send(ctx, http.MethodPost, a.Issuer+"/oauth2/token", "", body, "application/x-www-form-urlencoded", nil)
	if aerr != nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return aerr
	}
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		e := &OAuthError{Status: resp.StatusCode}
		_ = json.Unmarshal(b, e)
		return e
	}
	var tr struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(b, &tr); err != nil || tr.AccessToken == "" || !strings.EqualFold(tr.TokenType, "DPoP") {
		return errors.New("appclient: the token response is not a DPoP-bound token")
	}
	a.mu.Lock()
	a.access = tr.AccessToken
	if tr.RefreshToken != "" {
		a.refresh = tr.RefreshToken
	}
	a.mu.Unlock()
	return nil
}

// send sends a request with a DPoP proof (ath over access when set), retrying once on use_dpop_nonce.
func (a *App) send(ctx context.Context, method, target, access string, body func() io.Reader, ctype string, hdr http.Header) (*http.Response, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	class := u.Scheme + "://" + u.Host
	if strings.HasPrefix(u.Path, "/oauth2/") {
		class += "/oauth2"
	}
	for attempt := 0; ; attempt++ {
		a.mu.Lock()
		nonce := a.nonces[class]
		a.mu.Unlock()
		proof, err := a.key.Proof(method, u, access, nonce, a.Now())
		if err != nil {
			return nil, err
		}
		var rd io.Reader
		if body != nil {
			rd = body()
		}
		req, err := http.NewRequestWithContext(ctx, method, target, rd)
		if err != nil {
			return nil, err
		}
		for k, v := range hdr {
			req.Header[k] = v
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		req.Header.Set("DPoP", proof)
		// The gateway's CSRF check requires it on a state-changing request without Authorization (the token endpoint).
		req.Header.Set("Kelso-Client", "conformance-app")
		if access != "" {
			req.Header.Set("Authorization", "DPoP "+access)
		}
		resp, err := a.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			a.mu.Lock()
			a.nonces[class] = n
			a.mu.Unlock()
			if attempt == 0 && n != nonce && needsNonce(resp) {
				_ = resp.Body.Close()
				continue
			}
		}
		return resp, nil
	}
}

// needsNonce reports a use_dpop_nonce answer: 401 with the WWW-Authenticate error (a resource), or 400 or 401 with
// the OAuth error body (the token endpoint).
func needsNonce(resp *http.Response) bool {
	if resp.StatusCode == http.StatusUnauthorized && strings.Contains(resp.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
		return true
	}
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusUnauthorized {
		return false
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return bytes.Contains(b, []byte(`"use_dpop_nonce"`))
}

// ProblemError is a problem+json answer of the API.
type ProblemError struct {
	Status int
	Code   string `json:"code"`
	Detail string `json:"detail"`
	// RetryAfter is the retry delay in seconds the answer carries (retry_after), nil when it has none: a
	// rate_limited answer has one when the limit that refused it says when it would fit (the broker's rate group
	// does; its concurrency and in-flight caps don't).
	RetryAfter *int `json:"retry_after"`
}

func (e *ProblemError) Error() string {
	return fmt.Sprintf("api: %d %s: %s", e.Status, e.Code, e.Detail)
}

// Do calls the API with the app's access token. A non-2xx answer is a *ProblemError.
func (a *App) Do(ctx context.Context, method, path string, in, out any, hdr http.Header) error {
	resp, err := a.raw(ctx, method, path, in, hdr)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &ProblemError{Status: resp.StatusCode}
		_ = json.Unmarshal(b, e)
		return e
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (a *App) raw(ctx context.Context, method, path string, in any, hdr http.Header) (*http.Response, error) {
	a.mu.Lock()
	access := a.access
	a.mu.Unlock()
	if access == "" {
		return nil, errors.New("appclient: no access token")
	}
	var body func() io.Reader
	ctype := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body, ctype = func() io.Reader { return bytes.NewReader(b) }, "application/json"
	}
	return a.send(ctx, method, a.Issuer+path, access, body, ctype, hdr)
}

func subPath(sub string) string { return "/v1/subscriptions/" + url.PathEscape(sub) }

// Poll reads events after a cursor ("" from the oldest unacked), holding up to wait seconds when there are none.
func (a *App) Poll(ctx context.Context, sub, after string, limit, wait int) (api.EventPage, error) {
	q := url.Values{}
	if after != "" {
		q.Set("after", after)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if wait > 0 {
		q.Set("wait", strconv.Itoa(wait))
	}
	var page api.EventPage
	p := subPath(sub) + "/events"
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	err := a.Do(ctx, http.MethodGet, p, nil, &page, nil)
	return page, err
}

// Ack acknowledges every event up to and including cursor.
func (a *App) Ack(ctx context.Context, sub, cursor string) error {
	return a.Do(ctx, http.MethodPost, subPath(sub)+"/ack", api.AckRequest{Cursor: cursor}, nil, nil)
}

// SSE is one server-sent event.
type SSE struct {
	ID    string // the event's cursor
	Event string // "" for an event, "replaced" when another stream took over
	Data  string
}

// Stream is an open SSE stream of a subscription.
type Stream struct {
	body io.ReadCloser
	r    *bufio.Reader
}

// MaxSSEEvent bounds one SSE event's size.
const MaxSSEEvent = 4 << 20

// Stream opens the subscription's SSE stream, resuming after lastEventID ("" from the oldest unacked) and acking up
// to it first only when ackOnResume.
func (a *App) Stream(ctx context.Context, sub, lastEventID string, ackOnResume bool) (*Stream, error) {
	hdr := http.Header{"Accept": {"text/event-stream"}}
	if lastEventID != "" {
		hdr.Set("Last-Event-ID", lastEventID)
	}
	p := subPath(sub) + "/stream"
	if ackOnResume {
		p += "?ack=on_resume"
	}
	resp, err := a.raw(ctx, http.MethodGet, p, nil, hdr)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		e := &ProblemError{Status: resp.StatusCode}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		_ = json.Unmarshal(b, e)
		return nil, e
	}
	return &Stream{body: resp.Body, r: bufioReader(resp.Body)}, nil
}

// Next returns the next event, skipping comments (heartbeats); io.EOF when the stream ended.
func (s *Stream) Next() (SSE, error) {
	var ev SSE
	var data []string
	size := 0
	for {
		line, err := s.r.ReadString('\n')
		size += len(line)
		if size > MaxSSEEvent {
			return SSE{}, errors.New("appclient: SSE event too large")
		}
		if err != nil {
			if err == io.EOF && line == "" {
				return SSE{}, io.EOF
			}
			if err != io.EOF {
				return SSE{}, err
			}
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(data) == 0 && ev.ID == "" && ev.Event == "" {
				if err == io.EOF {
					return SSE{}, io.EOF
				}
				continue // a comment block or a stray blank line
			}
			ev.Data = strings.Join(data, "\n")
			return ev, nil
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "id":
			ev.ID = value
		case "event":
			ev.Event = value
		case "data":
			data = append(data, value)
		}
		if err == io.EOF {
			ev.Data = strings.Join(data, "\n")
			return ev, nil
		}
	}
}

func bufioReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, 64<<10) }

// Close ends the stream.
func (s *Stream) Close() error { return s.body.Close() }
