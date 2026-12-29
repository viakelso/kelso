package exampleapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/appclient"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

// The app mints an agent per task (23 Taint: who read what; 05 Work sessions): it registers the agent's key under
// its own chain (POST /v1/agents), then exchanges its access token for one bound to the agent's key, in a child of
// its family's work session, tainted by the events and items it names in kelso_taint_from.

// tokenTap is the app's transport: it keeps the access token the token endpoint hands the app, which the
// exchange presents as its subject token (appclient keeps it private).
type tokenTap struct {
	next http.RoundTripper

	mu     sync.Mutex
	access string
}

func (t *tokenTap) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.next.RoundTrip(r)
	if err != nil || r.URL.Path != "/oauth2/token" || res.StatusCode != http.StatusOK {
		return res, err
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(b))
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(b, &tr) == nil && tr.AccessToken != "" {
		t.mu.Lock()
		t.access = tr.AccessToken
		t.mu.Unlock()
	}
	return res, nil
}

func (t *tokenTap) token() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.access
}

// tap wraps hc's transport with a tokenTap.
func tap(hc *http.Client) (*http.Client, *tokenTap) {
	next := hc.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	t := &tokenTap{next: next}
	c := *hc
	c.Transport = t
	return &c, t
}

// Agent is an agent the app minted: its own key and a token family in a child session.
type Agent struct {
	ID      string
	Session string // the child work session (ws_…), when the exchange reported it
	Client  *kelso.Client
	Key     *dpop.Key
}

// MintOptions configure a mint.
type MintOptions struct {
	Name      string   // the agent's name (default "task")
	Scope     string   // default: the app's scopes an agent may hold
	TaintFrom []string // event ids (evt_…) and item references (itm_…) handed to the agent
}

// MintAgent registers an agent and exchanges the app's token for the agent's (kelso_session=child).
func (b *App) MintAgent(ctx context.Context, o MintOptions) (*Agent, error) {
	if o.Name == "" {
		o.Name = "task"
	}
	key, err := dpop.Generate()
	if err != nil {
		return nil, err
	}
	var reg struct {
		ID string `json:"id"`
	}
	if err := b.Do(ctx, http.MethodPost, "/v1/agents", map[string]string{"name": o.Name, "jkt": key.Thumbprint()}, &reg); err != nil {
		return nil, fmt.Errorf("register the agent: %w", err)
	}
	subject := b.tap.token()
	if subject == "" {
		return nil, errors.New("exampleapp: no access token to exchange")
	}
	actor, err := actorToken(key, reg.ID, b.Issuer+"/oauth2/token")
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {kelso.GrantTokenExchange}, "subject_token": {subject},
		"subject_token_type": {kelso.TokenTypeAccessToken}, "actor_token": {actor}, "actor_token_type": {kelso.TokenTypeJWT},
		"resource": {b.Issuer + "/v1"}, "client_id": {b.App.ClientID}, "client_assertion_type": {appclient.AssertionType},
		"kelso_session": {"child"}}
	if o.Scope != "" {
		form.Set("scope", o.Scope)
	}
	if len(o.TaintFrom) > 0 {
		form.Set("kelso_taint_from", strings.Join(o.TaintFrom, " "))
	}
	tr, err := b.exchange(ctx, form, subject)
	if err != nil {
		return nil, err
	}
	c, err := kelso.New(kelso.Config{BaseURL: b.Issuer, HTTPClient: b.HTTP, Key: key, ClientID: b.App.ClientID,
		Tokens: kelso.NewMemoryTokenStore(&kelso.Tokens{Session: tr.Session, Access: map[string]kelso.AccessToken{
			kelso.ResourceAPI: {Token: tr.AccessToken, Type: "DPoP", Expiry: time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second)}}}),
		ClientName: "app-agent"})
	if err != nil {
		return nil, err
	}
	return &Agent{ID: reg.ID, Session: tr.Session, Client: c, Key: key}, nil
}

// tokenAnswer is the token endpoint's answer to the exchange.
type tokenAnswer struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Session     string `json:"kelso_session"`
}

// exchange posts the token exchange as the app's client (a fresh client assertion each attempt) with a DPoP
// proof by the app's key over the subject token, retrying once with the nonce the endpoint asks for.
func (b *App) exchange(ctx context.Context, form url.Values, subject string) (tokenAnswer, error) {
	u, err := url.Parse(b.Issuer + "/oauth2/token")
	if err != nil {
		return tokenAnswer{}, err
	}
	nonce := ""
	for attempt := 0; attempt < 2; attempt++ {
		as, err := b.App.Assertion()
		if err != nil {
			return tokenAnswer{}, err
		}
		form.Set("client_assertion", as)
		proof, err := b.App.DPoPKey().Proof(http.MethodPost, u, subject, nonce, time.Now())
		if err != nil {
			return tokenAnswer{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
		if err != nil {
			return tokenAnswer{}, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		req.Header.Set("Kelso-Client", "conformance-app")
		res, err := b.HTTP.Do(req)
		if err != nil {
			return tokenAnswer{}, err
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
		if err != nil {
			return tokenAnswer{}, err
		}
		if res.StatusCode == http.StatusOK {
			var tr tokenAnswer
			if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || !strings.EqualFold(tr.TokenType, "DPoP") {
				return tokenAnswer{}, errors.New("exampleapp: the exchange's answer is not a DPoP-bound token")
			}
			return tr, nil
		}
		e := &appclient.OAuthError{Status: res.StatusCode}
		_ = json.Unmarshal(body, e)
		if n := res.Header.Get("DPoP-Nonce"); n != "" && e.Code == "use_dpop_nonce" && attempt == 0 {
			nonce = n
			continue
		}
		return tokenAnswer{}, e
	}
	return tokenAnswer{}, errors.New("exampleapp: the exchange kept asking for a nonce")
}

// actorToken is the agent's proof of its key for the exchange (05 Agent identity): a kelso-actor+jwt naming the
// agent, for the token endpoint, valid 30 s.
func actorToken(key *dpop.Key, agent, aud string) (string, error) {
	var jti [16]byte
	_, _ = rand.Read(jti[:])
	now := time.Now().Unix()
	return key.SignJWT(kelso.ActorTokenTyp, map[string]any{"sub": agent, "aud": aud, "iat": now, "exp": now + 30,
		"jti": base64.RawURLEncoding.EncodeToString(jti[:]), "cnf": map[string]string{"jkt": key.Thumbprint()}})
}

// Op calls an op as the agent.
func (a *Agent) Op(ctx context.Context, connection, op string, input any) (OpResult, error) {
	b, err := json.Marshal(orEmpty(input))
	if err != nil {
		return OpResult{}, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}
	status, body, err := a.Do(ctx, http.MethodPost, opPath(connection, op), b)
	if err != nil {
		return OpResult{}, err
	}
	if status/100 != 2 {
		e := &appclient.ProblemError{Status: status}
		_ = json.Unmarshal(body, e)
		return OpResult{}, e
	}
	return sortAnswer(op, status, body)
}

// Do sends one request with the agent's token and returns the status and body.
func (a *Agent) Do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.Client.BaseURL()+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := a.Client.HTTPClient(kelso.ResourceAPI).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	rb, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	return res.StatusCode, rb, err
}
