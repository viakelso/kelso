package fakes

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// OIDC is a fake OpenID provider over TLS on loopback for the upstream relying party
// (ADR-0026, ADR-0027). It serves discovery, JWKS with rotation, authorize with a test hook that "signs in"
// a subject, a token endpoint with PKCE, client_secret_basic and private_key_jwt, refresh tokens and their
// revocation, and an end_session_endpoint; optionally the RFC 9207 iss parameter and endpoints on a second host. Each
// fault of OIDCFault applies to the next response it concerns, once.
//
// Two listeners serve the same handler: Issuer (https://127.0.0.1:port, or OIDCOptions.Host) and OtherHost
// (https://localhost:port), so a relying party can pin hosts and see a discovery document or a redirect name another
// host.
type OIDC struct {
	Issuer    string
	OtherHost string
	CA        *CA

	mu        sync.Mutex
	opt       OIDCOptions
	clients   map[string]OIDCClient
	keys      []oidcKey // keys[0] signs
	next      *OIDCLogin
	sessions  map[string]OIDCLogin // the provider's own browser session, by subject
	codes     map[string]oidcCode
	refresh   map[string]oidcRefresh
	faults    map[OIDCFault]int
	slowWait  func(context.Context) // holds the request that takes FaultSlow
	onRefresh func()                // run once by the next refresh request, BeforeRefresh
	refuse    *oidcRefusal          // the next refresh's error answer, RefuseRefresh
	jwksN     int                   // JWKS requests answered, JWKSRequests
	jwksHold  chan struct{}         // closed to answer the held JWKS requests, HoldJWKS
	used      map[string]bool       // client assertion jti
	srvs      []*http.Server
	now       func() time.Time
	otherHost atomic.Bool // the endpoints are on OtherHost (OIDCOptions.EndpointsOnOtherHost, SetEndpointsOnOtherHost)
}

// OIDCOptions are the provider's switches.
type OIDCOptions struct {
	// IssParameter adds the RFC 9207 iss parameter to authorization responses and advertises it.
	IssParameter bool
	// EndpointsOnOtherHost puts the authorization, token, JWKS and end-session endpoints on OtherHost.
	EndpointsOnOtherHost bool
	// NoEndSession leaves end_session_endpoint out of discovery.
	NoEndSession bool
	// Lifetime of ID tokens (default 5 minutes).
	Lifetime time.Duration
	// Name is the issuer's host, a DNS name or an IP address (default 127.0.0.1); the certificate names it. A
	// provider in a container takes the name its network gives it (conformance/cmd/kelso-fake-oidc).
	Name string
	// ClientAssertionAlgs is the discovery document's token_endpoint_auth_signing_alg_values_supported (default
	// ES256 and EdDSA); the token endpoint verifies RS256, PS256, ES256 and EdDSA assertions whatever it lists.
	ClientAssertionAlgs []string
	// Listen is the issuer listener's address (default Name when it is an IP address, else 127.0.0.1; port 0 picks
	// one); the issuer URL has the port it listens on. OtherHost stays on loopback.
	Listen string
}

// OIDCClient is a registered relying party. Secret for client_secret_basic; PublicKey (ed25519.PublicKey,
// *ecdsa.PublicKey or *rsa.PublicKey) for private_key_jwt.
type OIDCClient struct {
	ID        string
	Secret    string
	PublicKey crypto.PublicKey
	// KeyID, when set, is the kid a client assertion must name (a provider that made the key names it so).
	KeyID        string
	RedirectURIs []string
}

// OIDCLogin is what the test hook signs in at the next authorize request.
type OIDCLogin struct {
	Subject  string
	AuthTime time.Time // zero: now
	ACR      string
	AMR      []string
	Email    string
	// ReuseSession answers from the provider's existing session for Subject and ignores prompt=login, keeping the
	// earlier auth_time (a provider that doesn't honour a fresh sign-in).
	ReuseSession bool
}

// OIDCFault is a one-shot misbehaviour.
type OIDCFault string

// Faults. Token faults change the next ID token; endpoint faults the next request to that endpoint.
const (
	FaultWrongNonce        OIDCFault = "nonce"
	FaultWrongAud          OIDCFault = "aud"            // aud is another client, without azp
	FaultAudWithAzp        OIDCFault = "aud_azp"        // aud has the client and another, azp the other
	FaultAudsNoAzp         OIDCFault = "auds_no_azp"    // aud has the client and another, no azp
	FaultWrongAzp          OIDCFault = "azp"            // azp names another client
	FaultWrongIss          OIDCFault = "iss"            // the token's iss differs
	FaultDiscoveryIssuer   OIDCFault = "discovery_iss"  // the discovery document's issuer differs
	FaultNoAuthTime        OIDCFault = "auth_time_none" // auth_time missing
	FaultStaleAuthTime     OIDCFault = "auth_time_old"  // auth_time an hour ago
	FaultFutureAuthTime    OIDCFault = "auth_time_new"  // auth_time an hour ahead
	FaultNoIat             OIDCFault = "iat_none"
	FaultStaleIat          OIDCFault = "iat_old"
	FaultFutureIat         OIDCFault = "iat_new"
	FaultAlgNone           OIDCFault = "alg_none"
	FaultHS256             OIDCFault = "hs256"         // HMAC with the client secret as the key
	FaultUnknownKid        OIDCFault = "unknown_kid"   // signed with a key the JWKS doesn't have
	FaultMixUp             OIDCFault = "mix_up"        // a whole token from a second issuer with its own key
	FaultJWKSRedirect      OIDCFault = "jwks_redirect" // the JWKS answers a redirect to OtherHost
	FaultFormPost          OIDCFault = "form_post"     // authorize answers with response_mode=form_post
	FaultInvalidGrant      OIDCFault = "invalid_grant" // the next refresh answers invalid_grant
	FaultServerError       OIDCFault = "5xx"           // the next token or JWKS request answers 503
	FaultSlow              OIDCFault = "slow"          // the next request waits 2 s (or until the client gives up)
	FaultUnavailable       OIDCFault = "unavailable"   // the next request's connection is closed unanswered
	FaultSilentSignIn      OIDCFault = "silent"        // authorize signs in the last subject without the hook
	FaultOtherSubOnRefresh OIDCFault = "refresh_sub"   // the next refresh's ID token names another subject
)

type oidcKey struct {
	kid  string
	priv *ecdsa.PrivateKey
}

type oidcCode struct {
	client, redirect, challenge, nonce, scope string
	login                                     OIDCLogin
	exp                                       time.Time
}

type oidcRefusal struct {
	status     int
	code       string
	retryAfter string
}

type oidcRefresh struct {
	client, scope string
	login         OIDCLogin
	revoked       bool
}

// StartOIDC starts the provider and stops it when the test ends.
func StartOIDC(t testing.TB, opt OIDCOptions) *OIDC {
	t.Helper()
	o, err := NewOIDC(opt)
	if err != nil {
		t.Fatalf("fakes: oidc: %v", err)
	}
	t.Cleanup(o.Close)
	return o
}

// NewOIDC starts the provider outside a test (conformance/cmd/kelso-fake-oidc); Close stops it.
func NewOIDC(opt OIDCOptions) (*OIDC, error) {
	ca, err := newCA()
	if err != nil {
		return nil, err
	}
	name := opt.Name
	if name == "" {
		name = "127.0.0.1"
	}
	listen := opt.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
		if net.ParseIP(name) != nil {
			listen = net.JoinHostPort(name, "0")
		}
	}
	cert, err := ca.Issue("localhost", name)
	if err != nil {
		return nil, err
	}
	o := &OIDC{CA: ca, opt: opt, clients: map[string]OIDCClient{}, sessions: map[string]OIDCLogin{},
		codes: map[string]oidcCode{}, refresh: map[string]oidcRefresh{}, faults: map[OIDCFault]int{}, slowWait: slowWait,
		used: map[string]bool{}, now: time.Now}
	o.otherHost.Store(opt.EndpointsOnOtherHost)
	if o.opt.Lifetime == 0 {
		o.opt.Lifetime = 5 * time.Minute
	}
	if err := o.Rotate(); err != nil {
		return nil, err
	}
	var urls []string
	for _, l := range []struct{ addr, name string }{{listen, name}, {"127.0.0.1:0", "localhost"}} {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", l.addr)
		if err != nil {
			o.Close()
			return nil, err
		}
		srv := &http.Server{Handler: o.handler(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			ReadHeaderTimeout: 5 * time.Second}
		o.srvs = append(o.srvs, srv)
		go func() { _ = srv.ServeTLS(ln, "", "") }()
		urls = append(urls, "https://"+net.JoinHostPort(l.name, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)))
	}
	o.Issuer, o.OtherHost = urls[0], urls[1]
	return o, nil
}

// Close stops the provider.
func (o *OIDC) Close() {
	for _, s := range o.srvs {
		_ = s.Close()
	}
}

// Client returns an HTTP client that trusts the provider's CA and doesn't follow redirects.
func (o *OIDC) Client() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: o.CA.Pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

// Register adds a relying party.
func (o *OIDC) Register(c OIDCClient) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.clients[c.ID] = c
}

// SignIn sets the login the next authorize request uses.
func (o *OIDC) SignIn(l OIDCLogin) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.next = &l
}

// Inject queues a fault.
func (o *OIDC) Inject(f OIDCFault) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.faults[f]++
}

// SetClock replaces the provider's clock.
func (o *OIDC) SetClock(now func() time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.now = now
}

// Rotate adds a new signing key in front; the previous keys stay in the JWKS until Retire.
func (o *OIDC) Rotate() error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.keys = append([]oidcKey{{kid: randToken(8), priv: k}}, o.keys...)
	return nil
}

// Rekid republishes the signing key under a new kid (the same key material).
func (o *OIDC) Rekid() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.keys[0].kid = randToken(8)
}

// Retire drops every key but the signing one from the JWKS.
func (o *OIDC) Retire() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.keys = o.keys[:1]
}

// RevokeRefresh revokes every refresh token of subject.
func (o *OIDC) RevokeRefresh(subject string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, r := range o.refresh {
		if r.login.Subject == subject {
			r.revoked = true
			o.refresh[k] = r
		}
	}
}

// RefuseRefresh makes the next refresh request answer status with the OAuth error code (RFC 6749 §5.2), as
// providers answer a user they deactivated (some with invalid_request) or a client they no longer accept.
func (o *OIDC) RefuseRefresh(status int, code string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refuse = &oidcRefusal{status: status, code: code}
}

// RefuseRefreshRetryAfter is RefuseRefresh with a Retry-After header (seconds), as a provider that rate-limits answers.
func (o *OIDC) RefuseRefreshRetryAfter(status int, code, retryAfter string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refuse = &oidcRefusal{status: status, code: code, retryAfter: retryAfter}
}

// BeforeRefresh runs f once, while the provider answers the next refresh request and before it answers (a test's
// view of what happens meanwhile at the relying party). f must not call the provider.
func (o *OIDC) BeforeRefresh(f func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.onRefresh = f
}

// take consumes one queued fault.
func (o *OIDC) take(f OIDCFault) bool {
	if o.faults[f] > 0 {
		o.faults[f]--
		return true
	}
	return false
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// SetEndpointsOnOtherHost moves the endpoints to OtherHost (on) or back to the issuer's host: the discovery
// document then names another host list, as a provider that moved its endpoints.
func (o *OIDC) SetEndpointsOnOtherHost(on bool) { o.otherHost.Store(on) }

func (o *OIDC) endpoint(path string) string {
	if o.otherHost.Load() {
		return o.OtherHost + path
	}
	return o.Issuer + path
}

func (o *OIDC) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", o.discovery)
	mux.HandleFunc("GET /jwks", o.jwks)
	mux.HandleFunc("GET /authorize", o.authorize)
	mux.HandleFunc("POST /token", o.token)
	mux.HandleFunc("POST /revoke", o.revoke)
	mux.HandleFunc("GET /end_session", o.endSession)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		slow, drop, wait := o.take(FaultSlow), o.take(FaultUnavailable), o.slowWait
		o.mu.Unlock()
		if drop {
			closeUnanswered(w)
			return
		}
		if slow {
			if wait(r.Context()); r.Context().Err() != nil {
				// Returning would answer an empty 200, which a client that is just closing its connection can still read.
				closeUnanswered(w)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// closeUnanswered closes the request's connection without an answer.
func closeUnanswered(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			_ = c.Close()
			return
		}
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

// slowWait is FaultSlow's wait: 2 s, or until the client gives up.
func slowWait(ctx context.Context) {
	select {
	case <-time.After(2 * time.Second):
	case <-ctx.Done():
	}
}

func oidcJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (o *OIDC) discovery(w http.ResponseWriter, _ *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	iss := o.Issuer
	if o.take(FaultDiscoveryIssuer) {
		iss = o.OtherHost
	}
	algs := o.opt.ClientAssertionAlgs
	if algs == nil {
		algs = []string{"ES256", "EdDSA"}
	}
	d := map[string]any{
		"issuer":                                           iss,
		"authorization_endpoint":                           o.endpoint("/authorize"),
		"token_endpoint":                                   o.endpoint("/token"),
		"jwks_uri":                                         o.endpoint("/jwks"),
		"revocation_endpoint":                              o.endpoint("/revoke"),
		"response_types_supported":                         []string{"code"},
		"response_modes_supported":                         []string{"query", "form_post"},
		"subject_types_supported":                          []string{"public"},
		"id_token_signing_alg_values_supported":            []string{"ES256"},
		"code_challenge_methods_supported":                 []string{"S256"},
		"token_endpoint_auth_methods_supported":            []string{"client_secret_basic", "private_key_jwt"},
		"token_endpoint_auth_signing_alg_values_supported": algs,
		"scopes_supported":                                 []string{"openid", "email", "profile", "offline_access"},
		"claims_supported":                                 []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "azp", "email"},
		"authorization_response_iss_parameter_supported":   o.opt.IssParameter,
	}
	if !o.opt.NoEndSession {
		d["end_session_endpoint"] = o.endpoint("/end_session")
	}
	oidcJSON(w, http.StatusOK, d)
}

func jwkOf(k *ecdsa.PublicKey, kid string) (map[string]any, error) {
	b, err := k.Bytes() // 0x04 || X || Y, 32 bytes each on P-256
	if err != nil {
		return nil, err
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
		"x": base64.RawURLEncoding.EncodeToString(b[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(b[33:])}, nil
}

// JWKSRequests counts the JWKS requests the provider got.
func (o *OIDC) JWKSRequests() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.jwksN
}

// HoldJWKS makes the JWKS endpoint count each request and then wait, until release is called, before it answers: a
// test's view of the relying party while a key set fetch is under way.
func (o *OIDC) HoldJWKS() (release func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	hold := make(chan struct{})
	o.jwksHold = hold
	var once sync.Once
	return func() {
		once.Do(func() {
			o.mu.Lock()
			o.jwksHold = nil
			o.mu.Unlock()
			close(hold)
		})
	}
}

func (o *OIDC) jwks(w http.ResponseWriter, _ *http.Request) {
	o.mu.Lock()
	o.jwksN++
	if hold := o.jwksHold; hold != nil {
		o.mu.Unlock()
		<-hold
		o.mu.Lock()
	}
	defer o.mu.Unlock()
	switch {
	case o.take(FaultJWKSRedirect):
		w.Header().Set("Location", o.OtherHost+"/jwks")
		w.WriteHeader(http.StatusFound)
		return
	case o.take(FaultServerError):
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	keys := []map[string]any{}
	for _, k := range o.keys {
		j, err := jwkOf(&k.priv.PublicKey, k.kid)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		keys = append(keys, j)
	}
	oidcJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (o *OIDC) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	o.mu.Lock()
	defer o.mu.Unlock()
	c, ok := o.clients[q.Get("client_id")]
	redirect := q.Get("redirect_uri")
	if !ok || !slices.Contains(c.RedirectURIs, redirect) {
		http.Error(w, "unknown client or redirect_uri", http.StatusBadRequest)
		return
	}
	back := func(v url.Values) {
		v.Set("state", q.Get("state"))
		if o.opt.IssParameter {
			v.Set("iss", o.Issuer)
		}
		if o.take(FaultFormPost) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<form method="post" action="%s">`, html.EscapeString(redirect))
			for k := range v {
				fmt.Fprintf(w, `<input type="hidden" name="%s" value="%s">`, html.EscapeString(k), html.EscapeString(v.Get(k)))
			}
			fmt.Fprint(w, `</form>`)
			return
		}
		u, _ := url.Parse(redirect)
		u.RawQuery = v.Encode()
		w.Header().Set("Location", u.String())
		w.WriteHeader(http.StatusFound)
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		!slices.Contains(strings.Fields(q.Get("scope")), "openid") {
		back(url.Values{"error": {"invalid_request"}})
		return
	}
	var login OIDCLogin
	switch {
	case o.next != nil && o.next.ReuseSession:
		prev, had := o.sessions[o.next.Subject]
		if !had {
			prev = *o.next
		}
		login, o.next = prev, nil
	case o.next != nil:
		login, o.next = *o.next, nil
		if login.AuthTime.IsZero() {
			login.AuthTime = o.now()
		}
	case o.take(FaultSilentSignIn):
		for _, s := range o.sessions {
			login = s
			break
		}
	}
	if login.Subject == "" {
		back(url.Values{"error": {"login_required"}})
		return
	}
	o.sessions[login.Subject] = login
	code := randToken(24)
	o.codes[code] = oidcCode{client: c.ID, redirect: redirect, challenge: q.Get("code_challenge"),
		nonce: q.Get("nonce"), scope: q.Get("scope"), login: login, exp: o.now().Add(time.Minute)}
	back(url.Values{"code": {code}})
}

// clientAuth authenticates the token endpoint's caller by client_secret_basic or private_key_jwt.
func (o *OIDC) clientAuth(r *http.Request) (OIDCClient, error) {
	if id, secret, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		c, ok := o.clients[id]
		if !ok || c.Secret == "" || !hmac.Equal([]byte(c.Secret), []byte(secret)) {
			return OIDCClient{}, errors.New("bad client secret")
		}
		return c, nil
	}
	if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return OIDCClient{}, errors.New("no client authentication")
	}
	parts := strings.Split(r.PostForm.Get("client_assertion"), ".")
	if len(parts) != 3 {
		return OIDCClient{}, errors.New("malformed assertion")
	}
	var hdr struct{ Alg, Kid string }
	var cl struct {
		Iss, Sub, Jti string
		Aud           any
		Exp           int64
	}
	if decodeSeg(parts[0], &hdr) != nil || decodeSeg(parts[1], &cl) != nil {
		return OIDCClient{}, errors.New("malformed assertion")
	}
	c, ok := o.clients[cl.Iss]
	if !ok || cl.Sub != cl.Iss || c.PublicKey == nil || (c.KeyID != "" && hdr.Kid != c.KeyID) {
		return OIDCClient{}, errors.New("unknown client")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return OIDCClient{}, errors.New("malformed signature")
	}
	signed := []byte(parts[0] + "." + parts[1])
	switch k := c.PublicKey.(type) {
	case ed25519.PublicKey:
		ok = hdr.Alg == "EdDSA" && ed25519.Verify(k, signed, sig)
	case *ecdsa.PublicKey:
		h := sha256.Sum256(signed)
		ok = hdr.Alg == "ES256" && len(sig) == 64 &&
			ecdsa.Verify(k, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case *rsa.PublicKey:
		h := sha256.Sum256(signed)
		switch hdr.Alg {
		case "RS256":
			ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
		case "PS256":
			ok = rsa.VerifyPSS(k, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		default:
			ok = false
		}
	default:
		ok = false
	}
	auds := audList(cl.Aud)
	if !ok || (!slices.Contains(auds, o.endpoint("/token")) && !slices.Contains(auds, o.Issuer)) ||
		cl.Exp < o.now().Unix() || cl.Jti == "" || o.used[cl.Jti] {
		return OIDCClient{}, errors.New("bad client assertion")
	}
	o.used[cl.Jti] = true
	return c, nil
}

// ClientPublicKey reads a relying party's public client key from its JWK (OKP Ed25519, EC P-256 or RSA), as a test
// registers the key kelso made or imported.
func ClientPublicKey(jwk []byte) (crypto.PublicKey, error) {
	var j struct{ Kty, Crv, X, Y, N, E string }
	if err := json.Unmarshal(jwk, &j); err != nil {
		return nil, err
	}
	dec := base64.RawURLEncoding.DecodeString
	switch j.Kty {
	case "OKP":
		x, err := dec(j.X)
		if err != nil || j.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("fakes: bad OKP key")
		}
		return ed25519.PublicKey(x), nil
	case "EC":
		x, err1 := dec(j.X)
		y, err2 := dec(j.Y)
		if err1 != nil || err2 != nil || j.Crv != "P-256" {
			return nil, errors.New("fakes: bad EC key")
		}
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	case "RSA":
		n, err1 := dec(j.N)
		e, err2 := dec(j.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("fakes: bad RSA key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	}
	return nil, errors.New("fakes: unknown key type " + j.Kty)
}

func audList(a any) []string {
	switch v := a.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func decodeSeg(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (o *OIDC) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oidcJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.take(FaultServerError) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	c, err := o.clientAuth(r)
	if err != nil {
		oidcJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client", "error_description": err.Error()})
		return
	}
	bad := func() { oidcJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"}) }
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		code := r.PostForm.Get("code")
		ac, ok := o.codes[code]
		delete(o.codes, code)
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || ac.client != c.ID || ac.redirect != r.PostForm.Get("redirect_uri") || o.now().After(ac.exp) ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != ac.challenge {
			bad()
			return
		}
		idt, err := o.idToken(c, ac.login, ac.nonce)
		if err != nil {
			oidcJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		resp := map[string]any{"access_token": randToken(24), "token_type": "Bearer", "expires_in": 300,
			"id_token": idt}
		if slices.Contains(strings.Fields(ac.scope), "offline_access") {
			rt := randToken(24)
			o.refresh[rt] = oidcRefresh{client: c.ID, scope: ac.scope, login: ac.login}
			resp["refresh_token"] = rt
		}
		oidcJSON(w, http.StatusOK, resp)
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		if f := o.onRefresh; f != nil {
			o.onRefresh = nil
			f()
		}
		if r := o.refuse; r != nil {
			o.refuse = nil
			if r.retryAfter != "" {
				w.Header().Set("Retry-After", r.retryAfter)
			}
			oidcJSON(w, r.status, map[string]string{"error": r.code, "error_description": "refused by the test"})
			return
		}
		rf, ok := o.refresh[rt]
		if !ok || rf.revoked || rf.client != c.ID || o.take(FaultInvalidGrant) {
			bad()
			return
		}
		login := rf.login
		if o.take(FaultOtherSubOnRefresh) {
			login.Subject += "-other"
		}
		idt, err := o.idToken(c, login, "")
		if err != nil {
			oidcJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
		oidcJSON(w, http.StatusOK, map[string]any{"access_token": randToken(24), "token_type": "Bearer",
			"expires_in": 300, "refresh_token": rt, "id_token": idt})
	default:
		oidcJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (o *OIDC) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, err := o.clientAuth(r); err != nil {
		oidcJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if rf, ok := o.refresh[r.PostForm.Get("token")]; ok {
		rf.revoked = true
		o.refresh[r.PostForm.Get("token")] = rf
	}
	w.WriteHeader(http.StatusOK)
}

func (o *OIDC) endSession(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	o.mu.Lock()
	defer o.mu.Unlock()
	if parts := strings.Split(q.Get("id_token_hint"), "."); len(parts) == 3 {
		var cl struct{ Sub string }
		if decodeSeg(parts[1], &cl) == nil {
			delete(o.sessions, cl.Sub)
		}
	}
	if u := q.Get("post_logout_redirect_uri"); u != "" {
		pu, err := url.Parse(u)
		if err == nil {
			v := pu.Query()
			if st := q.Get("state"); st != "" {
				v.Set("state", st)
			}
			pu.RawQuery = v.Encode()
			w.Header().Set("Location", pu.String())
			w.WriteHeader(http.StatusFound)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// idToken builds and signs an ID token, applying the queued token faults.
func (o *OIDC) idToken(c OIDCClient, l OIDCLogin, nonce string) (string, error) {
	now := o.now()
	cl := map[string]any{"iss": o.Issuer, "sub": l.Subject, "aud": c.ID, "iat": now.Unix(),
		"exp": now.Add(o.opt.Lifetime).Unix(), "auth_time": l.AuthTime.Unix()}
	if nonce != "" {
		cl["nonce"] = nonce
	}
	if l.ACR != "" {
		cl["acr"] = l.ACR
	}
	if len(l.AMR) > 0 {
		cl["amr"] = l.AMR
	}
	if l.Email != "" {
		cl["email"], cl["email_verified"] = l.Email, true
	}
	switch {
	case o.take(FaultWrongNonce):
		cl["nonce"] = randToken(12)
	case o.take(FaultWrongAud):
		cl["aud"] = "other-client"
	case o.take(FaultAudWithAzp):
		cl["aud"], cl["azp"] = []string{c.ID, "other-client"}, "other-client"
	case o.take(FaultAudsNoAzp):
		cl["aud"] = []string{c.ID, "other-client"}
	case o.take(FaultWrongAzp):
		cl["azp"] = "other-client"
	case o.take(FaultWrongIss):
		cl["iss"] = o.OtherHost
	case o.take(FaultNoAuthTime):
		delete(cl, "auth_time")
	case o.take(FaultStaleAuthTime):
		cl["auth_time"] = now.Add(-time.Hour).Unix()
	case o.take(FaultFutureAuthTime):
		cl["auth_time"] = now.Add(time.Hour).Unix()
	case o.take(FaultNoIat):
		delete(cl, "iat")
	case o.take(FaultStaleIat):
		cl["iat"] = now.Add(-time.Hour).Unix()
	case o.take(FaultFutureIat):
		cl["iat"] = now.Add(time.Hour).Unix()
	}
	key := o.keys[0]
	switch {
	case o.take(FaultAlgNone):
		return jwsNone(cl), nil
	case o.take(FaultHS256):
		return jwsHS256(cl, []byte(c.Secret)), nil
	case o.take(FaultUnknownKid):
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		key = oidcKey{kid: randToken(8), priv: k}
	case o.take(FaultMixUp):
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		key = oidcKey{kid: key.kid, priv: k}
		cl["iss"] = "https://mix-up.invalid"
	}
	return jwsES256(cl, key)
}

func seg(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func jwsES256(cl map[string]any, k oidcKey) (string, error) {
	return jwsES256Typ(cl, k, "JWT")
}

// jwsES256Typ is jwsES256 with the header's typ ("" leaves it out).
func jwsES256Typ(cl map[string]any, k oidcKey, typ string) (string, error) {
	h := map[string]string{"alg": "ES256", "kid": k.kid}
	if typ != "" {
		h["typ"] = typ
	}
	in := seg(h) + "." + seg(cl)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		return "", err
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return in + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func jwsNone(cl map[string]any) string {
	return seg(map[string]string{"alg": "none", "typ": "JWT"}) + "." + seg(cl) + "."
}

func jwsHS256(cl map[string]any, key []byte) string {
	in := seg(map[string]string{"alg": "HS256", "typ": "JWT"}) + "." + seg(cl)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// SignClientAssertion makes a private_key_jwt client assertion for tests (ES256 with an *ecdsa.PrivateKey, EdDSA
// with an ed25519.PrivateKey).
func SignClientAssertion(clientID, aud string, key crypto.Signer, now time.Time) (string, error) {
	cl := map[string]any{"iss": clientID, "sub": clientID, "aud": aud, "jti": randToken(12),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		in := seg(map[string]string{"alg": "EdDSA", "typ": "JWT"}) + "." + seg(cl)
		return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(k, []byte(in))), nil
	case *ecdsa.PrivateKey:
		return jwsES256(cl, oidcKey{kid: "client", priv: k})
	}
	return "", errors.New("fakes: unsupported client key")
}
