package kelso

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
)

// Resources a token can be issued for (RFC 8707). Each has its own audience.
const (
	ResourceAPI = "/v1"
	ResourceMCP = "/mcp"
)

// DefaultClientID is the OAuth client id of the kelso CLI and the SDK's default.
const DefaultClientID = "kelso-cli"

// ClientHeader names the client on every request. The gateway's CSRF check requires it on a state-changing request
// without an Authorization header (the OAuth token and device endpoints): a cross-site form can't set it.
const ClientHeader = "Kelso-Client"

// DefaultClientName is the ClientHeader value when Config.ClientName is empty.
const DefaultClientName = "sdk-go"

// clientName is what the gateway accepts as a ClientHeader value.
var clientName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// maxReplayBody bounds the request body a Transport buffers so it can resend after a nonce or refresh challenge.
const maxReplayBody = 8 << 20

// Config configures a Client.
type Config struct {
	// BaseURL is the gateway origin, e.g. "https://kelso.example.org". A path prefix is allowed.
	BaseURL string
	// HTTPClient sends the requests (TLS settings, timeouts); http.DefaultClient's transport when nil.
	HTTPClient *http.Client
	// Key is the DPoP key every token is bound to. Required.
	Key *dpop.Key
	// Tokens persists the tokens. Required for authenticated calls.
	Tokens TokenStore
	// ClientID is the OAuth client id; DefaultClientID when empty.
	ClientID string
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// UserAgent is sent on every request when set.
	UserAgent string
	// ClientName is the ClientHeader value: [a-z][a-z0-9-]{0,31}, DefaultClientName when empty.
	ClientName string
}

// Client talks to one gateway with DPoP-bound tokens (05 DPoP). It is safe for concurrent use.
type Client struct {
	base     *url.URL
	hc       *http.Client
	oauth    *http.Client // hc without redirects: OAuth requests carry credentials in their bodies
	key      *dpop.Key
	store    TokenStore
	clientID string
	now      func() time.Time
	ua       string
	name     string

	mu     sync.Mutex
	nonces map[string]string // by endpoint class: "as" (token endpoint) or a resource
	cache  map[string]AccessToken

	lockWait time.Duration // for upkeep
	grace    time.Duration // renewalGrace, but in a test
	// Upkeep of the login (KeepLogin): whether it is on, whom to tell, the running one, and the last start noted here.
	keep    bool
	lost    func(error)
	keeping chan struct{}
	noted   LoginRenewal
}

// New returns a client. It doesn't contact the gateway.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("kelso: base URL must be an http(s) origin with an optional path")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, errors.New("kelso: plain http is allowed only for loopback addresses")
	}
	if cfg.Key == nil {
		return nil, errors.New("kelso: a DPoP key is required")
	}
	name := cfg.ClientName
	if name == "" {
		name = DefaultClientName
	}
	if !clientName.MatchString(name) {
		return nil, errors.New("kelso: client name must match [a-z][a-z0-9-]{0,31}")
	}
	c := &Client{
		base:     u,
		hc:       cfg.HTTPClient,
		key:      cfg.Key,
		store:    cfg.Tokens,
		clientID: cfg.ClientID,
		now:      cfg.Now,
		ua:       cfg.UserAgent,
		name:     name,
		lockWait: 5 * time.Second,
		grace:    renewalGrace,
		nonces:   map[string]string{},
		cache:    map[string]AccessToken{},
	}
	if c.hc == nil {
		c.hc = &http.Client{Timeout: 2 * time.Minute}
	}
	oauth := *c.hc
	oauth.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.oauth = &oauth
	if c.clientID == "" {
		c.clientID = DefaultClientID
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasPrefix(host, "127.")
}

// BaseURL returns the gateway base URL without a trailing slash.
func (c *Client) BaseURL() string { return c.base.String() }

// ResourceURI returns the absolute resource identifier for ResourceAPI or ResourceMCP.
func (c *Client) ResourceURI(resource string) string { return c.BaseURL() + resource }

// Key returns the client's DPoP key.
func (c *Client) Key() *dpop.Key { return c.key }

// endpoint returns the absolute URL of a gateway path.
func (c *Client) endpoint(path string) string { return c.BaseURL() + path }

// HTTPClient returns an *http.Client that authenticates every request with an access token for resource
// (ResourceAPI or ResourceMCP) and a fresh DPoP proof. It answers use_dpop_nonce challenges and refreshes an expired
// or rejected token once per request.
func (c *Client) HTTPClient(resource string) *http.Client {
	base := c.hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	return &http.Client{
		Transport:     &Transport{c: c, resource: resource, base: base},
		Timeout:       c.hc.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// AdminHTTPClient is HTTPClient for the requests that need the top level (admin areas, deciding approvals): it
// uses the top-level token from a `kelso login --admin` code flow while it is valid, and the login's own token
// otherwise (the gateway then answers insufficient_scope).
func (c *Client) AdminHTTPClient(resource string) *http.Client {
	hc := c.HTTPClient(resource)
	hc.Transport.(*Transport).top = true
	return hc
}

// API returns the generated client for the /v1 API, authenticated with DPoP.
func (c *Client) API() *api.ClientWithResponses {
	cl, _ := api.NewClientWithResponses(c.BaseURL(), api.WithHTTPClient(c.HTTPClient(ResourceAPI)))
	return cl
}

// AdminAPI is API through AdminHTTPClient.
func (c *Client) AdminAPI() *api.ClientWithResponses {
	cl, _ := api.NewClientWithResponses(c.BaseURL(), api.WithHTTPClient(c.AdminHTTPClient(ResourceAPI)))
	return cl
}

// ErrOtherOrigin is returned for a request to another origin than the gateway: tokens and proofs go only there.
var ErrOtherOrigin = errors.New("kelso: request to another origin than the gateway")

// Transport is the http.RoundTripper behind HTTPClient.
type Transport struct {
	c        *Client
	resource string
	base     http.RoundTripper
	top      bool // use the top-level token while there is a valid one
}

// RoundTrip sends req with Authorization: DPoP and a DPoP proof. Requests to the OAuth and discovery endpoints go out
// without a token.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.EqualFold(req.URL.Scheme, t.c.base.Scheme) || !strings.EqualFold(req.URL.Host, t.c.base.Host) {
		return nil, ErrOtherOrigin
	}
	if t.unauthenticated(req.URL) {
		r := req.Clone(req.Context())
		t.c.decorate(r)
		return t.base.RoundTrip(r)
	}
	ctx := req.Context()
	var body []byte
	streamed := ctx.Value(streamKey{}) != nil && req.GetBody != nil // a staged upload (stages.go): replayed by GetBody
	if !streamed {
		var err error
		if body, err = snapshot(req); err != nil {
			return nil, err
		}
	}
	first := true
	force, nonceRetried, top := false, false, t.top
	for {
		at, usedTop, err := t.c.token(ctx, t.resource, force, top)
		if err != nil {
			return nil, err
		}
		r := req.Clone(ctx)
		if streamed && !first {
			b, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			r.Body = b
		}
		first = false
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			r.ContentLength = int64(len(body))
		}
		t.c.decorate(r)
		proof, err := t.c.key.Proof(r.Method, r.URL, at.Token, t.c.nonce(t.resource), t.c.now())
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "DPoP "+at.Token)
		r.Header.Set("DPoP", proof)
		resp, err := t.base.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			t.c.setNonce(t.resource, n)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			return resp, nil
		}
		challenge := dpopError(resp.Header)
		switch {
		case challenge == "use_dpop_nonce" && !nonceRetried && resp.Header.Get("DPoP-Nonce") != "":
			nonceRetried = true
		case challenge == "invalid_token" && usedTop:
			t.c.dropTop(ctx, t.resource, at.Token) // revoked or expired early: back to the login's own token
			top = false
		case challenge == "invalid_token" && !force:
			force = true
		default:
			return resp, nil
		}
		drain(resp)
	}
}

func (t *Transport) unauthenticated(u *url.URL) bool {
	rel := strings.TrimPrefix(u.Path, t.c.base.Path)
	return strings.HasPrefix(rel, "/oauth2/") || strings.HasPrefix(rel, "/.well-known/") || strings.HasPrefix(rel, "/oauth/")
}

func (c *Client) decorate(r *http.Request) {
	r.Header.Set(ClientHeader, c.name)
	if c.ua != "" {
		r.Header.Set("User-Agent", c.ua)
	}
}

// snapshot buffers the request body so it can be replayed. It returns nil for a request without a body.
func snapshot(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	defer req.Body.Close()
	b, err := io.ReadAll(io.LimitReader(req.Body, maxReplayBody+1))
	if err != nil {
		return nil, fmt.Errorf("kelso: read request body: %w", err)
	}
	if len(b) > maxReplayBody {
		return nil, errors.New("kelso: request body too large")
	}
	return b, nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody))
	_ = resp.Body.Close()
}

// dpopError returns the error parameter of a DPoP (or Bearer) WWW-Authenticate challenge.
func dpopError(h http.Header) string {
	for _, v := range h.Values("WWW-Authenticate") {
		scheme, params, _ := strings.Cut(strings.TrimSpace(v), " ")
		if !strings.EqualFold(scheme, "DPoP") && !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		for _, p := range splitParams(params) {
			k, val, ok := strings.Cut(p, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "error") {
				return strings.Trim(strings.TrimSpace(val), `"`)
			}
		}
	}
	return ""
}

// splitParams splits auth-params on commas outside quoted strings.
func splitParams(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"':
			quoted = !quoted
			cur.WriteByte(ch)
		case ch == '\\' && quoted && i+1 < len(s):
			cur.WriteByte(ch)
			cur.WriteByte(s[i+1])
			i++
		case ch == ',' && !quoted:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	return append(out, cur.String())
}

func (c *Client) nonce(class string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nonces[class]
}

func (c *Client) setNonce(class, n string) {
	if len(n) > 512 {
		return
	}
	c.mu.Lock()
	c.nonces[class] = n
	c.mu.Unlock()
}

// HasTopLevel reports whether a top-level token for resource is stored and still valid (see AdminHTTPClient).
func (c *Client) HasTopLevel(ctx context.Context, resource string) bool {
	_, ok := c.topToken(ctx, resource)
	return ok
}

// topSlot prefixes a resource in the token cache for its top-level token.
const topSlot = "top:"

// token returns the top-level token for resource when top is set and one is valid (usedTop), and accessToken
// otherwise.
func (c *Client) token(ctx context.Context, resource string, force, top bool) (AccessToken, bool, error) {
	if top {
		if a, ok := c.topToken(ctx, resource); ok {
			return a, true, nil
		}
	}
	a, err := c.accessToken(ctx, resource, force)
	return a, false, err
}

// topToken returns the top-level token for resource if one is still valid. A session longer than its access token
// (TopRefresh) is refreshed when the token expired; the top level ends with the session, when the gateway refuses
// the refresh.
func (c *Client) topToken(ctx context.Context, resource string) (AccessToken, bool) {
	now := c.now()
	c.mu.Lock()
	cached, ok := c.cache[topSlot+resource]
	c.mu.Unlock()
	if ok && cached.valid(now) {
		return cached, true
	}
	if c.store == nil {
		return AccessToken{}, false
	}
	t, err := c.store.Load(ctx)
	if err != nil || t == nil {
		return AccessToken{}, false
	}
	a, ok := t.Top[resource]
	if !ok || !a.valid(now) {
		if t.TopRefresh[resource] == "" {
			return AccessToken{}, false
		}
		if a, ok = c.refreshTop(ctx, resource); !ok {
			return AccessToken{}, false
		}
	}
	c.mu.Lock()
	c.cache[topSlot+resource] = a
	c.mu.Unlock()
	return a, true
}

// refreshTop refreshes the top-level session for resource under the store's lock. A refusal (the session ended or
// was revoked) forgets it; any other failure leaves it for the next call.
func (c *Client) refreshTop(ctx context.Context, resource string) (AccessToken, bool) {
	var out AccessToken
	err := c.store.Update(ctx, func(t *Tokens) (*Tokens, error) {
		if t == nil {
			return nil, ErrSignedOut
		}
		// Another process may have refreshed while we waited for the lock.
		if a, ok := t.Top[resource]; ok && a.valid(c.now()) {
			out = a
			return t, nil
		}
		rt := t.TopRefresh[resource]
		if rt == "" {
			return t, nil
		}
		tr, err := c.renew(ctx, rt, resource)
		var oe *OAuthError
		if errors.As(err, &oe) && oe.Code == "invalid_grant" {
			nt := t.clone()
			delete(nt.Top, resource)
			delete(nt.TopRefresh, resource)
			return nt, nil
		}
		if err != nil {
			return nil, err
		}
		nt := t.clone()
		if nt.Top == nil {
			nt.Top = map[string]AccessToken{}
		}
		nt.Top[resource] = tr.Access
		if tr.Refresh != "" {
			nt.TopRefresh[resource] = tr.Refresh
		}
		out = tr.Access
		return nt, nil
	})
	return out, err == nil && out.valid(c.now())
}

// dropTop forgets the top-level token for resource if it is still rejected, the gateway having refused it.
func (c *Client) dropTop(ctx context.Context, resource, rejected string) {
	c.mu.Lock()
	if c.cache[topSlot+resource].Token == rejected {
		delete(c.cache, topSlot+resource)
	}
	c.mu.Unlock()
	if c.store == nil {
		return
	}
	_ = c.store.Update(ctx, func(t *Tokens) (*Tokens, error) {
		if t == nil || t.Top[resource].Token != rejected {
			return t, nil
		}
		nt := t.clone()
		delete(nt.Top, resource)
		return nt, nil
	})
}

// accessToken returns a valid access token for resource, refreshing it when it expired or force is set.
func (c *Client) accessToken(ctx context.Context, resource string, force bool) (AccessToken, error) {
	now := c.now()
	c.mu.Lock()
	cached, ok := c.cache[resource]
	c.mu.Unlock()
	if ok && !force && cached.valid(now) {
		return cached, nil
	}
	if c.store == nil {
		return AccessToken{}, ErrSignedOut
	}
	var out AccessToken
	exchange := false // the login's family doesn't serve resource: exchange for a family that does
	exchanged, givenUp := false, false
	err := c.store.Update(ctx, func(t *Tokens) (*Tokens, error) {
		if t == nil {
			return nil, ErrSignedOut
		}
		// Another process may have refreshed while we waited for the lock: use its token unless ours was rejected.
		if a, ok := t.Access[resource]; ok && a.valid(c.now()) && (!force || a.Token != cached.Token) {
			out = a
			return t, nil
		}
		if rt, ok := t.Exchanged[resource]; ok {
			tr, err := c.renew(ctx, rt, resource)
			var oe *OAuthError
			if errors.As(err, &oe) && oe.Code == "invalid_grant" {
				// The exchanged family ended (expired, or revoked on its own): exchange again from the login.
				nt := t.clone()
				delete(nt.Exchanged, resource)
				delete(nt.Access, resource)
				exchange = true
				return nt, nil
			}
			if err != nil {
				return nil, err
			}
			nt := t.clone()
			if tr.Refresh != "" {
				nt.Exchanged[resource] = tr.Refresh
			}
			nt.setAccess(resource, tr.Access)
			out, exchanged = tr.Access, true
			return nt, nil
		}
		if t.Refresh == "" {
			return nil, ErrSignedOut
		}
		// A renewal for a request isn't noted as upkeep's is (keepLogin): after a lost answer the next request sends the same
		// token again. That often helps, because the first try may never have arrived, and the alternative is a new sign-in.
		// But if it did arrive, a late retry is reuse, which ends the exchanged tokens and the login's agents too. So a token
		// that upkeep gave up is not sent for a request either.
		if _, over := c.renewalNoted(t); over {
			if t.LoginRenewal.GivenUp {
				return nil, ErrLoginLost
			}
			nt := t.clone()
			nt.LoginRenewal.GivenUp, givenUp = true, true
			return nt, nil
		}
		tr, err := c.renew(ctx, t.Refresh, resource)
		if err != nil {
			var oe *OAuthError
			if errors.As(err, &oe) && oe.Code == "invalid_grant" {
				return nil, signedOut(oe)
			}
			if errors.As(err, &oe) && oe.Code == "invalid_target" && resource != ResourceAPI {
				exchange = true
				return t, nil
			}
			return nil, err
		}
		nt := t.clone()
		nt.LoginRenewal = nil
		if tr.Refresh != "" {
			nt.Refresh = tr.Refresh
		}
		nt.setAccess(resource, tr.Access)
		if tr.Session != "" {
			nt.Session = tr.Session
		}
		out = tr.Access
		return nt, nil
	})
	if err == nil && givenUp { // stored now; the next look refuses
		return c.accessToken(ctx, resource, force)
	}
	if err == nil && exchange {
		out, err = c.exchangeResource(ctx, resource)
	}
	if err != nil {
		return AccessToken{}, err
	}
	c.mu.Lock()
	c.cache[resource] = out
	c.mu.Unlock()
	if exchanged {
		c.startUpkeep(ctx)
	}
	return out, nil
}

// loginRenewal is how old the login's own refresh token may get while only exchanged ones are renewed. It runs out after
// 30 days without use.
const loginRenewal = 7 * 24 * time.Hour

// KeepLogin makes c renew the login's own refresh token too, once a week, beside a renewal of an exchanged token. A
// long-lived client that uses one exchanged resource only, such as `kelso mcp`, would otherwise lose the login's other
// scopes after 30 days. It runs in the background, one at a time, and delays no request. A program that ends right away
// should leave it off: ending in the middle of a renewal can cost the login.
//
// lost, when set, is called with ErrLoginLost, from another goroutine and at most once per login, however many processes
// share its token store: the login's own refresh token couldn't be renewed. Exchanged tokens go on, and the user signs in
// again for the rest.
//
// stop ends the upkeep and waits for a renewal that is running, 20 seconds at most. Call it before the program ends.
func (c *Client) KeepLogin(lost func(error)) (stop func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keep, c.lost = true, lost
	return func() {
		c.mu.Lock()
		c.keep = false
		running := c.keeping
		c.mu.Unlock()
		if running != nil {
			<-running
		}
	}
}

// startUpkeep runs keepLogin in the background, unless it is off or running.
func (c *Client) startUpkeep(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.keep || c.keeping != nil {
		return
	}
	done := make(chan struct{})
	c.keeping = done
	lost := c.lost
	go func() {
		defer func() {
			c.mu.Lock()
			c.keeping = nil
			c.mu.Unlock()
			close(done)
		}()
		c.keepLogin(context.WithoutCancel(ctx), lost)
	}()
}

// keepLogin is the upkeep of KeepLogin. It must not cost a login that works. A renewal whose answer is lost may have used
// the token up, and using it again later is reuse, which ends the exchanged families and the login's agents too. So the
// start is in the store before anything is sent (LoginRenewal), and after a lost answer that token is given up for good.
func (c *Client) keepLogin(ctx context.Context, tell func(error)) {
	noteCtx, cancel := context.WithTimeout(ctx, c.lockWait) // for the first look and the note together
	defer cancel()
	if t, err := c.store.Load(noteCtx); err != nil || !t.loginDue(c.now()) {
		return
	}
	var start LoginRenewal
	send, lost := false, false
	err := c.store.Update(noteCtx, func(t *Tokens) (*Tokens, error) {
		if !t.loginDue(c.now()) { // another process renewed it, or signed out
			return t, nil
		}
		nt := t.clone()
		switch noted, over := c.renewalNoted(t); {
		case !noted:
			send = true
			start = LoginRenewal{Token: tokenHash(t.Refresh), Started: c.now()}
			nt.LoginRenewal = &start
		case over:
			nt.LoginRenewal.GivenUp = true
			if !t.LoginRenewal.Told && tell != nil {
				lost = true
				nt.LoginRenewal.Told = true
			}
		}
		return nt, nil
	})
	if err != nil {
		return
	}
	if lost {
		tell(ErrLoginLost)
	}
	if send {
		c.mu.Lock()
		c.noted = start
		c.mu.Unlock()
		sendCtx, cancel := context.WithTimeout(ctx, 2*c.lockWait)
		defer cancel()
		// An error leaves the note of the start: also when the new tokens couldn't be saved.
		_ = c.store.Update(sendCtx, c.sendLoginRenewal(ctx, start))
	}
}

// sendLoginRenewal sends the renewal that start notes, unless waiting for the store took too long. Only who noted it sends
// it. It holds the store's lock meanwhile, so that a sign-out comes before it or sees its result.
func (c *Client) sendLoginRenewal(ctx context.Context, start LoginRenewal) func(*Tokens) (*Tokens, error) {
	return func(t *Tokens) (*Tokens, error) {
		if !t.loginDue(c.now()) {
			return t, nil
		}
		if noted, over := c.renewalNoted(t); !noted || over || !t.LoginRenewal.Started.Equal(start.Started) {
			return t, nil
		}
		// Once: a gateway that restarted, or another instance of it, doesn't know the answer it lost and takes even an
		// immediate repeat for reuse. A request that needs the login may still repeat it (accessToken).
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tr, err := c.refresh(ctx, t.Refresh, ResourceAPI)
		nt := t.clone()
		var oe *OAuthError
		switch {
		case err == nil:
			if tr.Refresh != "" {
				nt.Refresh = tr.Refresh
			}
			nt.setAccess(ResourceAPI, tr.Access)
			if tr.Session != "" {
				nt.Session = tr.Session
			}
			nt.LoginRenewal = nil
		case outcomeUnknown(err): // the token may be used up: the note stays
		case errors.As(err, &oe) && oe.Code == "invalid_grant":
			nt.LoginRenewal.GivenUp = true
		default:
			nt.LoginRenewal = nil // nothing was decided or sent
		}
		return nt, nil
	}
}

// renewalNoted reports whether upkeep noted a renewal of t's current refresh token that has no answer, and whether it is
// over: that token isn't sent anymore. Who finds it over stores that (GivenUp), so that a clock set back later doesn't
// open it again. What remains is a clock set back together with a restart before anybody found it over: then the time on
// the note is all there is.
func (c *Client) renewalNoted(t *Tokens) (noted, over bool) {
	n := t.LoginRenewal
	if n == nil || n.Token != tokenHash(t.Refresh) {
		return false, false
	}
	now := c.now()
	c.mu.Lock()
	own := c.noted // its time has this process's monotonic clock, which a store may drop
	c.mu.Unlock()
	return true, n.GivenUp || now.Before(n.Started) || now.Sub(n.Started) >= repeatWindow ||
		own.Token == n.Token && now.Sub(own.Started) >= repeatWindow
}

// outcomeUnknown reports whether a token request that failed may have been carried out.
func outcomeUnknown(err error) bool {
	var oe *OAuthError
	var op *net.OpError
	switch {
	case err == nil:
		return false
	case errors.As(err, &oe):
		return oe.Status >= 500
	case errors.As(err, &op) && op.Op == "dial": // no connection, so nothing was sent
		return false
	}
	return true
}

// renewalGrace is how long a renewal whose token was sent goes on once whoever asked for it is gone.
const renewalGrace = 10 * time.Second

// renew is refresh for a request, which may be cancelled at any moment. Once the token was sent, the gateway may have used
// it up, and sending it again later is reuse, which ends the login: such a renewal is finished, for the store to save. One
// that has sent nothing yet, for want of a connection, ends with its request.
func (c *Client) renew(ctx context.Context, rt, resource string) (*tokenResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	going, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	r := &renewal{asked: ctx, cancel: cancel, grace: c.grace}
	defer context.AfterFunc(ctx, r.left)()
	return c.refresh(context.WithValue(going, renewalKey{}, r), rt, resource)
}

type renewalKey struct{}

// renewal decides for a renewal whose request was cancelled whether it still goes on.
type renewal struct {
	asked  context.Context // the request's, which the renewal may outlive
	cancel func()
	grace  time.Duration

	mu   sync.Mutex
	sent bool // the token request in hand has begun to send its body, which holds the token
}

// left is called when the request is cancelled.
func (r *renewal) left() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sent {
		time.AfterFunc(r.grace, r.cancel)
	} else {
		r.cancel()
	}
}

// guard makes req send its body only while the request that asked still waits. It is called for each attempt: one that
// the gateway answered with a nonce has used nothing up.
func (r *renewal) guard(req *http.Request) {
	r.mu.Lock()
	r.sent = false
	r.mu.Unlock()
	body, get := req.Body, req.GetBody
	req.Body = &guardedBody{body, r}
	req.GetBody = func() (io.ReadCloser, error) {
		b, err := get()
		return &guardedBody{b, r}, err
	}
}

type guardedBody struct {
	io.ReadCloser
	r *renewal
}

func (b *guardedBody) Read(p []byte) (int, error) {
	b.r.mu.Lock()
	if err := b.r.asked.Err(); err != nil && !b.r.sent {
		b.r.mu.Unlock()
		return 0, err
	}
	b.r.sent = true
	b.r.mu.Unlock()
	return b.ReadCloser.Read(p)
}

// refresh redeems a refresh token for an access token for resource.
func (c *Client) refresh(ctx context.Context, rt, resource string) (*tokenResult, error) {
	return c.tokenRequest(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
		"client_id":     {c.clientID},
		"resource":      {c.ResourceURI(resource)},
	})
}

// exchangeResource exchanges the login's /v1 access token for a family for resource, for the same principal and key
// (05 Resource exchange), and keeps that family's refresh token beside the login's.
func (c *Client) exchangeResource(ctx context.Context, resource string) (AccessToken, error) {
	subject, err := c.accessToken(ctx, ResourceAPI, false)
	if err != nil {
		return AccessToken{}, err
	}
	if !strings.EqualFold(subject.Type, "DPoP") {
		return AccessToken{}, errors.New("kelso: this login is not key-bound and can't be exchanged for " + resource)
	}
	tr, err := c.tokenRequestProved(ctx, url.Values{
		"grant_type":         {GrantTokenExchange},
		"subject_token":      {subject.Token},
		"subject_token_type": {TokenTypeAccessToken},
		"resource":           {c.ResourceURI(resource)},
		"client_id":          {c.clientID},
	}, c.key, subject.Token)
	if err != nil {
		return AccessToken{}, err
	}
	err = c.store.Update(ctx, func(t *Tokens) (*Tokens, error) {
		if t == nil {
			return nil, ErrSignedOut // signed out meanwhile
		}
		nt := t.clone()
		nt.setAccess(resource, tr.Access)
		if tr.Refresh != "" {
			if nt.Exchanged == nil {
				nt.Exchanged = map[string]string{}
			}
			nt.Exchanged[resource] = tr.Refresh
		}
		return nt, nil
	})
	if err != nil {
		return AccessToken{}, err
	}
	return tr.Access, nil
}
