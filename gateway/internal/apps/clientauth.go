package apps

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/netguard"
)

// JWKS URL fetching and caching.
const (
	jwksTTL          = core.AppKeySetLifetime // a fetched key set is used this long
	jwksRefetchEvery = time.Minute            // at most one refetch per app and URL in this interval (unknown kid)
	jwksFetchTimeout = 10 * time.Second       // the whole fetch
	jwksMaxBody      = 16 << 10
)

// errFetch is every failure to fetch a JWKS URL; its text names no value from the response.
var errFetch = errors.New("apps: the JWKS URL could not be fetched")

// guardedClient is the default JWKS client: SSRF-guarded (no private or forbidden addresses unless the host is
// allowed, resolver pinning, no proxy), no redirects, a short timeout.
func guardedClient(allowPrivate []string) *http.Client {
	d := &netguard.Dialer{AllowPrivate: allowPrivate}
	return &http.Client{Transport: netguard.NewTransport(d), CheckRedirect: netguard.RedirectPolicy(nil),
		Timeout: jwksFetchTimeout}
}

// checkJWKSURL accepts only netguard's strict https URL form, without a query (which could carry a secret).
func checkJWKSURL(raw string) error {
	t, err := netguard.ParseURL(raw)
	if err != nil || t.String() != raw {
		return kelso.New(problem.InvalidInput, "jwks_url must be a normalised https URL")
	}
	return nil
}

type cacheKey struct {
	wsp core.WorkspaceID
	app core.AppID
	url string
}

type cached struct {
	mu       sync.Mutex // guards the fields; never held during a fetch
	keys     tokens.ClientKeys
	fetched  time.Time     // zero: never fetched successfully
	tried    time.Time     // the last fetch's start; reset when that fetch was cancelled
	inflight chan struct{} // closed when the running fetch ends; nil when none runs
	lastErr  error         // the last fetch's error
}

// keyCache holds fetched key sets per (workspace, app, URL); a changed URL is a new entry. It also remembers, per
// entry, the digest of the last set this instance saw logged (app.keys_seen).
type keyCache struct {
	hc    *http.Client
	clock core.Clock
	mu    sync.Mutex
	m     map[cacheKey]*cached
	seen  map[cacheKey]string
}

func newKeyCache(hc *http.Client, clock core.Clock) *keyCache {
	return &keyCache{hc: hc, clock: clock, m: map[cacheKey]*cached{}, seen: map[cacheKey]string{}}
}

// logged reports whether this instance saw the set with digest logged for k.
func (c *keyCache) logged(k cacheKey, digest string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen[k] == digest
}

// setLogged records that the set with digest is logged for k.
func (c *keyCache) setLogged(k cacheKey, digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen[k] = digest
}

// get returns the key set for k. A fresh set (fetched within jwksTTL) is returned as is unless refresh asks for a
// refetch; a refetch happens at most once per jwksRefetchEvery, and in between the latest set is returned. ok is
// false when no set fetched within jwksTTL is held: a stale set is never used, so a failing URL fails closed.
//
// No lock is held during the fetch: while one runs, a caller holding a fresh set goes on with it, and only a caller
// with no fresh set waits for the fetch, so a slow key host can't stall the app's authentications with cached keys.
//
// The fetch runs on its own, detached from the request that started it (context.WithoutCancel, bounded by
// jwksFetchTimeout): a caller who drops its connection mid-fetch only stops waiting, so an unauthenticated client
// can't cancel the fetch and leave the app without keys for jwksRefetchEvery. A fetch cancelled anyway doesn't
// count as tried.
func (c *keyCache) get(ctx context.Context, k cacheKey, refresh bool) (keys tokens.ClientKeys, ok bool, err error) {
	c.mu.Lock()
	e := c.m[k]
	if e == nil {
		e = &cached{}
		c.m[k] = e
	}
	c.mu.Unlock()

	for {
		e.mu.Lock()
		now := c.clock.Now()
		fresh := !e.fetched.IsZero() && now.Sub(e.fetched) < jwksTTL
		if e.inflight != nil && !fresh {
			ch := e.inflight
			e.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return tokens.ClientKeys{}, false, ctx.Err()
			}
		}
		recent := !e.tried.IsZero() && now.Sub(e.tried) < jwksRefetchEvery
		if (fresh && !refresh) || recent || e.inflight != nil {
			keys := e.keys
			e.mu.Unlock()
			return keys, fresh, nil
		}
		e.tried = now
		ch := make(chan struct{})
		e.inflight = ch
		e.mu.Unlock()

		go c.fetch(context.WithoutCancel(ctx), k, e, ch, now)
		select {
		case <-ch:
		case <-ctx.Done():
			return tokens.ClientKeys{}, false, ctx.Err()
		}
		e.mu.Lock()
		keys, err = e.keys, e.lastErr
		fresh = !e.fetched.IsZero() && c.clock.Now().Sub(e.fetched) < jwksTTL
		e.mu.Unlock()
		return keys, fresh, err
	}
}

// fetch runs one fetch for e and records its outcome; ch is closed when it ends.
func (c *keyCache) fetch(ctx context.Context, k cacheKey, e *cached, ch chan struct{}, started time.Time) {
	got, err := fetchJWKS(ctx, c.hc, k.url)
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case err == nil:
		e.keys, e.fetched = got, c.clock.Now()
	case errors.Is(err, context.Canceled) && e.tried.Equal(started):
		e.tried = time.Time{}
	}
	e.lastErr = err
	e.inflight = nil
	close(ch)
}

// forget drops every cached set of an app (its URL or keys changed).
func (c *keyCache) forget(wsp core.WorkspaceID, app core.AppID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.m {
		if k.wsp == wsp && k.app == app {
			delete(c.m, k)
		}
	}
	for k := range c.seen {
		if k.wsp == wsp && k.app == app {
			delete(c.seen, k)
		}
	}
}

// fetchJWKS GETs a key set: 200 only, at most jwksMaxBody bytes, parsed by tokens.ParseClientJWKS.
func fetchJWKS(ctx context.Context, hc *http.Client, url string) (tokens.ClientKeys, error) {
	if checkJWKSURL(url) != nil {
		return tokens.ClientKeys{}, errFetch
	}
	ctx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return tokens.ClientKeys{}, errFetch
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return tokens.ClientKeys{}, fmt.Errorf("%w: %w", errFetch, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return tokens.ClientKeys{}, fmt.Errorf("%w: status %d", errFetch, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBody+1))
	if err != nil || len(b) > jwksMaxBody {
		return tokens.ClientKeys{}, errFetch
	}
	keys, err := tokens.ParseClientJWKS(b)
	if err != nil {
		return tokens.ClientKeys{}, fmt.Errorf("%w: %w", errFetch, err)
	}
	return keys, nil
}

func invalidClient(detail string) error { return kelso.New(problem.InvalidClient, detail) }

// AuthenticateClient implements core.AppRegistry: it verifies a private_key_jwt client assertion and spends its
// jti. Every refusal is invalid_client with a detail naming the check, never a value from the assertion; a store
// failure is internal.
func (r *Registry) AuthenticateClient(ctx context.Context, wsp core.WorkspaceID, assertionType, assertion string) (core.AppClient, error) {
	a, err := tokens.ParseClientAssertion(assertionType, assertion)
	if err != nil {
		return core.AppClient{}, invalidClient("client assertion")
	}
	var app row
	err = r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		g, err := q.AppGetByClientID(ctx, string(wsp), a.ClientID)
		switch {
		case store.IsNotFound(err):
			return invalidClient("unknown client")
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		}
		app = row{App: g.App, Client: g.OauthClient}
		return nil
	})
	if err != nil {
		return core.AppClient{}, err
	}
	if app.App.Status != StatusActive {
		return core.AppClient{}, invalidClient("the client is disabled")
	}
	if err := r.verify(ctx, wsp, app, a); err != nil {
		return core.AppClient{}, err
	}
	// The jti is accepted once until its exp (RFC 7523 §3 item 7).
	err = r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.AppPruneClientJTIs(ctx, string(wsp), app.App.ID, r.now()); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		n, err := q.AppSpendClientJTI(ctx, string(wsp), app.App.ID, a.JTIHash(), a.Expiry())
		switch {
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		case n == 0:
			return invalidClient("client assertion replayed")
		}
		return nil
	})
	if err != nil {
		return core.AppClient{}, err
	}
	return app.view().AppClient, nil
}

// verify checks the assertion against the app's registered keys: inline, or from its JWKS URL, refetched once
// (rate-limited) when the kid is unknown.
func (r *Registry) verify(ctx context.Context, wsp core.WorkspaceID, app row, a *tokens.ClientAssertion) error {
	issuer := r.cfg.Issuer
	if app.Client.JwksUrl == nil {
		keys, err := tokens.ParseClientJWKS(app.Client.Jwks)
		if err != nil {
			return invalidClient("the client's keys are unusable")
		}
		if a.Verify(keys, issuer, r.now()) != nil {
			return invalidClient("client assertion")
		}
		return nil
	}
	k := cacheKey{wsp: wsp, app: core.AppID(app.App.ID), url: *app.Client.JwksUrl}
	keys, ok, err := r.keys.get(ctx, k, false)
	if err != nil {
		r.cfg.Log.Warn("app jwks", "app", app.App.ID, "err", err.Error())
	}
	if ok {
		err = a.Verify(keys, issuer, r.now())
		if err == nil {
			return r.urlKeysSeen(ctx, k, keys, invalidClient("client assertion"))
		}
		if !errors.Is(err, tokens.ErrClientKeyUnknown) {
			return invalidClient("client assertion")
		}
	}
	// An unknown kid (or no usable set): the app may have rotated its keys. Refetch once and verify again.
	keys, ok, err = r.keys.get(ctx, k, true)
	if err != nil {
		r.cfg.Log.Warn("app jwks", "app", app.App.ID, "err", err.Error())
	}
	if !ok || a.Verify(keys, issuer, r.now()) != nil {
		return invalidClient("client assertion")
	}
	return r.urlKeysSeen(ctx, k, keys, invalidClient("client assertion"))
}

// urlKeysSeen logs a set fetched from k's URL that verified something before the caller accepts it (keysSeen);
// moved is the caller's refusal when the app's URL changed meanwhile.
func (r *Registry) urlKeysSeen(ctx context.Context, k cacheKey, keys tokens.ClientKeys, moved error) error {
	err := r.keysSeen(ctx, k.wsp, k.app, k.url, keys)
	switch {
	case errors.Is(err, errKeysMoved):
		return moved
	case err != nil && kelso.CodeOf(err) == problem.NotFound:
		return moved
	case err != nil:
		var ke *kelso.Error
		if errors.As(err, &ke) {
			return err
		}
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}
