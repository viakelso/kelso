package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// keySet is a provider's fetched JWKS.
type keySet struct {
	jwksURI string
	keys    []key
	fetched time.Time // the last successful fetch
	// missing are the kids a refetch looked for and didn't find, with when: each is looked for again only
	// jwksRefetchEvery later. Entries older than that are dropped at the next refetch.
	missing map[string]time.Time
}

// fetchKeys fetches the provider's JWKS from the discovery document's jwks_uri (a pinned host, no redirect to
// another host, a bounded body). Keys that can't be used for an allowed algorithm are skipped.
func (s *Service) fetchKeys(ctx context.Context, p Provider, doc Discovery) ([]key, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.JWKSURI, nil)
	if err != nil {
		return nil, s.unavailable("jwks", err)
	}
	req.Header.Set("Accept", "application/json")
	status, _, body, err := s.httpDo(ctx, p, req)
	if err != nil {
		return nil, s.unavailable("jwks", err)
	}
	if status != http.StatusOK {
		return nil, s.unavailable("jwks", fmt.Errorf("status %d", status))
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, s.unavailable("jwks", errors.New("the key set is not JSON"))
	}
	var out []key
	for _, raw := range set.Keys {
		if k, err := parseKey(raw); err == nil {
			out = append(out, k)
		}
	}
	return out, nil
}

// refetchKey names one refetch: the provider, its jwks_uri and the kid (and alg) it looks for.
type refetchKey struct {
	idp     core.IdentityProviderID
	jwksURI string
	kid     string
	alg     string
}

// refetch is a refetch under way; done closes when k and err are set.
type refetch struct {
	done chan struct{}
	k    key
	err  error
}

// keyFor returns the provider key for a token's kid and alg. The cached set is used while fresh (jwksTTL); a kid it
// doesn't hold makes one refetch, and a kid still unknown after it is refused and looked for again only
// jwksRefetchEvery later, so a provider that rotates its key is followed at once, and a token naming a kid the
// provider doesn't publish costs one fetch a minute per kid. Concurrent callers that need the same refetch (one
// provider, one kid) share it. ID tokens come from the token endpoint over the back channel, so only the provider
// names the kids looked for.
func (s *Service) keyFor(ctx context.Context, p Provider, doc Discovery, kid, alg string) (key, error) {
	now := s.now()
	s.mu.Lock()
	ks := s.jwks[p.ID]
	if ks != nil && ks.jwksURI == doc.JWKSURI && now.Sub(ks.fetched) < jwksTTL {
		if k, ok := pick(ks.keys, kid, alg); ok {
			s.mu.Unlock()
			return k, nil
		}
		if at, ok := ks.missing[kid]; ok && now.Sub(at) < jwksRefetchEvery {
			s.mu.Unlock()
			return key{}, s.refused("unknown kid")
		}
	}
	rk := refetchKey{idp: p.ID, jwksURI: doc.JWKSURI, kid: kid, alg: alg}
	if f, ok := s.refetching[rk]; ok {
		s.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return key{}, s.unavailable("jwks", ctx.Err())
		}
		return f.k, f.err
	}
	f := &refetch{done: make(chan struct{})}
	s.refetching[rk] = f
	s.mu.Unlock()
	// The refetch is shared, so it outlives this caller's cancellation (httpDo bounds it with the timeout).
	f.k, f.err = s.fetchFor(context.WithoutCancel(ctx), p, doc, kid, alg, now)
	s.mu.Lock()
	delete(s.refetching, rk)
	s.mu.Unlock()
	close(f.done)
	return f.k, f.err
}

// fetchFor fetches the provider's keys for kid, stores them as the provider's set and records kid as missing when
// the set doesn't hold it.
func (s *Service) fetchFor(ctx context.Context, p Provider, doc Discovery, kid, alg string, now time.Time) (key, error) {
	keys, err := s.fetchKeys(ctx, p, doc)
	if err != nil {
		return key{}, err
	}
	k, ok := pick(keys, kid, alg)
	s.mu.Lock()
	defer s.mu.Unlock()
	next := map[string]time.Time{}
	if ks := s.jwks[p.ID]; ks != nil && ks.jwksURI == doc.JWKSURI {
		for m, at := range ks.missing {
			if now.Sub(at) < jwksRefetchEvery && m != kid {
				next[m] = at
			}
		}
	}
	if !ok {
		next[kid] = now
	}
	s.jwks[p.ID] = &keySet{jwksURI: doc.JWKSURI, keys: keys, fetched: now, missing: next}
	if ok {
		return k, nil
	}
	return key{}, s.refused("unknown kid")
}

// pick finds the key for kid that fits alg. A token without kid matches only when exactly one key fits.
func pick(keys []key, kid, alg string) (key, bool) {
	var found []key
	for _, k := range keys {
		if (kid == "" || k.Kid == kid) && k.Fits(alg) {
			found = append(found, k)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return key{}, false
}
