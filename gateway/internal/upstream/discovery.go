package upstream

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/netguard"
)

// Discovery is a validated OpenID Provider discovery document (OpenID Connect Discovery 1.0 §3): the members the
// relying party uses, and the hosts it names.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	EndSessionEndpoint    string   `json:"end_session_endpoint,omitempty"`
	ResponseModes         []string `json:"response_modes_supported,omitempty"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported,omitempty"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenAuthAlgs         []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	IssParameter          bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	// Hosts are the HTTPS hosts (host[:port], the default port omitted) of the issuer and the endpoints, sorted.
	Hosts []string `json:"-"`
}

type discovered struct {
	doc     Discovery
	fetched time.Time
}

// issuerHost validates an issuer identifier (OpenID Connect Discovery 1.0 §2: https, no query or fragment) and
// returns its host.
func issuerHost(issuer string) (string, error) {
	return httpsHost(issuer, true)
}

// httpsHost returns the host[:port] of an https URL in one spelling (lower case, the default port omitted). The
// issuer form allows no query; an endpoint may carry one (some providers name a directory in it).
func httpsHost(raw string, issuer bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		strings.ContainsAny(raw, " \\#") || (issuer && (u.RawQuery != "" || u.ForceQuery)) {
		return "", fmt.Errorf("upstream: %q is not an https URL", raw)
	}
	host := strings.ToLower(u.Hostname())
	if _, err := netguard.CheckHost(host); err != nil && !isIPLiteral(host) {
		return "", fmt.Errorf("upstream: %q has an invalid host", raw)
	}
	port := u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" && port != "443" {
		host += ":" + port
	}
	return host, nil
}

func isIPLiteral(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}

// discoveryURL is the issuer's discovery document.
func discoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

// Preview fetches an issuer's discovery document as adding it would, storing nothing: the hosts it names are the
// ones an operator confirms before the provider is added (set's accept_hosts binds the confirmed list).
func (s *Service) Preview(ctx context.Context, issuer string, allowPrivate bool) (Discovery, error) {
	return s.fetchDiscovery(ctx, issuer, allowPrivate)
}

// fetchDiscovery fetches and validates the issuer's discovery document. The request goes to the issuer's host only
// (it is pinned whatever the list holds); the document's issuer must equal issuer exactly, the endpoints must be https,
// and the code flow with S256 must be possible.
func (s *Service) fetchDiscovery(ctx context.Context, issuer string, allowPrivate bool) (Discovery, error) {
	ih, err := issuerHost(issuer)
	if err != nil {
		return Discovery{}, kelso.New(problem.InvalidInput, "issuer must be an https URL without query or fragment")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL(issuer), nil)
	if err != nil {
		return Discovery{}, kelso.New(problem.InvalidInput, "issuer")
	}
	req.Header.Set("Accept", "application/json")
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	resp, err := s.client([]string{ih}, allowPrivate).Do(req.WithContext(ctx))
	if err != nil {
		return Discovery{}, s.unavailable("discovery", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBounded(resp)
	if err != nil {
		return Discovery{}, s.unavailable("discovery", fmt.Errorf("status %d: %w", resp.StatusCode, err))
	}
	if resp.StatusCode != http.StatusOK {
		return Discovery{}, s.unavailable("discovery", fmt.Errorf("status %d", resp.StatusCode))
	}
	var d Discovery
	if err := json.Unmarshal(body, &d); err != nil {
		return Discovery{}, s.unavailable("discovery", errors.New("the document is not JSON"))
	}
	if d.Issuer != issuer {
		return Discovery{}, kelso.New(problem.UpstreamAuthFailed, "the discovery document's issuer differs from the configured issuer")
	}
	hosts := []string{ih}
	for _, e := range []struct {
		url      string
		required bool
	}{{d.AuthorizationEndpoint, true}, {d.TokenEndpoint, true}, {d.JWKSURI, true}, {d.EndSessionEndpoint, false}} {
		if e.url == "" && !e.required {
			continue
		}
		h, err := httpsHost(e.url, false)
		if err != nil {
			return Discovery{}, kelso.New(problem.UpstreamAuthFailed, "the discovery document names an endpoint that isn't https")
		}
		hosts = append(hosts, h)
	}
	if len(d.CodeChallengeMethods) > 0 && !slices.Contains(d.CodeChallengeMethods, "S256") {
		return Discovery{}, kelso.New(problem.UpstreamAuthFailed, "the provider doesn't support PKCE S256")
	}
	if len(d.ResponseModes) > 0 && !slices.Contains(d.ResponseModes, "query") {
		return Discovery{}, kelso.New(problem.UpstreamAuthFailed, "the provider doesn't support response_mode=query")
	}
	slices.Sort(hosts)
	d.Hosts = slices.Compact(hosts)
	return d, nil
}

// discovery returns the provider's validated discovery document, refetched after discoveryTTL. A document naming a
// host outside the provider's pinned list is refused (upstream_hosts_changed) and logged once per discoveryTTL
// (upstream.hosts_changed, result refused) until an admin accepts the list.
func (s *Service) discovery(ctx context.Context, p Provider) (Discovery, error) {
	now := s.now()
	s.mu.Lock()
	d, ok := s.disc[p.ID]
	s.mu.Unlock()
	if ok && d.doc.Issuer == p.Issuer && now.Sub(d.fetched) < discoveryTTL && subset(d.doc.Hosts, p.Hosts) {
		return d.doc, nil
	}
	doc, err := s.fetchDiscovery(ctx, p.Issuer, p.Settings.AllowPrivateNetwork)
	if err != nil {
		return Discovery{}, err
	}
	if !subset(doc.Hosts, p.Hosts) {
		s.logHostsChanged(ctx, p, doc.Hosts)
		return Discovery{}, kelso.New(problem.UpstreamHostsChanged,
			"the provider's discovery document names hosts that aren't pinned: "+strings.Join(doc.Hosts, ", "))
	}
	s.mu.Lock()
	s.disc[p.ID] = &discovered{doc: doc, fetched: now}
	s.mu.Unlock()
	return doc, nil
}

// logHostsChanged appends upstream.hosts_changed (result refused), at most once per discoveryTTL per provider, also when
// the caller has gone: the refusal wouldn't be logged again before that.
func (s *Service) logHostsChanged(ctx context.Context, p Provider, hosts []string) {
	now := s.now()
	s.mu.Lock()
	last, seen := s.changed[p.ID]
	if seen && now.Sub(last) < discoveryTTL {
		s.mu.Unlock()
		return
	}
	s.changed[p.ID] = now
	s.mu.Unlock()
	err := audit.Refused(ctx, s.cfg.Workspace, core.AuditAdmin, func(ctx context.Context) error {
		return s.tx(ctx, func(q *store.Queries) error {
			return s.audit(ctx, q, core.AuditAdmin, audit.EventUpstreamHostsChanged, map[string]any{
				"idp": string(p.ID), "iss": p.Issuer, "hosts": hosts, "pinned": p.Hosts, "result": "refused"})
		})
	})
	if err != nil {
		s.cfg.Log.Warn("upstream: audit hosts_changed", "err", err)
	}
}

// subset reports whether every element of a is in b.
func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// client is an HTTP client that reaches only the pinned hosts, over HTTPS, through the netguard dialer (private
// addresses only for the pinned hosts and only with allowPrivate), and follows a redirect only within the same host.
func (s *Service) client(pinned []string, allowPrivate bool) *http.Client {
	d := &netguard.Dialer{Resolver: s.cfg.Resolver}
	if allowPrivate {
		for _, h := range pinned {
			d.AllowPrivate = append(d.AllowPrivate, hostOnly(h))
		}
	}
	tr := netguard.NewTransport(d)
	tr.TLSClientConfig = &tls.Config{RootCAs: s.cfg.RootCAs, MinVersion: tls.VersionTLS12}
	tr.ResponseHeaderTimeout = s.cfg.Timeout
	return &http.Client{
		Transport: pinnedTransport{next: tr, pinned: pinned},
		CheckRedirect: netguard.RedirectPolicy(func(t netguard.Target) error {
			if !slices.Contains(pinned, t.Authority()) {
				return errors.New("upstream: redirect to a host that isn't pinned")
			}
			return nil
		}),
		Timeout: s.cfg.Timeout,
	}
}

// hostOnly drops the port of a host[:port].
func hostOnly(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			return h[1:i]
		}
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		return h[:i]
	}
	return h
}

// pinnedTransport refuses every request that isn't https to a pinned host, before anything is dialed.
type pinnedTransport struct {
	next   http.RoundTripper
	pinned []string
}

func (t pinnedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h, err := httpsHost(r.URL.String(), false)
	if err != nil || !slices.Contains(t.pinned, h) {
		return nil, fmt.Errorf("upstream: %s is not a pinned host", r.URL.Host)
	}
	return t.next.RoundTrip(r)
}

// readBounded reads a response body of at most maxDocumentBytes.
func readBounded(resp *http.Response) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDocumentBytes {
		return nil, errors.New("upstream: response too large")
	}
	return b, nil
}
