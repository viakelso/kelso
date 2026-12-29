// Package upstream is the workspace's upstream OpenID relying party (ADR-0026, 05 Human authentication, 29 Workspace
// identity providers): one generic OpenID Connect Core 1.0 client, configured by issuer,
// client id and client authentication, with no vendor-specific code.
//
//   - Discovery: the document's issuer must equal the configured issuer exactly. The HTTPS hosts of the issuer and of
//     the authorization, token, JWKS and end-session endpoints are pinned with the provider; every request to the
//     provider goes through the netguard dialer to a pinned host only (a private address only with
//     allow_private_network) and follows no redirect to another host. A later document naming a host outside the
//     pinned list is refused (upstream_hosts_changed) until an admin accepts the new list.
//   - The authorization request: code flow, response_mode=query, PKCE S256, a state that names the provider, a nonce
//     (random for a sign-in, derived from the confirmation challenge for a link or a confirmation, ADR-0027 §2.2),
//     prompt=login for links and confirmations (and every sign-in with signin_prompt_login), and a binder cookie that
//     ties the callback to the browser that began it.
//   - The callback: the state is spent once, the binder must match, the RFC 9207 iss parameter is checked, the code
//     is exchanged with client_secret_basic or private_key_jwt before any database transaction, and the ID token is
//     verified locally: an allow-listed algorithm, a key from the provider's JWKS, iss, aud, azp, exp, iat, nonce and,
//     where a fresh authentication was asked for, auth_time.
//   - The backstop: Recheck refreshes at the provider at most once per the provider's recheck interval; a
//     definitive answer means the link needs a fresh upstream sign-in, never that the membership ends.
//
// Users are matched by (iss, sub) among the workspace's own links only, never by e-mail. What a callback does with
// verified claims (sign in, link, confirm) is the caller's: authn signs in and links, confirm confirms.
package upstream

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/netguard"
)

// Defaults of a provider's settings (ADR-0026 §6, §7; the OpenAPI IdentityProviderInput). The intervals have no
// floor: a shorter one is stricter and costs convenience (reauth) or load at the provider (recheck); ShortInterval
// is where the host command and the admin's page warn.
const (
	DefaultSkew            = 60 * time.Second
	MaxSkew                = 120 * time.Second  // ADR-0026: the skew is at most 120 s
	DefaultRecheckInterval = time.Hour          // ADR-0026 §6: at most once an hour
	DefaultReauthInterval  = 7 * 24 * time.Hour // ADR-0026 §6: without a refresh token, a fresh sign-in every 7 days
	ShortInterval          = time.Hour
)

// Protocol and safety bounds. RequestTTL is ADR-0027 §2.1's 5 minutes for a round trip; the others bound what a
// hostile or broken provider can make the gateway wait for or read.
const (
	RequestTTL        = 5 * time.Minute
	DefaultTimeout    = 10 * time.Second // one request to the provider
	maxDocumentBytes  = 256 << 10        // discovery, JWKS and token responses
	maxClientKeyBytes = 16 << 10         // an imported PEM client key (an 8192-bit RSA key is under 7 KiB)
	discoveryTTL      = time.Hour        // a validated discovery document is reused this long
	jwksTTL           = time.Hour        // a fetched key set is used this long
	jwksRefetchEvery  = time.Minute      // a kid a refetch didn't find is looked for again after this long
	unavailableRetry  = time.Minute      // after an unanswered recheck, the next one waits this long
)

// BinderCookie is the browser's binder cookie (ADR-0027 §2.4): 32 random bytes, set once per browser, only when
// absent, HttpOnly, Secure, SameSite=Lax (the provider's redirect back is a top-level navigation from another site).
const BinderCookie = "__Host-kelso-upstream"

// CallbackPath is where the provider redirects back to, outside /v1 (ADR-0041 names it).
const CallbackPath = "/auth/upstream/callback"

// DataKeys seals the secrets the relying party keeps (client secrets and keys, PKCE verifiers, refresh tokens, the
// logout ID token) under the workspace data key. *keys.Manager implements it.
type DataKeys interface {
	NewDEK(ctx context.Context, wsp ids.WorkspaceID, aad []byte) ([]byte, keys.Wrapped, error)
	OpenDEK(ctx context.Context, wsp ids.WorkspaceID, w keys.Wrapped, aad []byte) ([]byte, error)
}

// Config configures a Service.
type Config struct {
	Workspace core.WorkspaceID
	Store     *store.Store
	Keys      DataKeys
	Audit     core.AuditLog
	// PublicOrigin is the gateway's web origin (https://gateway.example): redirect_uri is PublicOrigin+CallbackPath,
	// post_logout_redirect_uri PublicOrigin+"/".
	PublicOrigin string
	// Confirmer tells the workspace's confirmation method (required): issuer and client changes are host-only, and
	// the provider can't be removed, under any method but passkey (ADR-0027 §4); an error refuses the change.
	Confirmer core.Confirmer
	// Passkeys finds whether a user still has a passkey reaching the workspace: unlinking and removing a provider
	// never take a user's last way in. Nil counts nobody as having one.
	Passkeys core.PasskeyDirectory
	// RootCAs are the roots trusted for the provider's TLS; nil means the system roots (tests set the fake's CA).
	RootCAs *x509.CertPool
	// Resolver resolves the provider's hosts for the netguard dialer; nil means the system resolver.
	Resolver netguard.Resolver
	// Timeout of one request to the provider; default DefaultTimeout.
	Timeout time.Duration
	Clock   core.Clock
	Log     *slog.Logger
	// Rule holds an API change that weakens what the provider must prove for a second owner or admin
	// (*twoperson.Service; ADR-0027 §4). Nil refuses such a change.
	Rule RuleHolder
}

// RuleHolder holds a change for a second owner or admin under the two-person rule's terms (*twoperson.Service).
type RuleHolder interface {
	HoldFor(ctx context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error)
}

// Service is the relying party of one workspace. It implements core.UpstreamIdentity. Safe for concurrent use.
type Service struct {
	cfg Config

	mu   sync.Mutex
	disc map[core.IdentityProviderID]*discovered
	jwks map[core.IdentityProviderID]*keySet
	// refetching are the JWKS refetches under way, by provider and kid: concurrent callbacks naming a kid the
	// cached set lacks wait for one refetch rather than each fetching (keyFor).
	refetching map[refetchKey]*refetch
	checks     map[core.UserID]checked
	locks      map[core.UserID]*userLock
	changed    map[core.IdentityProviderID]time.Time // the last upstream.hosts_changed refusal logged, per provider
	// eventRefetch is when an event's unknown kid last made a JWKS refetch, per provider (verifyEventJWS).
	eventRefetch map[core.IdentityProviderID]time.Time
}

var _ core.UpstreamIdentity = (*Service)(nil)

// New returns a Service. It doesn't touch the database or the network.
func New(cfg Config) (*Service, error) {
	if cfg.Workspace == "" || cfg.Store == nil || cfg.Keys == nil || cfg.Audit == nil || cfg.PublicOrigin == "" ||
		cfg.Confirmer == nil {
		return nil, errors.New("upstream: Workspace, Store, Keys, Audit, PublicOrigin and Confirmer are required")
	}
	cfg.PublicOrigin = strings.TrimSuffix(cfg.PublicOrigin, "/")
	if !strings.HasPrefix(cfg.PublicOrigin, "https://") {
		return nil, errors.New("upstream: PublicOrigin must be https")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Service{cfg: cfg, disc: map[core.IdentityProviderID]*discovered{}, jwks: map[core.IdentityProviderID]*keySet{},
		refetching: map[refetchKey]*refetch{},
		checks:     map[core.UserID]checked{}, locks: map[core.UserID]*userLock{},
		changed: map[core.IdentityProviderID]time.Time{}, eventRefetch: map[core.IdentityProviderID]time.Time{}}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) wsp() string { return string(s.cfg.Workspace) }

// RedirectURI is the redirect_uri kelso registers at the provider.
func (s *Service) RedirectURI() string { return s.cfg.PublicOrigin + CallbackPath }

// PostLogoutURI is the post_logout_redirect_uri kelso registers at the provider.
func (s *Service) PostLogoutURI() string { return s.cfg.PublicOrigin + "/" }

func (s *Service) tx(ctx context.Context, fn func(q *store.Queries) error) error {
	return s.cfg.Store.WithWorkspace(ctx, s.cfg.Workspace, fn)
}

func (s *Service) audit(ctx context.Context, q *store.Queries, kind core.AuditKind, event string, fields map[string]any) error {
	if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: kind, Event: event,
		Time: s.now(), Fields: fields}); err != nil {
		return internal("audit "+event, err)
	}
	return nil
}

// internal wraps an unexpected failure; the cause is logged by the HTTP layer, never sent.
func internal(what string, err error) error {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke
	}
	return kelso.Wrap(problem.Internal, fmt.Errorf("upstream: %s: %w", what, err), "")
}

// refused is the one answer to a callback, a token or a provider answer the relying party doesn't accept: the
// reason goes to the log (never a token or a secret), not to the browser.
func (s *Service) refused(reason string) error {
	s.cfg.Log.Info("upstream sign-in refused", "workspace", s.wsp(), "reason", reason)
	return kelso.Wrap(problem.UpstreamAuthFailed, refusal(reason), "")
}

// refusal is the reason of a refused callback, kept as the cause of the upstream_auth_failed error (never shown to the
// client) so the confirmation that completes a round trip can log it (confirm.failed).
type refusal string

func (r refusal) Error() string { return "upstream refused: " + string(r) }

// RefusalReason returns the reason a callback was refused for (the relying party's own words, as logged), or "".
func RefusalReason(err error) string {
	var r refusal
	if errors.As(err, &r) {
		return string(r)
	}
	return ""
}

// unavailable is a provider that didn't answer usefully: a network error, a timeout, a 5xx, a malformed document.
// Nothing falls back and nothing changes (ADR-0026 §6).
func (s *Service) unavailable(what string, err error) error {
	s.cfg.Log.Warn("upstream provider unavailable", "workspace", s.wsp(), "what", what, "err", err)
	return kelso.New(problem.UpstreamUnavailable, "")
}

// httpDo sends one request to the provider with the provider's client and returns its status, headers and bounded body.
func (s *Service) httpDo(ctx context.Context, p Provider, req *http.Request) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	resp, err := s.client(p.Hosts, p.Settings.AllowPrivateNetwork).Do(req.WithContext(ctx))
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := readBounded(resp)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, body, nil
}
