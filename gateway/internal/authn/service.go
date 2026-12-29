// Package authn authenticates humans and requests (05 Human authentication, 22 Authentication to the API): passkey
// enrolment with a single-use enrol code, passkey sign-in, web sessions with idle and absolute expiry, step-up
// bound to the exact request (with a browser hand-off for the CLI), the caller's own passkeys, and step 1 of the
// pipeline for every request.
//
// The gateway is the WebAuthn relying party (gateway/internal/webauthn). A web UI only relays ceremonies, so a
// compromised UI can't mint a session or a step-up proof. Every ceremony challenge, enrol code and session secret
// is random, single-use where it should be, stored only in the database (secrets as SHA-256) and compared in
// constant time or through a hash lookup.
//
// 29 Account, Passkey provenance, Web sessions: passkeys, web sessions and the sign-in and registration ceremonies are
// the account's, on the identity side (Config.Identity), and the relying party is the instance's (identity.instance). A
// session acts in a workspace through its grant there and the two-sided membership check (store.CheckMembership) on
// every request, so a disabled or left membership ends access at the next request. Writes that touch both sides run the
// workspace transaction first (29 Directory, not data): a passkey's passkey.registered entry is appended before the
// passkey exists.
//
// [Service] implements core.Authenticator, core.PasskeyKeys, core.PasskeyService and core.WebSessions. Errors are *kelso.Error; a
// refused ceremony is always the same unauthenticated error, whatever the reason, so callers learn nothing about
// which check failed. The reason goes into the audit entry of the failed attempt (rate-capped).
package authn

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn"
)

// Defaults (05 Human authentication, Lifetimes and revocation).
const (
	DefaultIdleTimeout     = 2 * time.Hour
	DefaultAbsoluteTimeout = 12 * time.Hour
	CeremonyTTL            = 5 * time.Minute  // registration and sign-in ceremonies
	EnrolCodeTTL           = 10 * time.Minute // 05 Tokens: enrol code, 10 min, single-use
	ceremonyTimeoutMS      = 300000
	touchEvery             = 15 * time.Second // a session's idle expiry moves at most this often (one write)
	maxNameLen             = 64
	maxSummaryLen          = 500
	maxDetailsLen          = 64 << 10 // bytes of the details shown after a summary (Config.StepUpDetails)
)

// Bounds of the configurable web session timeouts (serve --web-session-idle, --web-session-lifetime). The page's DPoP
// key persists in the browser profile (22 Security requirements), so a copied profile plus the cookie is a working
// session until it ends (04 TB1): these bounds cap that window. Privileged actions still take a passkey step-up, which
// a copied session can't produce.
const (
	MinIdleTimeout     = time.Minute
	MaxIdleTimeout     = 8 * time.Hour
	MaxAbsoluteTimeout = 72 * time.Hour
)

// ProofVerifier checks a DPoP proof (RFC 9449) sent without an access token, for the web sessions the admin binds
// to a non-extractable WebCrypto key at sign-in (22 Authentication to the API). It returns the RFC 7638 thumbprint
// (base64url) of the proof's key and must reject replays (jti) and stale proofs (iat). The token service's DPoP
// verifier provides it. url is always computed here (workspace origin + path), never taken from the request.
type ProofVerifier interface {
	VerifyProof(ctx context.Context, proof, method, url string) (jkt string, err error)
}

// MACKeys computes an HMAC with the workspace's MAC key (11 Key hierarchy: MK → … step-up challenges).
// *keys.Manager implements it.
type MACKeys interface {
	MAC(ctx context.Context, wsp ids.WorkspaceID, label string, data []byte) ([]byte, keys.Key, error)
}

// Config configures a Service.
type Config struct {
	Workspace core.WorkspaceID // the gateway's one workspace (store.BootstrapResult.WorkspaceID)
	Store     *store.Store     // as kelso_app
	Identity  *store.Identity  // the identity side, as the install's identity role: accounts, passkeys, sessions
	// Audit is the workspace log: a workspace-side change appends its entries in its own transaction; an
	// identity-side one goes through the audit outbox (outbox.go).
	Audit core.AuditLog
	Keys  MACKeys // the workspace MAC key that keys step-up challenges
	// DPoP verifies the proof a web session is bound to at sign-in (22: a stolen cookie alone must not be enough).
	// Required unless AllowUnboundSessions.
	DPoP ProofVerifier
	// AllowUnboundSessions lets sign-in and enrolment without a DPoP proof start a session that only the cookie
	// protects, and lets such sessions authenticate. Off by default; only for a gateway without a DPoP verifier.
	AllowUnboundSessions bool
	Clock                core.Clock // default core.SystemClock
	// IdleTimeout and AbsoluteTimeout of web sessions; defaults 2 h and 12 h.
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	// RPName is shown by some authenticators; default "kelso".
	RPName string
	// Log receives membership_inconsistent (29 Two-sided membership); default slog.Default().
	Log *slog.Logger
	// OutboxRetry is how often RunOutbox delivers audit entries whose delivery failed; default DefaultOutboxRetry.
	OutboxRetry time.Duration
	// FailuresPerMinute caps failed ceremonies and enrol codes per client address (default 5).
	FailuresPerMinute int
	// IssuesPerMinute caps the sign-in and step-up challenges one address or user may ask for (default 30), so
	// nobody can fill the challenge table.
	IssuesPerMinute int
	// TopClients are the clients whose top-level families may open and use a step-up: kelso's own device-bound
	// CLI (05 Access levels). A top family minted for any other client is refused, even if the token service
	// would issue one. The gateway derives it from its token clients (tokens.TopLevelClients), so the two lists
	// can't drift. Default: CLIClientID.
	TopClients []string
	// Invites is the team side of joining by invite (invites.go; *team.Service). Optional: without it the invite ways
	// answer internal.
	Invites InviteJoins
	// StepUpDetails, when set, gives what a request changes that the person must see in full before signing it:
	// for a loosening of what agents may do, every reason (the gateway's policy store). Each line is shown after the
	// summary, escaped but never cut; details longer than maxDetailsLen refuse the step-up, as does an error (a
	// request that can't be described can't be signed).
	StepUpDetails func(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error)

	// Optional hooks, each nil by default. RegistrationGate is asked before a passkey registration starts
	// (floor_passkey enrolment); a held approval answers with core.HeldError.
	RegistrationGate core.RegistrationGate
	// Upstream is the workspace's upstream OIDC relying party: sign-in and linking with the workspace's identity
	// provider, and the hourly check of sessions it admitted. Nil refuses both.
	Upstream *upstream.Service
	// Confirmer spends the link confirmation a signed-in user's upstream link needs.
	Confirmer core.Confirmer
}

// CLIClientID is the client_id of kelso's own CLI (tokens.DefaultClients).
const CLIClientID = "kelso-cli"

// Service is the passkey relying party, web session store and request authenticator. Safe for concurrent use.
type Service struct {
	cfg     Config
	limiter *limiter // failed ceremonies
	issued  *limiter // challenges handed out to one address or user (IssuesPerMinute)
	dir     *Directory
	// stuckLog paces the error lines for stuck audit outbox entries (outbox.go).
	stuckLog stuckLog
}

var (
	_ core.Authenticator  = (*Service)(nil)
	_ core.PasskeyKeys    = (*Service)(nil)
	_ core.PasskeyService = (*Service)(nil)
	_ core.WebSessions    = (*Service)(nil)
)

// New returns a Service. It doesn't touch the database; the instance's RP ID and origin are read on first use.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Identity == nil || cfg.Audit == nil || cfg.Keys == nil {
		return nil, errors.New("authn: Store, Identity, Audit and Keys are required")
	}
	if cfg.DPoP == nil && !cfg.AllowUnboundSessions {
		return nil, errors.New("authn: web sessions are DPoP-bound: set DPoP, or AllowUnboundSessions")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.AbsoluteTimeout <= 0 {
		cfg.AbsoluteTimeout = DefaultAbsoluteTimeout
	}
	if cfg.IdleTimeout > cfg.AbsoluteTimeout {
		return nil, errors.New("authn: idle timeout above the absolute timeout")
	}
	if cfg.IdleTimeout < MinIdleTimeout || cfg.IdleTimeout > MaxIdleTimeout || cfg.AbsoluteTimeout > MaxAbsoluteTimeout {
		return nil, fmt.Errorf("authn: web session idle timeout must be %v to %v and the lifetime at most %v",
			MinIdleTimeout, MaxIdleTimeout, MaxAbsoluteTimeout)
	}
	if cfg.FailuresPerMinute <= 0 {
		cfg.FailuresPerMinute = 5
	}
	if cfg.IssuesPerMinute <= 0 {
		cfg.IssuesPerMinute = 30
	}
	if len(cfg.TopClients) == 0 {
		cfg.TopClients = []string{CLIClientID}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.OutboxRetry <= 0 {
		cfg.OutboxRetry = DefaultOutboxRetry
	}
	dir, err := NewDirectory(cfg.Store, cfg.Identity, cfg.RPName, cfg.Log)
	if err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, limiter: newLimiter(cfg.FailuresPerMinute, time.Minute),
		issued: newLimiter(cfg.IssuesPerMinute, time.Minute), dir: dir}
	dir.admit = s.upstreamPasskey
	return s, nil
}

// Directory is the service's PasskeyDirectory, for approvals, setup mode and the owner passkeys.
func (s *Service) Directory() *Directory { return s.dir }

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) wsp() string { return string(s.cfg.Workspace) }

// tx runs fn in a transaction of the configured workspace.
func (s *Service) tx(ctx context.Context, fn func(q *store.Queries) error) error {
	return s.cfg.Store.WithWorkspace(ctx, s.cfg.Workspace, fn)
}

// itx runs fn in a transaction on the identity side.
func (s *Service) itx(ctx context.Context, fn func(q *identitydb.Queries) error) error {
	return s.cfg.Identity.WithIdentity(ctx, fn)
}

// relyingParty returns the instance's relying party (identity.instance), read once.
func (s *Service) relyingParty(ctx context.Context) (webauthn.RelyingParty, error) {
	return s.dir.RelyingParty(ctx)
}

// audit appends an entry in q's transaction.
func (s *Service) audit(ctx context.Context, q *store.Queries, kind core.AuditKind, event string, fields map[string]any) error {
	if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: kind, Event: event, Time: s.now(), Fields: fields}); err != nil {
		return internal("audit "+event, err)
	}
	return nil
}

// refusedErr is the one public error for a refused ceremony, code or session.
func refusedErr() error { return kelso.New(problem.Unauthenticated, "") }

// internal wraps an unexpected failure; the cause is logged by the HTTP layer, never sent.
func internal(what string, err error) error {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke
	}
	return kelso.Wrap(problem.Internal, fmt.Errorf("authn: %s: %w", what, err), "")
}

func sha(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// issue counts one challenge handed out to key; rate_limited past IssuesPerMinute.
func (s *Service) issue(key string, now time.Time) error {
	if err := s.issued.check(key, now); err != nil {
		return err
	}
	s.issued.fail(key, now)
	return nil
}
