// Package browsers is the gateway's side of browser sessions (docs/design/38-browser-sessions.md): it opens them, decides
// whose turn it is, keeps each profile's wanted state and answers a browser host's renewals.
//
// Everything about one profile happens under the lock of its browser_profiles row, and what a change does is in the
// database before anybody hears of it. So two gateways, a restart or a lost message can't give a profile to two sessions.
//
// Not here yet: no provider has an adapter, and nothing calls Round, Address, SayEnded or Restored.
// Hosts enrol with the hub (tunnelhub/hosts.go) and Connect serves them, but no person can make a host's token yet.
// People can't watch or take over, so a viewer's renewal is always refused; and revoking access ends a session at its
// next renewal, not at once.
package browsers

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/ratelimit"
	"viakelso.com/kelso/gateway/internal/store"
)

// The limits of 38 A session from start to end, and Leases.
const (
	Lease     = 2 * time.Minute  // how long a browser may go on after a renewal
	MaxWait   = time.Hour        // in the queue
	MaxUnused = 10 * time.Minute // until the agent connects, and without anybody using the browser
	// DefaultLength is for a request that names none.
	DefaultLength = 30 * time.Minute
	MaxLength     = 4 * time.Hour // from the session's turn, people's time included
	MaxQueue      = 20            // sessions that wait for one profile
	// MaxQueueEach is how many of them can be one person's, all their agents together.
	MaxQueueEach = 5
	// askedFor is how long a session that waits for a person is kept: longer than any approval can still run.
	askedFor = 25 * time.Hour
	// sweepTime is how long Sweep may take for one profile.
	sweepTime = 5 * time.Second
)

// The states of a session, as browser_sessions keeps them.
const (
	stateAsked   = "asked"
	stateWaiting = "waiting"
	stateReady   = "ready"
	stateActive  = "active"
	statePerson  = "person"
	stateEnding  = "ending"
	stateEnded   = "ended"
)

// Audit events. An entry never has the start address, only its host.
const (
	EventProfileCreated    = "browser.profile_created"
	EventSessionOpened     = "browser.session_opened"
	EventSessionEnded      = "browser.session_ended"
	EventAgentConnected    = "browser.agent_connected"
	EventAgentDisconnected = "browser.agent_disconnected"
	EventFileMoved         = "browser.file_moved"
	EventViewerGone        = "browser.viewer_gone"
	// EventProfileFreed: the profile was given back without the provider's word that no browser has it. With an actor a person
	// did so, and an older browser may still run. With a host, that one was given up, and the gateway knew of no session there.
	EventProfileFreed = "browser.profile_freed"
	// EventLateBrowser: a browser turned up that nobody waited for, late or forgotten. If somebody else has the profile, sign-ins
	// in it may be older than expected.
	EventLateBrowser = "browser.late_browser"
	// EventUnknownBrowser: a provider lists browsers under this workspace's name that kelso can't tell to be its own, or can't
	// end. They are left alone.
	EventUnknownBrowser = "browser.unknown_browser"
	// EventUncertain: nobody can tell whether a browser runs, or whether its profile is saved. The profile waits.
	EventUncertain = "browser.uncertain"
	// EventSaidEnded: a person says that a browser has ended.
	EventSaidEnded = "browser.said_ended"
	// EventAddressGiven: the opener has fetched the browser's address.
	EventAddressGiven = "browser.address_given"
	EventUnknown      = "browser.unknown_event"
)

// Config wires a Service.
type Config struct {
	// Workspace is the only one with browsers. Every other one is refused: a managed workspace can't have any yet.
	Workspace core.WorkspaceID
	Tx        func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
	Tokens    interface {
		CheckLineage(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID, d core.Descriptor) (core.Principal, error)
	}
	Sessions     core.WebSessions
	PersonTokens interface {
		Standing(context.Context, core.WorkspaceID, core.FamilyID) (core.Principal, error)
	}
	Members interface {
		Visible(ctx context.Context, p core.Principal, con core.ConnectionID) (bool, error)
	}
	Policy   core.PolicyEngine
	Policies interface {
		EnsureConnection(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, shortcut string, locks []core.DefaultLock, by core.PrincipalID) (core.PolicyVersion, error)
	}
	Approvals interface {
		Hold(ctx context.Context, h core.HoldRequest) (core.Approval, error)
		View(ctx context.Context, p core.Principal, id core.ApprovalID) (core.ApprovalView, error)
		Withdraw(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, by, reason string) (core.Approval, error)
	}
	Taints interface {
		Current(ctx context.Context, wsp core.WorkspaceID, session core.SessionID) (core.Taint, error)
		RaiseIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID, to core.Taint) error
	}
	// Outbound refuses an opening that carries one of kelso's own tokens: its start address goes to a site, and its purpose to
	// whoever approves.
	Outbound interface {
		CheckOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error
	}
	Audit core.AuditLog
	Clock core.Clock
	Log   *slog.Logger
	// Leased is told after a profile got a lease and had none, so that somebody calls Sweep when it runs out. Optional.
	Leased func()
	// Providers are the adapters, by the connector of the connection that holds the provider's key.
	Providers map[string]Provider
	// Host is the browser host at the other end of a connection, from its certificate and never from what it says. Without
	// it no host is let in.
	Host func(ctx context.Context) (string, error)
	// Renew renews the certificate of the host at the other end, which it checks itself. Nil: nobody renews.
	Renew func(context.Context, *connect.Request[v1.RenewCertificateRequest]) (*connect.Response[v1.RenewCertificateResult], error)
	// Origin is the gateway's own, the only one from which a page may connect to a browser as its agent.
	Origin string
	// Proxies are the peers whose X-Forwarded-For names the client, which the limit of AgentPath counts by.
	Proxies []netip.Prefix
	// Instance is this gateway process's name in gateway_instances, with which it says that it has cut a connection
	// (CutChannel). Instances returns the processes seen alive, whose word a cut waits for. Without them a cut waits for
	// nobody.
	Instance  string
	Instances func(ctx context.Context, q *store.Queries) ([]string, error)
}

// Service implements core.InternalOp for kelso.browser.open@1 and the gateway's side of the link to browser hosts.
type Service struct {
	cfg Config

	mu      sync.Mutex
	lines   map[string]*line                // by host
	cuts    map[string]chan<- string        // the cuts that wait for word, by request
	deletes map[string]map[chan string]bool // who waits here for a host's answer to the end of a workspace, by workspace, host and deletion
	ordered map[string]bool                 // the orders to delete its profiles that a host has from here, by host and deletion

	agents   map[*Stream]struct{} // those of the agents' connections
	stopping bool                 // the process ends and lets no agent in any more
	driving  sync.WaitGroup       // the agents' connections, until the log has their end
	requests *ratelimit.Limiter[netip.Addr]
	attempts *ratelimit.Gauge[string] // by session: agents that are being let in
	ping     time.Duration            // pingEvery; shorter in tests
	largest  int64                    // maxCommand; smaller in tests

	conns map[*conn]bool // every connection of a host to this process, also before its Hello

	recheck, retry, confirmWithin, lookLimit time.Duration // recheckEvery, retryEvery, confirmWithin and lookLimit; shorter in tests
	afterLook                                func()        // in tests, between the look at a host and its connection's number

	swept string // the profile that Sweep tried last

	starts   sync.WaitGroup       // the browsers that this process is starting
	searched map[string]time.Time // by provider: when this process last had a complete list of its browsers
}

var _ core.InternalOp = (*Service)(nil)

// New returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Workspace == "" || cfg.Tx == nil || cfg.Tokens == nil || cfg.Members == nil || cfg.Policy == nil || cfg.Policies == nil ||
		cfg.Approvals == nil || cfg.Taints == nil || cfg.Outbound == nil || cfg.Audit == nil {
		return nil, errors.New("browsers: Workspace, Tx, Tokens, Members, Policy, Policies, Approvals, Taints, Outbound and Audit are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Host == nil {
		cfg.Host = func(context.Context) (string, error) { return "", errors.New("browsers: no way to tell who a host is") }
	}
	return &Service{cfg: cfg, lines: map[string]*line{}, cuts: map[string]chan<- string{}, deletes: map[string]map[chan string]bool{}, ordered: map[string]bool{},
		agents: map[*Stream]struct{}{}, requests: ratelimit.New[netip.Addr](agentLimit), attempts: ratelimit.NewGauge[string](maxAttempts), ping: pingEvery, largest: maxCommand,
		conns: map[*conn]bool{}, recheck: recheckEvery, retry: retryEvery, confirmWithin: confirmWithin, lookLimit: lookLimit,
		searched: map[string]time.Time{}}, nil
}

// Ops are the internal operations of the package.
func (s *Service) Ops() core.InternalOps { return core.InternalOps{core.OpBrowserOpenName: s} }

// now is the clock at the database's precision, so that a time written and read back compares equal.
func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) tx(ctx context.Context, fn func(q *store.Queries) error) error {
	return asKelso(s.cfg.Tx(ctx, s.cfg.Workspace, fn))
}

func (s *Service) audit(ctx context.Context, q *store.Queries, kind core.AuditKind, event string, fields map[string]any) error {
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: kind, Event: event, Time: s.now(), Fields: fields})
}

func asKelso(err error) error {
	var ke *kelso.Error
	if err == nil || errors.As(err, &ke) {
		return err
	}
	return kelso.Wrap(problem.Internal, err, "")
}

func notFound(what string) error { return kelso.New(problem.NotFound, what) }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
