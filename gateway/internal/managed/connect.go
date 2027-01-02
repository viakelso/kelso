package managed

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	connectLinkTime   = 10 * time.Minute
	connectSignInTime = 10 * time.Minute
	connectCodeTime   = 5 * time.Minute
	connectRetention  = 7 * 24 * time.Hour
	connectLease      = 30 * time.Second
	connectTryTime    = 20 * time.Second
	connectReportTime = 5 * time.Second // with connectTryTime within the lease
)

// SignInOffer is the secret-free ConsentReport.sign_ins row. A missing snapshot is unknown, never permission.
// App is product or shared, exactly as reported by the pool, and empty for a sealed way; the gateway cannot select an OAuth client.
type SignInOffer struct {
	Connector     string
	Major         uint32
	Authorization string
	Method        string // MethodOAuth or MethodSealed
	App           string
	Reason        string
	MailProviders []MailProvider // of mail only
}

// SignInOffers is what a pool has said of the sign-ins in one workspace.
type SignInOffers struct {
	Known       bool // without it nobody can tell yet, and the rest is empty
	List        []SignInOffer
	NewAccounts string // what the pool's host lets a new account do: NewAccountsReadOnly, NewAccountsChanges or "", not known
}

// What the pool's host lets an account do that is connected from now on. It tells people beforehand and decides nothing: the
// broker does, when the account is connected.
const (
	NewAccountsReadOnly = "read_only"
	NewAccountsChanges  = "changes_allowed"
)

// ErrUnreported is a ConnectPort's answer while the broker's report of a record it has activated is still on its way. Without
// waiting for it the person would wait for the lease.
var ErrUnreported = errors.New("managed: the activated connection isn't reported yet")

// StagingBinding keeps the original values of begin on every action, including after a default was resolved. Authorization is the
// chosen way to sign in, and empty where nobody chose: then the broker takes the connector's default.
type StagingBinding struct {
	Session       string            `json:"session"`
	Connection    core.ConnectionID `json:"connection"`
	Slot          string            `json:"slot"`
	Owner         core.UserID       `json:"owner"`
	Reconnect     core.ConnectionID `json:"reconnect,omitempty"`
	Authorization string            `json:"authorization"`
	Scopes        []string          `json:"scopes"`
	Broker        core.BrokerID     `json:"broker"`
	Connector     string            `json:"connector"`
	Major         uint32            `json:"major"`
}

// StagingAction is the gateway's port onto the signed staging protocol. Generation is in the reference, not the old outer field.
type StagingAction struct {
	Op                  string
	Binding             StagingBinding
	Generation          uint64
	State, Code, Issuer string // private callback fields, never diagnostics
	Input               *StagingInput
}

// StagingInput is one try of a sealed way: with begin what the person typed beside the secret, with stage also the secret as
// their browser sealed it for the broker.
type StagingInput struct {
	Try            string
	Config         map[string]string
	Number, Sealed []byte
}

// StagingInputResult is what the broker says of a try. Number and Destination are what the browser seals for.
type StagingInputResult struct {
	Try            string
	Number         []byte
	NumberDeadline time.Time
	Destination    []string
	TriesLeft      uint32
	Unverified     bool // whether it is the account of before can't be told at this service
}

// SealKeys are the public keys of a pool's broker, for the browser to check and to seal for.
type SealKeys struct{ Identity, Sealing, Signature []byte }

// The statuses of a sealed try that ended without ending the session: with StagingRetry the broker spent it, with StagingRefused
// it took nothing, and the answer has no generation.
const (
	StagingRetry   = "retry"
	StagingRefused = "refused"
)

// StagingAccount is private until a successful activation has been recorded in the gateway transaction.
type StagingAccount struct {
	ID       string   `json:"id"`
	Host     string   `json:"host,omitempty"`
	Steady   *bool    `json:"steady,omitempty"`
	Label    string   `json:"label"`
	Scopes   []string `json:"scopes"`
	NoScopes bool     `json:"no_scopes,omitempty"`
}

// StagingResult is the bounded broker answer. Ordinary OAuth results cannot stand in for it.
type StagingResult struct {
	Session                           string
	Generation                        uint64
	Status, Code, FailureClass        string
	Deadline                          time.Time
	Connection                        core.ConnectionID
	Reconnected, Limited, AccessEnded bool
	Account                           *StagingAccount
	AuthorizeURL, OAuthState          string // begin only
	Wider                             bool   // a read-only choice, and the service granted more
	Part                              string // which of a service's servers failed, where it has several
	Input                             *StagingInputResult
}

// ConnectPort connects the engine to a pool. Prepare and Activated only write q, never contact the broker.
// Activated stores the first live account metadata in the same transaction as the final session state.
// Offers uses ConsentReport.number and Hello.run ordering; absence, not an empty optimistic snapshot, means unknown.
type ConnectPort interface {
	Offers(context.Context, core.WorkspaceID) (SignInOffers, error)
	// Service is the connector's name for people.
	Service(connector string) string
	// Prepare returns what an account that is signed in to again leaves no choice about, by the key of its form's field.
	Prepare(context.Context, *store.Queries, core.WorkspaceID, *StagingBinding) (fixed map[string]string, err error)
	SealKeys(context.Context, core.WorkspaceID, core.BrokerID) (SealKeys, error)
	Action(context.Context, core.WorkspaceID, StagingAction) (StagingResult, error)
	Activated(context.Context, *store.Queries, core.WorkspaceID, StagingBinding, StagingResult) error
	// RetireActivated records destruction through this generation when access ended before the activation answer arrived.
	// It leaves any newer credential alone and, like Activated, uses only q.
	RetireActivated(context.Context, *store.Queries, core.WorkspaceID, StagingBinding, StagingResult) error
}

type ConnectConfig struct {
	Workspaces *Workspaces
	Keys       *keys.Manager
	Standings  core.ManagedStandings
	Port       ConnectPort
	Audit      core.AuditLog
	Origin     string
}

// ConnectSessions keeps durable sessions and repeatable broker orders. It has no provider credentials.
type ConnectSessions struct {
	cfg     ConnectConfig
	running sync.WaitGroup // the orders of Settle
}

func NewConnectSessions(cfg ConnectConfig) (*ConnectSessions, error) {
	u, err := url.Parse(cfg.Origin)
	if cfg.Workspaces == nil || cfg.Keys == nil || cfg.Standings == nil || cfg.Port == nil || cfg.Audit == nil || err != nil ||
		!httpsAddress(cfg.Origin) || u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		return nil, errors.New("managed: connect requires workspaces, keys, standings, port, audit and an HTTPS origin")
	}
	cfg.Origin = strings.TrimSuffix(cfg.Origin, "/")
	return &ConnectSessions{cfg: cfg}, nil
}

// ConnectSession is the public allow-list; private state, account data before completion and the code have no field here.
type ConnectSession struct {
	ID          string             `json:"id"`
	State       string             `json:"state"`
	User        string             `json:"user"`
	Connector   string             `json:"connector"`
	SignIn      string             `json:"sign_in,omitempty"`
	NewAccounts string             `json:"new_accounts,omitempty"` // only from Create, for a new account
	Deadline    *time.Time         `json:"deadline,omitempty"`
	URL         string             `json:"url,omitempty"`
	Reason      string             `json:"reason,omitempty"`
	Connection  *ConnectConnection `json:"connection,omitempty"`
	Reconnected *bool              `json:"reconnected,omitempty"`
}

type ConnectConnection struct {
	ID              core.ConnectionID `json:"id"`
	AccountID       string            `json:"account_id"`
	AccountHost     string            `json:"account_host,omitempty"`
	AccountIDSteady *bool             `json:"account_id_steady,omitempty"`
	AccountLabel    string            `json:"account_label"`
	Limited         bool              `json:"limited"`
}

type ConnectCreate struct {
	User, Connector, ReturnURL, State string
	SignIn                            string // the way to sign in, as Connectors names it; empty: the connection's own, or else the default
	Connection                        core.ConnectionID
}

type connectPrivate struct {
	ReturnURL      string          `json:"return_url"`
	State          string          `json:"state"`
	AuthorizeURL   string          `json:"authorize_url,omitempty"`
	OAuthState     string          `json:"oauth_state,omitempty"`
	CallbackCode   string          `json:"callback_code,omitempty"`
	CallbackIssuer string          `json:"callback_issuer,omitempty"`
	Account        *StagingAccount `json:"account,omitempty"`
	Reconnected    bool            `json:"reconnected,omitempty"`
	Limited        bool            `json:"limited,omitempty"`
	CancelReason   string          `json:"cancel_reason,omitempty"`
	Notice         string          `json:"notice,omitempty"`
	Input          *connectInput   `json:"input,omitempty"`
}

var connectProductState = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,512}$`)

func connectSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("managed: random source unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func connectHash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
func connectMatches(h []byte, s string) bool {
	return len(h) == sha256.Size && subtle.ConstantTimeCompare(h, connectHash(s)) == 1
}

func (s *ConnectSessions) now() time.Time       { return s.cfg.Workspaces.r.now() }
func connectFinal(r *store.ConnectSession) bool { return r.EndedAt != nil }
func connectEnd(r *store.ConnectSession, state, reason string, now time.Time) {
	if connectFinal(r) {
		return
	}
	r.State, r.Reason, r.EndedAt = state, reason, &now
	if r.Generation != "0" || r.Attempt > 0 { // a begin that was lost or refused can have left a session at the broker
		r.Action, r.RetryAt = "drop", now
	} else {
		r.Action = ""
	}
}
func connectBinding(r store.ConnectSession) (b StagingBinding, err error) {
	err = json.Unmarshal(r.Binding, &b)
	return
}

func (s *ConnectSessions) view(r store.ConnectSession, p connectPrivate) ConnectSession {
	v := ConnectSession{ID: r.ID, State: r.State, User: r.ExternalUser, Connector: r.Connector}
	if b, err := connectBinding(r); err == nil {
		v.SignIn = b.Authorization
	}
	switch r.State {
	case "created", "started", "awaiting_completion":
		v.Deadline = &r.Deadline
	case "failed", "cancelled":
		v.Reason = r.Reason
	case "completed":
		if p.Account != nil {
			v.Connection = &ConnectConnection{ID: core.ConnectionID(r.Canonical), AccountID: p.Account.ID, AccountHost: p.Account.Host,
				AccountIDSteady: p.Account.Steady, AccountLabel: p.Account.Label, Limited: p.Limited}
			v.Reconnected = &p.Reconnected
		}
	}
	return v
}

// Create checks the managing app before reading any user, setting or broker offering.
func (s *ConnectSessions) Create(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, in ConnectCreate) (out ConnectSession, err error) {
	w := s.cfg.Workspaces
	if _, err = w.within(ctx, by, wsp, "creating", "active"); err != nil {
		return out, err
	}
	if !externalID.MatchString(in.User) || !connectProductState.MatchString(in.State) {
		return out, invalid("connect session: user or state")
	}
	settings, err := w.r.ConnectSettings(ctx, by.App)
	if err != nil {
		return out, err
	}
	if !httpsAddress(in.ReturnURL) || !slices.Contains(settings.ReturnURLs, in.ReturnURL) {
		return out, invalid("connect session: return_url")
	}
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil && st.Refusal.Code != problem.WorkspaceCreating {
		return out, st.Refusal
	}
	if st.App != by.App || st.Ceiling == nil || !slices.Contains(st.Ceiling.Connectors, in.Connector) || !slices.Contains(settings.Connectors, in.Connector) {
		return out, kelso.New(problem.CeilingDenied, in.Connector)
	}
	if _, ok := ConnectWay(in.Connector, in.SignIn); in.SignIn != "" && !ok {
		return out, invalid("connect session: sign_in")
	}
	offers, err := s.cfg.Port.Offers(ctx, wsp)
	if err != nil {
		return out, err
	}
	// Before the pool's first report nobody can say that it offers nothing. The link waits, and Start asks again.
	if ways, _ := offeredWays(offers.List, in.Connector); offers.Known && len(ways) == 0 {
		return out, kelso.New(problem.CeilingDenied, in.Connector)
	}
	user, err := w.User(ctx, by, wsp, in.User)
	if err != nil {
		return out, err
	}
	if user.Disabled {
		return out, kelso.New(problem.UserUnknown, "")
	}
	if in.Connection != "" {
		if err = w.keepsConnections(); err != nil {
			return out, err
		}
		c, e := w.conns.ManagedConnection(ctx, wsp, in.Connection)
		if e != nil {
			return out, e
		}
		if c.User != in.User || c.Connector != in.Connector || c.State != core.ManagedActive {
			return out, kelso.New(problem.NotFound, "")
		}
		// A person's account isn't the bot's: signing in again in another way than before would end with other_account.
		if in.SignIn == "" {
			if c.SignIn == "" && !c.SignInReported { // the pool hasn't said it since this process started, or isn't connected here
				return out, core.CheckUnavailable(errors.New("managed: how the connection is signed in to isn't known here"))
			}
			if _, ok := ConnectWay(in.Connector, c.SignIn); !ok || c.SignIn == "" {
				return out, kelso.New(problem.InvalidInput, "sign_in")
			}
			in.SignIn = c.SignIn
		}
		if way, _ := ConnectWay(in.Connector, in.SignIn); !way.Sealed() && c.AccountHost != "" {
			// The OAuth apps are one server's, and an account doesn't move to another.
			if at := oauthServer(in.Connector); at != "" && c.AccountHost != at {
				return out, kelso.New(problem.InvalidInput, "sign_in: this account isn't at "+at)
			}
		}
	}
	var major uint32
	if offer := connectOffer(offers.List, in.Connector, in.SignIn); offer != nil {
		major = offer.Major
	} else if offers.Known {
		way, _ := ConnectWay(in.Connector, in.SignIn)
		return out, kelso.New(problem.CeilingDenied, in.Connector+" "+way.ID)
	}
	id := ids.New(ids.PrefixConnectSession)
	link, err := connectSecret()
	if err != nil {
		return out, err
	}
	binding := StagingBinding{Session: id, Connection: core.ConnectionID(ids.New(ids.PrefixConnection)), Slot: "default", Owner: user.ID,
		Reconnect: in.Connection, Authorization: in.SignIn, Connector: in.Connector, Major: major, Scopes: []string{}}
	raw, _ := json.Marshal(binding)
	now := s.now()
	r := store.ConnectSession{WorkspaceID: string(wsp), ID: id, AppID: string(by.App), UserID: string(user.ID), ExternalUser: in.User,
		Connector: in.Connector, Binding: raw, Generation: "0", State: "created", Deadline: now.Add(connectLinkTime), CreatedAt: now, Epoch: st.Epoch,
		Narrowings: st.Narrowings, LinkHash: connectHash(link)}
	p := connectPrivate{ReturnURL: in.ReturnURL, State: in.State}
	err = w.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		// Hold the user until insertion commits, so a removal includes the new session.
		statuses, e := q.UserHoldForReading(ctx, string(wsp), r.UserID)
		if e != nil {
			return e
		}
		if len(statuses) != 1 || statuses[0] != "active" {
			return kelso.New(problem.UserUnknown, "")
		}
		if e := s.seal(ctx, q, &r, p); e != nil {
			return e
		}
		if e := q.ConnectSessionInsert(ctx, store.ConnectSessionInsertParams{WorkspaceID: r.WorkspaceID, ID: r.ID, AppID: r.AppID, UserID: r.UserID,
			ExternalUser: r.ExternalUser, Connector: r.Connector, Binding: r.Binding, Deadline: r.Deadline, CreatedAt: r.CreatedAt, Epoch: r.Epoch, Narrowings: r.Narrowings,
			LinkHash: r.LinkHash, PrivateEnc: r.PrivateEnc, PrivateWdek: r.PrivateWdek, PrivateKref: r.PrivateKref}); e != nil {
			return e
		}
		return s.audit(ctx, q, r, "connect_session.created")
	})
	if err == nil {
		out = s.view(r, p)
		if in.Connection == "" { // an account that is connected keeps what it may do
			out.NewAccounts = offers.NewAccounts
		}
		out.URL = s.cfg.Origin + "/connect/" + string(wsp) + "/" + id + "/" + link
	}
	return out, err
}

// authorized never trusts a session id to choose whose workspace to read.
func (s *ConnectSessions) authorized(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID) error {
	_, err := s.cfg.Workspaces.within(ctx, by, wsp, notDeleted...)
	return err
}

func (s *ConnectSessions) Get(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, id string) (ConnectSession, error) {
	if err := s.authorized(ctx, by, wsp); err != nil {
		return ConnectSession{}, err
	}
	var out ConnectSession
	err := s.edit(ctx, wsp, id, func(q *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if r.AppID != string(by.App) {
			return kelso.New(problem.NotFound, "")
		}
		out = s.view(*r, *p)
		return nil
	})
	return out, err
}

// Complete accepts the code and the named person atomically, before issuing any activation.
func (s *ConnectSessions) Complete(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, id, code, user string) (out ConnectSession, err error) {
	if err = s.authorized(ctx, by, wsp); err != nil {
		return out, err
	}
	if !externalID.MatchString(user) {
		return out, kelso.New(problem.ConnectCodeInvalid, "")
	}
	err = s.edit(ctx, wsp, id, func(q *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if r.AppID != string(by.App) || !connectMatches(r.CodeHash, code) {
			return kelso.New(problem.ConnectCodeInvalid, "")
		}
		if r.AcceptedUser != nil {
			if *r.AcceptedUser != user {
				return kelso.New(problem.ConnectCodeInvalid, "")
			}
			out = s.view(*r, *p)
			return nil
		}
		if connectFinal(r) {
			if (r.State != "expired" && r.State != "cancelled") || user != r.ExternalUser {
				return kelso.New(problem.ConnectCodeInvalid, "")
			}
			out = s.view(*r, *p)
			return nil
		}
		if r.State != "awaiting_completion" {
			return kelso.New(problem.ConnectCodeInvalid, "")
		}
		r.AcceptedUser = &user
		if user != r.ExternalUser {
			connectEnd(r, "failed", "other_person", s.now())
		} else {
			r.State, r.Action, r.RetryAt = "completing", "activate", s.now()
		}
		out = s.view(*r, *p)
		return nil
	})
	return out, err
}

// Cancel records the decision without waiting for cleanup. An activation in flight is decided by drop at the broker.
func (s *ConnectSessions) Cancel(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID, id string) (out ConnectSession, err error) {
	if err = s.authorized(ctx, by, wsp); err != nil {
		return out, err
	}
	err = s.edit(ctx, wsp, id, func(q *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if r.AppID != string(by.App) {
			return kelso.New(problem.NotFound, "")
		}
		s.cancel(r, p, "by_app")
		out = s.view(*r, *p)
		return nil
	})
	return
}
func (s *ConnectSessions) cancel(r *store.ConnectSession, p *connectPrivate, reason string) {
	if connectFinal(r) {
		return
	}
	if r.State == "completing" {
		p.CancelReason = reason
		r.Action = "drop"
		r.RetryAt = s.now()
		return
	}
	connectEnd(r, "cancelled", reason, s.now())
}

func (s *ConnectSessions) audit(ctx context.Context, q *store.Queries, r store.ConnectSession, event string) error {
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: core.WorkspaceID(r.WorkspaceID), Kind: core.AuditAuth, Event: event, Time: s.now(),
		Fields: map[string]any{"session": r.ID, "app": r.AppID, "state": r.State, "reason": r.Reason, "generation": r.Generation}})
}

// connectOffer is the pool's offer of a way to sign in, of the connector's default with an empty one; nil when it has none.
func connectOffer(offers []SignInOffer, connector, id string) *SignInOffer {
	way, ok := ConnectWay(connector, id)
	if !ok {
		return nil
	}
	for _, o := range offers {
		if o.Connector == connector && o.Authorization == way.ID && o.Method == way.Method() && o.Reason == "" && (way.Sealed() || o.App == "product" || o.App == "shared") {
			return &o
		}
	}
	return nil
}
