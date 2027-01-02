// Package state holds the broker-local trust state and decides every change to it (06 Broker-local state and the
// trust boundary): connection records with their resolved fences, ceilings and account pins, the broker settings
// with the creation cap, the account index, and the hash-chained change log.
//
// Changes come from two sources. Over the tunnel the gateway may create a connection whose fence takes no config
// (its ceiling clipped to the creation cap), narrow records and settings, and put credentials subject to the
// account pin and the account index (Apply, CommitCredential). The broker's local operator may do anything
// (the Local* methods). Every change, applied or refused, is appended to the change log, and every outcome is queued
// for the next StateReport.
//
// The package does no network I/O. The identity probe that learns a credential's account id is a Prober supplied by
// the caller (the broker's outbound package).
package state

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"
)

// Change sources (ChangeLogEntry.source).
const (
	SourceTunnel = "tunnel"
	SourceLocal  = "local"
)

// DefaultMaxInflight is the broker-wide in-flight cap written at join (06 Ceiling).
const DefaultMaxInflight = 32

// Limits on held state. Excess is refused, never silently dropped.
const (
	// PendingTTL is how long a CREDENTIAL proposal waits for the grant that names it.
	PendingTTL = 10 * time.Minute
	// MaxPending bounds the CREDENTIAL proposals waiting for their grant.
	MaxPending = 256
	// MaxQueuedOutcomes bounds the outcomes waiting for the next StateReport; the oldest are dropped first (the
	// change log keeps them all).
	MaxQueuedOutcomes = 4096
)

// ChangeError is a refused change with its ChangeOutcome code (brokerlocal.Code*), or a grant refusal code for
// credential actions. Reason is structural and never contains secrets or object content.
type ChangeError struct {
	Code   string
	Reason string
	Err    error // an underlying sentinel such as store.ErrVersionConflict, or nil
}

// Unwrap returns the underlying sentinel.
func (e *ChangeError) Unwrap() error { return e.Err }

func (e *ChangeError) Error() string {
	if e.Reason == "" {
		return "state: refused: " + e.Code
	}
	return "state: refused: " + e.Code + ": " + e.Reason
}

func refuse(code, reason string) *ChangeError { return &ChangeError{Code: code, Reason: reason} }

// Code returns the ChangeError code of err, or "" for other errors.
func Code(err error) string {
	var ce *ChangeError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// ReasonOf returns a change error's reason for people, or the error's text.
func ReasonOf(err error) string {
	var ce *ChangeError
	if errors.As(err, &ce) && ce.Reason != "" {
		return ce.Reason
	}
	return err.Error()
}

// Unreachable is the error of a probe that couldn't reach the connection's server: Target is the endpoint as the
// fence names it (submission://smtp.example.com:465) and Cause how it failed (no address, connection refused,
// connect timeout, no answer). Both come from the connection's config and the broker's own dial, never from a
// service's answer, so the refusal may name them: the owner learns it is the network, not the credential.
type Unreachable struct {
	Target string
	Cause  string
}

func (u *Unreachable) Error() string { return u.Target + ": " + u.Cause }

// UnreachableHint ends an endpoint_unreachable refusal's reason: what the owner checks.
const UnreachableHint = "; check the host, the port and the broker host's network"

// probeRefusal is the refusal of a failed identity probe: endpoint_unreachable naming the endpoint when the probe
// couldn't reach the server, else account_probe_failed.
func probeRefusal(err error) *ChangeError {
	if u, ok := errors.AsType[*Unreachable](err); ok {
		return refuse(brokerlocal.CodeEndpointUnreachable, u.Error()+UnreachableHint)
	}
	return refuse(brokerlocal.CodeAccountProbeFailed, "")
}

// Account is what an identity probe learned about a credential (06 Identity probe).
type Account struct {
	ID    string // compared with the pin; joined with ":" when the manifest names several pointers
	Label string // display only; never compared
	// Earlier is the id the account had before the manifest's account.stable_id, where that made ID; else empty. A pin
	// equal to it is the same account and moves to ID.
	Earlier string
	// ActsAs is the id the service's answers use for the account, where the manifest says it is another (account.acts_as).
	ActsAs string
	// ActsAsFixed is the manifest's account.acts_as_fixed: the record keeps ActsAs, and only a new credential changes it.
	ActsAsFixed bool
	// Kind is "person" or "bot" when the manifest declares how to tell (account.kind), else empty; display and the
	// gateway's choice of account for an op's actors, never compared with the pin.
	Kind string
	// Context is where the account is (Slack's workspace), display only.
	Context string
	// Admin reports that the account administers the service (a Mattermost system admin; account.admin): a
	// warning shown on the connection, never compared with the pin and never a refusal.
	Admin bool
	// TokenScopes and TokenExpiresAt are optional facts learned by a staged pasted-token probe, not guesses from identity.
	TokenScopes    []string
	TokenExpiresAt time.Time
}

// ProbeRequest is one identity probe: a request inside the connection's fence, sent with the new credential.
type ProbeRequest struct {
	StagedInput bool
	Record      brokerlocal.ConnectionRecord
	Manifest    manifest.Manifest
	Slot        string
	// Credential is the one to try, with its kind, its scopes and the servers it may go to. A new one isn't stored yet.
	Credential store.Credential
	// Stream is set when Slot is a socket-mode stream's own slot (SocketSlot): an app-level token, which names no
	// account. The probe is then the stream's connect call, and a success reports no account.
	Stream *manifest.Stream
}

// SocketSlot returns the socket-mode stream whose own credential slot (not the default one) is slot (23 Near real
// time: Slack's app-level token in the stream slot). Such a token belongs to the service app, not to an account:
// the identity probe can't run with it (Slack's auth.test answers for another identity, or not at all), so the
// slot is checked with the stream's connect call and binds no account. What it streams is still the pinned
// account's: the socket's hello names the app (one stream per app per broker), and every message passes the
// target filter against the sources' canonical arguments, whose workspace comes from the pin.
func SocketSlot(m manifest.Manifest, slot string) (manifest.Stream, bool) {
	return manifest.SocketSlot(m, slot)
}

// Prober runs identity probes. Probes are broker-internal: no grant, not subject to the ceiling's access level, and
// they never leave the record's fence. Any failure (network, 401, unexpected shape) is an error.
type Prober interface {
	Probe(ctx context.Context, req ProbeRequest) (Account, error)
}

// Renewer returns a slot's OAuth credential renewed first when its access token is about to expire (the OAuth
// manager's Prepare). A *RenewRefused error means the service's token endpoint refused the renewal.
type Renewer func(ctx context.Context, con, slot string) (store.Credential, error)

// RenewRefused is the error of a renewal the service's token endpoint refused, with the refusal code to report:
// grant.RefusalOAuthRefreshRejected (the refresh token expired or was revoked) or grant.RefusalOAuthClientRejected
// (the app's client id or secret). Err is the token request's error; it carries no token.
type RenewRefused struct {
	Code string
	Err  error
}

func (e *RenewRefused) Error() string {
	return "state: the credential can't be renewed: " + e.Code
}
func (e *RenewRefused) Unwrap() error { return e.Err }

// Config configures New.
type Config struct {
	Store     *store.Store
	Manifests *Manifests
	Workspace string // the broker's workspace ("wsp_…")
	BrokerID  string // the broker's id ("brk_…")
	// Sealing opens HPKE blobs sealed to the broker's X25519 sealing key (06 Putting a credential in).
	Sealing hpke.Opener
	Prober  Prober
	// Signer is the broker identity key (key id = BrokerID); it signs change log checkpoints.
	Signer    grant.Signer
	ChangeLog ChangeLogOptions
	Now       func() time.Time
	// Sources keeps source records; optional. Without it SOURCE proposals are refused
	// "unsupported" and the state digest covers no sources.
	Sources SourceStore
	// Limits holds the account limits of the pool's host and the key of all account limits. A broker pool's store needs
	// it; an ordinary store has no account limits.
	Limits *store.Limits
	// HostList reads the list of the pool's host, which counts instead of the store's own. Only for a broker pool's store.
	HostList func() (brokerlocal.HostList, error)
	// CheckInputServers preflights a staged form without holding a state/store write lock. Only pool typed sign-in uses it.
	CheckInputServers func(context.Context, brokerlocal.ConnectionRecord) error
	// OAuthApp says whether the pool's host has an OAuth app with that client id, and which managing app's own it is, "" for one of
	// the host's. Only for a broker pool's store.
	OAuthApp func(connector, client string) (owner string, known bool, err error)
	// SignIns reads the host's available OAuth authorizations for this immutable pool-store enrolment, without secrets.
	SignIns func() (*brokerv1.SignInOffers, error)
	// AppCap reads the creation cap that the pool's host set for the stores of this store's managing app. Only for a managed
	// workspace's store.
	AppCap func() brokerlocal.Ceiling
	// HostListChanges returns the last changes of that list, the oldest first. Goes with HostList.
	HostListChanges func() ([]store.ListChange, error)
}

// State is the broker-local state. It is safe for concurrent use; changes are serialised.
type State struct {
	st                *store.Store
	ms                *Manifests
	workspace         string
	broker            string
	sealing           hpke.Opener
	prober            Prober
	now               func() time.Time
	chain             *store.Chain
	sources           SourceStore
	run               string                               // Run
	limits            *store.Limits                        // nil: an ordinary store
	poolList          func() (brokerlocal.HostList, error) // Config.HostList
	checkInputServers func(context.Context, brokerlocal.ConnectionRecord) error
	oauthApp          func(connector, client string) (owner string, known bool, err error)
	signIns           func() (*brokerv1.SignInOffers, error)
	poolLists         func() ([]store.ListChange, error) // Config.HostListChanges
	appCap            func() brokerlocal.Ceiling         // Config.AppCap, nil: the store's own cap counts

	mu            sync.Mutex // serialises changes (but no network call) and guards the fields below
	pending       map[string]pendingCredential
	numbers       map[string]entryNumber // the open ones, and those of entries that wait for their grant (numbers.go)
	stagedNumbers map[string]stagedNumber
	numbersMax    int // numbersInAll, less in tests
	// numbersGiven counts them all.
	numbersGiven uint64
	outcomes     []*brokerv1.ChangeOutcome

	offer *brokerlocal.ApproverSet // Welcome.approvers of the current gateway session, never pinned by itself

	gwFileProtocol atomic.Uint32 // Welcome.file_protocol of the current gateway session (local.go)

	renewer atomic.Pointer[Renewer] // renews OAuth credentials before a check probes them (SetRenewer)

	useMu sync.Mutex
	uses  map[string]store.Credential // slotCredential, without their secrets

	consentMu      sync.Mutex
	consentReports uint64 // ConsentReport.number of the last one of this run

	withdrawn func() // a test's: after WithdrawConsent stored the withdrawal and before it reads the credential

	refMu      sync.Mutex // guards the refusal log budget
	refSeen    map[string]time.Time
	refBucket  bucket
	suppressed uint64
}

// bucket is a token bucket: rate tokens a second up to burst.
type bucket struct {
	rate, burst float64
	tokens      float64
	last        time.Time
}

func (b *bucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = b.burst
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(b.burst, b.tokens+dt*b.rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type pendingCredential struct {
	rec     brokerlocal.ConnectionRecord // as it was when the change was held
	slot    string
	sealed  []byte // nil: the grant that names it is answered refused
	number  []byte // that sealed is bound to
	refused string
	expires time.Time
}

// New returns the state over an opened store. A store without broker settings gets the defaults that `kelso-broker
// join` writes (the default creation cap, max_inflight 32), recorded in the change log as a local change.
func New(_ context.Context, c Config) (*State, error) {
	if c.Store == nil || c.Manifests == nil || c.Workspace == "" || c.BrokerID == "" || c.Prober == nil || c.Signer == nil {
		return nil, errors.New("state: store, manifests, workspace, broker id, prober and identity signer are required")
	}
	if c.Signer.KeyID() != c.BrokerID {
		return nil, errors.New("state: identity signer is not this broker")
	}
	if c.Store.Managed() != (c.Limits != nil) {
		return nil, errors.New("state: a broker pool's store, and only that, needs the pool's account limits")
	}
	if (c.HostList == nil) != (c.HostListChanges == nil) || c.HostList != nil && !c.Store.Managed() {
		return nil, errors.New("state: only a broker pool's store goes by the list of the pool's host")
	}
	if c.AppCap != nil && c.Store.ManagingApp() == "" {
		return nil, errors.New("state: only the store of a managed workspace goes by its managing app's creation cap")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	chain, err := store.NewChain(c.Store, ChangeLogSpec(c.ChangeLog), c.Signer, c.Now)
	if err != nil {
		return nil, err
	}
	s := &State{st: c.Store, ms: c.Manifests, workspace: c.Workspace, broker: c.BrokerID, sealing: c.Sealing,
		checkInputServers: c.CheckInputServers,
		prober:            c.Prober, now: c.Now, chain: chain, sources: c.Sources, limits: c.Limits, poolList: c.HostList, oauthApp: c.OAuthApp, signIns: c.SignIns, poolLists: c.HostListChanges, appCap: c.AppCap, run: rand.Text(), pending: map[string]pendingCredential{},
		numbers: map[string]entryNumber{}, numbersMax: numbersInAll,
		uses:    map[string]store.Credential{},
		refSeen: map[string]time.Time{}, refBucket: bucket{rate: RefusalLogRate, burst: RefusalLogBurst}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.update(s.recordServers); err != nil {
		return nil, fmt.Errorf("state: record the servers of stored credentials: %w", err)
	}
	err = s.update(func(tx *store.Tx) error {
		if _, ok, err := tx.Settings(); err != nil || ok {
			return err
		}
		def := brokerlocal.BrokerSettings{V: brokerlocal.Version, CreationCap: brokerlocal.DefaultCreationCap(),
			MaxInflight: DefaultMaxInflight}
		if err := tx.PutSettings(def); err != nil {
			return err
		}
		d, err := brokerlocal.SettingsDigest(def)
		if err != nil {
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.SettingsID, NewDigest: d.SHA256[:], Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return nil, fmt.Errorf("state: initialise settings: %w", err)
	}
	return s, nil
}

// Run is a random id of this start of the broker, the same for every tunnel (Hello.run). A store restored from a backup is
// opened by a new start, so it always comes with another one.
func (s *State) Run() string { return s.run }

// Store returns the underlying store.
func (s *State) Store() *store.Store { return s.st }

// Manifests returns the manifests the broker enforces.
func (s *State) Manifests() *Manifests { return s.ms }

// Record returns a connection record to act on: in a broker pool, with its ceiling within its account's limits, and only reading
// while the person's present sign-in is one only to read.
func (s *State) Record(id string) (brokerlocal.ConnectionRecord, bool, error) {
	return s.actOn(id, true)
}

// RecordForAnySignIn is Record without what the present sign-in takes away, for whoever has to say why something is refused.
func (s *State) RecordForAnySignIn(id string) (brokerlocal.ConnectionRecord, bool, error) {
	return s.actOn(id, false)
}

func (s *State) actOn(id string, signedIn bool) (brokerlocal.ConnectionRecord, bool, error) {
	var r brokerlocal.ConnectionRecord
	var ok bool
	err := s.st.View(func(tx *store.Tx) error {
		var err error
		if r, ok, err = tx.Record(id); err != nil || !ok {
			return err
		}
		if r, err = s.effective(tx, r); err != nil || !signedIn {
			return err
		}
		only, err := s.signedInToRead(tx, r)
		if only {
			r.Ceiling.Access = brokerlocal.AccessRead
		}
		return err
	})
	return r, ok, err
}

// StoredRecord returns a connection record as it is stored, for what no limit applies to.
func (s *State) StoredRecord(id string) (r brokerlocal.ConnectionRecord, ok bool, err error) {
	err = s.st.View(func(tx *store.Tx) error { r, ok, err = tx.Record(id); return err })
	return r, ok, err
}

// Records returns every connection record, sorted by id, as it is stored.
func (s *State) Records() ([]brokerlocal.ConnectionRecord, error) {
	var out []brokerlocal.ConnectionRecord
	err := s.st.View(func(tx *store.Tx) error {
		var err error
		out, err = tx.Records()
		return err
	})
	return out, err
}

// Settings returns the broker settings as they count: in a managed workspace's store with the creation cap of its managing app.
func (s *State) Settings() (brokerlocal.BrokerSettings, error) {
	var st brokerlocal.BrokerSettings
	err := s.st.View(func(tx *store.Tx) error {
		h, ok, err := s.settingsNow(tx)
		if err == nil && !ok {
			err = fmt.Errorf("%w: broker settings", store.ErrNotFound)
		}
		st = h.BrokerSettings
		return err
	})
	return st, err
}

// newConnectionID returns a fresh "con_" id: 16 random bytes in lower-case base32, the gateway's id shape.
func newConnectionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return "con_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

// queue adds an outcome for the next StateReport. Callers hold s.mu.
func (s *State) queue(o *brokerv1.ChangeOutcome) {
	if len(s.outcomes) >= MaxQueuedOutcomes {
		s.outcomes = s.outcomes[1:]
	}
	s.outcomes = append(s.outcomes, o)
}

// grantRefusal maps a change code to the grant refusal code an ExecResult carries for a credential action.
func grantRefusal(err error) string {
	switch Code(err) {
	case brokerlocal.CodeAccountMismatch:
		return grant.RefusalAccountMismatch
	case brokerlocal.CodeAccountRenamed:
		return grant.RefusalAccountRenamed
	case brokerlocal.CodeAccountPinnedElsewhere:
		return grant.RefusalAccountPinnedElsewhere
	case brokerlocal.CodeAccountProbeFailed:
		return grant.RefusalAccountProbeFailed
	case brokerlocal.CodeEndpointUnreachable:
		return grant.RefusalEndpointUnreachable
	case brokerlocal.CodeSealMismatch:
		return grant.RefusalSealMismatch
	case brokerlocal.CodeEntryUsed:
		return grant.RefusalEntryUsed
	case brokerlocal.CodeEntryEnded:
		return grant.RefusalEntryEnded
	case brokerlocal.CodeAppSecretLocalOnly, brokerlocal.CodeCeilingLocked:
		return grant.RefusalLocalOnly
	case grant.RefusalChangeRequired, grant.RefusalStoreUnavailable, grant.RefusalConnectionUnknown,
		grant.RefusalRequestMismatch, grant.RefusalCredentialMoved, grant.RefusalGenerationRetired, grant.RefusalLocalOnly:
		return Code(err)
	}
	return grant.RefusalStoreUnavailable
}

// SetRenewer installs the OAuth renewer Check uses (the OAuth manager is built after the state). Without one, Check
// probes an OAuth credential as stored.
func (s *State) SetRenewer(r Renewer) { s.renewer.Store(&r) }
