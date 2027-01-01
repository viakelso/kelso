package content

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tunnelwire"
	"viakelso.com/kelso/screen"
)

// Limits and defaults.
const (
	// DefaultTTL is how long a withheld value is kept when its rule sets no ttl (10 Data rules: default 30d).
	DefaultTTL = 30 * 24 * time.Hour
	// MinTTL and MaxTTL bound a rule's ttl.
	MinTTL = time.Minute
	MaxTTL = 365 * 24 * time.Hour
	// DefaultTombstone is how long a shredded value's row stays, so a late request says withheld_expired.
	DefaultTombstone = 7 * 24 * time.Hour
	// MaxLineage is how many ancestors of a session are checked for a value withheld from a call.
	MaxLineage = 16
)

// Op is the internal op that releases a withheld value (core.InternalOps key).
const (
	OpID      = "kelso.content.release"
	OpVersion = 1
	OpName    = "kelso.content.release@1"
)

// DataKeys creates and opens DEKs under a workspace's data key, reading the key records in the caller's transaction;
// *keys.Manager implements it.
type DataKeys interface {
	NewDEKIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, aad []byte) ([]byte, keys.Wrapped, error)
	OpenDEKIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, w keys.Wrapped, aad []byte) ([]byte, error)
}

// Raiser raises a work session's taint in the caller's transaction; *taint.Tracker implements it.
type Raiser interface {
	RaiseIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, session core.SessionID, to core.Taint) error
}

// Connections reads a connection of the workspace; *routing.Connections implements it.
type Connections interface {
	Get(ctx context.Context, wsp core.WorkspaceID, ref string) (catalog.Connection, error)
}

// Config configures a Service.
type Config struct {
	// Tx runs fn in a transaction of the workspace (store.Store.WithWorkspace).
	Tx    func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
	Keys  DataKeys
	Audit core.AuditLog
	// Filter screens a released value, and the approver's preview, as any read is screened: the detectors'
	// findings (secrets, codes, sign-in links), locks and the connection's drop and mask rules apply; only the
	// decision to withhold is lifted. Required: nothing is released unscreened.
	Filter core.ContentFilter
	// Approvals holds release requests; Policy decides them (the floor asks); Connections describes the
	// connection a value came from; Filters gives its data rules (none: the defaults). Request needs them.
	Approvals   core.ApprovalService
	Policy      core.PolicyEngine
	Connections Connections
	// Manifest gives a connector's manifest, whose provider can have a rule about who gets what came by which way. Nothing is
	// released without it.
	Manifest func(connector string, major int) (*manifest.Manifest, bool)
	Filters  core.FilterConfig
	// Taints, optional, gives the session taint the policy decides on; Raise, optional, raises the receiving
	// session at release, in the release's transaction.
	Taints core.TaintTracker
	Raise  Raiser
	// Rand, optional, is the source of the released value's delimiter keys (crypto/rand when nil).
	Rand  io.Reader
	Clock core.Clock
	Log   *slog.Logger
	// TTL is the default ttl (DefaultTTL when zero); Tombstone how long shredded rows stay (DefaultTombstone).
	TTL       time.Duration
	Tombstone time.Duration
	// MaxResponse is the gateway's response size (tunnelhub.Config.MaxResponse; zero: tunnelwire.DefaultMaxResponse).
	// The largest value Put seals derives from it (MaxValueBytes); a larger one is not kept: its marker stays, and a
	// release of it finds nothing (not_found).
	MaxResponse uint64
}

// MaxValueBytes is the largest sealed value for a response size: a value's reading context holds the document it
// came from, at most the response size, base64-encoded (a third more), and 1 MiB holds its field map and partitions.
func MaxValueBytes(maxResponse uint64) int {
	return int(maxResponse + maxResponse/3 + 1<<20) //nolint:gosec // G115: at most about 1.3 GiB
}

// Service is the withheld store and the content release (core.WithheldStore, core.InternalOp).
type Service struct {
	cfg Config
}

var (
	_ core.WithheldStore = (*Service)(nil)
	_ core.InternalOp    = (*Service)(nil)
)

// New returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Tx == nil || cfg.Keys == nil || cfg.Audit == nil || cfg.Filter == nil {
		return nil, errors.New("content: Tx, Keys, Audit and Filter are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.MaxResponse == 0 {
		cfg.MaxResponse = tunnelwire.DefaultMaxResponse
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.Tombstone <= 0 {
		cfg.Tombstone = DefaultTombstone
	}
	return &Service{cfg: cfg}, nil
}

// Ops returns the internal ops this service runs, for pipeline.Config.InternalOps.
func (s *Service) Ops() core.InternalOps { return core.InternalOps{OpName: s} }

// ValidID reports whether id has the shape of a withheld id: "w_" and 16 to 26 characters of lower-case base32
// (screen/markers issues 16).
func ValidID(id string) bool {
	if len(id) < 2+16 || len(id) > 2+ids.RandomLen || id[:2] != string(ids.PrefixWithheld) {
		return false
	}
	for _, c := range id[2:] {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// owner is what a stored value was withheld from, as the AAD binds it.
func ownerBinding(o core.WithheldOwner) string {
	if o.Subscription != "" {
		return "event:" + string(o.Subscription) + "/" + o.Event
	}
	return "call:" + string(o.Session) + "/" + string(o.Call)
}

// valueAAD binds a sealed value to its row (11 AEAD framing): the data purpose, the workspace, the table, the withheld
// id and the field, then the connection, the owner and the output path. A ciphertext or wrapped DEK copied to
// another item, owner, connection or path doesn't open.
func valueAAD(wsp core.WorkspaceID, id string, con core.ConnectionID, owner core.WithheldOwner, path string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "withheld_items", id, "value_enc", "1",
		string(con), ownerBinding(owner), path)
}

// checkOwner validates a Put owner: a call (session and call) or an event (subscription and event), and the
// connection.
func checkOwner(o core.WithheldOwner) error {
	bad := func(what string) error { return kelso.New(problem.Internal, "withheld: "+what) }
	if ids.Check(ids.PrefixConnection, string(o.Connection)) != nil {
		return bad("the connection is missing")
	}
	switch {
	case o.Session != "" && o.Subscription == "" && o.Event == "":
		if ids.Check(ids.PrefixSession, string(o.Session)) != nil || ids.Check(ids.PrefixCall, string(o.Call)) != nil {
			return bad("a call's session and call")
		}
	case o.Session == "" && o.Call == "" && o.Subscription != "":
		if ids.Check(ids.PrefixSubscription, string(o.Subscription)) != nil || ids.Check(ids.PrefixEvent, o.Event) != nil {
			return bad("an event's subscription and event")
		}
	default:
		return bad("a call's session or an event's subscription")
	}
	return nil
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Put implements core.WithheldStore: it seals each value in q's transaction (the call's or the intake's) and
// records one content.withheld entry with the ids and reasons, never a value or a path.
func (s *Service) Put(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, owner core.WithheldOwner, origin core.Origin,
	values []screen.WithheldValue) error {
	if len(values) == 0 {
		return nil
	}
	if q == nil || ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return kelso.New(problem.Internal, "withheld: workspace")
	}
	if err := checkOwner(owner); err != nil {
		return err
	}
	if origin.Connection != owner.Connection {
		return kelso.New(problem.Internal, "withheld: what the values came by is missing")
	}
	cameBy, err := json.Marshal(origin)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	now := s.cfg.Clock.Now()
	type logged struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	items := make([]logged, 0, len(values))
	skipped, unplaced := 0, 0
	for _, v := range values {
		if !ValidID(v.ID) {
			return kelso.New(problem.Internal, "withheld: malformed id")
		}
		if v.Context == nil {
			unplaced++ // without its reading context it could never be screened again: not kept
			continue
		}
		pt, err := json.Marshal(envelope{Span: v.Span, Context: v.Context})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(pt) > MaxValueBytes(s.cfg.MaxResponse) {
			clear(pt)
			skipped++
			continue
		}
		aad := valueAAD(wsp, v.ID, owner.Connection, owner, v.Path)
		ct, w, err := s.seal(ctx, q, wsp, aad, pt)
		clear(pt)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		err = q.WithheldInsert(ctx, store.WithheldInsertParams{
			WorkspaceID: string(wsp), ID: v.ID, ConnectionID: string(owner.Connection),
			SessionID: optional(string(owner.Session)), CallID: optional(string(owner.Call)),
			SubscriptionID: optional(string(owner.Subscription)), EventID: optional(owner.Event),
			Path: v.Path, Reason: v.Reason, ValueEnc: ct, ValueWdek: w.DEK, ValueKref: w.KeyRef, Way: optional(owner.Way),
			Now: now, ExpiresAt: now.Add(s.ttl(v.TTL)), Origin: cameBy,
		})
		if err != nil {
			return kelso.Wrap(problem.Internal, fmt.Errorf("content: insert withheld value: %w", err), "")
		}
		items = append(items, logged{ID: v.ID, Reason: v.Reason})
	}
	if skipped > 0 {
		s.cfg.Log.WarnContext(ctx, "withheld values too large to keep", "count", skipped, "max_bytes", MaxValueBytes(s.cfg.MaxResponse))
	}
	if unplaced > 0 {
		s.cfg.Log.WarnContext(ctx, "withheld values without a reading context not kept", "count", unplaced)
	}
	if len(items) == 0 {
		return nil
	}
	f := map[string]any{"connection": string(owner.Connection), "items": items}
	audit.AddOrigin(f, origin)
	if owner.Subscription != "" {
		f["subscription"], f["event_id"] = string(owner.Subscription), owner.Event
	} else {
		f["session"], f["call"] = string(owner.Session), string(owner.Call)
	}
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
		Event: core.EventContentWithheld, Time: now, Fields: f})
}

// ttl is how long a value is kept: the ttl of the rule that withheld it (carried out of the screening, so no
// configuration is read here), within MinTTL and MaxTTL, or the default when the rule sets none.
func (s *Service) ttl(rule time.Duration) time.Duration {
	if rule <= 0 {
		return s.cfg.TTL
	}
	return min(max(rule, MinTTL), MaxTTL)
}

// envelope is what is sealed for a withheld value: its reading context (screen.WithheldContext), whose document
// holds the value at the row's path (a span's field holding only the span's text), and whether it is a span. A
// release screens that document again under its op, field map and partitions and takes the value back out.
type envelope struct {
	Span    bool                    `json:"span,omitempty"`
	Context *screen.WithheldContext `json:"context"`
}

// seal encrypts a value under a fresh DEK wrapped by the workspace's data key.
func (s *Service) seal(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, aad, value []byte) ([]byte, keys.Wrapped, error) {
	dek, w, err := s.cfg.Keys.NewDEKIn(ctx, q, wsp, aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(dek)
	ct, err := aead.SealWithKey(dek, value, aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	return ct, w, nil
}

// errSealed is the internal cause when a stored value doesn't open; it never says why.
var errSealed = errors.New("content: withheld value does not open")

// open reverses seal, in q's transaction; the result starts with the value's kind byte.
func (s *Service) open(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.WithheldItem) ([]byte, error) {
	if len(row.ValueEnc) == 0 || len(row.ValueWdek) == 0 || row.ValueKref == "" {
		return nil, errSealed
	}
	aad := valueAAD(wsp, row.ID, core.ConnectionID(row.ConnectionID), rowOwner(row), row.Path)
	dek, err := s.cfg.Keys.OpenDEKIn(ctx, q, wsp, keys.Wrapped{DEK: row.ValueWdek, KeyRef: row.ValueKref}, aad)
	if err != nil {
		return nil, errors.Join(errSealed, err)
	}
	defer clear(dek)
	pt, err := aead.OpenWithKey(dek, row.ValueEnc, aad)
	if err != nil {
		return nil, errSealed
	}
	return pt, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// rowOwner is the owner a row was stored for.
func rowOwner(row store.WithheldItem) core.WithheldOwner {
	return core.WithheldOwner{Session: core.SessionID(deref(row.SessionID)), Call: core.CallID(deref(row.CallID)),
		Subscription: core.SubscriptionID(deref(row.SubscriptionID)), Event: deref(row.EventID),
		Connection: core.ConnectionID(row.ConnectionID), Way: deref(row.Way)}
}

// Sweep crypto-shreds the workspace's expired values (the ciphertext and wrapped DEK are deleted; the tombstone stays
// for Config.Tombstone), purges old tombstones and expired handed-event records. It returns how many values it
// shredded.
func (s *Service) Sweep(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	var n int64
	now := s.cfg.Clock.Now()
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		if n, err = q.WithheldShred(ctx, now, string(wsp)); err != nil {
			return err
		}
		if _, err = q.WithheldPurge(ctx, string(wsp), now.Add(-s.cfg.Tombstone)); err != nil {
			return err
		}
		_, err = q.SessionEventSweep(ctx, string(wsp), now)
		return err
	})
	return n, err
}
