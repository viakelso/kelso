// Package events runs events from services in the gateway (docs/design/23-events-and-watches.md): watches and the
// sources the brokers poll for them, the intake of the brokers' batches into events, and the subscriptions, queues and
// delivery that hand events to apps.
//
// The watch side has three parts, each implementing a port of core/ports_events.go:
//
//   - Watches (core.WatchService): a watch is created by its owner's chain with events:watch; its arguments are
//     canonicalised by the connector, the kind's read op is described for the owner with ctx.watch = true and only
//     an allow of policy creates it; it feeds a subscription of the same chain only. Policy activations, token
//     revocation and disabled connections pause watches; a paused watch holds no source.
//   - Sources (core.SourceManager): watches of one chain root with equal canonical arguments share one source; its
//     cap is the tightest of its watches' event types; a new or tightened source is admitted against the rate
//     group's poll budget at the sources' caps. The brokers learn about sources by SOURCE proposals after the
//     commit, and keep them by hourly renewals.
//   - Intake (core.WatchIntake): a broker's batch is checked against the broker holding the source, deduplicated on
//     (source, epoch, seq) with its hash, normalised by the connector's watch kind into events with stable ids,
//     screened by the content pipeline for each subscriber, enqueued with each event's taint in one transaction
//     with the batch record, and only then acknowledged.
package events

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Default limits (23 Watches, Limits). The watches per workspace and per principal are workspace settings
// (core.LimitSettings); these are their defaults.
const (
	DefaultWatchesPerWorkspace = core.DefaultWatchesPerWorkspace
	DefaultWatchesPerOwner     = core.DefaultWatchesPerPrincipal
	DefaultWatchesPerSource    = 32
	MaxEventsPerWatch          = 32
	MaxListWatches             = 200
)

// EventWatchUpdated is the audit event of a watch's change (events or subscription), logged like watch.created
// (AuditConfig). It adds to the audit events of core/ports_events.go.
const EventWatchUpdated = "watch.updated"

// WatchCatalog is what watches need of the catalog: a visible connection, and a visible op on it within the
// principal's token constraints. *catalog.Catalog implements it.
type WatchCatalog interface {
	Connection(ctx context.Context, p core.Principal, con string) (core.ConnectionRef, error)
	Resolve(ctx context.Context, p core.Principal, con string, opID string, version int) (core.OpDef, kit.AnyOp, error)
}

// accountLookup is the catalog's whole record of a connection, for the account the broker pinned
// (kit.Connection.Account): a watch kind may canonicalise to it (slack.message.created's workspace).
// *catalog.Catalog implements it; a WatchCatalog without it gives kinds an empty account.
type accountLookup interface {
	Lookup(ctx context.Context, p core.Principal, con string) (catalog.Connection, error)
}

// Describer builds a read op's request descriptor (core.OpRuntime.Describe). *opruntime.Runtime implements it.
type Describer interface {
	Describe(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (core.Descriptor, string, error)
}

// WatchLimits are the watch limits; zero fields take the defaults. PerWorkspace and PerOwner apply where the
// workspace doesn't set watches_per_workspace or watches_per_principal (core.LimitSettings).
type WatchLimits struct {
	PerWorkspace, PerOwner, PerSource int
}

// WatchConfig wires Watches. Every field but Apps, Events, Clock, Log and Limits is required.
type WatchConfig struct {
	Tx        TxFunc
	Kinds     *WatchKinds
	Catalog   WatchCatalog
	Describer Describer
	Policy    core.PolicyEngine
	Sources   core.SourceManager
	Audit     core.AuditLog
	// Apps checks an app chain's consent (an unticked connection is consent_required); nil checks only the token's
	// constraints, which already carry the ticked connections.
	Apps core.AppRegistry
	// Events receives watch.paused and watch.resumed for the owner's subscriptions (best effort); optional.
	Events core.EventSink
	Clock  core.Clock
	Log    *slog.Logger
	Limits WatchLimits
	// InUse says whether a watch paused by policy may resume; pausing never asks.
	InUse core.InUse
	// Standing answers what a token family may do now.
	Standing func(ctx context.Context, wsp core.WorkspaceID, fam core.FamilyID) (core.Principal, error)
	// PolicyVersion names all that decides now beside the active document whose hash it gets: the owners' entries and the
	// way of confirming.
	PolicyVersion func(ctx context.Context, wsp core.WorkspaceID, document []byte) ([]byte, error)
	// Ceiling is that of the app that manages the workspace now, nil when none does. A watch is evaluated under it, not under
	// the one it was made with.
	Ceiling core.CeilingOf
}

// Watches implements core.WatchService.
type Watches struct {
	cfg WatchConfig

	mu       sync.Mutex
	failures map[string]evalFailure // watches whose re-evaluation failed internally, by id
	notes    limitNotes             // when a refusal at a limit was last audited
}

// evalFailure counts a watch's consecutive internal re-evaluation failures and when it may be tried again.
type evalFailure struct {
	n    int
	next time.Time
}

var _ core.WatchService = (*Watches)(nil)

// NewWatches returns the watch service.
func NewWatches(cfg WatchConfig) (*Watches, error) {
	if cfg.Tx == nil || cfg.Kinds == nil || cfg.Catalog == nil || cfg.Describer == nil || cfg.Policy == nil ||
		cfg.Sources == nil || cfg.Audit == nil || cfg.InUse == nil || cfg.Standing == nil || cfg.PolicyVersion == nil || cfg.Ceiling == nil {
		return nil, errors.New("events: Watches needs Tx, Kinds, Catalog, Describer, Policy, Sources, Audit, InUse, Standing, PolicyVersion and Ceiling")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Limits.PerWorkspace <= 0 {
		cfg.Limits.PerWorkspace = DefaultWatchesPerWorkspace
	}
	if cfg.Limits.PerOwner <= 0 {
		cfg.Limits.PerOwner = DefaultWatchesPerOwner
	}
	if cfg.Limits.PerSource <= 0 {
		cfg.Limits.PerSource = DefaultWatchesPerSource
	}
	return &Watches{cfg: cfg, failures: map[string]evalFailure{}}, nil
}

func isAdmin(p core.Principal) bool { return p.HasScope(core.ScopeAdminConnections) }

// userSelf reports whether p is a user acting as themself in a web session (no app, no agent). Such a user sees,
// pauses and deletes every watch rooted at them, whichever of their apps or agents created it, without
// events:watch, which a member's web session doesn't hold; creating, changing and resuming a watch still take it, but for one
// from before an agent's new key, which only this user can let go on (heir).
func userSelf(p core.Principal) bool {
	return p.Kind == ids.KindUser && p.ID == p.Root() && p.App == "" && p.WebSession != ""
}

// looksAfter reports whether p lets the watches of the agent with this root go on after its new key: its person, or for an agent of the
// workspace whoever may give it that key, an owner or admin. Both in their own web session.
func looksAfter(p core.Principal, root string) bool {
	if !userSelf(p) {
		return false
	}
	return root == string(p.ID) ||
		core.PrincipalID(root).Kind() == ids.KindAgent && p.HasScope(core.ScopeAdminUsers) && p.HasScope(core.ScopeAdminConnections)
}

func notFound() error { return kelso.New(problem.NotFound, "watch") }

// mayControl checks that p may pause or delete a watch: events:watch, as for owning one, or an admin's
// admin:connections, or a user in their own web session (userSelf). The HTTP layer lets events:read through for that
// session; any other caller holding only events:read (every token does) controls no watch, not even its client's own.
func mayControl(p core.Principal) error {
	if p.HasScope(core.ScopeEventsWatch) || isAdmin(p) || userSelf(p) {
		return nil
	}
	return core.MissingScope(p, core.ScopeEventsWatch)
}

// mayOwn checks that p may own watches: the events:watch scope, and a chain that starts at a person or at an agent of the workspace (a
// source has one such root, checked against the connection ceiling's root principals).
func mayOwn(p core.Principal) error {
	if !p.HasScope(core.ScopeEventsWatch) {
		return core.MissingScope(p, core.ScopeEventsWatch)
	}
	if p.Of() == "" || p.Workspace == "" {
		return kelso.New(problem.WatchNotAllowed, "a watch belongs to a chain that starts at a person or an agent of the workspace")
	}
	return nil
}

// plan is a watch request checked and evaluated for its owner.
type plan struct {
	con      core.ConnectionRef
	kind     *Kind
	args     json.RawMessage // canonical, JSON
	argsCBOR []byte
	events   []string
	capS     int
	maxLatS  int // the latency the owner accepts (0: the events' caps)
	decision core.Decision
	// rule is the service's rule about agents, also one with a later date, and ownUse whether the watch gets a source for its own use
	// because of it (setUse).
	rule   *manifest.ProviderRule
	ownUse bool
	strict bool // no other source will do
	// under is what the decision was made under. It is stored with the watch; re-evaluation picks up every watch whose
	// stored value isn't the present one.
	under []byte
}

// kindOf returns the kind of a visible connection.
func (s *Watches) kindOf(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, kind string) (*Kind, error) {
	var conn store.WatchConnectionRow
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.WatchConnection(ctx, string(wsp), string(con.ID))
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "connection")
		}
		conn = rows[0]
		return nil
	})
	if err != nil {
		return nil, err
	}
	k, err := s.cfg.Kinds.Kind(conn.Connector, int(conn.ConnectorMajor), kind)
	if err != nil {
		return nil, kelso.New(problem.WatchKindUnknown, "")
	}
	return k, nil
}

// watchCap validates the asked event types (checkEvents) and returns them with the watch's cap and the latency the
// owner accepts: the events' cap, or that latency when it is looser (23 Admission: a looser cap polls slower). An
// asked latency tighter than the events' cap, or past the loosest source cap, is invalid. A kept one (the watch's
// stored max_latency_s, the patch didn't name it) that the events' cap has since reached (other events, or a manifest
// that loosened a cap) gives way to the events' cap instead: it no longer asks for anything looser, and failing it
// would refuse an update that didn't touch it, or pause the watch at re-evaluation as if policy denied it.
func watchCap(k *Kind, evs []string, maxLatS int, kept bool) ([]string, int, int, error) {
	out, capS, err := checkEvents(k, evs)
	if err != nil || maxLatS == 0 {
		return out, capS, 0, err
	}
	if kept && maxLatS <= capS {
		return out, capS, 0, nil
	}
	if maxLatS < capS || maxLatS > brokerlocal.MaxSourceCapS {
		return nil, 0, 0, kelso.New(problem.InvalidInput,
			fmt.Sprintf("max_latency_s: from the events' cap (%d s) to %d s", capS, brokerlocal.MaxSourceCapS))
	}
	return out, maxLatS, maxLatS, nil
}

// checkEvents validates the asked event types against the kind and returns them sorted with the source cap they
// make (the smallest effective cap, 23 Latency classes and caps).
func checkEvents(k *Kind, evs []string) ([]string, int, error) {
	if len(evs) == 0 || len(evs) > MaxEventsPerWatch {
		return nil, 0, kelso.New(problem.InvalidInput, fmt.Sprintf("events: 1..%d event types", MaxEventsPerWatch))
	}
	out := slices.Clone(evs)
	slices.Sort(out)
	out = slices.Compact(out)
	var capD time.Duration
	for _, t := range out {
		c, ok := k.EventCap(t)
		if !ok {
			return nil, 0, kelso.New(problem.InvalidInput, "events: not an event type of the kind")
		}
		if capD == 0 || c < capD {
			capD = c
		}
	}
	return out, int(capD / time.Second), nil
}

// connectionFacts returns what a watch kind's canonicalisation sees of the connection: the account the broker pinned
// and the non-secret config, from the catalog. A failed lookup refuses the watch (a transient store failure stays
// transient) rather than canonicalising without them: a kind would then answer for a connection it can't see (jira
// would refuse a Cloud site as Data Center). A catalog without the lookup (tests) gives neither.
func (s *Watches) connectionFacts(ctx context.Context, p core.Principal, con core.ConnectionRef) (string, map[string]string, error) {
	l, ok := s.cfg.Catalog.(accountLookup)
	if !ok {
		return "", nil, nil
	}
	c, err := l.Lookup(ctx, p, string(con.ID))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "watch: the connection not looked up", "connection", string(con.ID),
			"code", string(kelso.CodeOf(err)))
		var ke *kelso.Error
		if errors.As(err, &ke) {
			return "", nil, ke
		}
		return "", nil, kelso.New(problem.Transient, "connection")
	}
	return c.AccountID, c.Config, nil
}

// canonicalize runs the connector's canonicalisation (connector code on caller input: an error or a panic is
// invalid_input, never a crash) and checks the result's shape. The kind sees the connection's pinned account and
// its non-secret config (a copy), as op code does, so it can refuse what its poll can't serve (jira's Data Center).
func canonicalize(ctx context.Context, k *Kind, con core.ConnectionRef, account string, config map[string]string, args map[string]any) (js json.RawMessage, cb []byte, err error) {
	defer func() {
		if v := recover(); v != nil {
			js, cb, err = nil, nil, kelso.New(problem.InvalidInput, "args")
		}
	}()
	if args == nil {
		args = map[string]any{}
	}
	kc := &noCallCtx{Context: ctx, conn: kit.Connection{ID: string(con.ID), Label: con.Label, Connector: con.Connector,
		Account: account, Config: maps.Clone(config)}}
	c, err := k.Impl.Canonicalize(kc, args)
	if err != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) {
			return nil, nil, ke
		}
		return nil, nil, opruntime.ErrorFor(err)
	}
	return canonicalArgs(c)
}

// opInput is the read op's input a watch with these canonical arguments stands for (kit.WatchOpInput): the
// canonical arguments themselves for a kind that doesn't map them. Connector code on stored arguments: a panic or
// an input that doesn't marshal is invalid_input, never a crash.
func opInput(k *Kind, args json.RawMessage) (in json.RawMessage, err error) {
	m, ok := k.Impl.(kit.WatchOpInput)
	if !ok {
		return args, nil
	}
	defer func() {
		if v := recover(); v != nil {
			in, err = nil, kelso.New(problem.InvalidInput, "args")
		}
	}()
	var a map[string]any
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	if err := dec.Decode(&a); err != nil {
		return nil, kelso.New(problem.InvalidInput, "args")
	}
	if a == nil {
		a = map[string]any{}
	}
	b, err := json.Marshal(m.OpInput(a))
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "args")
	}
	return b, nil
}

// activeHash returns the hash of the workspace's active policy document (nil: none) and the version of all that decides with it.
// It is read before an evaluation: what changes meanwhile leaves the older version stored, and the next round finds it.
func (s *Watches) activeHash(ctx context.Context, wsp core.WorkspaceID) (h, version []byte, err error) {
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.WatchActivePolicyHash(ctx, string(wsp))
		if err == nil && len(rows) > 0 {
			h = rows[0]
		}
		return err
	})
	if err != nil || h == nil {
		return h, h, err
	}
	version, err = s.cfg.PolicyVersion(ctx, wsp, h)
	return h, version, err
}

// decidedUnder is what a watch keeps of what it was decided under: the version of the policy (WatchConfig.PolicyVersion; nil:
// none was active), and where an app manages the workspace a digest of that and the whole ceiling, so that any change of either
// decides it anew. The hash of the document alone would leave out what the owners decide beside it.
func decidedUnder(version []byte, c *core.AppCeiling) ([]byte, error) {
	if c == nil {
		return version, nil
	}
	b, err := json.Marshal(struct {
		Policy  []byte
		Ceiling *core.AppCeiling
	}{version, c})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	d := sha256.Sum256(b)
	return d[:], nil
}

// pinned is the DecisionContext version of a stored hash (zero: the active version, for nil).
func pinned(hash []byte) [32]byte {
	var pv [32]byte
	copy(pv[:], hash)
	return pv
}

// evaluate describes the kind's read op with the arguments for p, with ctx.watch, and asks policy under the
// version of hash (nil: the active one, as the database has it).
func (s *Watches) evaluate(ctx context.Context, p core.Principal, con core.ConnectionRef, k *Kind, args json.RawMessage,
	hash []byte) (core.Decision, error) {
	def, op, err := s.cfg.Catalog.Resolve(ctx, p, string(con.ID), k.OpID, k.OpVersion)
	if err != nil {
		return core.Decision{}, err
	}
	input, err := opInput(k, args)
	if err != nil {
		return core.Decision{}, err
	}
	desc, _, err := s.cfg.Describer.Describe(ctx, p, def, op, input)
	if err != nil {
		return core.Decision{}, err
	}
	desc.Now = s.cfg.Clock.Now()
	desc.Ctx = &core.DescriptorCtx{Watch: true}
	d := s.cfg.Policy.Decide(ctx, desc, core.DecisionContext{PolicyVersion: pinned(hash), Latest: hash == nil})
	if policyUnavailable(d) {
		// Not the policy's answer: the version couldn't be loaded. An internal failure, so re-evaluation backs off
		// and tries again instead of recording a deny that would stick until the next activation.
		// A busy database stays its cause, so a caller is told to try again (core.AnswerOf).
		if d.DenyCode == string(problem.Transient) {
			return core.Decision{}, kelso.Wrap(problem.Internal, store.ErrBusy, "policy unavailable")
		}
		return core.Decision{}, kelso.New(problem.Internal, "policy unavailable")
	}
	return d, nil
}

// policyUnavailableRule is the rule the policy engine names when it denies because the policy version couldn't be
// loaded (policy.Engine.Decide never fails; TestPolicyUnavailableRule keeps the two equal).
const policyUnavailableRule = "policy.unavailable"

// policyUnavailable reports whether d is the engine's deny for a policy it couldn't load.
func policyUnavailable(d core.Decision) bool {
	return d.Outcome == core.OutcomeDeny && slices.Contains(d.Rules, policyUnavailableRule)
}

// refusal is the error of a decision other than allow: a standing read can't wait for an approval per poll.
func refusal(d core.Decision) error {
	if d.DenyCode == string(problem.CeilingDenied) { // no policy would allow it either
		return core.Denial(d)
	}
	e := kelso.New(problem.WatchNotAllowed, string(d.Outcome))
	if len(d.Rules) > 0 {
		e.Rule = d.Rules[0]
	}
	return e
}

// consent checks an ordinary app chain's consent for the connection (23 Watches; ADR-0031): the consent of the chain's root
// user to the chain's app, read directly (AppRegistry.Consents serves only the user through kelso's own surfaces).
func (s *Watches) consent(ctx context.Context, p core.Principal, con core.ConnectionID) error {
	// A non-nil ceiling comes from the live check of the managing app in this workspace.
	// That authority does not depend on an ordinary-app consent.
	if p.App == "" || p.Ceiling != nil || s.cfg.Apps == nil {
		return nil
	}
	c, err := s.cfg.Apps.ConsentOf(ctx, p.Workspace, core.UserID(p.Root()), core.AppID(p.App))
	if kelso.CodeOf(err) == problem.NotFound {
		return kelso.New(problem.ConsentRequired, "")
	}
	if err != nil {
		return err
	}
	if c.Connections == nil || slices.Contains(c.Connections, con) {
		return nil
	}
	return kelso.New(problem.ConsentRequired, "connection")
}

// prepare checks and evaluates a watch for p: the connection, the kind, a rule of the service about who may read this way, the
// events, the canonical arguments, the consent and policy. Only allow passes.
func (s *Watches) prepare(ctx context.Context, p core.Principal, conRef, kind string, args map[string]any, evs []string, maxLatS int, kept bool) (plan, error) {
	con, err := s.cfg.Catalog.Connection(ctx, p, conRef)
	if err != nil {
		return plan{}, err
	}
	k, err := s.kindOf(ctx, p.Workspace, con, kind)
	if err != nil {
		return plan{}, err
	}
	if rule := k.Manifest.Forbids(string(p.Use()), manifest.WayAPI, s.cfg.Clock.Now()); rule != nil {
		return plan{}, &kelso.Error{Code: problem.ProviderRule, Detail: core.SaysTo(rule, p)}
	}
	pl := plan{con: con, kind: k}
	s.setUse(ctx, p, &pl)
	if pl.events, pl.capS, pl.maxLatS, err = watchCap(k, evs, maxLatS, kept); err != nil {
		return plan{}, err
	}
	account, config, err := s.connectionFacts(ctx, p, con)
	if err != nil {
		return plan{}, err
	}
	if pl.args, pl.argsCBOR, err = canonicalize(ctx, k, con, account, config, args); err != nil {
		return plan{}, err
	}
	if err := s.consent(ctx, p, con.ID); err != nil {
		return plan{}, err
	}
	hash, version, err := s.activeHash(ctx, p.Workspace)
	if err != nil {
		return plan{}, err
	}
	if pl.under, err = decidedUnder(version, p.Ceiling); err != nil {
		return plan{}, err
	}
	if pl.decision, err = s.evaluate(ctx, p, con, k, pl.args, hash); err != nil {
		return plan{}, err
	}
	if pl.decision.Outcome != core.OutcomeAllow {
		return plan{}, refusal(pl.decision)
	}
	return pl, nil
}

// snapshot is the principal a watch keeps for re-evaluation and intake: ids, codes and scopes, no secret. The time left until
// a chosen end changes by itself, and isn't one of the rights.
func snapshot(p core.Principal) json.RawMessage {
	k := keptOwner{Principal: p, WithoutAgent: p.Use() == core.UseWithoutAgent}
	k.WebSession, k.AuthTime, k.Constraints.TTL = "", time.Time{}, 0
	b, _ := json.Marshal(k) //nolint:errchkjson // a Principal always marshals
	return b
}

// keptOwner is a principal as a watch keeps it. Its use is kept beside it, since a Principal doesn't carry it into JSON: nothing
// else that is stored may go by a statement of earlier. Each round reads it anew (followAccesses).
type keptOwner struct {
	core.Principal
	WithoutAgent bool `json:"without_agent,omitempty"`
}

// decisionJSON is what a watch records of its last evaluation (no values).
func decisionJSON(d core.Decision) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"outcome": d.Outcome, "rules": nonNilStrings(d.Rules), //nolint:errchkjson // plain values
		"policy_version": hex.EncodeToString(d.PolicyVersion[:])})
	return b
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ownerOf is the subscription owner key of a principal.
func ownerOf(p core.Principal) core.OwnerKey { return core.OwnerOf(p) }

// subscriptionOwned checks that sub exists and belongs to the owner (not_found otherwise, so ids of other chains
// can't be probed), and key-share locks it: call it before anything locks a source, so the lock order is the
// subscription's, then the source's, as in subscription delete.
func subscriptionOwned(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, sub core.SubscriptionID, o core.OwnerKey) error {
	if ids.Check(ids.PrefixSubscription, string(sub)) != nil {
		return kelso.New(problem.NotFound, "subscription")
	}
	rows, err := q.WatchSubscriptionOwner(ctx, string(wsp), string(sub))
	if err != nil {
		return err
	}
	if len(rows) == 0 || rows[0].RootPrincipalID != string(o.Root) || rows[0].Client != o.Client {
		return kelso.New(problem.NotFound, "subscription")
	}
	return nil
}

// Kinds implements core.WatchService: the kinds of the connection's manifest whose read op p may call.
func (s *Watches) Kinds(ctx context.Context, p core.Principal, conRef string) ([]core.WatchKindInfo, error) {
	con, err := s.cfg.Catalog.Connection(ctx, p, conRef)
	if err != nil {
		return nil, err
	}
	var conn store.WatchConnectionRow
	if err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.WatchConnection(ctx, string(p.Workspace), string(con.ID))
		if err != nil || len(rows) == 0 {
			return errors.Join(err, kelso.New(problem.NotFound, "connection"))
		}
		conn = rows[0]
		return nil
	}); err != nil {
		return nil, err
	}
	out := []core.WatchKindInfo{}
	for _, k := range s.cfg.Kinds.Of(conn.Connector, int(conn.ConnectorMajor)) {
		if _, _, err := s.cfg.Catalog.Resolve(ctx, p, string(con.ID), k.OpID, k.OpVersion); err != nil {
			continue
		}
		info := core.WatchKindInfo{Kind: k.Name, Op: k.Spec.Op, Events: map[string]core.EventClass{},
			MinS: k.Spec.Cadence.MinS, MaxS: k.Spec.Cadence.MaxS, Streamed: k.Spec.Stream != "", Args: k.Impl.Spec().Args}
		for t, ec := range k.Spec.Events {
			c, _ := k.EventCap(t)
			info.Events[t] = core.EventClass{Class: ec.Class, CapS: int(c / time.Second)}
		}
		info.Subject = kindSubject(k)
		out = append(out, info)
	}
	return out, nil
}

// Create implements core.WatchService.
func (s *Watches) Create(ctx context.Context, p core.Principal, req core.WatchRequest) (core.Watch, error) {
	if err := mayOwn(p); err != nil {
		return core.Watch{}, err
	}
	pl, err := s.prepare(ctx, p, req.Connection, req.Kind, req.Args, req.Events, req.MaxLatencyS, false)
	if err != nil {
		return core.Watch{}, err
	}
	o := ownerOf(p)
	now := s.cfg.Clock.Now()
	id := core.WatchID(ids.New(ids.PrefixWatch))
	var hit *limitHit
	err = s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		hit = nil
		if err := subscriptionOwned(ctx, q, p.Workspace, req.Subscription, o); err != nil {
			return err
		}
		if err := q.WatchLockWorkspace(ctx, string(p.Workspace)); err != nil {
			return err
		}
		h, err := s.checkLimits(ctx, q, p.Workspace, o, now)
		hit = h
		if err != nil {
			return err
		}
		src, err := s.source(ctx, q, p, pl, "")
		if err != nil {
			return err
		}
		if err := q.WatchInsert(ctx, store.WatchInsertParams{WorkspaceID: string(p.Workspace), ID: string(id),
			ConnectionID: string(pl.con.ID), Kind: pl.kind.Name, Args: pl.args, Events: pl.events,
			SubscriptionID: string(req.Subscription), SourceID: string(src.ID), CapS: int32(pl.capS), //nolint:gosec // 30..900
			MaxLatencyS:      int32(pl.maxLatS), //nolint:gosec // 0..900 (watchCap)
			OwnerPrincipalID: string(p.ID), Chain: chainStrings(p.Chain), RootPrincipalID: string(o.Root),
			Client: o.Client, PolicyDecision: decisionJSON(pl.decision), Principal: snapshot(p),
			PolicyVersion: pl.under, ManagedEpoch: p.ManagedEpoch, Now: now}); err != nil {
			return err
		}
		if req.Created != nil {
			if err := req.Created(ctx, q, string(id)); err != nil {
				return err
			}
		}
		return s.audit(ctx, q, p.Workspace, core.EventWatchCreated, now, map[string]any{"watch": string(id),
			"connection": string(pl.con.ID), "watch_kind": pl.kind.Name, "events": pl.events, "source": string(src.ID),
			"chain": chainStrings(p.Chain), "client": o.Client, "use": string(p.Use()), "decision": decisionFields(pl.decision)})
	})
	if hit != nil {
		s.limitReached(ctx, p.Workspace, *hit, now)
	}
	if err != nil {
		return core.Watch{}, err
	}
	s.takeUp(ctx, p.Workspace)
	s.recheck(ctx, p.Workspace, id, pl.under)
	s.syncSources(ctx, p.Workspace)
	return s.Get(ctx, p, id)
}

// takeUp notes since when the workspace's new, resumed and changed watches get what their sources find. It has a transaction
// of its own, after theirs: a batch that was taken in before a watch's commit has passed it by. A failure leaves it to the
// next round.
func (s *Watches) takeUp(ctx context.Context, wsp core.WorkspaceID) {
	if err := s.takeUpNow(ctx, wsp); err != nil {
		s.cfg.Log.WarnContext(ctx, "watch take-up", "err", err.Error())
	}
}

func (s *Watches) takeUpNow(ctx context.Context, wsp core.WorkspaceID) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		ids, err := q.WatchesToTakeUp(ctx, string(wsp))
		if err != nil || len(ids) == 0 {
			return err
		}
		return q.WatchesTakeUp(ctx, s.cfg.Clock.Now(), string(wsp), ids)
	})
}

// recheck closes the window between a watch's evaluation and its commit: if another policy version became active or the
// ceiling changed meanwhile, the watch is evaluated again now (a policy activation's scan may have passed it already).
// A failure leaves it to the next run, which finds it by what it was decided under.
func (s *Watches) recheck(ctx context.Context, wsp core.WorkspaceID, id core.WatchID, under []byte) {
	now, err := s.present(ctx, wsp)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "watch re-check", "watch", string(id), "err", err.Error())
		return
	}
	if bytes.Equal(now.under, under) {
		return
	}
	var rows []store.Watch
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		rows, err = q.WatchGet(ctx, string(wsp), string(id))
		return err
	}); err != nil || len(rows) == 0 {
		return
	}
	if _, err := s.reevaluateOne(ctx, wsp, rows[0], now); err != nil {
		s.cfg.Log.WarnContext(ctx, "watch re-check", "watch", string(id), "err", err.Error())
	}
}

// setUse says whether the watch of a plan gets a source for the use of its owner p (23 One use per source): only where the service has
// a rule about agents, because without one a second source costs a place and polls for nothing. A broker that can't be told of a use without an agent reads for it
// as for an agent, which is never more than it may.
func (s *Watches) setUse(ctx context.Context, p core.Principal, pl *plan) {
	if pl.rule = pl.kind.agentRule(); pl.rule == nil {
		return
	}
	pl.ownUse = true
	if p.Use() == core.UseWithoutAgent {
		pl.ownUse, _ = s.cfg.Sources.TellsUse(ctx, p.Workspace, pl.con.ID)
	}
}

// source ensures the source of a plan for its owner p. Where there is no room for one of its own use, it shares the other until the
// service's rule holds. It checks the watches-per-source limit (self, the watch being changed, doesn't count twice).
func (s *Watches) source(ctx context.Context, q *store.Queries, p core.Principal, pl plan, self core.WatchID) (core.Source, error) {
	wsp := p.Workspace
	minS, maxS, err := cadence(pl.kind, pl.capS)
	if err != nil {
		return core.Source{}, err
	}
	req := core.SourceRequest{Connection: pl.con.ID, Kind: pl.kind.Name, Args: pl.argsCBOR, Root: p.Root(),
		Consumer: core.AppID(p.App), WithoutAgent: p.Use() == core.UseWithoutAgent, Shared: !pl.ownUse, CapS: pl.capS, MinS: minS, MaxS: maxS}
	on := "" // the source that self reads by now
	if self != "" {
		if err := q.SourceLockConnection(ctx, string(wsp), string(pl.con.ID)); err != nil { // so that no other watch joins it meanwhile
			return core.Source{}, err
		}
		ws, err := q.WatchGet(ctx, string(wsp), string(self))
		if err != nil {
			return core.Source{}, err
		}
		if len(ws) > 0 && ws[0].Status == string(core.WatchActive) {
			on = ws[0].SourceID
			n, err := q.WatchCountSource(ctx, string(wsp), on)
			if err != nil {
				return core.Source{}, err
			}
			if n == 1 {
				req.Leaves = core.SourceID(on)
			}
		}
	}
	src, err := s.cfg.Sources.Ensure(ctx, q, wsp, req)
	if kelso.CodeOf(err) == problem.LimitExceeded && pl.ownUse && !pl.strict && s.cfg.Clock.Now().Before(pl.rule.Since()) {
		req.Shared = true
		src, err = s.cfg.Sources.Ensure(ctx, q, wsp, req)
	}
	if err != nil {
		return core.Source{}, err
	}
	n, err := q.WatchCountSource(ctx, string(wsp), string(src.ID))
	if err != nil {
		return core.Source{}, err
	}
	if on == string(src.ID) {
		n--
	}
	if n >= int64(s.cfg.Limits.PerSource) {
		return core.Source{}, kelso.New(problem.LimitExceeded, problem.LimitWatchesPerSource)
	}
	return src, nil
}

// checkLimits checks the watches per workspace and per principal before a create, against the workspace's settings
// (core.LimitSettings) or else the gateway's defaults. A refusal names the setting and returns what it hit, for
// limitReached once the transaction is over; a create that brings a count to four fifths of its limit is audited
// (watch.limit_near) in the transaction, so the entry stands only if the watch does.
func (s *Watches) checkLimits(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, o core.OwnerKey, now time.Time) (*limitHit, error) {
	set, err := core.ReadLimitSettings(ctx, q, wsp)
	if err != nil {
		return nil, err
	}
	set = set.Or(core.LimitSettings{WatchesPerPrincipal: s.cfg.Limits.PerOwner, WatchesPerWorkspace: s.cfg.Limits.PerWorkspace})
	all, err := q.WatchCountWorkspace(ctx, string(wsp))
	if err != nil {
		return nil, err
	}
	mine, err := q.WatchCountOwner(ctx, string(wsp), string(o.Root), o.Client)
	if err != nil {
		return nil, err
	}
	hits := []limitHit{
		{setting: core.SettingWatchesPerWorkspace, limit: set.WatchesPerWorkspace, count: int(all), owner: o},
		{setting: core.SettingWatchesPerPrincipal, limit: set.WatchesPerPrincipal, count: int(mine), owner: o},
	}
	for _, h := range hits {
		if h.count >= h.limit {
			return &h, limitExceeded(problem.LimitWatches, h.setting, h.limit)
		}
	}
	for _, h := range hits {
		if h.near() {
			if err := s.audit(ctx, q, wsp, EventWatchLimitNear, now, h.fields()); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

// limitReached audits a refusal at a watch limit (watch.limit_reached), at most once an hour for the same principal
// and setting, in a transaction of its own (the refused one rolled back), also when the caller has gone. Best effort: a
// failure is logged.
func (s *Watches) limitReached(ctx context.Context, wsp core.WorkspaceID, h limitHit, now time.Time) {
	due, suppressed := s.notes.due(wsp, h, now)
	if !due {
		return
	}
	fields := h.fields()
	fields["suppressed"] = suppressed
	if err := audit.Refused(ctx, wsp, core.AuditConfig, func(ctx context.Context) error {
		return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			return s.audit(ctx, q, wsp, EventWatchLimitReached, now, fields)
		})
	}); err != nil {
		s.notes.forget(wsp, h, suppressed)
		s.cfg.Log.WarnContext(ctx, "watch limit audit", "setting", h.setting, "err", err.Error())
	}
}

// syncSources asks the source manager to tell the brokers about source changes after a commit (Sources.Kick):
// in the background, so a slow broker never holds up a watch call. Without Kick the background run does it.
func (s *Watches) syncSources(_ context.Context, wsp core.WorkspaceID) {
	if k, ok := s.cfg.Sources.(interface{ Kick(core.WorkspaceID) }); ok {
		k.Kick(wsp)
	}
}

func chainStrings(c core.Chain) []string {
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	return out
}

func decisionFields(d core.Decision) map[string]any {
	f := map[string]any{"outcome": string(d.Outcome), "rules": nonNilStrings(d.Rules),
		"policy_version": hex.EncodeToString(d.PolicyVersion[:])}
	if len(d.DecidedAs) > 0 {
		f["decided_as"] = d.DecidedAs
	}
	return f
}

func (s *Watches) audit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, now time.Time, f map[string]any) error {
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig, Event: event, Time: now, Fields: f})
}

// load returns a watch p may see: its own chain's, or, with admin, any (metadata).
func (s *Watches) load(ctx context.Context, q *store.Queries, p core.Principal, id core.WatchID, admin, lock bool) (store.Watch, error) {
	if ids.Check(ids.PrefixWatch, string(id)) != nil {
		return store.Watch{}, notFound()
	}
	get := q.WatchGet
	if lock {
		get = q.WatchGetForUpdate
	}
	rows, err := get(ctx, string(p.Workspace), string(id))
	if err != nil {
		return store.Watch{}, err
	}
	if len(rows) == 0 {
		return store.Watch{}, notFound()
	}
	o := ownerOf(p)
	if rows[0].RootPrincipalID == string(o.Root) && rows[0].Client == o.Client {
		return rows[0], nil
	}
	if admin && (isAdmin(p) || userSelf(p) && rows[0].RootPrincipalID == string(p.Root())) {
		return rows[0], nil
	}
	return store.Watch{}, notFound()
}

// Get implements core.WatchService.
func (s *Watches) Get(ctx context.Context, p core.Principal, id core.WatchID) (core.Watch, error) {
	out := make([]core.Watch, 1)
	shares := make([]bool, 1)
	err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		row, err := s.load(ctx, q, p, id, true, false)
		if err != nil {
			return err
		}
		out[0], shares[0], err = s.watchOf(ctx, q, row, map[string]sourceView{})
		return err
	})
	if err != nil {
		return core.Watch{}, err
	}
	s.whyShared(ctx, p.Workspace, out, shares)
	return out[0], nil
}

// What keeps a watch on a source of the other use, though the service has a rule about agents (source_reason).
const (
	noOwnSource    = "no_own_source"   // the connection has no room for another source
	brokerOutdated = "broker_outdated" // its broker can't be told of the use before its update
)

// whyShared says of the watches that share a source of the other use (watchOf) what keeps them from one of their own.
func (s *Watches) whyShared(ctx context.Context, wsp core.WorkspaceID, ws []core.Watch, shares []bool) {
	asked := map[core.ConnectionID]string{}
	for i := range ws {
		w := &ws[i]
		if !shares[i] || w.SourceStatus == core.SourcePending || w.SourceReason != "" && w.SourceReason != string(grant.RefusalProviderRule) {
			continue
		}
		why, ok := asked[w.Connection]
		if !ok {
			switch tells, reachable := s.cfg.Sources.TellsUse(ctx, wsp, w.Connection); {
			case tells:
				why = noOwnSource
			case reachable:
				why = brokerOutdated
			}
			asked[w.Connection] = why
		}
		if why != "" {
			w.SourceReason = why
		}
	}
}

// watchOf converts a row, with its source's status and details (cached per source within one listing). shares: its source is for the
// other use, though the service has a rule about agents, and its last evaluation left it there.
func (s *Watches) watchOf(ctx context.Context, q *store.Queries, r store.Watch, cache map[string]sourceView) (w core.Watch, shares bool, err error) {
	var args map[string]any
	if a, err := decodeArgs(r.Args); err == nil {
		args = a
	}
	p, _ := ownerOfRow(r.Principal)
	w = core.Watch{ID: core.WatchID(r.ID), Workspace: core.WorkspaceID(r.WorkspaceID), Connection: core.ConnectionID(r.ConnectionID),
		Kind: r.Kind, Args: args, Events: r.Events, Subscription: core.SubscriptionID(r.SubscriptionID), Source: core.SourceID(r.SourceID), Status: core.WatchStatus(r.Status),
		CapS: int(r.CapS), MaxLatencyS: int(r.MaxLatencyS), Owner: core.PrincipalID(r.OwnerPrincipalID), Chain: p.Chain, Client: r.Client, Use: p.Use(),
		CreatedAt: r.CreatedAt, App: appOf(p.App, r.Client)}
	if len(w.Chain.IDs) == 0 {
		for _, c := range r.Chain {
			w.Chain.IDs = append(w.Chain.IDs, core.PrincipalID(c))
		}
	}
	if r.PausedReason != nil {
		w.PausedReason = core.WatchPauseReason(*r.PausedReason)
	}
	if w.Status == core.WatchActive {
		v, ok := cache[r.SourceID]
		if !ok {
			if v, err = s.loadSourceView(ctx, q, r); err != nil {
				return core.Watch{}, false, err
			}
			cache[r.SourceID] = v
		}
		if v.status != "removed" && v.status != "" {
			w.SourceStatus = v.status
			w.CadenceMinS, w.CadenceMaxS = v.minS, v.maxS
			w.ExpectedLatencyS, w.SourceReason = v.latencyS, v.reason
			w.LastBatchAt, w.LastGapAt = v.lastBatch, v.lastGap
			if r.ActiveSince != nil && !v.covering.IsZero() {
				w.CoveringSince = v.covering
				if t := r.ActiveSince.UTC(); t.After(v.covering) {
					w.CoveringSince = t
				}
			}
			w.BudgetSharedConnections = v.shared
			shares = v.ruled && v.withoutAgent != (w.Use == core.UseWithoutAgent) && r.PolicyVersion != nil
		}
	}
	return w, shares, nil
}

// sourceView is what a watch shows of its source.
type sourceView struct {
	status             core.SourceStatus
	minS, maxS         int
	latencyS           int
	reason             string
	lastBatch, lastGap time.Time
	covering           time.Time
	withoutAgent       bool
	ruled              bool // the service has a rule about agents
	shared             int  // connections sharing the source's poll budget (0: its connection's own)
}

// loadSourceView reads a source's status, cadence, reported state and when its newest batch and gap were
// accepted, all from the source row (one read per source); a missing source has an empty status.
func (s *Watches) loadSourceView(ctx context.Context, q *store.Queries, w store.Watch) (sourceView, error) {
	rows, err := q.SourceGet(ctx, w.WorkspaceID, w.SourceID)
	if err != nil || len(rows) == 0 {
		return sourceView{}, err
	}
	src := rows[0]
	v := sourceView{status: core.SourceStatus(src.Status), minS: int(src.MinS), maxS: int(src.MaxS),
		latencyS: int(src.ExpectedLatencyS), reason: src.StateReason, withoutAgent: src.WithoutAgent}
	if ruled := s.cfg.Kinds.ruled(); len(ruled) > 0 {
		con, err := q.WatchConnection(ctx, w.WorkspaceID, w.ConnectionID)
		if err != nil {
			return sourceView{}, err
		}
		v.ruled = len(con) > 0 && slices.Contains(ruled, fmt.Sprintf("%s@%d", con[0].Connector, con[0].ConnectorMajor))
	}
	sh, err := q.ConnectionBudgetShareOf(ctx, w.WorkspaceID, src.ConnectionID)
	if err != nil {
		return sourceView{}, err
	}
	if len(sh) > 0 && sh[0].Connections > 1 {
		v.shared = int(sh[0].Connections)
	}
	if src.LastBatchAt != nil {
		v.lastBatch = src.LastBatchAt.UTC()
	}
	if src.LastGapAt != nil {
		v.lastGap = src.LastGapAt.UTC()
	}
	if src.CoveringSince != nil {
		v.covering = src.CoveringSince.UTC()
	}
	return v, nil
}

// appOf is the registered app in a chain: the principal's app, else the owner's client when that is an app.
func appOf(app, client string) core.AppID {
	for _, c := range []string{app, client} {
		if strings.HasPrefix(c, string(ids.PrefixApp)) {
			return core.AppID(c)
		}
	}
	return ""
}

// List implements core.WatchService: the chain's own watches, or every watch for an admin; by id, paged.
func (s *Watches) List(ctx context.Context, p core.Principal, f core.WatchFilter) (core.WatchPage, error) {
	lim := f.Limit
	if lim <= 0 || lim > MaxListWatches {
		lim = 50
	}
	if f.Cursor != "" && ids.Check(ids.PrefixWatch, f.Cursor) != nil {
		return core.WatchPage{}, kelso.New(problem.InvalidInput, "cursor")
	}
	out := core.WatchPage{Items: []core.Watch{}}
	var shares []bool
	err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		var rows []store.Watch
		var err error
		switch {
		case isAdmin(p):
			rows, err = q.WatchListAll(ctx, string(p.Workspace), f.Cursor, string(f.Subscription), int32(lim+1)) //nolint:gosec // <= 201
		case userSelf(p):
			rows, err = q.WatchListByRoot(ctx, store.WatchListByRootParams{WorkspaceID: string(p.Workspace),
				RootPrincipalID: string(p.Root()), After: f.Cursor, SubscriptionID: string(f.Subscription),
				Lim: int32(lim + 1)}) //nolint:gosec // <= 201
		default:
			o := ownerOf(p)
			rows, err = q.WatchListByOwner(ctx, store.WatchListByOwnerParams{WorkspaceID: string(p.Workspace),
				RootPrincipalID: string(o.Root), Client: o.Client, After: f.Cursor,
				SubscriptionID: string(f.Subscription), Lim: int32(lim + 1)}) //nolint:gosec // <= 201
		}
		if err != nil {
			return err
		}
		cache := map[string]sourceView{}
		for i, r := range rows {
			if i == lim {
				out.Next = rows[i-1].ID
				break
			}
			w, sh, err := s.watchOf(ctx, q, r, cache)
			if err != nil {
				return err
			}
			out.Items, shares = append(out.Items, w), append(shares, sh)
		}
		out.Complete = out.Next == ""
		return nil
	})
	if err == nil {
		s.whyShared(ctx, p.Workspace, out.Items, shares)
	}
	return out, err
}

// Update implements core.WatchService: the owner changes the events or the subscription. An active watch is
// evaluated like a creation (only allow changes it) and moves to the source its new cap needs; a paused one is
// evaluated when it resumes.
func (s *Watches) Update(ctx context.Context, p core.Principal, id core.WatchID, patch core.WatchPatch) (core.Watch, error) {
	if err := mayOwn(p); err != nil {
		return core.Watch{}, err
	}
	var cur store.Watch
	if err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		cur, err = s.load(ctx, q, p, id, false, false)
		return err
	}); err != nil {
		return core.Watch{}, err
	}
	evs := cur.Events
	if patch.Events != nil {
		evs = patch.Events
	}
	maxLatS, kept := int(cur.MaxLatencyS), patch.MaxLatencyS == nil
	if !kept {
		maxLatS = *patch.MaxLatencyS
	}
	args, err := decodeArgs(cur.Args)
	if err != nil {
		return core.Watch{}, kelso.Wrap(problem.Internal, err, "")
	}
	active := cur.Status == string(core.WatchActive)
	var pl plan
	if active {
		if pl, err = s.prepare(ctx, p, cur.ConnectionID, cur.Kind, args, evs, maxLatS, kept); err != nil {
			return core.Watch{}, err
		}
	} else {
		con, err := s.cfg.Catalog.Connection(ctx, p, cur.ConnectionID)
		if err != nil {
			return core.Watch{}, err
		}
		k, err := s.kindOf(ctx, p.Workspace, con, cur.Kind)
		if err != nil {
			return core.Watch{}, err
		}
		pl = plan{con: con, kind: k, args: cur.Args}
		if pl.events, pl.capS, pl.maxLatS, err = watchCap(k, evs, maxLatS, kept); err != nil {
			return core.Watch{}, err
		}
	}
	now := s.cfg.Clock.Now()
	changed := false
	err = s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		row, err := s.load(ctx, q, p, id, false, true)
		if err != nil {
			return err
		}
		if err := afterReset(ctx, q, row); err != nil { // the change would make it one of the new key's
			return err
		}
		sub := core.SubscriptionID(row.SubscriptionID)
		if patch.Subscription != nil {
			sub = *patch.Subscription
		}
		changed = string(sub) != row.SubscriptionID || pl.maxLatS != int(row.MaxLatencyS) || !slices.Equal(pl.events, row.Events)
		if err := subscriptionOwned(ctx, q, p.Workspace, sub, ownerOf(p)); err != nil {
			return err
		}
		srcID, decision, version := row.SourceID, row.PolicyDecision, row.PolicyVersion
		if row.Status == string(core.WatchActive) && active {
			src, err := s.source(ctx, q, p, pl, id)
			if err != nil {
				return err
			}
			srcID, decision, version = string(src.ID), decisionJSON(pl.decision), pl.under
		}
		if err := change(ctx, q, store.WatchUpdateParams{Events: pl.events, SubscriptionID: string(sub),
			SourceID: srcID, CapS: int32(pl.capS), MaxLatencyS: int32(pl.maxLatS), //nolint:gosec // 30..900, 0..900 (watchCap)
			Principal: snapshot(p), PolicyDecision: decision,
			PolicyVersion: version, ManagedEpoch: row.ManagedEpoch, // only a resume takes up a watch from before a stop
			Anew: string(sub) != row.SubscriptionID || srcID != row.SourceID || !slices.Equal(pl.events, row.Events),
			Now:  now, WorkspaceID: string(p.Workspace), ID: string(id)}); err != nil {
			return err
		}
		if row.Status == string(core.WatchActive) {
			if err := s.cfg.Sources.Release(ctx, q, p.Workspace, core.SourceID(row.SourceID)); err != nil {
				return err
			}
			if srcID != row.SourceID {
				if err := s.cfg.Sources.Release(ctx, q, p.Workspace, core.SourceID(srcID)); err != nil {
					return err
				}
			}
		}
		return s.audit(ctx, q, p.Workspace, EventWatchUpdated, now, map[string]any{"watch": string(id),
			"connection": row.ConnectionID, "watch_kind": row.Kind, "events": pl.events, "source": srcID,
			"chain": chainStrings(p.Chain), "client": row.Client})
	})
	if err != nil {
		return core.Watch{}, err
	}
	if changed {
		accessuse.Count(ctx)
		s.takeUp(ctx, p.Workspace)
	}
	if active {
		s.recheck(ctx, p.Workspace, id, pl.under)
	}
	s.syncSources(ctx, p.Workspace)
	return s.Get(ctx, p, id)
}

// Pause implements core.WatchService: the owner, or an admin, pauses a watch (reason user); its source goes when
// no active watch holds it.
func (s *Watches) Pause(ctx context.Context, p core.Principal, id core.WatchID) (core.Watch, error) {
	if err := mayControl(p); err != nil {
		return core.Watch{}, err
	}
	var row store.Watch
	paused := false
	err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		if row, err = s.load(ctx, q, p, id, true, true); err != nil {
			return err
		}
		if row.Status != string(core.WatchActive) {
			return nil
		}
		paused = true
		return s.pause(ctx, q, p.Workspace, row, core.PauseUser, string(p.ID))
	})
	if err != nil {
		return core.Watch{}, err
	}
	if paused {
		accessuse.Count(ctx)
		s.notify(ctx, p.Workspace, row, "watch.paused", core.PauseUser)
		s.syncSources(ctx, p.Workspace)
	}
	return s.Get(ctx, p, id)
}

// pause pauses an active watch in q's transaction, releases its source and records watch.paused.
func (s *Watches) pause(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.Watch, reason core.WatchPauseReason, by string) error {
	now := s.cfg.Clock.Now()
	r := string(reason)
	if err := q.WatchSetStatus(ctx, store.WatchSetStatusParams{Status: string(core.WatchPaused), PausedReason: &r, Now: now,
		WorkspaceID: string(wsp), ID: row.ID}); err != nil {
		return err
	}
	if err := s.cfg.Sources.Release(ctx, q, wsp, core.SourceID(row.SourceID)); err != nil {
		return err
	}
	f := map[string]any{"watch": row.ID, "connection": row.ConnectionID, "watch_kind": row.Kind, "reason": r,
		"chain": row.Chain, "client": row.Client}
	if by != "" {
		f["by"] = by
	}
	return s.audit(ctx, q, wsp, core.EventWatchPaused, now, f)
}

// notify sends watch.paused or watch.resumed to the owner's subscriptions (best effort, after the commit).
func (s *Watches) notify(ctx context.Context, wsp core.WorkspaceID, row store.Watch, typ string, reason core.WatchPauseReason) {
	if s.cfg.Events == nil {
		return
	}
	o := core.OwnerKey{Root: core.PrincipalID(row.RootPrincipalID), Client: row.Client}
	data := map[string]any{"watch": row.ID}
	if reason != "" {
		data["reason"] = string(reason)
	}
	if err := s.cfg.Events.System(ctx, wsp, core.Audience{Root: o.Root, Owner: &o}, typ, row.ID, data); err != nil {
		s.cfg.Log.DebugContext(ctx, "watch event", "type", typ, "err", err.Error())
	}
}

// errByReset: whoever had the agent's old key may have made the watch, and the agent can't tell.
var errByReset = kelso.New(problem.Conflict, "this watch is from before the agent's new key, so only its person can let it go on, or an owner or admin if it is the workspace's; "+
	"the agent can delete it and make a new one")

func afterReset(ctx context.Context, q *store.Queries, row store.Watch) error {
	before, err := q.WatchFromBeforeAReset(ctx, row.WorkspaceID, row.ID)
	if err == nil && before {
		err = errByReset
	}
	return err
}

// change writes what an update or a resume makes of a watch, unless it is from before a reset and its person didn't say so.
func change(ctx context.Context, q *store.Queries, to store.WatchUpdateParams) error {
	n, err := q.WatchUpdate(ctx, to)
	if err == nil && n == 0 {
		err = errByReset
	}
	return err
}

var (
	errHeirWaits = kelso.New(problem.Conflict, "the agent waits for its new key: enter its code on its machine first")
	errNoHeir    = kelso.New(problem.Conflict, "the agent has no login of its own any more that could go on with this watch: delete it, or "+
		"let the agent make a new one")
)

// heir is the access that goes on with a watch from before a reset once whoever looks after the agent says so in their web session: one
// of the same agent, with its new key, that reaches the connection. nil: the watch isn't such a one, or p doesn't look after it.
func (s *Watches) heir(ctx context.Context, p core.Principal, id core.WatchID) (*core.Principal, error) {
	if !userSelf(p) {
		return nil, nil
	}
	var row store.Watch
	var was core.Principal
	var fams []store.ListAgentAccessFamiliesRow
	before := false
	if err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		if row, err = s.load(ctx, q, p, id, true, false); err != nil || !looksAfter(p, row.RootPrincipalID) {
			return err
		}
		if before, err = q.WatchFromBeforeAReset(ctx, row.WorkspaceID, row.ID); err != nil || !before {
			return err
		}
		if err := json.Unmarshal(row.Principal, &was); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		fams, err = q.ListAgentAccessFamilies(ctx, row.WorkspaceID, string(was.ID))
		return err
	}); err != nil || !before {
		return nil, err
	}
	refused := errNoHeir
	for _, f := range fams {
		if f.ParentFamilyID != nil {
			continue
		}
		if f.AwaitsKey {
			refused = errHeirWaits
			continue
		}
		now, err := s.cfg.Standing(ctx, p.Workspace, core.FamilyID(f.ID))
		if err := unanswered(err); err != nil {
			return nil, err
		}
		if err != nil || mayOwn(now) != nil || ownerOf(now) != ownerOf(was) {
			continue
		}
		if _, err := s.cfg.Catalog.Connection(ctx, now, row.ConnectionID); err == nil {
			return &now, nil
		}
	}
	return nil, refused
}

// Resume implements core.WatchService: the owner resumes a paused watch, or a person one of their agent's from before its new key.
// Consent and policy are evaluated again for the owner (only allow resumes), and the watch takes the source of its key again.
func (s *Watches) Resume(ctx context.Context, p core.Principal, id core.WatchID) (core.Watch, error) {
	caller := p
	heir, err := s.heir(ctx, p, id)
	if err != nil {
		return core.Watch{}, err
	}
	if heir != nil {
		p = *heir
	}
	if err := mayOwn(p); err != nil {
		return core.Watch{}, err
	}
	var cur store.Watch
	if err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		cur, err = s.load(ctx, q, p, id, false, false)
		return err
	}); err != nil {
		return core.Watch{}, err
	}
	// A watch from before a stop may still be marked active: it gets nothing until it is resumed.
	goesOn := func(r store.Watch) bool {
		return r.Status == string(core.WatchActive) && r.ManagedEpoch == p.ManagedEpoch
	}
	if goesOn(cur) {
		return s.Get(ctx, caller, id)
	}
	args, err := decodeArgs(cur.Args)
	if err != nil {
		return core.Watch{}, kelso.Wrap(problem.Internal, err, "")
	}
	pl, err := s.prepare(ctx, p, cur.ConnectionID, cur.Kind, args, cur.Events, int(cur.MaxLatencyS), true)
	if err != nil {
		return core.Watch{}, err
	}
	var row store.Watch
	resumed := false
	err = s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		if row, err = s.load(ctx, q, p, id, false, true); err != nil || goesOn(row) {
			return err
		}
		if heir == nil {
			if err := afterReset(ctx, q, row); err != nil {
				return err
			}
		}
		if err := subscriptionOwned(ctx, q, p.Workspace, core.SubscriptionID(cur.SubscriptionID), ownerOf(p)); err != nil {
			return err
		}
		resumed = true
		return s.resume(ctx, q, p.Workspace, row, p, pl, string(caller.ID), heir != nil)
	})
	if err != nil {
		return core.Watch{}, err
	}
	if resumed {
		accessuse.Count(ctx)
		s.takeUp(ctx, p.Workspace)
		s.notify(ctx, p.Workspace, row, "watch.resumed", "")
		s.recheck(ctx, p.Workspace, id, pl.under)
		s.syncSources(ctx, p.Workspace)
	}
	return s.Get(ctx, caller, id)
}

// resume makes a paused watch active again for p on the source of its key, in q's transaction, because by said so ("": the policy);
// person: they are the one of a watch from before a reset.
func (s *Watches) resume(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.Watch, p core.Principal, pl plan, by string,
	person bool) error {
	src, err := s.source(ctx, q, p, pl, core.WatchID(row.ID))
	if err != nil {
		return err
	}
	now := s.cfg.Clock.Now()
	if err := change(ctx, q, store.WatchUpdateParams{Events: row.Events, SubscriptionID: row.SubscriptionID, SourceID: string(src.ID),
		CapS: int32(pl.capS), MaxLatencyS: int32(pl.maxLatS), //nolint:gosec // 30..900, 0..900 (watchCap)
		Principal: snapshot(p), PolicyDecision: decisionJSON(pl.decision),
		PolicyVersion: pl.under, ManagedEpoch: p.ManagedEpoch, Anew: true, Now: now, WorkspaceID: string(wsp), ID: row.ID,
		ByItsPerson: person}); err != nil {
		return err
	}
	if err := q.WatchSetStatus(ctx, store.WatchSetStatusParams{Status: string(core.WatchActive), Now: now,
		WorkspaceID: string(wsp), ID: row.ID}); err != nil {
		return err
	}
	// Its old source may have gone while it was paused. What that found and still waits is the watch's all the same.
	if _, err := q.SubGetForUpdate(ctx, string(wsp), row.SubscriptionID); err != nil {
		return err
	}
	if string(src.ID) != row.SourceID {
		if err := q.EventsToNewSource(ctx, string(src.ID), string(wsp), row.SubscriptionID, row.SourceID); err != nil {
			return err
		}
	}
	if err := q.SubWake(ctx, string(wsp), row.SubscriptionID); err != nil {
		return err
	}
	f := map[string]any{"watch": row.ID, "connection": row.ConnectionID, "watch_kind": row.Kind, "source": string(src.ID),
		"chain": row.Chain, "client": row.Client, "decision": decisionFields(pl.decision)}
	if by != "" {
		f["by"] = by
	}
	return s.audit(ctx, q, wsp, core.EventWatchResumed, now, f)
}

// Delete implements core.WatchService: the owner, or an admin, deletes a watch; its source goes when no active
// watch holds it.
func (s *Watches) Delete(ctx context.Context, p core.Principal, id core.WatchID) error {
	if err := mayControl(p); err != nil {
		return err
	}
	err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		row, err := s.load(ctx, q, p, id, true, true)
		if err != nil {
			return err
		}
		if err := q.WatchDelete(ctx, string(p.Workspace), row.ID); err != nil {
			return err
		}
		if err := s.cfg.Sources.Release(ctx, q, p.Workspace, core.SourceID(row.SourceID)); err != nil {
			return err
		}
		return s.audit(ctx, q, p.Workspace, core.EventWatchDeleted, s.cfg.Clock.Now(), map[string]any{"watch": row.ID,
			"connection": row.ConnectionID, "watch_kind": row.Kind, "by": string(p.ID), "chain": row.Chain, "client": row.Client})
	})
	if err != nil {
		return err
	}
	s.syncSources(ctx, p.Workspace)
	return nil
}

// PauseForChain implements core.WatchService.
func (s *Watches) PauseForChain(ctx context.Context, wsp core.WorkspaceID, root core.PrincipalID, client string,
	cons []core.ConnectionID, reason core.WatchPauseReason) (int, error) {
	var only []string
	if cons != nil {
		only = make([]string, len(cons))
		for i, c := range cons {
			only[i] = string(c)
		}
	}
	var rows []store.Watch
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		if rows, err = q.WatchesOfChain(ctx, string(wsp), string(root), client, only); err != nil {
			return err
		}
		for _, r := range rows {
			if err := s.pause(ctx, q, wsp, r, reason, ""); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(rows) > 0 {
		// Both wake something in this process, which would find nothing changed before the commit.
		store.AfterCommit(ctx, func(ctx context.Context) {
			for _, r := range rows {
				s.notify(ctx, wsp, r, "watch.paused", reason)
			}
			s.syncSources(ctx, wsp)
		})
	}
	return len(rows), nil
}

// deleteWatchesOf deletes the watches feeding a subscription, paused ones too, and releases their sources, in the caller's
// transaction (q). The subscription store calls it before it deletes a subscription. sources releases the sources (a
// core.SourceManager; nil leaves them to the next release); audit, if set, records one watch.deleted per watch with
// cause subscription_deleted and, when there is one, who deleted the subscription (by).
func deleteWatchesOf(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, sub core.SubscriptionID,
	sources core.SourceManager, audit core.AuditLog, by core.PrincipalID, now time.Time) error {
	rows, err := q.WatchesDeleteForSubscription(ctx, string(wsp), string(sub))
	if err != nil {
		return err
	}
	for _, r := range rows {
		if sources != nil {
			if err := sources.Release(ctx, q, wsp, core.SourceID(r.SourceID)); err != nil {
				return err
			}
		}
		if audit == nil {
			continue
		}
		f := map[string]any{"watch": r.ID, "connection": r.ConnectionID, "watch_kind": r.Kind,
			"cause": "subscription_deleted", "subscription": string(sub), "chain": r.Chain, "client": r.Client}
		if by != "" {
			f["by"] = string(by)
		}
		if err := audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig, Event: core.EventWatchDeleted,
			Time: now, Fields: f}); err != nil {
			return err
		}
	}
	return nil
}
