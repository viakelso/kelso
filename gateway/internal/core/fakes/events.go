package fakes

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
)

// Fakes of the event, app and taint ports (core/ports_events.go). Like the other fakes they keep state in memory, are
// safe for concurrent use and are test code only. Ownership rules that other packages rely on are kept: watches and
// subscriptions of another chain (core.ChainOwner) are not_found, cursors are MAC-bound to their subscription.

var (
	_ core.WatchService      = (*Watches)(nil)
	_ core.SourceManager     = (*Sources)(nil)
	_ core.WatchIntake       = (*Intake)(nil)
	_ core.SubscriptionStore = (*Subscriptions)(nil)
	_ core.EventSink         = (*Subscriptions)(nil)
	_ core.AppRegistry       = (*Apps)(nil)
	_ core.ChildSessions     = (*ChildSessions)(nil)
	_ core.FilterConfig      = FilterConfig(nil)
	_ core.WithheldStore     = (*Withheld)(nil)
	_ core.TaintTracker      = (*Taints)(nil)
	_ core.InternalOp        = InternalOp(nil)
)

func now(c core.Clock) time.Time {
	if c == nil {
		return time.Now()
	}
	return c.Now()
}

func owns(p core.Principal, root core.PrincipalID, client string) bool {
	r, c := core.ChainOwner(p)
	return r == root && c == client
}

func isAdmin(p core.Principal) bool { return p.HasScope(core.ScopeAdminConnections) }

func notFound() error { return kelso.New(problem.NotFound, "") }

// ---------------------------------------------------------------------------------------------------------------

// Watches is a WatchService. Decide steers policy (nil: allow); Kinded lists watch kinds per connection.
type Watches struct {
	Clock  core.Clock
	Decide func(p core.Principal, req core.WatchRequest) core.Outcome
	Kinded map[string][]core.WatchKindInfo
	Tx     Tx // for WatchRequest.Created

	mu sync.Mutex
	w  map[core.WatchID]*core.Watch
}

// Kinds implements core.WatchService.
func (s *Watches) Kinds(_ context.Context, _ core.Principal, con string) ([]core.WatchKindInfo, error) {
	return slices.Clone(s.Kinded[con]), nil
}

func (s *Watches) allowed(p core.Principal, req core.WatchRequest) error {
	if s.Decide != nil && s.Decide(p, req) != core.OutcomeAllow {
		return kelso.New(problem.WatchNotAllowed, "policy")
	}
	return nil
}

// Tx runs fn in a workspace's transaction (store.Store.WithWorkspace), for the fakes that take a hook over one.
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// created runs a creation's Created hook, if any, in tx (nil queries without one).
func created(ctx context.Context, tx Tx, wsp core.WorkspaceID, hook func(context.Context, *store.Queries, string) error, id string) error {
	switch {
	case hook == nil:
		return nil
	case tx == nil:
		return hook(ctx, nil, id)
	}
	return tx(ctx, wsp, func(q *store.Queries) error { return hook(ctx, q, id) })
}

// Create implements core.WatchService.
func (s *Watches) Create(ctx context.Context, p core.Principal, req core.WatchRequest) (core.Watch, error) {
	if len(req.Events) == 0 || req.Kind == "" || req.Subscription == "" {
		return core.Watch{}, kelso.New(problem.InvalidInput, "")
	}
	if err := s.allowed(p, req); err != nil {
		return core.Watch{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		s.w = map[core.WatchID]*core.Watch{}
	}
	root, client := core.ChainOwner(p)
	w := &core.Watch{ID: core.WatchID(ids.New(ids.PrefixWatch)), Workspace: p.Workspace,
		Connection: core.ConnectionID(req.Connection), Kind: req.Kind, Args: req.Args, Events: slices.Clone(req.Events),
		Subscription: req.Subscription, Status: core.WatchActive, SourceStatus: core.SourceActive, CapS: 60,
		Owner: root, Chain: p.Chain, Client: client, CreatedAt: now(s.Clock)}
	if err := created(ctx, s.Tx, p.Workspace, req.Created, string(w.ID)); err != nil {
		return core.Watch{}, err
	}
	s.w[w.ID] = w
	return *w, nil
}

func (s *Watches) get(p core.Principal, id core.WatchID, admin bool) (*core.Watch, error) {
	w, ok := s.w[id]
	if !ok || w.Workspace != p.Workspace || !owns(p, w.Owner, w.Client) && (!admin || !isAdmin(p)) {
		return nil, notFound()
	}
	return w, nil
}

// Get implements core.WatchService.
func (s *Watches) Get(_ context.Context, p core.Principal, id core.WatchID) (core.Watch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.get(p, id, true)
	if err != nil {
		return core.Watch{}, err
	}
	return *w, nil
}

// List implements core.WatchService (one page).
func (s *Watches) List(_ context.Context, p core.Principal, f core.WatchFilter) (core.WatchPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := core.WatchPage{Complete: true}
	for _, w := range s.w {
		if w.Workspace == p.Workspace && (owns(p, w.Owner, w.Client) || isAdmin(p)) &&
			(f.Subscription == "" || w.Subscription == f.Subscription) {
			out.Items = append(out.Items, *w)
		}
	}
	slices.SortFunc(out.Items, func(a, b core.Watch) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return out, nil
}

// Update implements core.WatchService.
func (s *Watches) Update(_ context.Context, p core.Principal, id core.WatchID, patch core.WatchPatch) (core.Watch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.get(p, id, false)
	if err != nil {
		return core.Watch{}, err
	}
	req := core.WatchRequest{Connection: string(w.Connection), Kind: w.Kind, Args: w.Args, Events: w.Events,
		Subscription: w.Subscription}
	if patch.Events != nil {
		req.Events = patch.Events
	}
	if patch.Subscription != nil {
		req.Subscription = *patch.Subscription
	}
	if err := s.allowed(p, req); err != nil {
		return core.Watch{}, err
	}
	w.Events, w.Subscription = slices.Clone(req.Events), req.Subscription
	return *w, nil
}

// Pause implements core.WatchService.
func (s *Watches) Pause(_ context.Context, p core.Principal, id core.WatchID) (core.Watch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.get(p, id, true)
	if err != nil {
		return core.Watch{}, err
	}
	w.Status, w.PausedReason = core.WatchPaused, core.PauseUser
	return *w, nil
}

// Resume implements core.WatchService.
func (s *Watches) Resume(_ context.Context, p core.Principal, id core.WatchID) (core.Watch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.get(p, id, false)
	if err != nil {
		return core.Watch{}, err
	}
	if err := s.allowed(p, core.WatchRequest{Connection: string(w.Connection), Kind: w.Kind, Args: w.Args,
		Events: w.Events, Subscription: w.Subscription}); err != nil {
		return core.Watch{}, err
	}
	w.Status, w.PausedReason = core.WatchActive, ""
	return *w, nil
}

// Delete implements core.WatchService.
func (s *Watches) Delete(_ context.Context, p core.Principal, id core.WatchID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.get(p, id, true); err != nil {
		return err
	}
	delete(s.w, id)
	return nil
}

// Reevaluate implements core.WatchService: with Decide set, it pauses the active watches it no longer allows.
func (s *Watches) Reevaluate(_ context.Context, wsp core.WorkspaceID, _ [32]byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, w := range s.w {
		if w.Workspace != wsp || w.Status != core.WatchActive || s.Decide == nil {
			continue
		}
		p := core.Principal{Workspace: wsp, ID: w.Chain.Leaf(), Chain: w.Chain}
		if s.Decide(p, core.WatchRequest{Connection: string(w.Connection), Kind: w.Kind, Args: w.Args, Events: w.Events,
			Subscription: w.Subscription}) != core.OutcomeAllow {
			w.Status, w.PausedReason = core.WatchPaused, core.PausePolicy
			n++
		}
	}
	return n, nil
}

// PauseForChain implements core.WatchService.
func (s *Watches) PauseForChain(_ context.Context, wsp core.WorkspaceID, root core.PrincipalID, client string,
	cons []core.ConnectionID, reason core.WatchPauseReason) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, w := range s.w {
		if w.Workspace == wsp && w.Owner == root && (client == "" || w.Client == client) &&
			(cons == nil || slices.Contains(cons, w.Connection)) && w.Status == core.WatchActive {
			w.Status, w.PausedReason = core.WatchPaused, reason
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------------------------------------------------------

// Sources is a SourceManager: one source per key, reference-counted by Ensure and Release. Budget, if set, is the
// most live sources per connection (limit_exceeded naming sources beyond it).
type Sources struct {
	Clock  core.Clock
	Budget int

	mu      sync.Mutex
	byID    map[core.SourceID]*core.Source
	holds   map[core.SourceID]int
	Renewed []core.WorkspaceID       // Renew calls
	Up      map[core.BrokerID]uint32 // BrokerUp calls: watch protocol per broker
}

func (s *Sources) key(t core.WorkspaceID, r core.SourceRequest) [32]byte {
	h := sha256.New()
	for _, f := range []string{string(t), string(r.Connection), r.Kind, string(r.Root), string(r.Consumer)} {
		_ = binary.Write(h, binary.BigEndian, uint64(len(f)))
		h.Write([]byte(f))
	}
	h.Write(r.Args)
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// Ensure implements core.SourceManager.
func (s *Sources) Ensure(_ context.Context, _ *store.Queries, wsp core.WorkspaceID, r core.SourceRequest) (core.Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byID == nil {
		s.byID, s.holds = map[core.SourceID]*core.Source{}, map[core.SourceID]int{}
	}
	k := s.key(wsp, r)
	live := 0
	for id, src := range s.byID {
		if src.ArgsHash == k {
			s.holds[id]++
			return *src, nil
		}
		if src.Connection == r.Connection {
			live++
		}
	}
	if s.Budget > 0 && live >= s.Budget {
		return core.Source{}, kelso.New(problem.LimitExceeded, problem.LimitSources)
	}
	src := &core.Source{ID: core.SourceID(ids.New(ids.PrefixSource)), Connection: r.Connection, Kind: r.Kind,
		ArgsHash: k, Root: r.Root, CapS: r.CapS, MinS: r.MinS, MaxS: r.MaxS, Exp: now(s.Clock).Add(24 * time.Hour),
		Status: core.SourcePending}
	s.byID[src.ID], s.holds[src.ID] = src, 1
	return *src, nil
}

// Release implements core.SourceManager.
func (s *Sources) Release(_ context.Context, _ *store.Queries, _ core.WorkspaceID, id core.SourceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.holds[id] == 0 {
		return notFound()
	}
	if s.holds[id]--; s.holds[id] == 0 {
		delete(s.byID, id)
		delete(s.holds, id)
	}
	return nil
}

// Renew implements core.SourceManager.
func (s *Sources) Renew(_ context.Context, wsp core.WorkspaceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Renewed = append(s.Renewed, wsp)
	for _, src := range s.byID {
		src.Exp = now(s.Clock).Add(24 * time.Hour)
	}
	return nil
}

// BrokerUp implements core.SourceManager.
func (s *Sources) BrokerUp(_ context.Context, _ core.WorkspaceID, brk core.BrokerID, proto uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Up == nil {
		s.Up = map[core.BrokerID]uint32{}
	}
	s.Up[brk] = proto
	return nil
}

// ProtocolOf returns the watch protocol a broker announced at its last BrokerUp.
func (s *Sources) ProtocolOf(brk core.BrokerID) (uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.Up[brk]
	return v, ok
}

// TellsUse implements core.SourceManager.
func (*Sources) TellsUse(context.Context, core.WorkspaceID, core.ConnectionID) (tells, reachable bool) {
	return true, true
}

// Get implements core.SourceManager.
func (s *Sources) Get(_ context.Context, _ core.WorkspaceID, id core.SourceID) (core.Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if src, ok := s.byID[id]; ok {
		return *src, nil
	}
	return core.Source{}, notFound()
}

// ---------------------------------------------------------------------------------------------------------------

// Intake is a WatchIntake: it dedupes on (source, epoch, seq) with the batch hash and acks what it accepted.
// Mismatches counts re-sent batches with another hash (watch.batch_mismatch: no ack).
type Intake struct {
	// Brokers, when set, maps a source id to the broker that holds it: a batch or summary from any other broker is
	// rejected as foreign_source (the contract's broker check).
	Brokers map[string]core.BrokerID

	mu         sync.Mutex
	seen       map[string][]byte
	Batches    []*brokerv1.WatchBatch
	Summaries  []*brokerv1.PollSummary
	Statuses   []*brokerv1.SourceStatus
	Shares     []*brokerv1.BudgetShare
	Mismatches int
	Rejected   int
}

// Batch implements core.WatchIntake: a known (source, epoch, seq) with the same hash is acked again without being
// processed; with another hash it is processed anyway and counted as a mismatch (watch.batch_mismatch).
func (s *Intake) Batch(_ context.Context, _ core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch) (*brokerv1.WatchAck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ack := &brokerv1.WatchAck{SourceId: b.GetSourceId(), Seq: b.GetSeq(), Epoch: b.GetEpoch()}
	if s.Brokers != nil && s.Brokers[b.GetSourceId()] != brk {
		s.Rejected++
		ack.Rejected, ack.Reason = true, "foreign_source"
		return ack, nil
	}
	if s.seen == nil {
		s.seen = map[string][]byte{}
	}
	k := b.GetSourceId() + "/" + itoa(b.GetEpoch()) + "/" + itoa(b.GetSeq())
	prev, ok := s.seen[k]
	switch {
	case ok && bytes.Equal(prev, b.GetBatchHash()):
		return ack, nil
	case ok:
		s.Mismatches++
	}
	s.seen[k] = bytes.Clone(b.GetBatchHash())
	s.Batches = append(s.Batches, b)
	return ack, nil
}

// Batch0Pages returns the pages of the first batch taken, safely while frames arrive.
func (s *Intake) Batch0Pages() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Batches) == 0 {
		return nil
	}
	return s.Batches[0].GetPages()
}

// Counts returns how many batches were accepted, summaries taken and mismatches seen, safely while frames arrive.
func (s *Intake) Counts() (batches, summaries, mismatches int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Batches), len(s.Summaries), s.Mismatches
}

// Summary implements core.WatchIntake.
func (s *Intake) Summary(_ context.Context, _ core.WorkspaceID, brk core.BrokerID, p *brokerv1.PollSummary) error {
	s.mu.Lock()
	if s.Brokers != nil && s.Brokers[p.GetSourceId()] != brk {
		s.Rejected++
		s.mu.Unlock()
		return kelso.New(problem.NotFound, "source")
	}
	defer s.mu.Unlock()
	s.Summaries = append(s.Summaries, p)
	return nil
}

// SourceStatus implements core.WatchIntake.
func (s *Intake) SourceStatus(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, st *brokerv1.SourceStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Statuses = append(s.Statuses, st)
	return nil
}

// BudgetShare implements core.WatchIntake.
func (s *Intake) BudgetShare(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, b *brokerv1.BudgetShare) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Shares = append(s.Shares, b)
	return nil
}

// Reports returns the source states and budget shares taken, safely while frames arrive.
func (s *Intake) Reports() ([]*brokerv1.SourceStatus, []*brokerv1.BudgetShare) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Statuses), slices.Clone(s.Shares)
}

func itoa(v uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + v%10)
		if v /= 10; v == 0 {
			return string(b[i:])
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------

// Subscriptions is a SubscriptionStore and an EventSink. Cursors are "cur_" + base64url(subscription ‖ position ‖
// HMAC) under a fixed test key, so a cursor of another subscription or a forged one is cursor_invalid as with the
// real store. Taints, if set, is raised to each delivered event's taint (the reader session is the principal's
// session). Events are delivered at most MaxDeliveries times (default 50), then dead-lettered.
type Subscriptions struct {
	Clock         core.Clock
	Taints        core.TaintTracker
	MaxDeliveries int
	Tx            Tx              // for SubscriptionRequest.Created
	HeldBack      []core.HeldBack // said on every page

	mu     sync.Mutex
	subs   map[core.SubscriptionID]*fakeSub
	notify chan struct{}
}

type fakeSub struct {
	meta      core.Subscription
	queue     []fakeQueued // position order
	next      uint64
	delivered uint64
	dead      []core.DeadLetter
	stream    int
}

type fakeQueued struct {
	pos uint64
	ev  core.QueuedEvent
	n   int
	at  time.Time
}

var cursorKey = []byte("fakes: test cursor key, not a secret")

func cursorFor(sub core.SubscriptionID, pos uint64) string {
	b := binary.BigEndian.AppendUint64([]byte(sub), pos)
	m := hmac.New(sha256.New, cursorKey)
	m.Write(b)
	return string(ids.PrefixCursor) + base64.RawURLEncoding.EncodeToString(m.Sum(b))
}

func parseCursor(sub core.SubscriptionID, c string) (uint64, error) {
	bad := kelso.New(problem.CursorInvalid, "")
	raw, ok := strings.CutPrefix(c, string(ids.PrefixCursor))
	if !ok {
		return 0, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(b) != len(sub)+8+sha256.Size {
		return 0, bad
	}
	body, mac := b[:len(sub)+8], b[len(sub)+8:]
	m := hmac.New(sha256.New, cursorKey)
	m.Write(body)
	if !hmac.Equal(mac, m.Sum(nil)) || string(body[:len(sub)]) != string(sub) {
		return 0, bad
	}
	return binary.BigEndian.Uint64(body[len(sub):]), nil
}

func (s *Subscriptions) init() {
	if s.subs == nil {
		s.subs = map[core.SubscriptionID]*fakeSub{}
		s.notify = make(chan struct{})
	}
}

func (s *Subscriptions) wake() {
	close(s.notify)
	s.notify = make(chan struct{})
}

func (s *Subscriptions) find(p core.Principal, id core.SubscriptionID, admin bool) (*fakeSub, error) {
	sub, ok := s.subs[id]
	if !ok || sub.meta.Workspace != p.Workspace || !owns(p, sub.meta.Root, sub.meta.Client) && (!admin || !isAdmin(p)) {
		return nil, notFound()
	}
	return sub, nil
}

func (sub *fakeSub) view() core.Subscription {
	m := sub.meta
	m.Unacked, m.DeadLetters, m.Streaming = len(sub.queue), len(sub.dead), sub.stream > 0
	return m
}

// Create implements core.SubscriptionStore.
func (s *Subscriptions) Create(ctx context.Context, p core.Principal, req core.SubscriptionRequest) (core.Subscription, error) {
	if req.Content == core.ContentNone && !isAdmin(p) {
		return core.Subscription{}, kelso.New(problem.InsufficientScope, core.ScopeAdminConnections)
	}
	if req.Content == "" {
		req.Content = core.ContentFull
	}
	if req.TTL == 0 {
		req.TTL = 72 * time.Hour
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	root, client := core.ChainOwner(p)
	sub := &fakeSub{next: 1, meta: core.Subscription{ID: core.SubscriptionID(ids.New(ids.PrefixSubscription)),
		Workspace: p.Workspace, Name: req.Name, Root: root, Client: client, ReaderSession: p.Session, Content: req.Content,
		SystemTypes: slices.Clone(req.SystemTypes), TTL: req.TTL, CreatedAt: now(s.Clock)}}
	if err := created(ctx, s.Tx, p.Workspace, req.Created, string(sub.meta.ID)); err != nil {
		return core.Subscription{}, err
	}
	s.subs[sub.meta.ID] = sub
	return sub.view(), nil
}

// Get implements core.SubscriptionStore.
func (s *Subscriptions) Get(_ context.Context, p core.Principal, id core.SubscriptionID) (core.Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sub, err := s.find(p, id, true)
	if err != nil {
		return core.Subscription{}, err
	}
	return sub.view(), nil
}

// List implements core.SubscriptionStore (one page).
func (s *Subscriptions) List(_ context.Context, p core.Principal, _ int, _ string) (core.SubscriptionPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := core.SubscriptionPage{Complete: true}
	for _, sub := range s.subs {
		if sub.meta.Workspace == p.Workspace && (owns(p, sub.meta.Root, sub.meta.Client) || isAdmin(p)) {
			out.Items = append(out.Items, sub.view())
		}
	}
	slices.SortFunc(out.Items, func(a, b core.Subscription) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return out, nil
}

// Update implements core.SubscriptionStore.
func (s *Subscriptions) Update(_ context.Context, p core.Principal, id core.SubscriptionID, patch core.SubscriptionPatch) (core.Subscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sub, err := s.find(p, id, false)
	if err != nil {
		return core.Subscription{}, err
	}
	if patch.Name != nil {
		sub.meta.Name = *patch.Name
	}
	if patch.SystemTypes != nil {
		sub.meta.SystemTypes = slices.Clone(patch.SystemTypes)
	}
	if patch.TTL != nil {
		sub.meta.TTL = *patch.TTL
	}
	return sub.view(), nil
}

// Delete implements core.SubscriptionStore.
func (s *Subscriptions) Delete(_ context.Context, p core.Principal, id core.SubscriptionID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if _, err := s.find(p, id, true); err != nil {
		return err
	}
	delete(s.subs, id)
	s.wake()
	return nil
}

// DeleteForChain implements core.SubscriptionStore.
func (s *Subscriptions) DeleteForChain(_ context.Context, wsp core.WorkspaceID, root core.PrincipalID, client string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	n := 0
	for id, sub := range s.subs {
		if sub.meta.Workspace == wsp && sub.meta.Root == root && (client == "" || sub.meta.Client == client) {
			delete(s.subs, id)
			n++
		}
	}
	s.wake()
	return n, nil
}

// Read implements core.SubscriptionStore.
func (s *Subscriptions) Read(ctx context.Context, p core.Principal, id core.SubscriptionID, after string, limit int,
	wait time.Duration) (core.EventPage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		s.init()
		sub, err := s.find(p, id, false)
		if err != nil {
			s.mu.Unlock()
			return core.EventPage{}, err
		}
		from := uint64(0)
		if after != "" {
			if from, err = parseCursor(id, after); err != nil || from > sub.delivered {
				s.mu.Unlock()
				return core.EventPage{}, kelso.New(problem.CursorInvalid, "")
			}
		}
		page, raise := s.take(sub, from, limit)
		page.HeldBack = s.HeldBack
		ch := s.notify
		s.mu.Unlock()
		if len(page.Events) > 0 || wait <= 0 {
			if s.Taints != nil && raise != "" && p.Session != "" {
				if err := s.Taints.RaiseTo(ctx, p.Workspace, p.Session, raise); err != nil {
					return core.EventPage{}, err
				}
			}
			return page, nil
		}
		select {
		case <-ch:
		case <-deadline.C:
			wait = 0
		case <-ctx.Done():
			return core.EventPage{}, ctx.Err()
		}
	}
}

// take returns up to limit events after position from, counting deliveries and dead-lettering. Caller holds mu.
func (s *Subscriptions) take(sub *fakeSub, from uint64, limit int) (core.EventPage, core.Taint) {
	maxN := s.MaxDeliveries
	if maxN == 0 {
		maxN = 50
	}
	var page core.EventPage
	var raise core.Taint
	kept := sub.queue[:0]
	for _, q := range sub.queue {
		if q.pos <= from || len(page.Events) >= limit {
			kept = append(kept, q)
			continue
		}
		if q.n >= maxN {
			sub.dead = append(sub.dead, core.DeadLetter{Event: q.ev.ID, Type: q.ev.Type, Source: q.ev.Source,
				Deliveries: q.n, DeadAt: now(s.Clock)})
			continue
		}
		q.n++
		page.Events = append(page.Events, q.ev.Body)
		page.Cursor = cursorFor(sub.meta.ID, q.pos)
		sub.delivered = max(sub.delivered, q.pos)
		raise = maxTaint(raise, q.ev.Taint)
		kept = append(kept, q)
	}
	sub.queue = kept
	for _, q := range sub.queue {
		if q.pos > from && q.pos > sub.delivered {
			page.More = true
		}
	}
	return page, raise
}

// Ack implements core.SubscriptionStore.
func (s *Subscriptions) Ack(_ context.Context, p core.Principal, id core.SubscriptionID, cursor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sub, err := s.find(p, id, false)
	if err != nil {
		return err
	}
	pos, err := parseCursor(id, cursor)
	if err != nil || pos > sub.delivered {
		return kelso.New(problem.CursorInvalid, "")
	}
	sub.queue = slices.DeleteFunc(sub.queue, func(q fakeQueued) bool { return q.pos <= pos })
	return nil
}

// Stream implements core.SubscriptionStore: Next pulls with a long wait; a newer stream replaces this one.
func (s *Subscriptions) Stream(ctx context.Context, p core.Principal, id core.SubscriptionID, lastEventID string,
	ackOnResume bool) (core.EventStream, error) {
	if lastEventID != "" && ackOnResume {
		if err := s.Ack(ctx, p, id, lastEventID); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sub, err := s.find(p, id, false)
	if err != nil {
		return nil, err
	}
	sub.stream++
	s.wake()
	return &fakeStream{s: s, p: p, id: id, gen: sub.stream, after: lastEventID}, nil
}

type fakeStream struct {
	s     *Subscriptions
	p     core.Principal
	id    core.SubscriptionID
	gen   int
	after string
	buf   []core.Delivery
}

func (f *fakeStream) replaced() bool {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	sub, ok := f.s.subs[f.id]
	return !ok || sub.stream != f.gen
}

func (f *fakeStream) Next(ctx context.Context) (core.Delivery, error) {
	for len(f.buf) == 0 {
		if f.replaced() {
			return core.Delivery{}, core.ErrStreamReplaced
		}
		page, err := f.s.Read(ctx, f.p, f.id, f.after, 100, 50*time.Millisecond)
		if err != nil {
			return core.Delivery{}, err
		}
		if len(page.Events) == 0 {
			continue
		}
		pos, _ := parseCursor(f.id, page.Cursor)
		first := pos - uint64(len(page.Events)) + 1
		for i, e := range page.Events {
			f.buf = append(f.buf, core.Delivery{Cursor: cursorFor(f.id, first+uint64(i)), Event: e})
		}
		f.after = page.Cursor
	}
	d := f.buf[0]
	f.buf = f.buf[1:]
	return d, nil
}

func (f *fakeStream) Ack(ctx context.Context, cursor string) error {
	if f.replaced() {
		return core.ErrStreamReplaced
	}
	return f.s.Ack(ctx, f.p, f.id, cursor)
}

func (f *fakeStream) Close() error { return nil }

// DeadLetters implements core.SubscriptionStore.
func (s *Subscriptions) DeadLetters(_ context.Context, p core.Principal, id core.SubscriptionID, _ int, _ string) (core.DeadLetterPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sub, err := s.find(p, id, false)
	if err != nil {
		return core.DeadLetterPage{}, err
	}
	return core.DeadLetterPage{Items: slices.Clone(sub.dead), Complete: true}, nil
}

// Sweep implements core.SubscriptionStore: it drops events older than their subscription's TTL.
func (s *Subscriptions) Sweep(_ context.Context, wsp core.WorkspaceID) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sub := range s.subs {
		if sub.meta.Workspace != wsp {
			continue
		}
		before := len(sub.queue)
		cut := now(s.Clock).Add(-sub.meta.TTL)
		sub.queue = slices.DeleteFunc(sub.queue, func(q fakeQueued) bool { return q.at.Before(cut) })
		n += before - len(sub.queue)
	}
	return n, nil
}

// Enqueue implements core.EventSink; an event id already queued on the subscription is ignored.
func (s *Subscriptions) Enqueue(_ context.Context, _ *store.Queries, wsp core.WorkspaceID, id core.SubscriptionID, events []core.QueuedEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sub, ok := s.subs[id]
	if !ok || sub.meta.Workspace != wsp {
		return kelso.New(problem.SubscriptionGone, "")
	}
	for _, e := range events {
		if slices.ContainsFunc(sub.queue, func(q fakeQueued) bool { return q.ev.ID == e.ID }) {
			continue
		}
		e.Body = bytes.Clone(e.Body)
		sub.queue = append(sub.queue, fakeQueued{pos: sub.next, ev: e, at: now(s.Clock)})
		sub.next++
	}
	s.wake()
	return nil
}

// System implements core.EventSink: it queues a system event on every subscription of the workspace that added its
// type. The fake doesn't filter by visibility.
// System implements core.EventSink: only subscriptions whose owner is in the audience get the event (the fake has
// no scopes at hand, so Admins reaches no one).
func (s *Subscriptions) System(ctx context.Context, wsp core.WorkspaceID, aud core.Audience, typ, subject string, data map[string]any) error {
	body, err := json.Marshal(map[string]any{"id": ids.New(ids.PrefixEvent), "type": typ, "subject": subject,
		"time": now(s.Clock).UTC().Format(time.RFC3339), "data": data})
	if err != nil {
		return err
	}
	s.mu.Lock()
	var targets []core.SubscriptionID
	for id, sub := range s.subs {
		inAud := aud.Root != "" && sub.meta.Root == aud.Root &&
			(aud.Owner == nil || (core.OwnerKey{Root: sub.meta.Root, Client: sub.meta.Client}) == *aud.Owner) &&
			aud.Request.Reaches(sub.meta.Client) ||
			aud.Reach != nil && aud.Reach(sub.meta.Root, sub.meta.Client)
		if sub.meta.Workspace == wsp && slices.Contains(sub.meta.SystemTypes, typ) && inAud {
			targets = append(targets, id)
		}
	}
	s.mu.Unlock()
	for _, id := range targets {
		var e struct{ ID string }
		_ = json.Unmarshal(body, &e)
		if err := s.Enqueue(ctx, nil, wsp, id, []core.QueuedEvent{{ID: e.ID, Type: typ, Taint: core.TaintNone, Body: body}}); err != nil {
			return err
		}
	}
	return nil
}

func maxTaint(a, b core.Taint) core.Taint {
	rank := map[core.Taint]int{"": 0, core.TaintNone: 0, core.TaintBase: 1, core.TaintHigh: 2}
	ra, okA := rank[a]
	rb, okB := rank[b]
	switch {
	case !okA || !okB:
		return core.TaintHigh // unknown fails closed
	case rb > ra:
		return b
	}
	return a
}

// ---------------------------------------------------------------------------------------------------------------

// Apps is an AppRegistry. Authenticate steers client authentication (nil: every assertion is invalid_client).
type Apps struct {
	Clock        core.Clock
	Authenticate func(assertionType, assertion string) (string, error) // returns the client id

	mu       sync.Mutex
	apps     map[core.AppID]*core.App
	consents map[core.UserID]map[core.AppID]core.AppConsent
	Revoked  []core.AppID
}

func (s *Apps) init() {
	if s.apps == nil {
		s.apps, s.consents = map[core.AppID]*core.App{}, map[core.UserID]map[core.AppID]core.AppConsent{}
	}
}

// Client implements core.AppRegistry.
func (s *Apps) Client(_ context.Context, _ core.WorkspaceID, clientID string) (core.AppClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.apps {
		if a.ClientID == clientID && a.Status == "active" {
			return a.AppClient, nil
		}
	}
	return core.AppClient{}, notFound()
}

// AuthenticateClient implements core.AppRegistry.
func (s *Apps) AuthenticateClient(ctx context.Context, wsp core.WorkspaceID, typ, assertion string) (core.AppClient, error) {
	if s.Authenticate == nil {
		return core.AppClient{}, kelso.New(problem.InvalidClient, "")
	}
	id, err := s.Authenticate(typ, assertion)
	if err != nil {
		return core.AppClient{}, kelso.New(problem.InvalidClient, "")
	}
	c, err := s.Client(ctx, wsp, id)
	if err != nil {
		return core.AppClient{}, kelso.New(problem.InvalidClient, "")
	}
	return c, nil
}

// Register implements core.AppRegistry.
func (s *Apps) Register(_ context.Context, p core.Principal, r core.AppRegistration, _ *core.StepUp) (core.App, error) {
	if r.Automation != core.AutomationInteractive && r.Automation != core.AutomationAutomated || r.Name == "" ||
		slices.Contains(r.Scopes, core.ScopeAgentsMint) && r.MintTaintFloor == "" ||
		(slices.Contains(r.Scopes, core.ScopeApprovalsDecide) || slices.Contains(r.Scopes, core.ScopeApprovalsReadAll)) &&
			!r.SignedApprovalDecisions {
		return core.App{}, kelso.New(problem.InvalidInput, "")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	id := core.AppID(ids.New(ids.PrefixApp))
	floor := r.MintTaintFloor
	if floor == "" {
		floor = core.TaintNone
	}
	a := &core.App{AppClient: core.AppClient{App: id, ClientID: string(id), Name: r.Name,
		RedirectURIs: slices.Clone(r.RedirectURIs), Grants: slices.Clone(r.Grants), Scopes: slices.Clone(r.Scopes),
		MaxLevel: core.LevelStandard, Automation: r.Automation, MintTaintFloor: floor,
		SignedApprovalDecisions: r.SignedApprovalDecisions, ApprovalMaxAge: r.ApprovalMaxAge, WithoutAgent: r.WithoutAgent},
		JWKSURL: r.JWKSURL, Status: "active", CreatedAt: now(s.Clock), ChangedBy: p.ID, ETag: `"1"`}
	s.apps[id] = a
	return *a, nil
}

// Change implements core.AppRegistry (no ETag check).
func (s *Apps) Change(_ context.Context, p core.Principal, id core.AppID, patch core.AppPatch, _ string, _ *core.StepUp) (core.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	a, ok := s.apps[id]
	if !ok {
		return core.App{}, notFound()
	}
	if patch.Automation != nil {
		a.Automation = *patch.Automation
	}
	if patch.MintTaintFloor != nil {
		a.MintTaintFloor = *patch.MintTaintFloor
	}
	if patch.Scopes != nil {
		a.Scopes = slices.Clone(patch.Scopes)
	}
	if patch.SignedApprovalDecisions != nil {
		a.SignedApprovalDecisions = *patch.SignedApprovalDecisions
	}
	if patch.ApprovalMaxAge != nil {
		a.ApprovalMaxAge = *patch.ApprovalMaxAge
	}
	if patch.WithoutAgent != nil {
		a.WithoutAgent = *patch.WithoutAgent
	}
	if patch.Status != nil {
		a.Status = *patch.Status
	}
	a.ChangedBy = p.ID
	return *a, nil
}

// Disable implements core.AppRegistry.
func (s *Apps) Disable(ctx context.Context, p core.Principal, id core.AppID) error {
	st := "disabled"
	_, err := s.Change(ctx, p, id, core.AppPatch{Status: &st}, "", nil)
	return err
}

// Get implements core.AppRegistry.
func (s *Apps) Get(_ context.Context, _ core.Principal, id core.AppID) (core.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.apps[id]; ok {
		return *a, nil
	}
	return core.App{}, notFound()
}

// List implements core.AppRegistry (one page).
func (s *Apps) List(_ context.Context, _ core.Principal, _ int, _ string) (core.AppPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := core.AppPage{Complete: true}
	for _, a := range s.apps {
		out.Items = append(out.Items, *a)
	}
	slices.SortFunc(out.Items, func(a, b core.App) int { return strings.Compare(string(a.App), string(b.App)) })
	return out, nil
}

// Consent implements core.AppRegistry.
func (s *Apps) Consent(_ context.Context, _ *store.Queries, _ core.WorkspaceID, user core.UserID, app core.AppID, c core.ConsentChoice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	a, ok := s.apps[app]
	if !ok {
		return notFound()
	}
	if c.Connections == nil {
		return kelso.New(problem.InvalidInput, "connections")
	}
	if s.consents[user] == nil {
		s.consents[user] = map[core.AppID]core.AppConsent{}
	}
	// A later consent adds its scopes to the earlier ones; the connections are the latest choice.
	merged := slices.Clone(s.consents[user][app].Scopes)
	for _, sc := range c.Scopes {
		if !slices.Contains(merged, sc) {
			merged = append(merged, sc)
		}
	}
	rules := c.Rules
	if rules == nil {
		rules = s.consents[user][app].Rules
	}
	s.consents[user][app] = core.AppConsent{App: app, Name: a.Name, Scopes: merged,
		Connections: slices.Clone(c.Connections), Rules: rules, ConsentedAt: now(s.Clock)}
	return nil
}

// ChangeConsent implements core.AppRegistry (any connection or connector is accepted).
func (s *Apps) ChangeConsent(_ context.Context, p core.Principal, app core.AppID, c core.ConsentChange) (core.AppConsent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.consents[core.UserID(p.Root())][app]
	if !ok {
		return core.AppConsent{}, notFound()
	}
	if c.Connection != "" {
		cur.Connections = slices.DeleteFunc(slices.Clone(cur.Connections), func(x core.ConnectionID) bool { return x == c.Connection })
		if !c.Remove {
			cur.Connections = append(cur.Connections, c.Connection)
		}
	} else {
		cur.Rules = slices.DeleteFunc(slices.Clone(cur.Rules), func(x string) bool { return x == c.Rule })
		if !c.Remove {
			cur.Rules = append(cur.Rules, c.Rule)
		}
	}
	s.consents[core.UserID(p.Root())][app] = cur
	return cur, nil
}

// Consents implements core.AppRegistry.
func (s *Apps) Consents(_ context.Context, p core.Principal) ([]core.AppConsent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.AppConsent
	for _, c := range s.consents[core.UserID(p.Root())] {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b core.AppConsent) int { return strings.Compare(string(a.App), string(b.App)) })
	return out, nil
}

// ConsentOf implements core.AppRegistry.
func (s *Apps) ConsentOf(_ context.Context, _ core.WorkspaceID, user core.UserID, app core.AppID) (core.AppConsent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[app]
	c, consented := s.consents[user][app]
	if !ok || a.Status != "active" || !consented {
		return core.AppConsent{}, notFound()
	}
	c.Connections = slices.Clone(c.Connections)
	return c, nil
}

// Revoke implements core.AppRegistry.
func (s *Apps) Revoke(_ context.Context, p core.Principal, app core.AppID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.consents[core.UserID(p.Root())][app]; !ok {
		return notFound()
	}
	delete(s.consents[core.UserID(p.Root())], app)
	s.Revoked = append(s.Revoked, app)
	return nil
}

// Grant implements core.AppRegistry: the asked scopes must be inside the app's ceiling and the consent, the level
// standard, and the consent must exist; the consent's connections come back.
func (s *Apps) Grant(_ context.Context, _ *store.Queries, _ core.WorkspaceID, r core.AppGrantRequest) (core.AppGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[r.App]
	c, consented := s.consents[r.User][r.App]
	if !ok || a.Status != "active" || !consented || r.Level != core.LevelStandard || len(c.Connections) == 0 {
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "no grant")
	}
	for _, sc := range r.Scopes {
		if !slices.Contains(a.Scopes, sc) || !slices.Contains(c.Scopes, sc) {
			return core.AppGrant{}, kelso.New(problem.InvalidInput, "scope above the ceiling")
		}
	}
	return core.AppGrant{Scopes: slices.Clone(r.Scopes), Connections: slices.Clone(c.Connections)}, nil
}

// Changed implements core.AppRegistry: automated → interactive, a lower floor and added scopes widen.
func (s *Apps) Changed(_ context.Context, _ core.Principal, id core.AppID, patch core.AppPatch) (core.Widening, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.apps[id]
	if !ok {
		return core.Widening{}, notFound()
	}
	var w core.Widening
	if patch.Automation != nil && a.Automation != core.AutomationInteractive && *patch.Automation == core.AutomationInteractive {
		w.Reasons = append(w.Reasons, "automation")
	}
	if patch.MintTaintFloor != nil && maxTaint(*patch.MintTaintFloor, a.MintTaintFloor) != *patch.MintTaintFloor {
		w.Reasons = append(w.Reasons, "mint_taint_floor")
	}
	if patch.WithoutAgent != nil && *patch.WithoutAgent && !a.WithoutAgent {
		w.Reasons = append(w.Reasons, "without_agent")
	}
	for _, sc := range patch.Scopes {
		if !slices.Contains(a.Scopes, sc) {
			w.Reasons = append(w.Reasons, "scopes")
			break
		}
	}
	w.Widening = len(w.Reasons) > 0
	return w, nil
}

// ---------------------------------------------------------------------------------------------------------------

// ChildSessions mints child sessions through a TaintTracker (nil: references are ignored and the child starts at
// none). Floor is the app's mint_taint_floor.
type ChildSessions struct {
	Taints core.TaintTracker
	Floor  core.Taint
	Minted []core.WorkSession
	mu     sync.Mutex
}

// Mint implements core.ChildSessions.
func (s *ChildSessions) Mint(ctx context.Context, _ *store.Queries, wsp core.WorkspaceID, r core.ChildRequest) (core.WorkSession, error) {
	parent, from := r.Parent, r.TaintFrom
	if len(from) > core.MaxTaintFrom {
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "kelso_taint_from")
	}
	t := maxTaint(core.TaintNone, s.Floor)
	if s.Taints != nil {
		pt, err := s.Taints.Current(ctx, wsp, parent)
		if err != nil {
			return core.WorkSession{}, err
		}
		t = maxTaint(t, pt)
		if len(from) > 0 {
			rt, err := s.Taints.TaintOf(ctx, wsp, r.Owner, from)
			if err != nil {
				return core.WorkSession{}, err
			}
			t = maxTaint(t, rt)
		}
	}
	ws := core.WorkSession{ID: core.SessionID(ids.New(ids.PrefixSession)), Taint: t, ConfMax: "public"}
	s.mu.Lock()
	s.Minted = append(s.Minted, ws)
	s.mu.Unlock()
	return ws, nil
}

// FilterConfig is a core.FilterConfig from a function.
type FilterConfig func(wsp core.WorkspaceID, con core.ConnectionRef) (screen.Connection, error)

// For implements core.FilterConfig.
func (f FilterConfig) For(_ context.Context, wsp core.WorkspaceID, con core.ConnectionRef) (screen.Connection, error) {
	return f(wsp, con)
}

// Withheld is a WithheldStore keeping values in memory under their marker ids (fresh w_ ids when a value has
// none), in the order Put received them. Like the real store's primary key, it refuses an id it already holds (two
// subscribers sharing one screening must not share ids): such a Put stores nothing.
type Withheld struct {
	mu     sync.Mutex
	values map[core.WithheldID]withheldValue
	IDs    []core.WithheldID
}

type withheldValue struct {
	owner core.WithheldOwner
	value json.RawMessage
}

// Put implements core.WithheldStore.
func (s *Withheld) Put(_ context.Context, _ *store.Queries, _ core.WorkspaceID, owner core.WithheldOwner, origin core.Origin, vs []screen.WithheldValue) error {
	if (owner.Session == "") == (owner.Subscription == "") {
		return kelso.New(problem.Internal, "withheld: a call's session or an event's subscription")
	}
	if owner.Connection == "" {
		return kelso.New(problem.Internal, "withheld: the connection is missing")
	}
	if origin.Connection != owner.Connection {
		return kelso.New(problem.Internal, "withheld: what the values came by is missing")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = map[core.WithheldID]withheldValue{}
	}
	add := make(map[core.WithheldID]withheldValue, len(vs))
	order := make([]core.WithheldID, 0, len(vs))
	for _, v := range vs {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		id := core.WithheldID(v.ID) // the marker's id, as the real store keeps it
		if id == "" {
			id = core.WithheldID(ids.New(ids.PrefixWithheld))
		}
		if _, dup := s.values[id]; dup {
			return kelso.New(problem.Internal, "withheld: duplicate id")
		}
		if _, dup := add[id]; dup {
			return kelso.New(problem.Internal, "withheld: duplicate id")
		}
		add[id] = withheldValue{owner: owner, value: b}
		order = append(order, id)
	}
	maps.Copy(s.values, add)
	s.IDs = append(s.IDs, order...)
	return nil
}

// Release implements core.WithheldStore: once, to the session (call) or subscription (event) it was withheld for;
// a released value is gone (not_found).
func (s *Withheld) Release(_ context.Context, _ *store.Queries, _ core.WorkspaceID, owner core.WithheldOwner, id core.WithheldID) (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[id]
	if !ok || !sameOwner(v.owner, owner) {
		return nil, notFound()
	}
	delete(s.values, id) // released once, then gone (as the real store deletes it)
	return v.value, nil
}

// ---------------------------------------------------------------------------------------------------------------

// Taints is a TaintTracker over in-memory sessions and read taints. Observe raises the session to the screening's
// session taint, if any (the real tracker routes interactive apps' reads; the fake doesn't).
type Taints struct {
	Clock core.Clock

	mu       sync.Mutex
	sessions map[core.SessionID]core.Taint
	readers  map[core.FamilyID]core.SessionID
	reads    map[string]readTaint
}

type readTaint struct {
	t   core.Taint
	exp time.Time
}

func (s *Taints) init() {
	if s.sessions == nil {
		s.sessions, s.readers, s.reads = map[core.SessionID]core.Taint{}, map[core.FamilyID]core.SessionID{}, map[string]readTaint{}
	}
}

// sameOwner compares the part of a withheld value's owner that release checks.
func sameOwner(a, b core.WithheldOwner) bool {
	if a.Subscription != "" {
		return a.Subscription == b.Subscription
	}
	return a.Session != "" && a.Session == b.Session
}

// readKey keys read taints by the owner key's hash, as read_taints.chain_hash does.
func readKey(o core.OwnerKey, r core.Ref) string {
	h := o.Hash()
	return string(h[:]) + string(r)
}

// Classify implements core.TaintTracker: the screening's session taint, without raising anything.
func (s *Taints) Classify(_ context.Context, _ core.WorkspaceID, sc *screen.Screening) (core.Taint, error) {
	if sc != nil && sc.Session != nil {
		return maxTaint(core.TaintNone, core.Taint(sc.Session.Taint)), nil
	}
	return core.TaintNone, nil
}

// Observe implements core.TaintTracker.
func (s *Taints) Observe(ctx context.Context, p core.Principal, session core.SessionID, sc *screen.Screening) (core.Taint, error) {
	t := core.TaintNone
	if sc != nil && sc.Session != nil {
		t = core.Taint(sc.Session.Taint)
	}
	if session != "" {
		if err := s.RaiseTo(ctx, p.Workspace, session, t); err != nil {
			return "", err
		}
	}
	return t, nil
}

// RaiseTo implements core.TaintTracker.
func (s *Taints) RaiseTo(_ context.Context, _ core.WorkspaceID, session core.SessionID, t core.Taint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.sessions[session] = maxTaint(s.sessions[session], t)
	return nil
}

// RaiseRead implements core.TaintTracker. Like Observe it doesn't route an interactive app's reads.
func (s *Taints) RaiseRead(ctx context.Context, p core.Principal, session core.SessionID, t core.Taint) error {
	return s.RaiseTo(ctx, p.Workspace, session, t)
}

// Current implements core.TaintTracker.
func (s *Taints) Current(_ context.Context, _ core.WorkspaceID, session core.SessionID) (core.Taint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	return maxTaint(core.TaintNone, s.sessions[session]), nil
}

// ReaderSession implements core.TaintTracker.
func (s *Taints) ReaderSession(_ context.Context, _ core.WorkspaceID, fam core.FamilyID) (core.SessionID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	id, ok := s.readers[fam]
	if !ok {
		id = core.SessionID(ids.New(ids.PrefixSession))
		s.readers[fam] = id
	}
	return id, nil
}

// Record implements core.TaintTracker.
func (s *Taints) Record(_ context.Context, _ *store.Queries, _ core.WorkspaceID, o core.OwnerKey, refs []core.Ref, t core.Taint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	exp := now(s.Clock).Add(core.ReadTaintTTL)
	for _, r := range refs {
		k := readKey(o, r)
		s.reads[k] = readTaint{t: maxTaint(s.reads[k].t, t), exp: exp}
	}
	return nil
}

// TaintOf implements core.TaintTracker.
func (s *Taints) TaintOf(_ context.Context, _ core.WorkspaceID, o core.OwnerKey, refs []core.Ref) (core.Taint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	t := core.TaintNone
	for _, r := range refs {
		rt, ok := s.reads[readKey(o, r)]
		if !ok || !now(s.Clock).Before(rt.exp) {
			return "", kelso.New(problem.TaintSourceUnknown, "")
		}
		t = maxTaint(t, rt.t)
	}
	return t, nil
}

// InternalOp is a core.InternalOp from a function.
type InternalOp func(a core.Approval) ([]byte, error)

// Execute implements core.InternalOp.
func (f InternalOp) Execute(_ context.Context, _ *store.Queries, a core.Approval) ([]byte, error) {
	return f(a)
}
