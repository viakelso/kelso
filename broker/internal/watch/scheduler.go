package watch

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// Scheduling constants (23 Cadence, budgets and backoff).
const (
	// Jitter is the ± share every next-poll time gets, so sources of one connection don't fire together.
	Jitter = 0.10
	// BackoffFactor bounds exponential backoff on 429 and 5xx: up to max_s × BackoffFactor.
	BackoffFactor = 4
	// DefaultMaxConcurrent bounds polls in flight across all connections; each connection has at most one.
	DefaultMaxConcurrent = 8
	// StatusEvery is the least time between two SourceStatus frames of one source, except a return to "ok".
	StatusEvery = time.Minute
)

// Source states (SourceStatus.state).
const (
	StateOK       = "ok"
	StateDegraded = "degraded"
	StateFailing  = "failing"
	StateLapsed   = "lapsed"
)

// StatusSender is implemented by a session's Sender that can send SourceStatus frames (tunnel.proto, frame 14).
type StatusSender interface {
	SendSourceStatus(s *brokerv1.SourceStatus) error
}

// BudgetSender is implemented by a session's Sender that can send BudgetShare frames (tunnel.proto, frame 17).
type BudgetSender interface {
	SendBudgetShare(b *brokerv1.BudgetShare) error
}

// Reasons a source reports when its poll budget keeps it past its cap (SourceStatus.reason): its connection's own
// budget, or a service app's that several connections share (ShareBudget), which the owner reads differently: the
// sources of every connection of the app draw on it.
const (
	ReasonPollBudget       = "poll_budget"
	ReasonPollBudgetShared = "poll_budget_shared"
)

// ReasonPollLate is reported by a source past its cap because a poll can't start or end: another poll holds its
// connection or the limit on parallel polls, its batches wait for acks, or its own poll takes that long.
const ReasonPollLate = "poll_late"

// onTimePolls is how many polls in a row must start within the cap before a source degraded for a late poll is ok
// again. Sources of a full budget take turns, so one of them may be late and on time by turns: clearing the state at the
// first poll on time would turn it with every poll.
const onTimePolls = 3

// relapseCaps is how many of its caps a source that was late must stay ok for the next late poll to count as a new
// one. One that is late again sooner recovers at its own interval (catchUp): catching up each time, a source that is
// held up again and again would change between ok and degraded every few minutes.
const relapseCaps = 10

// Config configures a PollScheduler.
type Config struct {
	State    *state.State // with Sources as its SourceStore
	Sources  *Sources
	Outbound verify.Outbound
	// Mail runs the read verbs of mail polls (manifest.PollRequest.Verb, ADR-0060); nil refuses them.
	Mail     verify.Mail
	Scanner  verify.Scanner
	Receipts ReceiptLog
	// ReadReceipts reads receipts back for poll summaries; default StoreReceipts(State.Store()).
	ReadReceipts ReceiptsReader
	Clock        clock.Clock  // default clock.Real
	Log          *slog.Logger // default discards
	// Rand returns a number in [0, 1) for jitter and backoff; default crypto/rand.
	Rand func() float64
	// MaxConcurrent bounds polls in flight across connections (default DefaultMaxConcurrent).
	MaxConcurrent int
	// Limiter, when set, is the ceiling's call limiter (ceiling.Limiter): each poll request also takes a token and a
	// concurrency slot from it without waiting, so calls and polls together stay within the ceiling's rate, its
	// concurrency and the broker's in-flight cap. A poll the limiter refuses backs off with reason poll_budget.
	Limiter PollLimiter
	// Groups, when set, is the rate group budget polls share with calls (ceiling.Groups): a poll also takes the
	// requests it expects from its connection's rate group, only while the calls' reserve is left (or, when its
	// source would miss its cap, the floor polls keep), and requests beyond them are debited after the poll down to
	// the calls' reserve. A poll the group can't serve waits like one its poll share can't.
	Groups PollGroups
	// Keys, when set, says which connections share a service's limit (package ratekey).
	Keys RateKeys
}

// RateKeys are the rate limits connections share (ratekey.Keys).
type RateKeys interface {
	Of(ctx context.Context, con string) ratekey.Key
	StreamApp(con string, by ratekey.Token, app string)
}

// PollGroups is the rate group budget as polls use it (ceiling.Groups).
type PollGroups interface {
	Poll(con string, m *manifest.Manifest, group string, n float64, urgent bool, now time.Time) (bool, time.Duration)
	Debit(con string, m *manifest.Manifest, group string, n float64, now time.Time)
	Share(con, shared string)
	Place(con, place string)
}

// PollLimiter is the ceiling limiter as polls use it.
type PollLimiter interface {
	AcquirePoll(con, src string, r brokerlocal.Rate) (func(), error)
	// PollDue says when a poll that AcquirePoll refused asks again; the zero time: never.
	PollDue(con, src string, due time.Time)
}

// PollScheduler implements Scheduler: it polls every live source at its cadence, within its rate group's poll
// share, never slower than its cap, and hands what it finds to the Emitter.
type PollScheduler struct {
	c   Config
	em  *Emitter
	sum *PollSummaries

	wake chan struct{}

	// storeMu holds a decision on what is stored of an owed gap together with its write (keepOwed, commit). It is taken
	// before mu.
	storeMu sync.Mutex
	// storeOwed is Sources.KeepOwed (tests make it fail).
	storeOwed func(st *store.Store, id string, full int64) error

	mu       sync.Mutex
	srcs     map[string]*source
	sender   Sender
	busy     map[string]bool // connection → a poll in flight
	inflight int
	polls    sync.WaitGroup // the polls running: Run returns only after them, so each has counted its receipt
	budgets  map[budgetKey]*bucket
	shared   map[string]string // connection → the budget it shares (ShareBudget)
	// shareSent is the BudgetShare each connection's last frame of this session reported (its opaque key, "" for its
	// own budget); a connection missing from it has reported nothing yet.
	shareSent map[string]string
	waiting   bool        // Run is blocked (tests)
	timer     clock.Timer // Run's timer (tests)
	deadline  time.Time   // when Run's timer fires (tests)
	woken     atomic.Bool // a poke Run hasn't taken yet (tests)
}

// unnamedDigest separates the digests of pollspec.Unnamed from other uses of the store's digest key.
const unnamedDigest = "kelso.watch-item.v1"

// source is the scheduler's state of one source.
type source struct {
	rec    brokerlocal.SourceRecord
	loaded bool // head and seen are decoded (at the first poll, when the spec is known)
	// head is the cursor after the last emitted batch; seen holds the committed item versions plus those of
	// emitted, unacked batches (batches has each unacked batch's), pruned to the committed cursor's window. On a
	// restart both come back from the committed state. Exact cursors (token, offset) keep no seen-set.
	spec      manifest.WatchSpec
	head      pollspec.Cursor
	committed pollspec.Cursor
	headGap   bool // the next batch reports a gap: a rejected batch, or a committed cursor that no longer fit the spec
	seen      *pollspec.Seen
	exact     bool      // token or offset: the cursor is exact, no seen-set
	born      time.Time // the source's creation (Sources.Born); zero for a source stored before creations were recorded
	windowOne bool      // offset: no poll while a batch is unacked (a higher offset confirms, and deletes, at the service)
	batches   map[uint64][]pollspec.Item
	// unnamed goes with head: what the source remembers of items without a usable id. unnamedAt is what it was after
	// each unacked batch, stored with that batch's cursor.
	unnamed   pollspec.Unnamed
	unnamedAt map[uint64]pollspec.Unnamed
	// tells has the unacked batches whose gap covers the items left out before them; owedKept says that the store has a
	// gap as owed (Sources.KeepOwed).
	tells    map[uint64]bool
	owedKept bool

	// bkey and rpp are the poll budget the source drew from at its last reservation and the requests one of its
	// polls expects from it (bucketOf); a budget's burst is the sum of rpp over the sources drawing from it. all is
	// every request a poll expects, rpp and the recency request charged elsewhere. fkey is the budget of a
	// fan-out's recency request with a rate group of its own (manifest.FirstRateGroup; fgroup "" for none), which
	// takes one request a poll; first says the last reservation took it, so the poll may send it.
	bkey   budgetKey
	rpp    float64
	all    float64
	fkey   budgetKey
	fgroup string
	first  bool

	interval time.Duration
	due      time.Time
	// regular is when the next poll is due at the source's own interval, while catchUp has set due before it; zero
	// otherwise. A poll before it runs only on budget no other source needs (spare).
	regular   time.Time
	lastStart time.Time
	// from is when the wait for the next poll began, which missesCap measures: the last poll's start, or since then the
	// source's creation, the session's start (no poll runs without one) or the end of the stream that delivered.
	from     time.Time
	durs     []time.Duration // recent poll durations, newest last
	failures int
	onTime   int // polls in a row that started within the cap (missesCap)
	// recovered is when the source was last ok again after late polls; relapsed says it was late again soon after
	// (relapseCaps).
	recovered time.Time
	relapsed  bool
	streamUp  bool
	asked     bool // the service's own poll interval set due (pollInterval)
	// streamState and streamReason are what the stream host reports for the source's stream (StreamStatus): while
	// set, they stand in for an "ok" of the polls (a stream that can't run is visible even while polls work).
	streamState, streamReason string
	streamExpected            time.Duration
	// again: PollNow asked for a poll while one ran; the poll after it comes at once (mail IDLE, 32 IDLE).
	again bool

	// last is the source's last poll as logPoll saw it (Sources).
	last PollView

	// polls is the state the polls alone give the source, without the stream host's; kept is what the store holds of it
	// (keepStates).
	polls, kept PollState

	state, reason string
	expected      time.Duration
	sent          struct {
		state, reason string
		covers        *bool
		at            time.Time
	}

	// pollCovers is whether the polls find every change from now on (pollspec.Cursor.Started), nil before one worked;
	// streamCovers is whether the stream host has a standing stream for the source, which decides for a hosted one.
	pollCovers           *bool
	hosted, streamCovers bool
}

// covers is what the source reports as SourceStatus.covering. A stream that stands brings nothing to a source whose
// stream status is failing: its consumer may not use the connection, or another program takes the updates.
func (src *source) covers() *bool {
	if src.hosted {
		up := src.streamCovers && src.streamState != StateFailing
		return &up
	}
	return src.pollCovers
}

// NewScheduler returns a scheduler. It takes the run's batch epoch from the store first (SourceStore.NextEpoch),
// so no batch of this run reuses a seq of an earlier one, and loads the stored sources.
func NewScheduler(c Config) (*PollScheduler, error) {
	if c.State == nil || c.Sources == nil || c.Outbound == nil || c.Scanner == nil || c.Receipts == nil {
		return nil, errors.New("watch: state, sources, outbound, scanner and receipts are required")
	}
	if c.Clock == nil {
		c.Clock = clock.Real{}
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Rand == nil {
		c.Rand = randFloat
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = DefaultMaxConcurrent
	}
	st := c.State.Store()
	if c.ReadReceipts == nil {
		c.ReadReceipts = StoreReceipts(st)
	}
	var epoch uint64
	if err := st.Update(func(tx *store.Tx) error {
		var err error
		epoch, err = c.Sources.NextEpoch(tx)
		return err
	}); err != nil {
		return nil, err
	}
	s := &PollScheduler{c: c, storeOwed: c.Sources.KeepOwed, wake: make(chan struct{}, 1),
		srcs: map[string]*source{}, busy: map[string]bool{},
		budgets: map[budgetKey]*bucket{}, shared: map[string]string{}, shareSent: map[string]string{}}
	s.em = NewEmitter(epoch, c.Clock, s.commit, c.Log)
	s.em.OnCommit(s.committed)
	sum, err := NewSummaries(c.Clock, c.ReadReceipts, c.Log, st, c.Sources)
	if err != nil {
		return nil, err
	}
	s.sum = sum
	recs, err := c.Sources.List(st)
	if err != nil {
		return nil, err
	}
	states, err := c.Sources.PollStates(st)
	if err != nil {
		return nil, err
	}
	now := c.Clock.Now()
	for _, r := range recs {
		src := newSource(r, now)
		if k, ok := states[r.ID]; ok {
			src.polls, src.kept, src.onTime = k, k, k.OnTime
			src.state, src.reason, src.expected = k.State, k.Reason, time.Duration(k.ExpectedS)*time.Second
		}
		s.srcs[r.ID] = src
	}
	c.Sources.OnChange(s.Sources)
	return s, nil
}

var _ Scheduler = (*PollScheduler)(nil)

func newSource(r brokerlocal.SourceRecord, now time.Time) *source {
	src := &source{rec: r, due: now, from: now, polls: PollState{State: StateOK}, kept: PollState{State: StateOK}, interval: time.Duration(r.Cadence.MinS) * time.Second, state: StateOK,
		batches: map[uint64][]pollspec.Item{}, unnamedAt: map[uint64]pollspec.Unnamed{}, tells: map[uint64]bool{}}
	src.sent.state = StateOK // a new source is "ok" until it says otherwise
	return src
}

// Emitter returns the scheduler's batch emitter, which the stream host shares.
func (s *PollScheduler) Emitter() *Emitter { return s.em }

// Summaries returns the scheduler's poll summaries, which the stream host counts dropped messages into.
func (s *PollScheduler) Summaries() *PollSummaries { return s.sum }

func (s *PollScheduler) poke() {
	s.woken.Store(true)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run polls until ctx ends.
func (s *PollScheduler) Run(ctx context.Context) error {
	timer := s.c.Clock.NewTimer(time.Hour)
	defer timer.Stop()
	s.mu.Lock()
	s.timer = timer
	s.mu.Unlock()
	for {
		s.shareKeys(ctx)
		next := s.dispatch(ctx)
		s.shareTick()
		s.keepStates() // before statusTick: a state the gateway has heard is still there after a restart
		for _, t := range []time.Time{s.em.Resend(), s.sum.Tick(), s.statusTick()} {
			if !t.IsZero() && (next.IsZero() || t.Before(next)) {
				next = t
			}
		}
		s.em.Retry()
		d := time.Hour
		if !next.IsZero() {
			d = max(next.Sub(s.c.Clock.Now()), 0)
		}
		timer.Stop()
		timer.Reset(d)
		s.mu.Lock()
		s.deadline = s.c.Clock.Now().Add(d)
		s.waiting = true
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			s.setWaiting(false)
			// A poll the end cut short has its receipt in the log: wait until it is counted (and its count stored)
			// before the caller closes the store, or no summary would ever cover it.
			s.polls.Wait()
			return ctx.Err()
		case <-timer.C():
		case <-s.wake:
		case <-s.em.Kick():
		}
		s.setWaiting(false)
		s.woken.Store(false)
		s.em.kicked.Store(false)
	}
}

func (s *PollScheduler) setWaiting(w bool) {
	s.mu.Lock()
	s.waiting = w
	s.mu.Unlock()
}

// dispatch starts the polls that are due, at most one per connection, and returns when the next one falls due.
func (s *PollScheduler) dispatch(ctx context.Context) time.Time {
	now := s.c.Clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var next time.Time
	later := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	order := make([]*source, 0, len(s.srcs))
	for _, src := range s.srcs {
		order = append(order, src)
	}
	// Earliest due first; among equals the source polled longest ago: a round robin per connection.
	slices.SortFunc(order, func(a, b *source) int {
		return cmp.Or(a.due.Compare(b.due), a.lastStart.Compare(b.lastStart), cmp.Compare(a.rec.ID, b.rec.ID))
	})
	for _, src := range order {
		if src.rec.Exp <= uint64(max(now.Unix(), 0)) {
			s.setState(src, StateLapsed, "expired", 0)
			src.pollCovers = nil
			continue
		}
		if s.sender == nil {
			continue // polls pause while the tunnel is down; Connected wakes the loop
		}
		if src.hosted = s.hosted(src); src.hosted {
			if src.polls.State != StateOK {
				s.setState(src, StateOK, "", 0) // kept from when polls read the kind: none will clear it now
			}
			continue // the stream host alone reads it (a long-poll stream); never polled here
		}
		if src.due.After(now) {
			later(src.due)
			continue
		}
		if s.busy[src.rec.Con] || s.inflight >= s.c.MaxConcurrent || s.em.Unacked(src.rec.ID) >= watchwire.MaxUnacked ||
			(src.windowOne && s.em.Unacked(src.rec.ID) > 0) {
			// Woken when the poll in flight ends or a batch is committed, or to say that this one is late.
			if missesCap(src, now) {
				s.late(src, now)
			} else if end, ok := deadline(src); ok {
				later(end.Add(time.Millisecond))
			}
			continue
		}
		if now.Before(src.regular) {
			if wait := s.spare(src, now); wait > 0 {
				src.due = minTime(src.regular, now.Add(wait))
				later(src.due)
				continue
			}
		}
		ok, wait := s.reserve(src, now)
		if !ok {
			at := now.Add(wait)
			later(at)
			// A missed cap is visible, never silent (23 Cadence, budgets and backoff).
			if missesCap(src, at) {
				src.onTime = 0
				s.setState(src, StateDegraded, s.budgetReason(src.rec.Con), at.Sub(src.from)+latency.Margin)
			}
			continue
		}
		s.busy[src.rec.Con] = true
		s.inflight++
		if missesCap(src, now) {
			s.late(src, now)
		} else if src.from.Equal(src.lastStart) { // measured from a poll: the first one of a session shows nothing
			src.onTime++
		}
		src.lastStart, src.from = now, now
		src.again, src.regular = false, time.Time{}
		s.polls.Add(1)
		go s.poll(ctx, src)
	}
	return next
}

// hosted reports whether the stream host alone reads src (Hosted). Callers hold s.mu.
func (s *PollScheduler) hosted(src *source) bool {
	conn, ok, err := s.c.State.Record(src.rec.Con)
	if err != nil || !ok {
		return false // the poll fails at step 5 and reports it
	}
	m, spec, ok := specOf(s.c.State.Manifests(), conn, src.rec.Kind)
	return ok && Hosted(m.Manifest, spec)
}

// spare returns how long until src's poll budget is full, 0 when it is: it then holds one poll of each source that
// draws on it (burstOf), so a poll of src leaves every other one its own. Callers hold s.mu.
func (s *PollScheduler) spare(src *source, now time.Time) time.Duration {
	b, _, _, _ := s.bucketOf(src, now)
	if b == nil || b.tokens >= b.burst {
		return 0
	}
	if b.rate <= 0 {
		return time.Hour
	}
	return time.Duration(math.Ceil((b.burst-b.tokens)/b.rate*1e3)) * time.Millisecond
}

// reserve takes a poll's expected requests from its connection's poll budget and from its rate group (Groups),
// both or neither. Callers hold s.mu.
func (s *PollScheduler) reserve(src *source, now time.Time) (bool, time.Duration) {
	b, rpp, m, group := s.bucketOf(src, now)
	if b == nil {
		return true, 0 // no record: the poll fails at step 5 and costs nothing
	}
	if b.tokens < rpp {
		return b.take(rpp) // takes nothing; reports the wait
	}
	if s.c.Groups != nil {
		ok, wait := s.c.Groups.Poll(src.rec.Con, m, group, rpp, false, now)
		// A poll that would miss its source's cap waiting for the calls' reserve is urgent: it takes the floor
		// polls keep (ceiling.Groups), and calls leave it its requests until it runs.
		if last := src.lastStart; !ok && !last.IsZero() && now.Add(wait).After(last.Add(maxInterval(src))) {
			ok, wait = s.c.Groups.Poll(src.rec.Con, m, group, rpp, true, now)
		}
		if !ok {
			return false, wait
		}
	}
	ok, wait := b.take(rpp)
	if ok {
		src.first = s.reserveFirst(src, m, now)
	}
	return ok, wait
}

// firstHeld reports whether the connection's sign-in holds the scopes the recency request's op needs, as far as they are
// known: without them the service refuses every one (Slack's search on a sign-in without search:read).
func (s *PollScheduler) firstHeld(src *source, m *manifest.Manifest) bool {
	spec, ok := m.Watches[src.rec.Kind]
	if !ok || spec.Each == nil || spec.Each.First == nil {
		return true
	}
	var meta store.CredentialMeta
	if err := s.c.State.Store().View(func(tx *store.Tx) error {
		var err error
		meta, _, err = tx.CredentialMeta(src.rec.Con, brokerlocal.SlotDefault)
		return err
	}); err != nil {
		return false
	}
	return !slices.ContainsFunc(m.Ops, func(o manifest.Op) bool {
		return manifest.OpRef(o) == spec.Each.First.Op && !o.HeldBy(meta.Scopes)
	})
}

// reserveFirst takes the one request of a fan-out's recency request from its own rate group (manifest.FirstRateGroup:
// Slack's search.messages, a Tier 2 method, beside a DM poll's history reads), from the source's poll budget there
// and the group (Groups), both or neither. The request is optional: when the group has no budget left the poll runs
// without it (the turns carry it), never waiting, so a search the service would refuse isn't sent. A source with no
// such group always may send its recency request (it is in the kind's reservation), and one whose sign-in lacks the
// request's scopes never. Callers hold s.mu.
func (s *PollScheduler) reserveFirst(src *source, m *manifest.Manifest, now time.Time) bool {
	if m == nil {
		return true
	}
	if !s.firstHeld(src, m) {
		return false
	}
	if src.fgroup == "" {
		return true
	}
	conn, ok, err := s.c.State.Record(src.rec.Con)
	if err != nil || !ok {
		return false
	}
	b := s.budgets[src.fkey]
	if b == nil {
		b = &bucket{}
		s.budgets[src.fkey] = b
	}
	b.refill(now, pollRate(*m, src.fgroup, conn.Ceiling.Rate), s.burstOf(src.fkey))
	if b.tokens < 1 || now.Before(src.regular) && b.tokens < b.burst { // as spare: an early poll takes no other's
		return false
	}
	if s.c.Groups != nil {
		if ok, _ := s.c.Groups.Poll(src.rec.Con, m, src.fgroup, 1, false, now); !ok {
			return false
		}
	}
	ok, _ = b.take(1)
	return ok
}

// debit charges the requests a poll used beyond those it expected (all of its requests_per_poll, the recency
// request too) to its poll budget and its rate group: listing pages past the first are its own group's. Callers
// hold s.mu.
func (s *PollScheduler) debit(src *source, o outcome, now time.Time) {
	if o.res.Requests <= 0 {
		return
	}
	b, _, m, group := s.bucketOf(src, now)
	if b == nil {
		return
	}
	extra := math.Max(float64(o.res.Requests)-src.all, 0) // beyond the poll's expected requests: its own group's
	b.debit(extra)
	if s.c.Groups != nil {
		s.c.Groups.Debit(src.rec.Con, m, group, extra, now)
	}
}

// bucketOf returns a source's poll budget, refilled to now, the requests one poll expects, and the manifest (its
// rate groups as they apply to the connection's ceiling, manifest.ForConnection) and rate group the poll draws from.
func (s *PollScheduler) bucketOf(src *source, now time.Time) (*bucket, float64, *manifest.Manifest, string) {
	conn, ok, err := s.c.State.Record(src.rec.Con)
	if err != nil || !ok {
		return nil, 1, nil, ""
	}
	m, spec, ok := specOf(s.c.State.Manifests(), conn, src.rec.Kind)
	if !ok {
		return nil, 1, nil, ""
	}
	rpp := float64(manifest.GroupRequests(spec, spec.RateGroup))
	k := budgetKey{con: src.rec.Con, group: spec.RateGroup}
	if sh, ok := s.shared[src.rec.Con]; ok {
		k.con = "\x00" + sh // one budget for every connection sharing it (no connection id starts with NUL)
	}
	src.all, src.fgroup = float64(max(spec.RequestsPerPoll, 1)), manifest.FirstRateGroup(spec)
	src.fkey = budgetKey{con: k.con, group: src.fgroup}
	b := s.budgets[k]
	if b == nil {
		b = &bucket{}
		s.budgets[k] = b
	}
	src.bkey, src.rpp = k, rpp
	b.refill(now, pollRate(m.Manifest, spec.RateGroup, conn.Ceiling.Rate), s.burstOf(k))
	return b, rpp, m.Manifest.ForConnection(conn.Ceiling.Rate), spec.RateGroup
}

// burstOf is how many tokens a poll budget holds: one poll of each source drawing from it (defect
// slack-dm-poll-budget). Sources of different sizes share a budget (a DM fan-out of 6 requests beside channel
// watches of 1); a burst of only the refilling source's requests let every small poll cut the bucket to its own
// size, so the large poll waited for budget past its cap although the rate covered every source. Callers hold s.mu.
func (s *PollScheduler) burstOf(k budgetKey) float64 {
	n := 0.0
	for _, src := range s.srcs {
		if src.bkey == k {
			n += src.rpp
		}
		if src.fgroup != "" && src.fkey == k {
			n++ // its recency request (reserveFirst)
		}
	}
	return math.Max(n, 1)
}

// outcome is what one poll did.
type outcome struct {
	res      pollspec.Result
	err      error
	code     string // refusal code, "" on success
	receipt  []byte
	seq      uint64 // the receipt's log position
	dur      time.Duration
	spec     manifest.WatchSpec
	reconcil int // the stream's reconcile_s, for a kind with a stream
}

// poll runs one poll of src and schedules its next.
func (s *PollScheduler) poll(ctx context.Context, src *source) {
	defer s.polls.Done()
	defer func() {
		s.mu.Lock()
		s.woken.Store(true) // before inflight drops, so the loop never looks idle with this poll's wake-up pending
		s.busy[src.rec.Con] = false
		s.inflight--
		s.mu.Unlock()
		s.poke()
	}()
	o := s.execute(ctx, src)
	s.mu.Lock()
	if _, live := s.srcs[src.rec.ID]; !live {
		s.mu.Unlock()
		// Removed while polling: Sources sent the source's last summary already. A poll without a batch goes in a
		// summary of its own, which the gateway logs for a source removed less than a day before; a poll that read
		// pages sends no batch for a removed source, and reconcile shows it as poll_unlogged (12 Polls).
		if o.seq != 0 && (o.err != nil || o.res.Empty()) {
			s.sum.Count(src.rec.ID, o.seq)
			s.sum.Flush(src.rec.ID)
		}
		return
	}
	s.mu.Unlock()
	// Also for a poll that failed after it read the pages (its receipt wasn't written): the next one may not find the
	// items.
	if err := s.keepOwed(src, o.res.Unnamed); err != nil && o.err == nil {
		o.err, o.code = err, grant.RefusalStoreUnavailable
	}
	now := s.c.Clock.Now()
	result := "empty"
	switch {
	case o.err != nil:
		if o.seq != 0 {
			s.sum.Count(src.rec.ID, o.seq) // a failed or refused poll's receipt goes in the summary too
		}
		result = "failed"
		if o.code != "" && o.code != grant.RefusalUpstreamError {
			result = "refused"
		}
		s.failed(src, o, now)
	case o.res.Empty():
		s.mu.Lock()
		src.head, src.unnamed = o.res.Cursor, o.res.Unnamed
		src.failures = 0
		if !src.exact {
			src.seen.Add(o.res.Items...) // a seeding poll's items: read, not delivered (pollspec.Result.Items)
		}
		s.mu.Unlock()
		if o.res.Primed {
			s.storePrimed(src)
		}
		s.pollCovers(src, o)
		if o.seq != 0 {
			s.sum.Count(src.rec.ID, o.seq)
		}
		s.schedule(src, o, false, now)
	default:
		result = s.emit(ctx, src, o, now)
	}
	s.logPoll(src, o, result)
}

// logPoll writes one structured line per poll (16 Operations, broker logs): which source, connection and kind,
// what the poll found and when the next one is due. It is at info when the poll emitted a batch or didn't work,
// and at debug for a poll that found nothing (most polls). It never carries a credential, a URL, the source's
// arguments or a payload: only ids, counts, statuses and times.
func (s *PollScheduler) logPoll(src *source, o outcome, result string) {
	level := slog.LevelInfo
	if result == "empty" {
		level = slog.LevelDebug
	}
	ctx := context.Background()
	s.mu.Lock()
	attrs := []slog.Attr{
		slog.String("source", src.rec.ID), slog.String("connection", src.rec.Con), slog.String("kind", src.rec.Kind),
		slog.String("outcome", result), slog.Int("requests", o.res.Requests), slog.Int("items", len(o.res.Items)),
		slog.Int("pages", len(o.res.Pages)), slog.Bool("gap", o.res.Gap),
		slog.Int64("duration_ms", o.dur.Milliseconds()),
		slog.Float64("interval_s", src.interval.Seconds()), slog.Time("next_due", src.due.UTC()),
		slog.String("state", src.state), slog.Int("failures", src.failures),
	}
	if src.reason != "" {
		attrs = append(attrs, slog.String("reason", src.reason))
	}
	status := o.res.Status
	var se *pollspec.StatusError
	if errors.As(o.err, &se) {
		status = se.Status
	}
	src.last = PollView{At: s.c.Clock.Now().UTC(), Outcome: result, Requests: o.res.Requests, Items: len(o.res.Items),
		Status: status, Code: o.code, DurationMs: o.dur.Milliseconds()}
	s.mu.Unlock()
	if status != 0 {
		attrs = append(attrs, slog.Int("status", status))
	}
	if o.code != "" {
		attrs = append(attrs, slog.String("code", o.code))
	}
	if o.res.Unchanged {
		attrs = append(attrs, slog.Bool("unchanged", true))
	}
	if s.c.Log.Enabled(ctx, level) {
		s.c.Log.LogAttrs(ctx, level, "watch: poll", attrs...)
	}
}

// PollView is a source's last poll: when, its outcome (batch, empty, failed or refused), the requests sent, the
// item versions found, the last status and refusal code, and how long it took.
type PollView struct {
	At         time.Time `json:"at"`
	Outcome    string    `json:"outcome"`
	Requests   int       `json:"requests"`
	Items      int       `json:"items"`
	Status     int       `json:"status,omitempty"`
	Code       string    `json:"code,omitempty"`
	DurationMs int64     `json:"duration_ms"`
}

// SourceView is a source as the scheduler sees it, for the operator (kelso-broker sources): ids, kind, state,
// cadence and the last poll. No arguments, cursors or payloads.
type SourceView struct {
	ID         string    `json:"id"`
	Connection string    `json:"connection"`
	Kind       string    `json:"kind"`
	State      string    `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	IntervalS  float64   `json:"interval_s"`
	NextDue    time.Time `json:"next_due"`
	Failures   int       `json:"failures"`
	StreamUp   bool      `json:"stream_up,omitempty"`
	LastPoll   *PollView `json:"last_poll,omitempty"`
}

// SourceViews returns every live source's view, by id.
func (s *PollScheduler) SourceViews() []SourceView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SourceView, 0, len(s.srcs))
	for _, id := range sortedKeys(s.srcs) {
		src := s.srcs[id]
		v := SourceView{ID: id, Connection: src.rec.Con, Kind: src.rec.Kind, State: src.state, Reason: src.reason,
			IntervalS: src.interval.Seconds(), NextDue: src.due.UTC(), Failures: src.failures, StreamUp: src.streamUp}
		if !src.last.At.IsZero() {
			last := src.last
			v.LastPoll = &last
		}
		out = append(out, v)
	}
	return out
}

// execute runs a poll through the verification steps and signs its receipt.
func (s *PollScheduler) execute(ctx context.Context, src *source) outcome {
	t0 := s.c.Clock.Now()
	s.mu.Lock()
	rec := src.rec
	s.mu.Unlock()
	var o outcome
	p, err := prepare(s.c.State, s.c.Receipts, rec)
	if err != nil {
		o.err = err
	} else {
		p.out, p.mail, p.scan, p.lim, p.src = s.c.Outbound, s.c.Mail, s.c.Scanner, s.c.Limiter, rec.ID
		s.mu.Lock()
		p.now = func() (brokerlocal.SourceRecord, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return src.rec, s.srcs[rec.ID] == src
		}
		p.noFirst = !src.first // its rate group had no budget for the recency request (reserveFirst)
		s.mu.Unlock()
		o.spec = p.spec
		for _, st := range p.m.Manifest.Streams {
			if st.Kind == p.spec.Stream {
				o.reconcil = st.ReconcileS
			}
		}
		o.err = s.load(src, p.spec)
		if o.err == nil {
			o.err = s.retryOwed(src)
		}
		if o.err == nil {
			o.res, o.err = s.runPoll(ctx, src, p)
		}
	}
	o.dur = s.c.Clock.Now().Sub(t0)
	out := "ok"
	var re *RefusalError
	switch {
	case errors.As(o.err, &re):
		o.code = re.Code
		out = "refused"
		if re.Code == grant.RefusalUpstreamError {
			out = "failed"
		}
	case o.err != nil:
		o.code = grant.RefusalUpstreamError
		out = "failed"
	}
	if errors.As(o.err, &re) && re.Code == grant.RefusalStoreUnavailable {
		return o // nothing ran, and the receipt log may be what is unavailable
	}
	op := rec.Kind
	if o.spec.Op != "" {
		op = o.spec.Op
	}
	r := pollReceipt(rec, op, p, o.res.Pages, out, o.code, t0, s.c.Clock.Now())
	signed, seq, err := s.c.Receipts.Append(context.WithoutCancel(ctx), r)
	if err != nil {
		s.c.Log.Error("watch: poll receipt not written", "source", rec.ID, "err", err)
		if o.err == nil {
			o.err, o.code = refused(grant.RefusalStoreUnavailable), grant.RefusalStoreUnavailable
		}
		return o
	}
	o.receipt, o.seq = signed, seq
	return o
}

// load decodes a source's committed cursor and seen-set at its first poll. A cursor that no longer fits the spec
// (its manifest changed) restarts the source with a gap.
func (s *PollScheduler) load(src *source, spec manifest.WatchSpec) error {
	s.mu.Lock()
	loaded := src.loaded
	s.mu.Unlock()
	if loaded {
		return nil
	}
	cb, sb, gap, err := s.c.Sources.Committed(s.c.State.Store(), src.rec.ID)
	if err != nil {
		return refused(grant.RefusalStoreUnavailable)
	}
	born, err := s.c.Sources.Born(s.c.State.Store(), src.rec.ID)
	if err != nil {
		return refused(grant.RefusalStoreUnavailable)
	}
	unnamed, err := s.c.Sources.Unnamed(s.c.State.Store(), src.rec.ID)
	if err != nil {
		return refused(grant.RefusalStoreUnavailable)
	}
	cur, err := pollspec.DecodeCursor(cb, spec)
	if err != nil {
		cur, gap = pollspec.Start(spec), true
	}
	exact := spec.Cursor.Kind == manifest.CursorToken || spec.Cursor.Kind == manifest.CursorOffset
	seen, err := pollspec.DecodeSeen(sb, 0)
	if err != nil || exact {
		seen = pollspec.NewSeen(0)
	}
	s.mu.Lock()
	src.spec, src.head, src.committed, src.headGap, src.seen, src.born = spec, cur, cur, gap, seen, born
	src.unnamed, src.owedKept = unnamed, unnamed.Owed
	src.exact, src.windowOne, src.loaded = exact, spec.Cursor.Kind == manifest.CursorOffset, true
	s.mu.Unlock()
	return nil
}

func (s *PollScheduler) runPoll(ctx context.Context, src *source, p *pollRun) (pollspec.Result, error) {
	// The seen-set isn't copied: only this source's poll reads it while it runs, and only it and the commit (under
	// s.mu, reading) touch it otherwise.
	s.mu.Lock()
	pollspec.PruneSeen(src.spec, src.committed, src.seen)
	cur, seen, unnamed, born := src.head, src.seen, src.unnamed, src.born
	gap := src.headGap
	s.mu.Unlock()
	args, err := DecodeArgs(src.rec.Args)
	if err != nil {
		return pollspec.Result{}, err
	}
	pl := pollspec.ForSpec(p.spec)
	pl.Args, pl.Cursor, pl.Seen, pl.Now, pl.Born = args, cur, seen, s.c.Clock.Now(), born
	pl.Unnamed = unnamed
	pl.Digest = func(ctx context.Context, content []byte) ([]byte, error) {
		d, err := s.c.State.Store().Digest(ctx, unnamedDigest, append([]byte(src.rec.ID+"\x00"), content...))
		if err != nil {
			s.c.Log.Error("watch: item digest", "source", src.rec.ID, "err", err)
			return nil, refused(grant.RefusalStoreUnavailable)
		}
		return d, nil
	}
	res, err := pollspec.Run(ctx, p, pl)
	res.Gap = res.Gap || gap
	return res, err
}

// tellsOwed reports whether the poll that left next after was reports a gap for items left out.
func tellsOwed(was, next pollspec.Unnamed) bool { return next.Full != 0 && next.Full != was.Full }

// keepOwed records that a gap is owed for items the poll left out, and stores it before the poll counts: an empty poll
// stores nothing else, and the service may not list the items again. A poll that reports the gap itself owes it until
// its batch is acked. If the store refuses, the source still owes the gap, and retryOwed stores it.
func (s *PollScheduler) keepOwed(src *source, next pollspec.Unnamed) error {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	s.mu.Lock()
	if next.Owed || tellsOwed(src.unnamed, next) {
		src.unnamed.Owed = true
	}
	keep := src.unnamed.Owed && !src.owedKept
	s.mu.Unlock()
	if !keep {
		return nil
	}
	if err := s.storeOwed(s.c.State.Store(), src.rec.ID, next.Full); err != nil {
		s.c.Log.Error("watch: owed gap not stored", "source", src.rec.ID, "err", err)
		return refused(grant.RefusalStoreUnavailable)
	}
	s.mu.Lock()
	src.owedKept = true
	s.mu.Unlock()
	return nil
}

// retryOwed stores an owed gap that the store refused before. Until it is stored the source isn't polled.
func (s *PollScheduler) retryOwed(src *source) error {
	s.mu.Lock()
	unnamed := src.unnamed
	s.mu.Unlock()
	return s.keepOwed(src, unnamed)
}

// emit hands a poll's pages to the emitter and schedules the next poll. It returns the poll's outcome for the log:
// "batch", or "failed" when the batch couldn't be emitted.
func (s *PollScheduler) emit(ctx context.Context, src *source, o outcome, now time.Time) string {
	cursor, err := o.res.Cursor.Encode()
	if err != nil {
		o.err = err
		s.failed(src, o, now)
		return "failed"
	}
	// Recorded before the batch goes out: its ack stores what the source remembers with the batch's cursor.
	queued := func(seq uint64) {
		s.mu.Lock()
		defer s.mu.Unlock()
		src.head, src.headGap, src.failures = o.res.Cursor, false, 0
		if tellsOwed(src.unnamed, o.res.Unnamed) {
			src.tells[seq] = true
		}
		src.unnamed, src.unnamedAt[seq] = o.res.Unnamed, o.res.Unnamed
		if !src.exact {
			src.seen.Add(o.res.Items...)
			src.batches[seq] = o.res.Items
		}
	}
	_, err = s.em.Emit(ctx, src.rec.ID, Batch{Pages: o.res.Pages, CursorAfter: cursor, Gap: o.res.Gap, Receipt: o.receipt,
		Queued: queued})
	if err != nil {
		if !errors.Is(err, ErrEmitterClosed) && ctx.Err() == nil {
			s.c.Log.Error("watch: batch not emitted", "source", src.rec.ID, "err", err)
		}
		s.schedule(src, o, false, now)
		return "failed"
	}
	s.pollCovers(src, o)
	s.schedule(src, o, true, now)
	return "batch"
}

// pollCovers notes after a poll that worked whether the source finds every later change.
func (s *PollScheduler) pollCovers(src *source, o outcome) {
	started := o.res.Cursor.Started()
	s.mu.Lock()
	defer s.mu.Unlock()
	if src.state != StateLapsed {
		src.pollCovers = &started
	}
}

// storePrimed stores the cursor and seen-set of a poll that took a new source's start without delivering
// (pollspec.Result.Primed) as committed, as the emitter's commit of a batch would: a restart that found the source's
// empty committed cursor would start it over and drop what changed since this poll. Only while none of the
// source's batches is unacked (a primed source normally has delivered nothing; a restart's gap batch may still be
// in flight, and its commit, in order, would put its own cursor back): the next batch's commit stores it then. A
// stream batch's commit keeps the stored cursor (Sources.Commit). If the store fails, the source goes on from the
// poll's cursor in memory and starts over only after a restart.
func (s *PollScheduler) storePrimed(src *source) {
	if s.em.Unacked(src.rec.ID) > 0 {
		return
	}
	s.mu.Lock()
	cursor, err := src.head.Encode()
	var enc []byte
	if err == nil {
		c := pollspec.NewSeen(0)
		if !src.exact {
			c.Add(src.seen.Items()...)
			pollspec.PruneSeen(src.spec, src.head, c)
		}
		enc, err = c.Encode()
	}
	var unnamed []byte
	if err == nil {
		unnamed, err = src.unnamed.Encode()
	}
	head := src.head
	s.mu.Unlock()
	if err == nil {
		err = s.c.Sources.StorePrimed(s.c.State.Store(), src.rec.ID, cursor, enc, unnamed)
	}
	if err != nil {
		s.c.Log.Error("watch: primed cursor not stored", "source", src.rec.ID, "err", err)
		return
	}
	s.mu.Lock()
	src.committed = head
	s.mu.Unlock()
}

// commit is the emitter's CommitFunc: it stores a source's cursor after batch seq, the seen-set as of that batch
// (the delivered versions less those of later, unacked batches, pruned to the cursor's window) and whether the
// batch was rejected, in one transaction.
func (s *PollScheduler) commit(id string, seq uint64, cursor []byte, rejected bool) error {
	if len(cursor) == 0 {
		// A stream batch (Batch.Streamed) carries no cursor: the source's poll cursor and seen-set stay as committed
		// (the emitter commits in seq order, so that is the cursor of the source's last acked poll batch); only the
		// rejected flag is stored. An empty cursor can only mean a stream batch: a poll cursor always encodes
		// non-empty JSON (pollspec.Cursor.Encode), so no poll batch takes this branch.
		return s.c.Sources.Commit(s.c.State.Store(), id, nil, nil, nil, rejected, false)
	}
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	told := false
	var enc, unnamed []byte
	s.mu.Lock()
	if src := s.srcs[id]; src != nil && src.loaded {
		// Items left out since, or a later batch with a gap for them, still wait for that gap.
		told = src.tells[seq] && !src.unnamed.Owed
		for q := range src.tells {
			told = told && q <= seq
		}
		if u, ok := src.unnamedAt[seq]; ok {
			unnamed, _ = u.Encode()
		}
		later := map[pollspec.Item]bool{}
		for q, items := range src.batches {
			if q > seq {
				for _, it := range items {
					later[it] = true
				}
			}
		}
		c := pollspec.NewSeen(0)
		for _, it := range src.seen.Items() {
			if !later[it] {
				c.Add(it)
			}
		}
		if cur, err := pollspec.DecodeCursor(cursor, src.spec); err == nil {
			pollspec.PruneSeen(src.spec, cur, c)
			src.committed = cur
		}
		enc, _ = c.Encode()
	}
	s.mu.Unlock()
	if err := s.c.Sources.Commit(s.c.State.Store(), id, cursor, enc, unnamed, rejected, told); err != nil {
		return err
	}
	if told {
		s.mu.Lock()
		if src := s.srcs[id]; src != nil {
			src.owedKept = false
		}
		s.mu.Unlock()
	}
	return nil
}

// committed is the emitter's report that a batch's cursor is stored.
func (s *PollScheduler) committed(id string, seq uint64) {
	s.mu.Lock()
	if src := s.srcs[id]; src != nil {
		delete(src.batches, seq)
		delete(src.unnamedAt, seq)
		delete(src.tells, seq)
	}
	s.mu.Unlock()
	s.poke()
}

// maxInterval is the longest interval from the start of one poll to the start of the next that keeps a source within
// its cap: cap − the recent poll duration − the margin, and never above max_s.
func maxInterval(src *source) time.Duration {
	m := latency.MaxInterval(time.Duration(src.rec.CapS)*time.Second, recentDuration(src))
	m = min(m, time.Duration(src.rec.Cadence.MaxS)*time.Second)
	return max(m, time.Second)
}

// recentDuration is the longest of a source's recent polls.
func recentDuration(src *source) time.Duration {
	var d time.Duration
	for _, x := range src.durs {
		d = max(d, x)
	}
	return d
}

// missesCap reports whether a poll of src that starts at at comes too late for its cap (deadline). It is not maxInterval, the interval the scheduler aims for, which also
// keeps within max_s and leaves latency.Margin free: a poll that waits past that still delivers within the cap.
func missesCap(src *source, at time.Time) bool {
	end, ok := deadline(src)
	return ok && at.After(end)
}

// deadline is the latest start of src's next poll that keeps the cap: a change made right after the last poll started
// is read within it. The reconcile poll of a source whose stream is up is due later than that by design and has none
// (false): the stream delivers meanwhile. Nor is the interval the service asked for lateness, only what comes on top.
func deadline(src *source) (time.Time, bool) {
	end := src.from.Add(time.Duration(src.rec.CapS)*time.Second - recentDuration(src))
	due := src.due
	if src.regular.After(due) {
		due = src.regular // brought forward (catchUp): waiting until then is no lateness
	}
	if due.After(end) {
		if src.streamUp {
			return time.Time{}, false
		}
		if src.asked {
			end = due.Add(latency.Margin)
		}
	}
	return end, true
}

// late degrades a source whose next poll missed its deadline, and starts its count of polls on time over: a poll that
// started on time but was held up past the deadline proves nothing. A state its polls already gave it
// stays: it says why, and the reason doesn't turn between a full budget and the polls that budget delays. Callers hold
// s.mu.
func (s *PollScheduler) late(src *source, now time.Time) {
	src.onTime = 0
	if src.polls.State == StateOK {
		src.relapsed = !src.recovered.IsZero() && now.Before(src.recovered.Add(relapseCaps*time.Duration(src.rec.CapS)*time.Second))
		s.setState(src, StateDegraded, ReasonPollLate, now.Sub(src.from)+latency.Margin)
	}
}

// slowed reports whether a source is degraded because its polls start late, which only polls on time end.
func slowed(p PollState) bool {
	return p.State == StateDegraded &&
		(p.Reason == ReasonPollBudget || p.Reason == ReasonPollBudgetShared || p.Reason == ReasonPollLate)
}

// pollsOK records that nothing in a source's last poll keeps it past its cap. A source degraded for late polls
// stays so until onTimePolls polls in a row were on time. Callers hold s.mu.
func (s *PollScheduler) pollsOK(src *source) {
	if slowed(src.polls) {
		if src.onTime < onTimePolls {
			return
		}
		src.recovered = s.c.Clock.Now()
	}
	s.setState(src, StateOK, "", 0)
}

func (s *PollScheduler) jitter(d time.Duration) time.Duration {
	f := 1 + Jitter*(2*s.c.Rand()-1)
	return time.Duration(float64(d) * f)
}

// schedule sets a source's next poll after a poll that succeeded: min_s after a change, slowing step by step
// while idle, never past the source's cap; a working stream relaxes the poll to the stream's reconcile_s.
func (s *PollScheduler) schedule(src *source, o outcome, changed bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src.durs = append(src.durs, o.dur)
	if len(src.durs) > 5 {
		src.durs = src.durs[1:]
	}
	minI := time.Duration(src.rec.Cadence.MinS) * time.Second
	// Both count from the start of this poll, as the cap does. A poll too slow for min_s and the cap both keeps min_s; a
	// change then waits longer than the cap, and the source says so (late).
	maxI := max(maxInterval(src), minI)
	if changed {
		src.interval = minI
	} else {
		src.interval = min(max(src.interval*2, minI), maxI)
	}
	var next time.Duration
	if src.streamUp && o.reconcil > 0 {
		next = s.jitter(time.Duration(o.reconcil) * time.Second)
	} else {
		next = max(min(max(s.jitter(src.interval), minI), maxI)-o.dur, time.Second) // from now, the end of the poll
	}
	s.debit(src, o, now)
	hint, why := hintDelay(o.res.Header, o.spec.Hints, now)
	hinted := hint > next
	if hinted {
		next = hint
	}
	src.due = now.Add(next)
	if src.again && !hinted { // the server said the folder changed while this poll ran (PollNow); a service's own wait still holds
		src.due = now
	}
	src.again = false
	src.asked = hinted && why == pollInterval
	// The service's own poll interval (X-Poll-Interval) is not a missed cap: it won't answer sooner, so following
	// it is the best latency there is (doc 23).
	if hinted && next+o.dur > maxInterval(src) && why != pollInterval && (!src.streamUp || o.reconcil <= 0) {
		s.setState(src, StateDegraded, why, next+src.durs[len(src.durs)-1]+latency.Margin)
	} else {
		s.pollsOK(src)
	}
	if !hinted {
		s.catchUp(src, o, minI, hint, now)
	}
}

// catchUp brings the next poll of a source that is degraded for a late poll forward to its shortest interval, so that
// it doesn't wait onTimePolls of its longest one to be ok again, but never before the wait the service asked for
// (hint), which is often shorter than the source's own interval. Not when the budget is what delays it (more polls
// would delay it further), nor when it was ok only briefly (relapsed) or even that poll would be late. Callers hold
// s.mu.
func (s *PollScheduler) catchUp(src *source, o outcome, minI, hint time.Duration, now time.Time) {
	if src.polls.State != StateDegraded || src.polls.Reason != ReasonPollLate || src.relapsed {
		return
	}
	early := now.Add(max(max(s.jitter(minI), minI)-o.dur, hint, time.Second)) // min_s counts from the start of this poll
	if early.Before(src.due) && !missesCap(src, early) {
		src.due, src.regular = early, src.due
	}
}

// failed schedules a source after a poll that failed: backoff with full jitter on 429, 5xx and transport errors,
// failing (and a slow retry) on 401, 403 and refusals.
func (s *PollScheduler) failed(src *source, o outcome, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := o.res.Cursor.Hush; h != "" && src.loaded && src.head.Kind == o.res.Cursor.Kind {
		src.head.Hush = h // a failed poll's recency hush (pollspec): the next poll doesn't search before it either
	}
	maxS := time.Duration(src.rec.Cadence.MaxS) * time.Second
	minS := time.Duration(src.rec.Cadence.MinS) * time.Second
	retry := maxS * BackoffFactor
	var se *pollspec.StatusError
	var re *RefusalError
	var header http.Header
	state, reason := StateFailing, "invalid_response"
	backoff := false
	switch {
	case errors.As(o.err, &se):
		header = se.Header
		switch {
		case se.Status == http.StatusUnauthorized:
			reason = "unauthorized"
		case se.Status == http.StatusForbidden:
			reason = "forbidden"
		case se.Status == http.StatusTooManyRequests || se.Status >= 500:
			backoff, reason = true, "backoff"
		default:
			reason = "status"
		}
	case errors.As(o.err, &re):
		reason = re.Code
		// A mail server the broker can't reach (endpoint_unreachable) is a transport error like upstream_error.
		backoff = re.Code == grant.RefusalUpstreamError || re.Code == grant.RefusalStoreUnavailable ||
			re.Code == grant.RefusalRateLimited || re.Code == grant.RefusalEndpointUnreachable
		switch {
		case re.Code == grant.RefusalRateLimited:
			reason = s.budgetReason(src.rec.Con) // the ceiling's limiter had no room left after calls
		case backoff:
			reason = "backoff"
		}
	case errors.Is(o.err, pollspec.ErrPage), errors.Is(o.err, pollspec.ErrTooLarge), errors.Is(o.err, pollspec.ErrNoToken):
		backoff = true
		reason = "backoff"
	}
	var next time.Duration
	if backoff {
		src.failures++
		ceil := min(minS<<min(src.failures, 20), retry)
		next = max(time.Duration(s.c.Rand()*float64(ceil)), time.Second)
		state = StateOK
	} else {
		next = retry
	}
	if hint, why := hintDelay(header, o.spec.Hints, now); hint > next {
		next, reason = hint, why
	}
	src.due = now.Add(next)
	src.asked = reason == pollInterval
	if re != nil && re.Code == grant.RefusalRateLimited && s.c.Limiter != nil {
		s.c.Limiter.PollDue(src.rec.Con, src.rec.ID, src.due)
	}
	if state == StateFailing {
		s.setState(src, StateFailing, reason, 0)
		return
	}
	if next > maxInterval(src) && reason != pollInterval {
		s.setState(src, StateDegraded, reason, next+latency.Margin)
	} else {
		s.pollsOK(src)
	}
}

// setState records a source's state; the loop sends it (statusTick). Callers hold s.mu.
func (s *PollScheduler) setState(src *source, st, reason string, expected time.Duration) {
	src.polls = PollState{State: st, Reason: reason, ExpectedS: uint32(min(max(expected/time.Second, 0), math.MaxUint32))}
	if st == StateOK && src.streamState != "" {
		st, reason, expected = src.streamState, src.streamReason, src.streamExpected
	}
	if src.state != st || src.reason != reason {
		if st != StateOK {
			s.c.Log.Warn("watch: source "+st, "source", src.rec.ID, "reason", reason)
		} else {
			s.c.Log.Info("watch: source ok", "source", src.rec.ID, "was", src.state)
		}
		s.poke()
	}
	src.state, src.reason, src.expected = st, reason, expected
}

// keepStates stores the states of the polls that changed (Sources.KeepPollStates), with the count of polls on time while
// it decides one, so a restart neither announces a source better than it was nor starts its recovery over.
func (s *PollScheduler) keepStates() {
	changed := map[string]PollState{}
	s.mu.Lock()
	for id, src := range s.srcs {
		p := src.polls
		if p.State == StateLapsed {
			continue // the record's exp says so
		}
		if slowed(p) {
			p.OnTime = min(src.onTime, onTimePolls)
		}
		// The expected latency alone moves with every poll; it is stored with the next change.
		if p.State != src.kept.State || p.Reason != src.kept.Reason || p.OnTime != src.kept.OnTime {
			changed[id] = p
		}
	}
	s.mu.Unlock()
	if len(changed) == 0 {
		return
	}
	if err := s.c.Sources.KeepPollStates(s.c.State.Store(), changed); err != nil {
		s.c.Log.Error("watch: source states not stored", "err", err) // tried again at the next turn of the loop
		return
	}
	s.mu.Lock()
	for id, p := range changed {
		if src := s.srcs[id]; src != nil {
			src.kept = p
		}
	}
	s.mu.Unlock()
}

// statusTick sends the SourceStatus frames that are due and returns when the next held-back one is.
func (s *PollScheduler) statusTick() time.Time {
	now := s.c.Clock.Now()
	s.mu.Lock()
	ss, _ := s.sender.(StatusSender)
	var send []*brokerv1.SourceStatus
	var sent []*source
	var next time.Time
	for _, id := range sortedKeys(s.srcs) {
		src := s.srcs[id]
		covers := src.covers()
		news := covers != nil && (src.sent.covers == nil || *covers != *src.sent.covers)
		if src.state == src.sent.state && src.reason == src.sent.reason && !news {
			continue
		}
		if !news && src.state != StateOK && !src.sent.at.IsZero() && now.Sub(src.sent.at) < StatusEvery {
			if at := src.sent.at.Add(StatusEvery); next.IsZero() || at.Before(next) {
				next = at
			}
			continue
		}
		send = append(send, &brokerv1.SourceStatus{SourceId: id, State: src.state, Reason: src.reason,
			ExpectedLatencyS: uint32(min(src.expected/time.Second, math.MaxUint32)), Covering: covers}) //nolint:gosec // G115: bounded
		sent = append(sent, src)
	}
	s.mu.Unlock()
	if ss == nil {
		return next
	}
	for i, f := range send {
		if err := ss.SendSourceStatus(f); err != nil {
			return next
		}
		s.mu.Lock()
		sent[i].sent.state, sent[i].sent.reason, sent[i].sent.at = f.GetState(), f.GetReason(), now
		if f.Covering != nil {
			sent[i].sent.covers = f.Covering
		}
		s.mu.Unlock()
	}
	return next
}

// Connected implements watch.Scheduler: polls resume, unacked batches and waiting summaries go out, every source
// reports its state again ("ok" too: the gateway may hold a state an earlier session or an older broker reported,
// such as degraded for a service's poll interval, and only a report clears it), and every connection that shares a
// budget reports it again.
func (s *PollScheduler) Connected(snd Sender) {
	s.mu.Lock()
	s.sender = snd
	now := s.c.Clock.Now()
	for _, src := range s.srcs {
		src.from = now                                                     // no poll could run without a session: that wait is not the source's
		src.sent.state, src.sent.reason, src.sent.at = "", "", time.Time{} // unknown: statusTick sends every state
	}
	clear(s.shareSent) // every shared budget is reported again on the new session
	s.mu.Unlock()
	s.em.Connected(snd)
	s.sum.Connected(snd)
	s.poke()
}

// Disconnected implements watch.Scheduler: polls pause.
func (s *PollScheduler) Disconnected() {
	s.mu.Lock()
	s.sender = nil
	s.mu.Unlock()
	s.em.Disconnected()
	s.sum.Disconnected()
}

// Ack implements watch.Scheduler.
func (s *PollScheduler) Ack(a *brokerv1.WatchAck) { s.em.Ack(a) }

// Renew implements watch.Scheduler: the renewal is stored first (state.RenewSource); the source's new exp reaches
// the scheduler through Sources once stored.
func (s *PollScheduler) Renew(r *brokerv1.SourceRenew) {
	if r == nil {
		return
	}
	exp := uint64(max(r.GetExpUnix(), 0))
	if _, err := s.c.State.RenewSource(r.GetSourceId(), exp); err != nil {
		s.c.Log.Error("watch: renewal not stored", "source", truncate(r.GetSourceId(), 40), "err", err)
	}
}

// Sources implements watch.Scheduler: added sources poll at once, changed ones keep their cursor, removed ones
// stop (their unacked batches are dropped and their open summary sent).
func (s *PollScheduler) Sources(changed []brokerlocal.SourceRecord) {
	now := s.c.Clock.Now()
	var removed []string
	s.mu.Lock()
	for _, r := range changed {
		src, ok := s.srcs[r.ID]
		switch {
		case r.Removal():
			if ok {
				delete(s.srcs, r.ID)
				removed = append(removed, r.ID)
				if s.c.Limiter != nil {
					s.c.Limiter.PollDue(src.rec.Con, r.ID, time.Time{})
				}
			}
		case ok:
			if r.Exp > src.rec.Exp && src.state == StateLapsed {
				src.state, src.reason, src.due, src.regular = StateOK, "", now, time.Time{}
			}
			if r.CapS > src.rec.CapS {
				src.onTime = max(src.onTime, onTimePolls-1) // a looser cap: the next poll shows whether it is met
			}
			if src.state == StateFailing && (r.Consumer != src.rec.Consumer || r.WithoutAgent != src.rec.WithoutAgent) {
				src.due, src.regular = now, time.Time{} // what refused it may not hold for whom and what it is for now
			}
			// Only these fields change (Sources.ApplySource refuses another key): the id, connection, kind and
			// arguments a running poll reads without s.mu stay as they are.
			src.rec.V, src.rec.Cadence, src.rec.CapS, src.rec.Exp = r.V, r.Cadence, r.CapS, r.Exp
			src.rec.Consumer, src.rec.WithoutAgent = r.Consumer, r.WithoutAgent
			src.interval = min(max(src.interval, time.Duration(r.Cadence.MinS)*time.Second), maxInterval(src))
			src.sent.covers = nil // a renewal, a proposal: said again, in case the gateway lost it or let go of it
		default:
			s.srcs[r.ID] = newSource(r, now)
		}
	}
	s.mu.Unlock()
	for _, id := range removed {
		s.em.Remove(id)
		s.sum.Flush(id)
	}
	s.poke()
}

// StreamState implements watch.Scheduler.
func (s *PollScheduler) StreamState(id string, up bool) {
	s.mu.Lock()
	src, ok := s.srcs[id]
	if ok && src.streamUp != up {
		src.streamUp = up
		if !up {
			// The stream went down: poll at the cap from now on, starting no later than one cap interval away.
			src.from = s.c.Clock.Now()
			end := src.from.Add(maxInterval(src))
			src.due = minTime(src.due, end)
			if !src.regular.IsZero() {
				src.regular = minTime(src.regular, end)
			}
		}
	}
	s.mu.Unlock()
	s.poke()
}

// StreamCovers is the stream host's report on whether a standing stream has taken the source on. It counts for a source
// that only the stream host reads (Hosted); the polls of any other find what its stream misses.
func (s *PollScheduler) StreamCovers(id string, up bool) {
	s.mu.Lock()
	src, ok := s.srcs[id]
	changed := ok && src.streamCovers != up
	if changed {
		src.streamCovers = up
	}
	s.mu.Unlock()
	if changed {
		s.poke()
	}
}

// StreamStatus is the stream host's report on a source's stream: a stream that can't run (its URL
// outside the fence, its Slack app or bot streaming for another connection, a bot token another program reads) or a
// long-poll source past its cap. state is StateDegraded or StateFailing with a reason code and the latency the
// source meets; "" clears it. While set it stands in for the polls' "ok"; a poll's own failure still wins, and a
// lapsed source stays lapsed.
func (s *PollScheduler) StreamStatus(id, state, reason string, expected time.Duration) {
	if state != "" && state != StateDegraded && state != StateFailing {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.srcs[id]
	if !ok {
		return
	}
	prevState, prevReason := src.streamState, src.streamReason
	src.streamState, src.streamReason, src.streamExpected = state, reason, expected
	switch {
	case src.state == StateLapsed:
	case src.state == StateOK, prevState != "" && src.state == prevState && src.reason == prevReason:
		s.setState(src, StateOK, "", 0) // the overlay, or ok again once it is cleared
	}
}

// StreamApp notes the app a connection's stream named when it connected with the token by, and lets the connection share that
// app's budget from now on.
func (s *PollScheduler) StreamApp(ctx context.Context, con string, by ratekey.Token, app string) {
	if s.c.Keys == nil {
		return
	}
	s.c.Keys.StreamApp(con, by, app)
	s.ShareKey(ctx, con)
}

// ShareKey makes a connection draw on the budget its rate limit's key names now. The executor calls it before a request
// takes from a rate group, the scheduler before it reserves polls: a new sign-in may have changed the key.
func (s *PollScheduler) ShareKey(ctx context.Context, con string) {
	if s.c.Keys == nil {
		return
	}
	k := s.c.Keys.Of(ctx, con)
	if p, ok := s.c.Groups.(interface {
		Pooled() bool
		Provider(string, *manifest.Manifest)
	}); ok && p.Pooled() {
		if rec, ok, err := s.c.State.Record(con); err == nil && ok {
			if m, ok := s.c.State.Manifests().Get(rec.Connector, rec.Major); ok {
				p.Provider(con, &m.Manifest)
			}
		}
	}
	if s.c.Groups != nil {
		if appGroups, ok := s.c.Groups.(interface{ SharedApp(string, bool) }); ok {
			appGroups.SharedApp(con, k.App)
		}
		s.c.Groups.Place(con, k.Place)
	}
	s.ShareBudget(con, k.Limit)
}

func (s *PollScheduler) shareKeys(ctx context.Context) {
	if s.c.Keys == nil {
		return
	}
	cons := map[string]bool{}
	s.mu.Lock()
	for _, src := range s.srcs {
		cons[src.rec.Con] = true
	}
	s.mu.Unlock()
	for con := range cons {
		s.ShareKey(ctx, con)
	}
}

// ShareBudget makes a connection's polls draw from a budget shared by key with every other connection sharing it
// (the connections of one Slack app share the app's rate limits); "" gives the connection its own
// budget again. Its own poll budgets carry into the shared ones when it starts sharing (as ceiling.Groups.Share
// carries the rate groups'): what it polled before its stream named the app counts against the app's budget, so
// joining never hands out a fresh burst. The gateway is told (BudgetShare), so it admits the sources of every
// connection sharing the budget against it.
func (s *PollScheduler) ShareBudget(con, shared string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c.Groups != nil {
		s.c.Groups.Share(con, shared) // where the calls of those connections count too
	}
	old, had := s.shared[con]
	switch {
	case shared == "" && !had:
		return
	case shared == "":
		delete(s.shared, con)
	case had && old == shared:
		return
	default:
		s.shared[con] = shared
		if !had {
			// The connection's sources draw on the shared budget from now on, so its burst counts them; what
			// the connection's own budget spent is carried into it (carry), so start-up doesn't reserve twice.
			for _, src := range s.srcs {
				if src.bkey.con == con {
					src.bkey.con = "\x00" + shared
				}
				if src.fkey.con == con {
					src.fkey.con = "\x00" + shared
				}
			}
			for k, b := range s.budgets {
				if k.con == con {
					to := budgetKey{con: "\x00" + shared, group: k.group}
					carry(s.budgets, to, b, s.burstOf(to))
					delete(s.budgets, k)
				}
			}
		}
	}
	s.poke() // the loop reports the change (statusTick)
}

// budgetReason is the reason a source of con reports when its poll budget keeps it past its cap. Callers hold s.mu.
func (s *PollScheduler) budgetReason(con string) string {
	if _, ok := s.shared[con]; ok {
		return ReasonPollBudgetShared
	}
	return ReasonPollBudget
}

// shareKey is the opaque key a BudgetShare frame carries for a shared budget: hex of SHA-256 over it (the connector
// id and the app id), so connections sharing one budget report one key, on every broker, and no service id leaves.
func shareKey(shared string) string {
	if shared == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(shared))
	return hex.EncodeToString(sum[:])
}

// shareTick sends the BudgetShare frames that are due: a connection whose shared budget changed since its last frame
// of this session, that shares one and hasn't reported it this session, or that has sources on a budget of its own
// and hasn't said so this session.
func (s *PollScheduler) shareTick() {
	s.mu.Lock()
	bs, _ := s.sender.(BudgetSender)
	var send []*brokerv1.BudgetShare
	for _, con := range sortedKeys(s.shared) {
		if k := shareKey(s.shared[con]); s.shareSent[con] != k {
			send = append(send, &brokerv1.BudgetShare{ConnectionId: con, Share: k})
		}
	}
	// A connection with sources that draws on a budget of its own says so once a session, so the gateway drops a
	// share it kept from an earlier one (the connection may have left its app while the broker was away).
	own := map[string]bool{}
	for _, src := range s.srcs {
		if _, ok := s.shared[src.rec.Con]; !ok {
			if v, sent := s.shareSent[src.rec.Con]; !sent || v != "" {
				own[src.rec.Con] = true
			}
		}
	}
	for _, con := range sortedKeys(s.shareSent) {
		if _, ok := s.shared[con]; !ok && s.shareSent[con] != "" {
			own[con] = true
		}
	}
	for _, con := range sortedKeys(own) {
		send = append(send, &brokerv1.BudgetShare{ConnectionId: con})
	}
	s.mu.Unlock()
	if bs == nil {
		return
	}
	for _, f := range send {
		if err := bs.SendBudgetShare(f); err != nil {
			return
		}
		s.mu.Lock()
		s.shareSent[f.GetConnectionId()] = f.GetShare()
		s.mu.Unlock()
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Status is a source's state as the scheduler sees it.
type Status struct {
	State, Reason string
	Expected      time.Duration
	Due           time.Time
}

// Status returns a source's state; false for an unknown source.
func (s *PollScheduler) Status(id string) (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.srcs[id]
	if !ok {
		return Status{}, false
	}
	return Status{State: src.state, Reason: src.reason, Expected: src.expected, Due: src.due}, true
}

// randFloat returns a uniform number in [0, 1) from crypto/rand (17 Coding rules: no math/rand).
func randFloat() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
}

// Idle reports whether the scheduler has nothing to do until its clock moves or a frame arrives: its loop is
// blocked, no poll is in flight, and no wake-up, re-send kick or timer tick is waiting to be taken.
// Tests that drive the scheduler on a fake clock move the clock only while it is idle, so a poll never spans a
// clock step (its duration, and the interval and budget that follow from it, then don't depend on the machine).
func (s *PollScheduler) Idle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waiting && !s.woken.Load() && !s.em.kicked.Load() && s.inflight == 0 && len(s.wake) == 0 &&
		len(s.em.kick) == 0 && s.deadline.After(s.c.Clock.Now()) && (s.timer == nil || len(s.timer.C()) == 0)
}
