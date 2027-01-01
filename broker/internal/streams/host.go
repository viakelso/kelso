// Package streams is the broker's stream host (23 Near real time): it keeps the
// streams of a connection's manifest open for the sources that use them, filters their messages to the watched
// targets, and hands what passes to the scheduler's batch emitter, so streamed and polled batches share one epoch,
// one seq per source, the same acks and the same at-least-once guarantee.
//
// Mechanisms (manifest.Stream):
//
//   - websocket: the connect request is the socket itself (a GET upgraded to a WebSocket with the slot's
//     credential injected as for any request);
//   - socket_mode: the connect request (a POST with the slot's credential) returns the socket URL at
//     connect.url_pointer. The URL is checked before anything is dialed: wss only, its https form inside the slot's
//     fence and not the connect call's own URL (else the sources are failing, stream_url_outside_fence). Its query
//     is a single-use ticket: it is never logged, audited, put in a receipt, an error or a metric. The socket's
//     hello names the service app (/connection_info/app_id); one socket per app per broker: the first connection
//     to open one holds it, and a later connection whose own socket's hello names the same app closes its socket
//     and attaches to the holder's (registry.joinApp). Every message of the socket is offered to the sources of
//     every connection on it, each matched with its own connection's ceiling and account (a kind's stream match:
//     Slack's DM kind gets only envelopes whose authorization names its connection's account), receipted for its
//     own source. When the holder's session ends, the attached runners connect again and one of them holds the
//     next socket; each reports a gap. Every envelope's /payload/api_app_id must be the app. Envelopes are
//     acknowledged by their id (stream.ack);
//   - long_poll: the connect request is held up to timeout_s and answers a list of updates (the kind's item list);
//     the resume pointer (stream.resume) gives the next offset, committed only when every source's batch of that
//     answer is acked. One consumer per bot (the connection's account) per broker; the scheduler never polls such a
//     source (watch.Hosted), and while the stream holds a bot's updates the broker refuses every op request on its
//     connect route before sending (Guard, refusal conflict).
//
// A kind with a stream cursor (watch.StreamOnly) is read from its stream alone, whatever the mechanism: no poll catches
// up what the stream misses, so a source of one is failing (stream_unavailable) without its stream,
// degraded (stream_down) while the stream can't connect, and degraded (stream_shared) when the service names another
// connection of the app for its changes.
//
// Every message passes the target filter: its targets, read at the stream spec's pointers (pollspec.StreamTarget),
// must match the canonical arguments of a live source on the stream, and the connection's ceiling must allow that
// source's read op; everything else is dropped at the broker and counted in a source's poll summary. What passes is
// leak-scanned (every secret the stream's requests carried), bounded (watchwire.MaxPageBytes) and emitted as a
// batch with Streamed set and a receipt v2 per source. A socket stream without a resume point reports a gap to each
// of its existing sources when it (re)connects: what was pushed while it was down is lost, and some events (thread
// replies) come only over the stream. StreamState tells the scheduler whether a socket stream is up, so the
// reconcile poll runs at reconcile_s only while it works and at the cap otherwise.
package streams

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Reasons the host reports in SourceStatus (short codes).
const (
	ReasonURLOutsideFence = "stream_url_outside_fence"
	ReasonAccountInUse    = "stream_account_in_use"
	ReasonBotTokenInUse   = "bot_token_in_use" //nolint:gosec // G101: a reason code: another program uses this bot token (409)
	ReasonUnauthorized    = "unauthorized"
	ReasonForbidden       = "forbidden"
	ReasonRetryAfter      = "retry_after"
	ReasonBackoff         = "backoff"
	// ReasonStreamUnavailable: a source only a stream reads (a long-poll kind, or one with a stream cursor) whose
	// stream can't start: its credential slot is empty or its stream spec doesn't resolve.
	ReasonStreamUnavailable = "stream_unavailable"
	// ReasonStreamShared: a source with a stream cursor on a socket the service app's connections share, a change for
	// whose targets the service named another connection's account for: the source doesn't get such changes, and no
	// poll catches them up.
	ReasonStreamShared = "stream_shared"
	// ReasonStreamDown: a source with a stream cursor whose stream can't connect for now (a polled source of the stream
	// reports why instead: ReasonBackoff or ReasonRetryAfter, and is late). What changes meanwhile is lost to it.
	ReasonStreamDown = "stream_down"
)

// Timing.
const (
	// RescanEvery is how often the host looks at the stored sources and connections again without a change
	// notice (a stream credential set, a ceiling narrowed, a connection disabled).
	RescanEvery = 30 * time.Second
	// MinBackoff and MaxBackoff bound a stream's reconnect backoff (full jitter).
	MinBackoff = time.Second
	MaxBackoff = 5 * time.Minute
	// RetryRefused is how long a stream refused for good reasons (its bot streams for another connection, its URL
	// outside the fence) waits before it tries again.
	RetryRefused = 5 * time.Minute
	// StableAfter is how long a connection must last for the backoff to start over.
	StableAfter = time.Minute
	// PingEvery and ReadTimeout keep a socket honest: a ping every PingEvery, and a socket with no frame for
	// ReadTimeout, or one that takes no bytes of a frame for as long, is closed and reconnected.
	PingEvery   = 30 * time.Second
	ReadTimeout = 2 * time.Minute
	// EmitTimeout bounds how long a long-poll answer waits for room in a source's unacked window; past it the answer
	// is read again (nothing is confirmed until every batch of it is acked).
	EmitTimeout = 20 * time.Second
	// UpdateRetention is how long a long-poll service keeps unconfirmed updates (Telegram: 24 hours): a stream
	// down longer reports a gap.
	UpdateRetention = 24 * time.Hour
	// PendingWindow bounds how long a long-poll stream leaves an answer unconfirmed while an update in it matches a
	// stored source the stream hasn't taken up yet (a source applied while the request was held): the stream waits
	// for its sources to change and reads the answer again, so the new source gets the update in order. Past the
	// window the answer is confirmed, and the update is kept for the source (ReplayWindow, replay.go).
	PendingWindow = 10 * time.Second
)

// Scheduler is what the host tells the poll scheduler (watch.PollScheduler).
type Scheduler interface {
	StreamState(sourceID string, up bool)
	StreamCovers(sourceID string, up bool)
	StreamStatus(sourceID, state, reason string, expected time.Duration)
	StreamApp(ctx context.Context, con string, by ratekey.Token, app string)
}

// Outbound performs the stream's requests through steps 10 and 11 (outbound.Outbound).
type Outbound interface {
	verify.Outbound
	Hold(ctx context.Context, c verify.Call, wait time.Duration) (*verify.Response, error)
	Upgrade(ctx context.Context, c verify.Call, withCredential bool) (*outbound.Upgraded, error)
	// Conceal adds in-memory secret values (a socket ticket) to the connection's leak scan until release.
	Conceal(con string, vals ...[]byte) (release func())
	// ConnectionSecrets returns copies of every secret value of a connection as stored now; the caller clears them.
	ConnectionSecrets(ctx context.Context, con string) [][]byte
}

// Config configures a Host.
type Config struct {
	DisableSocketMode bool // pool stores poll; app sockets are not shared across stores yet
	State             *state.State
	Sources           *watch.Sources
	Scheduler         Scheduler
	Emitter           watch.BatchEmitter // the scheduler's (watch.PollScheduler.Emitter)
	Summaries         watch.Summaries    // the scheduler's (watch.PollScheduler.Summaries)
	Outbound          Outbound           // the broker's outbound, not the guarded one
	Scanner           verify.Scanner
	Receipts          watch.ReceiptLog
	// Guard is the executor's guarded outbound (NewGuard); nil gives the host a guard of its own (Host.Guard).
	Guard *Guard
	Clock clock.Clock  // default clock.Real
	Log   *slog.Logger // default discards
	// Rand returns a number in [0, 1) for backoff jitter; default crypto/rand.
	Rand func() float64
}

// Host implements watch.StreamHost.
type Host struct {
	c   Config
	reg *registry

	wake chan struct{}
	// reconcileGate, when set (tests), runs before each reconcile: it can hold the stored sources back from the
	// runners.
	reconcileGate func()
	// may is runner.permit; a test of the queues, which has no state, sets another.
	may func(context.Context, *runner, source) error

	// reading is held while the stored sources are read and published (Changed). listed, when set (tests), runs in between.
	reading sync.Mutex
	listed  func()

	mu    sync.Mutex
	all   []brokerlocal.SourceRecord
	runs  map[streamKey]*runner
	stuck map[string]string // hosted sources reported failing, and why (ReasonStreamUnavailable, use_not_permitted, provider_rule)
	// dropped holds the sources that lost a batch because their consumer may not use the connection. It is here because the
	// stream may end before they get another one, which reports the gap; a long-poll stream also stores it (resumePoint.Owed).
	dropped map[string]lost
	wg      sync.WaitGroup
}

// lost is a gap that a source is owed. It is owed until the gateway confirmed the batch that reports it.
type lost struct {
	on       streamKey
	reported watch.Ticket // nil: no batch has reported it yet
}

// streamKey is one stream of one connection.
type streamKey struct{ con, stream string }

var _ watch.StreamHost = (*Host)(nil)

// New returns a host. Run starts it.
func New(c Config) (*Host, error) {
	if c.State == nil || c.Sources == nil || c.Scheduler == nil || c.Emitter == nil || c.Summaries == nil ||
		c.Outbound == nil || c.Scanner == nil || c.Receipts == nil {
		return nil, errors.New("streams: state, sources, scheduler, emitter, summaries, outbound, scanner and receipts are required")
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
	if c.Guard == nil {
		c.Guard = NewGuard(c.Outbound)
	}
	return &Host{c: c, reg: c.Guard.reg, wake: make(chan struct{}, 1), runs: map[streamKey]*runner{}, stuck: map[string]string{}, dropped: map[string]lost{},
		may: func(ctx context.Context, r *runner, s source) error { return r.permit(ctx, s) }}, nil
}

// Guard returns the host's guard (Config.Guard): while a long-poll stream holds a bot's updates, a call on the
// stream's connect route for that bot is refused before sending (grant.RefusalConflict).
func (h *Host) Guard() *Guard { return h.c.Guard }

// Sources implements watch.StreamHost: all is every stored source now.
func (h *Host) Sources(all []brokerlocal.SourceRecord) {
	h.mu.Lock()
	h.all = slices.Clone(all)
	h.mu.Unlock()
	h.poke()
}

// Changed tells the host the stored sources changed (watch.Sources.OnChange); it reads them again.
func (h *Host) Changed([]brokerlocal.SourceRecord) {
	h.reading.Lock() // or a list read before another one could be published after it
	defer h.reading.Unlock()
	recs, err := h.c.Sources.List(h.c.State.Store())
	if h.listed != nil {
		h.listed()
	}
	if err != nil {
		h.c.Log.Error("streams: sources not read", "err", err)
		h.poke()
		return
	}
	h.Sources(recs)
}

func (h *Host) poke() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Run keeps the streams open until ctx ends.
func (h *Host) Run(ctx context.Context) error {
	h.Changed(nil)
	t := h.c.Clock.NewTimer(RescanEvery)
	defer t.Stop()
	defer h.stopAll()
	for {
		h.reconcile(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-h.wake:
		case <-t.C():
			t.Reset(RescanEvery)
			h.Changed(nil)
		}
	}
}

func (h *Host) stopAll() {
	h.mu.Lock()
	for k, r := range h.runs {
		r.cancel()
		delete(h.runs, k)
	}
	h.mu.Unlock()
	h.wg.Wait()
}

// stream is a stream's spec as a runner uses it, resolved for one connection.
type stream struct {
	key  streamKey
	spec manifest.Stream
	slot string
}

// permit refuses what a stream brings a source whose consumer may not use the connection: neither the credential in the
// stream's slot nor the connection's own, which reads what the stream only announces. A rule of the service that keeps such reads off
// its API refuses it too.
func (h *Host) permit(ctx context.Context, rec brokerlocal.SourceRecord, m *state.Manifest, op, slot string) error {
	if err := state.ProviderRule(m.Manifest, rec.Use(), manifest.WayAPI, h.c.Clock.Now()); err != nil {
		return err
	}
	use := appuse.UseFor(false, nil)
	if o, ok := m.Router.Op(op); ok {
		use = appuse.UseFor(m.Manifest.TiedHistory(o), o.Scopes)
	}
	for _, sl := range slices.Compact([]string{slot, brokerlocal.SlotDefault}) {
		if err := h.c.State.PermitSlot(ctx, rec.Con, sl, []string{rec.For()}, use); err != nil {
			return err
		}
	}
	return nil
}

// refusesSource reports whether a refusal with code is about the source, which then gets nothing and is told why, and not a
// failure to ask.
func refusesSource(code string) bool {
	return code == grant.RefusalUseNotPermitted || code == grant.RefusalProviderRule
}

// desired returns the streams the live sources need, with their sources, and why live hosted sources (read by a stream
// only) get nothing. One whose consumer may not use the connection stays on a stream that others need, because a long poll
// waits for the sources it doesn't know (awaitsSource); emit drops what is for it.
func (h *Host) desired(ctx context.Context) (map[streamKey][]brokerlocal.SourceRecord, map[string]string) {
	h.mu.Lock()
	all := slices.Clone(h.all)
	h.mu.Unlock()
	now := uint64(max(h.c.Clock.Now().Unix(), 0))
	out := map[streamKey][]brokerlocal.SourceRecord{}
	stuck := map[string]string{}
	permitted := map[streamKey]bool{}
	for _, rec := range all {
		if rec.Removal() || rec.Exp <= now {
			continue
		}
		conn, ok, err := h.c.State.Record(rec.Con)
		if err != nil || !ok || conn.Status != brokerlocal.StatusActive {
			continue
		}
		m, spec, ok := watch.SpecOf(h.c.State.Manifests(), conn, rec.Kind)
		if !ok {
			continue
		}
		st, ok := watch.StreamOf(m.Manifest, spec)
		if ok && h.c.DisableSocketMode && st.Mechanism == manifest.StreamSocketMode {
			if watch.Hosted(m.Manifest, spec) {
				stuck[rec.ID] = "socket_mode_unavailable_in_pool"
			}
			continue
		}
		if !ok || !slices.Contains(conn.Slots, slotOf(st)) || !h.hasCredential(rec.Con, slotOf(st)) {
			// No stream, or its credential slot is empty: the source is polled at its cap, unless only a stream
			// reads it, which then can't be served.
			if watch.Hosted(m.Manifest, spec) {
				stuck[rec.ID] = ReasonStreamUnavailable
			}
			continue
		}
		k := streamKey{con: rec.Con, stream: st.Kind}
		if err := h.permit(ctx, rec, m, spec.Op, slotOf(st)); refusesSource(state.Code(err)) {
			if !watch.Hosted(m.Manifest, spec) {
				continue // polled at its cadence, where the poll's own credential decides
			}
			stuck[rec.ID] = state.Code(err)
		} else {
			permitted[k] = true
		}
		out[k] = append(out[k], rec)
	}
	for k := range out {
		if !permitted[k] {
			delete(out, k)
		}
	}
	return out, stuck
}

// reportStuck reports the hosted sources whose stream can't run as failing, and clears the report of those that
// left the list.
func (h *Host) reportStuck(now map[string]string) {
	h.mu.Lock()
	var set, clr []string
	for id, why := range now {
		if h.stuck[id] != why {
			set = append(set, id)
		}
	}
	for id := range h.stuck {
		if now[id] == "" {
			clr = append(clr, id)
		}
	}
	h.stuck = now
	h.mu.Unlock()
	for _, id := range set {
		h.c.Scheduler.StreamStatus(id, watch.StateFailing, now[id], 0)
	}
	for _, id := range clr {
		h.c.Scheduler.StreamStatus(id, "", "", 0)
	}
}

// reasonsStuck returns what reportStuck told last.
func (h *Host) reasonsStuck() map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stuck // replaced, never changed
}

func (h *Host) setDropped(on streamKey, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropped[id] = lost{on: on}
}

// hasDropped reports whether a source's next batch has to report what was dropped.
func (h *Host) hasDropped(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	l, ok := h.dropped[id]
	return ok && l.reported == nil
}

// owesNow reports whether a source is told of its gap without waiting for its next event, which may never come. One that is
// still refused isn't.
func (h *Host) owesNow(id string) bool { return h.hasDropped(id) && h.reasonsStuck()[id] == "" }

// reportedDropped notes the batch that reports what was dropped.
func (h *Host) reportedDropped(id string, t watch.Ticket) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if l, ok := h.dropped[id]; ok {
		l.reported = t
		h.dropped[id] = l
	}
}

// owed returns the sources whose gap on a stream the gateway hasn't confirmed, and forgets the others'.
func (h *Host) owed(on streamKey) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for id, l := range h.dropped {
		if l.on != on {
			continue
		}
		if l.reported != nil {
			select {
			case <-l.reported.Committed():
				delete(h.dropped, id)
				continue
			default:
			}
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// restoreOwed takes up the stored gaps of an earlier run, those of removed sources left out.
func (h *Host) restoreOwed(on streamKey, ids []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range ids {
		if _, ok := h.dropped[id]; !ok && h.stored(id) {
			h.dropped[id] = lost{on: on}
		}
	}
}

// present returns a source as it is stored now. What a runner keeps of it can be older: a statement about its use may have been taken
// back since, and that holds for the next message.
func (h *Host) present(id string) (brokerlocal.SourceRecord, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := slices.IndexFunc(h.all, func(rec brokerlocal.SourceRecord) bool { return rec.ID == id })
	if i < 0 || h.all[i].Removal() {
		return brokerlocal.SourceRecord{}, false
	}
	return h.all[i], true
}

// stored reports whether a source is among the stored ones. The caller holds h.mu.
func (h *Host) stored(id string) bool {
	return slices.ContainsFunc(h.all, func(rec brokerlocal.SourceRecord) bool { return rec.ID == id })
}

// hasCredential reports whether a connection's slot holds a credential.
func (h *Host) hasCredential(con, slot string) bool {
	var ok bool
	_ = h.c.State.Store().View(func(tx *store.Tx) error {
		_, ok, _ = tx.CredentialMeta(con, slot)
		return nil
	})
	return ok
}

func slotOf(st manifest.Stream) string {
	if st.Slot == "" {
		return brokerlocal.SlotDefault
	}
	return st.Slot
}

// reconcile starts the streams that are needed, updates their sources, and stops the others.
func (h *Host) reconcile(ctx context.Context) {
	h.mu.Lock()
	gate := h.reconcileGate
	h.mu.Unlock()
	if gate != nil {
		gate()
	}
	want, stuck := h.desired(ctx)
	h.reportStuck(stuck)
	h.mu.Lock()
	runs := slices.Collect(maps.Values(h.runs))
	h.mu.Unlock()
	for _, r := range runs {
		r.checkCredential() // a socket session whose credential changed ends (and validates the new one)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	maps.DeleteFunc(h.dropped, func(id string, _ lost) bool { return !h.stored(id) })
	for k, r := range h.runs {
		if _, ok := want[k]; !ok || ctx.Err() != nil {
			r.cancel()
			delete(h.runs, k)
		}
	}
	if ctx.Err() != nil {
		return
	}
	for _, k := range slices.SortedFunc(maps.Keys(want), func(a, b streamKey) int {
		if a.con != b.con {
			return compare(a.con, b.con)
		}
		return compare(a.stream, b.stream)
	}) {
		srcs := want[k]
		if r, ok := h.runs[k]; ok {
			r.setSources(srcs)
			continue
		}
		r := newRunner(h, k, srcs)
		rctx, cancel := context.WithCancel(ctx)
		r.cancel = cancel
		h.runs[k] = r
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			r.run(rctx)
		}()
	}
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
