package streams

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// runSeq numbers runners, so a runner's registry claims are its own.
var runSeq atomic.Uint64

// runner keeps one stream of one connection open for the sources on it.
type runner struct {
	h      *Host
	key    streamKey
	owner  owner
	cancel context.CancelFunc

	changed chan struct{} // receives when the sources changed

	mu     sync.Mutex
	base   context.Context // run's context: the parent of every source's context
	srcs   []source
	isUp   bool            // the stream is up (socket streams: StreamState told)
	upSent map[string]bool // sources told StreamState up
	// covering says that the stream stands: every source on it is told StreamCovers, always under mu, so that a source
	// taken on while the stream goes down isn't left covered.
	covering bool
	status   map[string]bool // sources with a StreamStatus set
	gap      map[string]bool // sources whose next stream batch reports a gap
	// joinGap is the empty batch that reports a gap to a source added while the stream is up; nil while it is down,
	// and on a stream with a resume point, which replays what it kept instead (replay.go).
	joinGap *delivery
	// unnamed holds the sources of a shared socket (socket mode) a message for their targets was named for another
	// connection's account: the stream doesn't carry everything they watch, so they are polled at their cadence (not
	// told StreamState up) until the stream next goes down.
	unnamed map[string]bool
	// cred is the stream slot's credential a socket-mode session connected with (credSet: one is noted); credCh
	// receives once when the host sees the slot hold another credential, or none (checkCredential).
	cred    credNote
	credSet bool
	credCh  chan struct{}
	// live holds a context per source, cancelled when the source leaves the stream (removed, lapsed): a wait on a
	// removed source's window or ack ends then, so one source can never hold the stream (its batches are no one's).
	live map[string]liveSource
	// limit, when > 0, overrides a long-poll's update limit after an answer too large for a page.
	limit int
	// pendingSince is when a long-poll answer was first left unconfirmed for a source not taken up yet (zero: none).
	pendingSince time.Time
	// heldBack counts the long-poll answers left unconfirmed for a source not taken up yet (tests: HeldBack).
	heldBack atomic.Int64
	// recent keeps the confirmed long-poll updates, oldest first, for a source taken up later (replay.go);
	// replays holds a channel per source whose replay runs, closed when it is done.
	recent  []recentUpdate
	replays map[string]chan struct{}
	// unconfirmed are the updates of the answer being delivered, and unconfirmedSrcs the sources it was
	// matched against (the runner's goroutine only): kept once the offset is stored.
	unconfirmed     []recentUpdate
	unconfirmedSrcs []source
	replayed        atomic.Int64  // updates replayed to a source taken up after them (tests: Replayed)
	keptCh          chan struct{} // wakes pruneLoop when an update is kept
}

type liveSource struct {
	ctx    context.Context
	cancel context.CancelFunc
	queue  chan delivery // socket messages waiting for the source's window (nil until the first)
}

// source is a source on the stream with what the runner needs of it.
type source struct {
	rec  brokerlocal.SourceRecord
	op   string // the kind's read op
	args map[string]any
	// sm is the kind's own stream match (manifest.WatchStreamMatch), nil when the stream's targets apply.
	sm *manifest.WatchStreamMatch
	// streamOnly: no poll reads the kind (watch.StreamOnly), so a change the stream doesn't bring is lost to it.
	streamOnly bool
}

// relaxes reports whether the scheduler may poll the source at the stream's reconcile_s while the stream is up: not
// when its kind keeps its cadence (WatchStreamMatch.KeepCadence).
func (s source) relaxes() bool { return s.sm == nil || !s.sm.KeepCadence }

// untargeted reports whether the source takes every message of its connection's stream that its kind's stream match
// passes: the match names no targets (an account-wide kind on a stream of the connection's own, such as a
// Mattermost WebSocket; lint keeps it off a shared socket-mode socket, where the account must match) and the
// source has no arguments to match (the kind's are none).
func (s source) untargeted() bool { return s.sm != nil && len(s.sm.Targets) == 0 && len(s.args) == 0 }

func newRunner(h *Host, k streamKey, recs []brokerlocal.SourceRecord) *runner {
	r := &runner{h: h, key: k, owner: owner{con: k.con, run: runSeq.Add(1)}, changed: make(chan struct{}, 1),
		upSent: map[string]bool{}, status: map[string]bool{}, gap: map[string]bool{}, unnamed: map[string]bool{}, live: map[string]liveSource{},
		replays: map[string]chan struct{}{}, keptCh: make(chan struct{}, 1), credCh: make(chan struct{}, 1)}
	r.setSources(recs)
	return r
}

// credNote names a stored credential: its slot and its ciphertext's fingerprint (store.CredentialMeta), which
// changes on every write.
type credNote struct {
	slot string
	fp   [32]byte
}

// noteCredential records the credential a session connects with (the slot's as stored now) and drops a pending
// change signal: the session about to start uses it.
func (r *runner) noteCredential(slot string) {
	var meta store.CredentialMeta
	var ok bool
	_ = r.h.c.State.Store().View(func(tx *store.Tx) error {
		meta, ok, _ = tx.CredentialMeta(r.key.con, slot)
		return nil
	})
	r.mu.Lock()
	r.cred, r.credSet = credNote{slot: slot, fp: meta.Fingerprint}, ok
	r.mu.Unlock()
	select {
	case <-r.credCh:
	default:
	}
}

// token is the credential the session connected with, as a rate limit's key goes by it.
func (r *runner) token() ratekey.Token {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ratekey.Token{Slot: r.cred.slot, Fingerprint: r.cred.fp}
}

// checkCredential signals credCh once when the slot the session connected with now holds another credential (set
// again, rotated to another app's token) or none: the session, its own socket or its place on another connection's,
// ends, and the next one validates the credential again (the hello names its app).
func (r *runner) checkCredential() {
	r.mu.Lock()
	note, set := r.cred, r.credSet
	r.mu.Unlock()
	if !set {
		return
	}
	var meta store.CredentialMeta
	var ok bool
	_ = r.h.c.State.Store().View(func(tx *store.Tx) error {
		meta, ok, _ = tx.CredentialMeta(r.key.con, note.slot)
		return nil
	})
	if ok && meta.Fingerprint == note.fp {
		return
	}
	r.mu.Lock()
	r.credSet = false
	r.mu.Unlock()
	select {
	case r.credCh <- struct{}{}:
	default:
	}
}

// setSources replaces the stream's sources. A source added while the stream is up is told so at once, and on a stream
// without a resume point it reports a gap: what was pushed before it was added (since its watch was created, or while
// it had lapsed) didn't reach it, and no poll finds what only the stream carries.
func (r *runner) setSources(recs []brokerlocal.SourceRecord) {
	conn, ok, err := r.h.c.State.Record(r.key.con)
	var srcs []source
	for _, rec := range recs {
		if err != nil || !ok {
			break
		}
		_, spec, ok := watch.SpecOf(r.h.c.State.Manifests(), conn, rec.Kind)
		if !ok {
			continue
		}
		args, err := watch.DecodeArgs(rec.Args)
		if err != nil {
			continue
		}
		srcs = append(srcs, source{rec: rec, op: spec.Op, args: args, sm: spec.StreamMatch,
			streamOnly: watch.StreamOnly(spec)})
	}
	slices.SortFunc(srcs, func(a, b source) int { return compare(a.rec.ID, b.rec.ID) })
	r.mu.Lock()
	var added []source
	for _, s := range srcs {
		if !slices.ContainsFunc(r.srcs, func(o source) bool { return o.rec.ID == s.rec.ID }) {
			added = append(added, s)
		}
	}
	for _, o := range r.srcs {
		if !slices.ContainsFunc(srcs, func(s source) bool { return s.rec.ID == o.rec.ID }) {
			r.h.c.Scheduler.StreamCovers(o.rec.ID, false)
		}
	}
	r.srcs = srcs
	var jobs []replayJob
	var lost []string
	if len(added) > 0 && err == nil && ok {
		// Planned and registered before r.mu is released, so no live batch of an added source can overtake it.
		lost = r.pruneRecentLocked()
		jobs = r.planReplaysLocked(conn, added)
	}
	for id, l := range r.live {
		if !slices.ContainsFunc(srcs, func(s source) bool { return s.rec.ID == id }) {
			l.cancel() // the source left: its queue worker ends and every wait on its batches ends
			delete(r.live, id)
			delete(r.gap, id)
			delete(r.unnamed, id)
		}
	}
	for id := range r.replays {
		if !slices.ContainsFunc(srcs, func(s source) bool { return s.rec.ID == id }) {
			delete(r.replays, id) // its replay ends with the source's context
		}
	}
	joinGap := r.joinGap
	if joinGap != nil {
		// Marked before r.mu is released, so a message the source gets from now on already carries the gap.
		for _, s := range added {
			r.gap[s.rec.ID] = true
		}
	}
	if r.covering {
		for _, s := range added {
			r.h.c.Scheduler.StreamCovers(s.rec.ID, true)
		}
	}
	var tell, left []string
	for id := range r.upSent {
		if !slices.ContainsFunc(srcs, func(s source) bool { return s.rec.ID == id }) {
			delete(r.upSent, id)
			left = append(left, id)
		}
	}
	if r.isUp {
		for _, s := range srcs {
			if !r.upSent[s.rec.ID] && s.relaxes() && !r.unnamed[s.rec.ID] {
				r.upSent[s.rec.ID] = true
				tell = append(tell, s.rec.ID)
			}
		}
	}
	r.mu.Unlock()
	r.startReplays(lost, jobs)
	for _, id := range left {
		// It may go on without the stream, which it was polled slowly for: a watch whose consumer withdrew learns by its poll.
		r.h.c.Scheduler.StreamState(id, false)
	}
	for _, id := range tell {
		r.h.c.Scheduler.StreamState(id, true)
	}
	if joinGap != nil {
		for _, s := range added {
			r.enqueue(s, *joinGap)
		}
	}
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// liveOf returns a source's context (and creates it): it ends when the source leaves the stream or the stream
// stops. A source that already left gets a context that is done.
func (r *runner) liveOf(id string) liveSource {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.liveLocked(id)
}

// liveLocked is liveOf for a caller that holds r.mu.
func (r *runner) liveLocked(id string) liveSource {
	if l, ok := r.live[id]; ok {
		return l
	}
	base := r.base
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	if !slices.ContainsFunc(r.srcs, func(s source) bool { return s.rec.ID == id }) {
		cancel()
		return liveSource{ctx: ctx, cancel: cancel}
	}
	l := liveSource{ctx: ctx, cancel: cancel}
	r.live[id] = l
	return l
}

func (r *runner) sources() []source {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.srcs)
}

// baseCtx returns run's context (Background before run).
func (r *runner) baseCtx() context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.base == nil {
		return context.Background()
	}
	return r.base
}

// run keeps the stream open until ctx ends; on the way out every source is told the stream is down.
func (r *runner) run(ctx context.Context) {
	r.mu.Lock()
	r.base = ctx
	r.mu.Unlock()
	defer r.down(true)
	st, ok := r.resolve()
	if !ok {
		return
	}
	if st.spec.Mechanism == manifest.StreamLongPoll {
		r.runLongPoll(ctx)
		return
	}
	r.runSocket(ctx)
}

// resolve reads the stream's spec for the connection now.
func (r *runner) resolve() (stream, bool) {
	conn, ok, err := r.h.c.State.Record(r.key.con)
	if err != nil || !ok {
		return stream{}, false
	}
	for _, s := range r.sources() {
		m, spec, ok := watch.SpecOf(r.h.c.State.Manifests(), conn, s.rec.Kind)
		if !ok {
			continue
		}
		if st, ok := watch.StreamOf(m.Manifest, spec); ok && st.Kind == r.key.stream {
			return stream{key: r.key, spec: st, slot: slotOf(st)}, true
		}
	}
	return stream{}, false
}

// connection returns the connection record and its manifest now.
func (r *runner) connection() (brokerlocal.ConnectionRecord, *state.Manifest, error) {
	conn, ok, err := r.h.c.State.Record(r.key.con)
	if err != nil {
		return conn, nil, err
	}
	if !ok || conn.Status != brokerlocal.StatusActive {
		return conn, nil, errConnection
	}
	m, ok := r.h.c.State.Manifests().Get(conn.Connector, conn.Major)
	if !ok {
		return conn, nil, errConnection
	}
	return conn, m, nil
}

var errConnection = errors.New("streams: connection unknown or disabled")

// up tells every source the stream is up; with gap, the empty batch to report it with, it marks a gap for each source
// on the stream and for each that joins it later (a stream without a resume point lost what was pushed while it was
// missing or down, and some events come only over the stream).
func (r *runner) up(gap *delivery) {
	r.mu.Lock()
	r.isUp = true
	r.joinGap = gap
	var tell []string
	for _, s := range r.srcs {
		if gap != nil {
			r.gap[s.rec.ID] = true
		}
		if !r.upSent[s.rec.ID] && s.relaxes() && !r.unnamed[s.rec.ID] {
			r.upSent[s.rec.ID] = true
			tell = append(tell, s.rec.ID)
		}
	}
	if gap != nil {
		r.coverLocked()
	}
	r.mu.Unlock()
	for _, id := range tell {
		r.h.c.Scheduler.StreamState(id, true)
	}
}

// coverLocked tells every source on the stream that it stands. A socket does once it is up, a long poll once the
// service has answered it: before that, another program may be reading the bot's updates. Callers hold r.mu.
func (r *runner) coverLocked() {
	if r.covering {
		return
	}
	r.covering = true
	for _, s := range r.srcs {
		if !r.unnamed[s.rec.ID] {
			r.h.c.Scheduler.StreamCovers(s.rec.ID, true)
		}
	}
}

// down tells every source told "up" that the stream is down; final also clears the statuses the runner set.
func (r *runner) down(final bool) {
	stuck := r.h.reasonsStuck() // not under r.mu, as in setStatus
	r.mu.Lock()
	r.isUp = false
	r.joinGap = nil
	r.covering = false
	for _, s := range r.srcs {
		r.h.c.Scheduler.StreamCovers(s.rec.ID, false)
	}
	ups := r.upSent
	r.upSent = map[string]bool{}
	r.unnamed = map[string]bool{}
	var clearIDs []string
	if final {
		for id := range r.status {
			if stuck[id] == "" { // the host has said why the source gets nothing, and says it once
				clearIDs = append(clearIDs, id)
			}
		}
		r.status = map[string]bool{}
	}
	r.mu.Unlock()
	for id := range ups {
		r.h.c.Scheduler.StreamState(id, false)
	}
	for _, id := range clearIDs {
		r.h.c.Scheduler.StreamStatus(id, "", "", 0)
	}
}

// setStatus reports a stream state for every source on the stream ("" clears it), with the latency the source
// meets: expected, or, when it is 0 for a degraded source, the source's cap (it is polled at its cap meanwhile; none
// is known for a source no poll reads, whose changes are lost, not late: ReasonStreamDown).
func (r *runner) setStatus(st, reason string, expected time.Duration) {
	type report struct {
		id, reason string
		exp        time.Duration
	}
	var ids []report
	stuck := r.h.reasonsStuck() // not under r.mu, which the host takes while it holds its own
	r.mu.Lock()
	for _, s := range r.srcs {
		if st == "" && !r.status[s.rec.ID] || stuck[s.rec.ID] != "" { // how the stream is doesn't matter to a source it brings nothing
			continue
		}
		why, exp := reason, expected
		switch {
		case st == watch.StateDegraded && s.streamOnly:
			why = ReasonStreamDown
		case st == watch.StateDegraded && exp == 0:
			exp = time.Duration(s.rec.CapS) * time.Second
		}
		ids = append(ids, report{s.rec.ID, why, exp})
		if st == "" {
			delete(r.status, s.rec.ID)
		} else {
			r.status[s.rec.ID] = true
		}
	}
	r.mu.Unlock()
	for _, x := range ids {
		r.h.c.Scheduler.StreamStatus(x.id, st, x.reason, x.exp)
	}
}

// takeGap returns whether a source's next batch reports a gap, and clears it.
func (r *runner) takeGap(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.gap[id]
	delete(r.gap, id)
	return g
}

// flushGaps sends each source marked with a gap an empty batch that reports it at once, so a source the stream
// pushes nothing to soon still learns of the outage (what it missed comes back with the reconcile poll, except
// what only the stream carries).
func (r *runner) flushGaps(d delivery) {
	for _, s := range r.sources() {
		if r.hasGap(s.rec.ID) {
			r.enqueue(s, d)
		}
	}
}

// hasGap reports whether a source's next batch reports a gap.
func (r *runner) hasGap(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gap[id]
}

// markGap makes a source's next batch report a gap (a message for it was lost).
func (r *runner) markGap(id string) {
	r.mu.Lock()
	r.gap[id] = true
	r.mu.Unlock()
}

// wait sleeps d on the host's clock; it returns false when ctx ended. With onChange it also returns when the
// sources changed.
func (r *runner) wait(ctx context.Context, d time.Duration, onChange bool) bool {
	t := r.h.c.Clock.NewTimer(d)
	defer t.Stop()
	var changed <-chan struct{}
	if onChange {
		changed = r.changed
	}
	select {
	case <-ctx.Done():
		return false
	case <-t.C():
	case <-changed:
	}
	return true
}

// backoff returns the n-th reconnect delay: full jitter up to MinBackoff × 2^n, at most MaxBackoff, at least
// MinBackoff.
func (r *runner) backoff(n int) time.Duration {
	ceil := min(MinBackoff<<min(n, 20), MaxBackoff)
	return max(time.Duration(r.h.c.Rand()*float64(ceil)), MinBackoff)
}

// match returns the sources of srcs a message is for: its targets match the source's canonical arguments, the
// source hasn't lapsed, and the connection's ceiling allows the source's read op for its root. conn is read for
// each message, so a narrowed ceiling or a disabled connection stops delivery at once.
func (r *runner) match(srcs []source, conn brokerlocal.ConnectionRecord, vals map[string]string) []source {
	now := uint64(max(r.h.c.Clock.Now().Unix(), 0))
	var out []source
	for _, s := range srcs {
		if s.rec.Exp <= now || !pollspec.TargetsMatch(vals, s.args) && !s.untargeted() {
			continue
		}
		if ceiling.Check(conn, watch.SourceGrant(s.rec, s.op), false) != nil {
			continue
		}
		out = append(out, s)
	}
	return out
}

// matchUpdate returns the sources of srcs a long-poll update is for: r.match with the stream's targets (vals), or,
// for a source whose kind has a stream match of its own, with its targets and only when its filter (where) passes.
// A long-poll stream is the connection's own (manifest.OwnStream), so there is no account to match: an
// account-wide kind (no targets, no arguments) takes every update its filter passes (Telegram's
// telegram.update.membership_changed takes only my_chat_member updates).
func (r *runner) matchUpdate(srcs []source, conn brokerlocal.ConnectionRecord, vals map[string]string, doc any) []source {
	var out []source
	for _, s := range srcs {
		v := vals
		if sm := s.sm; sm != nil {
			if sm.Where != nil {
				if t, ok := pollspec.StreamTarget(doc, sm.Where.Pointer); !ok || !slices.Contains(sm.Where.Types, t) {
					continue
				}
			}
			if len(sm.Targets) > 0 {
				var ok bool
				if v, ok = pollspec.StreamTargets(doc, sm.Targets); !ok {
					continue
				}
			}
		}
		out = append(out, r.match([]source{s}, conn, v)...)
	}
	return out
}

// matchMessage returns the sources of srcs a socket message is for, as match does, with the targets each source's
// kind reads: its own stream match's (where it has one: the filter must pass, and an account pointer must name
// the connection's pinned account), else the stream's. A socket-mode socket is shared by the connections of its
// app and carries every installation's events, so there a source without an account match gets nothing (fails
// closed; lint watch_stream_match requires one), and a source whose match names no targets gets nothing unless the
// stream is its connection's own (manifest.OwnStream: a mechanism not known to be one fails closed, as the lint
// does). unnamed returns the sources (with relaxed polls) the message
// would be for but for the account: the service named another connection's account for it.
func (r *runner) matchMessage(srcs []source, conn brokerlocal.ConnectionRecord, m *state.Manifest, st stream, doc any) (to, unnamed []source) {
	shared := st.spec.Mechanism == manifest.StreamSocketMode
	streamVals, streamOK := pollspec.StreamTargets(doc, st.spec.Targets)
	for _, s := range srcs {
		vals, ok := streamVals, streamOK
		sm := s.sm
		if shared && (sm == nil || sm.Account == "") {
			continue
		}
		if sm != nil {
			vals, ok = pollspec.StreamTargets(doc, sm.Targets)
			if len(sm.Targets) == 0 {
				vals, ok = nil, s.untargeted() && manifest.OwnStream(st.spec.Mechanism)
			}
			if ok && sm.Where != nil {
				v, found := pollspec.StreamTarget(doc, sm.Where.Pointer)
				ok = found && slices.Contains(sm.Where.Types, v)
			}
			if ok && sm.Account != "" && (conn.Account == "" || accountAt(doc, sm.Account, m.Manifest.Account) != conn.Account) {
				if s.relaxes() {
					unnamed = append(unnamed, r.match([]source{s}, conn, vals)...)
				}
				continue
			}
		}
		if ok {
			to = append(to, r.match([]source{s}, conn, vals)...)
		}
	}
	return to, unnamed
}

// notNamed stops relaxing the polls of sources a message for their targets was named for another account (unnamed
// by matchMessage): they are told the stream is down for them, polled at their cadence until it next goes down,
// and report a gap once (what only the stream carries, such as thread replies, may be lost to them). A source no poll
// reads can't catch up, so it is also reported degraded (ReasonStreamShared) until the stream next comes up.
func (r *runner) notNamed(srcs []source, acct string, status int, t0 time.Time) {
	for _, s := range srcs {
		r.mu.Lock()
		if r.unnamed[s.rec.ID] {
			r.mu.Unlock()
			continue
		}
		r.unnamed[s.rec.ID] = true
		wasUp := r.upSent[s.rec.ID]
		delete(r.upSent, s.rec.ID)
		r.gap[s.rec.ID] = true
		r.h.c.Scheduler.StreamCovers(s.rec.ID, false)
		if s.streamOnly {
			r.status[s.rec.ID] = true
		}
		r.mu.Unlock()
		if wasUp {
			r.h.c.Scheduler.StreamState(s.rec.ID, false)
		}
		if s.streamOnly {
			r.h.c.Scheduler.StreamStatus(s.rec.ID, watch.StateDegraded, ReasonStreamShared, 0)
		}
		r.enqueue(s, delivery{acct: acct, status: status, t0: t0}) // the gap, reported at once
	}
}

// accountAt reads an account id from the object at ptr in a message, with the manifest's account pointers, as the
// identity probe reads it from the service's answer (verify.AccountID): Slack's authorization names its team_id and
// user_id as auth.test does. "" when the object or a part of the id is missing.
func accountAt(doc any, ptr string, acct *manifest.Account) string {
	if acct == nil {
		return ""
	}
	obj, ok := verify.Pointer(doc, ptr)
	if !ok {
		return ""
	}
	if _, isObj := obj.(map[string]any); !isObj {
		return ""
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	id, ok := verify.AccountID(b, acct.ID, acct.Lower)
	if !ok {
		return ""
	}
	return id
}

// dropped counts n messages the target filter dropped, in the poll summary of the stream's first source (each
// message is counted once, whichever source's summary carries it).
func (r *runner) dropped(n int) {
	if n <= 0 {
		return
	}
	if srcs := r.sources(); len(srcs) > 0 {
		r.h.c.Summaries.Dropped(srcs[0].rec.ID, n)
	}
}

// receipt signs and logs a stream read's receipt v2 for one source (api/cddl/receipt.cddl): call "poll", op the
// kind's read op, con and src; rh a hash naming the stream (no request of its own); st the status the stream's
// request answered (101 for a socket); respd SHA-256 of the pages as watchwire.EncodePages encodes them.
func (r *runner) receipt(ctx context.Context, s source, acct string, status int, pages [][]byte, out, ref string, t0 time.Time) ([]byte, uint64, error) {
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	rh := sha256.Sum256([]byte("kelso-stream-v1\x00" + r.key.con + "\x00" + r.key.stream))
	enc, err := watchwire.EncodePages(pages)
	if err != nil {
		return nil, 0, err
	}
	d := sha256.Sum256(enc)
	t1 := r.h.c.Clock.Now()
	rc := grant.Receipt{V: grant.ReceiptV2, Gid: gid, Call: grant.ReceiptCallPoll, RH: rh[:], St: uint(max(status, 0)),
		Out: out, Ref: ref, Acct: acct, RespD: d[:], T0: ms(t0), T1: max(ms(t1), ms(t0)), Op: s.op, Con: s.rec.Con,
		Src: s.rec.ID, Empty: len(pages) == 0}
	if out == "ok" {
		rc.Ref = ""
	}
	return r.h.c.Receipts.Append(context.WithoutCancel(ctx), rc)
}

func ms(t time.Time) uint64 { return uint64(max(t.UnixMilli(), 0)) }

// consumers returns whom the stream's requests serve.
func (r *runner) consumers() []string {
	var out []string
	for _, s := range r.sources() {
		out = append(out, s.rec.For())
	}
	return out
}

// use says what the stream's requests are for: an agent's only if every source is. What is for the others is dropped (permit).
func (r *runner) use() grant.Grant {
	use := grant.UseAgent
	if slices.ContainsFunc(r.sources(), func(s source) bool { return s.rec.WithoutAgent }) {
		use = grant.UseWithoutAgent
	}
	return grant.Grant{Act: grant.Action{Use: use}}
}

// permit is Host.permit for a source on this stream.
func (r *runner) permit(ctx context.Context, s source) error {
	conn, m, err := r.connection()
	if err != nil {
		return err
	}
	_, spec, ok := watch.SpecOf(r.h.c.State.Manifests(), conn, s.rec.Kind)
	if !ok {
		return errConnection
	}
	st, ok := watch.StreamOf(m.Manifest, spec)
	if !ok {
		return errConnection
	}
	return r.h.permit(ctx, s.rec, m, s.op, slotOf(st))
}

// notPermitted reports whether a request was refused because nobody on this stream may use the connection, or a rule of the
// service forbids it. The host then looks at
// once whom that is for, and tells the sources why: without this they would hear of it at its next rescan.
func (r *runner) notPermitted(err error) bool {
	oe, ok := errors.AsType[*verify.OutboundError](err)
	if !ok || !refusesSource(oe.Code) {
		return false
	}
	r.h.poke()
	return true
}

// errSourceGone: the source was removed, and what the stream brought for it is no one's.
var errSourceGone = errors.New("streams: the source is gone")

// nothing is the ticket of a batch that was dropped: nobody has to wait for it.
type nothing struct{}

var closed = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

func (nothing) Epoch() uint64              { return 0 }
func (nothing) Seq() uint64                { return 0 }
func (nothing) Committed() <-chan struct{} { return closed }

// emit hands one source's pages to the emitter as a streamed batch with its receipt, waiting, as long as ctx
// lets it, for room in the source's unacked window. On failure the source's next batch reports a gap. A batch for a consumer
// that may not use the connection is dropped, which is no failure: the stream goes on for the others. Whom and what the source is
// for is read anew for each batch, because a queue lives as long as its source.
func (r *runner) emit(ctx context.Context, s source, acct string, status int, pages [][]byte, t0 time.Time) (watch.Ticket, error) {
	rec, ok := r.h.present(s.rec.ID)
	if !ok {
		return nil, errSourceGone
	}
	s.rec = rec
	if err := r.h.may(ctx, r, s); err != nil {
		if !refusesSource(state.Code(err)) {
			r.markGap(s.rec.ID)
			return nil, err
		}
		r.h.setDropped(r.key, s.rec.ID)
		if r.h.reasonsStuck()[s.rec.ID] == "" {
			r.h.poke() // it is told why, or leaves the stream
		}
		return nothing{}, nil
	}
	signed, _, err := r.receipt(ctx, s, acct, status, pages, "ok", "", t0)
	if err != nil {
		r.markGap(s.rec.ID)
		return nil, err
	}
	gap := r.takeGap(s.rec.ID)
	dropped := r.h.hasDropped(s.rec.ID)
	gap = dropped || gap
	t, err := r.h.c.Emitter.Emit(ctx, s.rec.ID, watch.Batch{Pages: pages, Gap: gap, Receipt: signed, Streamed: true})
	if err != nil {
		r.markGap(s.rec.ID)
		return nil, err
	}
	if dropped {
		r.h.reportedDropped(s.rec.ID, t)
	}
	return t, nil
}

// scan replaces every secret the stream's requests carried in a message (the leak scan of step 12).
func (r *runner) scan(secrets [][]byte, body []byte) []byte {
	if len(secrets) == 0 {
		return body
	}
	_, out, _ := r.h.c.Scanner.Scan(secrets, http.Header{}, body)
	return out
}

// randFloat returns a uniform number in [0, 1) from crypto/rand.
func randFloat() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
}

// clearAll zeroes secret values once they are no longer needed.
func clearAll(secrets [][]byte) {
	for _, s := range secrets {
		clear(s)
	}
}

// connectTarget returns a stream's connect URL for a connection (outbound.ConnectTarget).
func connectTarget(conn brokerlocal.ConnectionRecord, m *state.Manifest, st manifest.Stream, rawQuery string) (netguard.Target, error) {
	bound, err := m.Router.Bind(conn.Config)
	if err != nil {
		return netguard.Target{}, err
	}
	return outbound.ConnectTarget(conn, bound, st, rawQuery)
}

// QueueLen bounds the socket messages waiting for one source's unacked window. A source whose queue is full (its
// intake is slow or stuck) loses the message with a gap mark, reported by its next batch; the socket and every
// other source on it go on (no head-of-line blocking).
const QueueLen = 64

// delivery is one streamed batch waiting in a source's queue (no pages: a gap report).
type delivery struct {
	pages  [][]byte
	acct   string
	status int
	t0     time.Time
}

// enqueue queues a batch for a source without blocking; a full queue marks a gap instead. Callers run at once (the
// socket's reader, another connection's, setSources), so the queue is looked up and made under one lock: a second one,
// with its own drain, would send the source's batches out of order.
func (r *runner) enqueue(s source, d delivery) {
	r.mu.Lock()
	l := r.liveLocked(s.rec.ID)
	if l.ctx.Err() != nil {
		r.mu.Unlock()
		return // the source left: the message is no one's
	}
	if l.queue == nil {
		l.queue = make(chan delivery, QueueLen)
		r.live[s.rec.ID] = l
		go r.drain(s, l)
	}
	r.mu.Unlock()
	select {
	case l.queue <- d:
	default:
		r.markGap(s.rec.ID)
		r.h.c.Log.Warn("streams: a source's queue is full; its next batch reports a gap", "source", s.rec.ID)
	}
}

// drain emits a source's queued batches in order until the source leaves or the stream stops; when the queue runs
// empty with a gap still marked (an overflow), it reports the gap at once with an empty batch.
func (r *runner) drain(s source, l liveSource) {
	for {
		var d delivery
		select {
		case <-l.ctx.Done():
			return
		case d = <-l.queue:
		}
		if len(d.pages) == 0 && !r.hasGap(s.rec.ID) {
			continue // an earlier batch reported the gap this one was queued for
		}
		if _, err := r.emit(l.ctx, s, d.acct, d.status, d.pages, d.t0); err != nil && l.ctx.Err() == nil &&
			!errors.Is(err, watch.ErrEmitterClosed) && !errors.Is(err, errSourceGone) {
			r.h.c.Log.Warn("streams: message not emitted; the source's next batch reports a gap", "source", s.rec.ID)
		}
		if len(l.queue) == 0 && r.hasGap(s.rec.ID) && l.ctx.Err() == nil {
			_, _ = r.emit(l.ctx, s, d.acct, d.status, nil, d.t0)
		}
	}
}
