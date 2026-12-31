package ceiling

import (
	"errors"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

// Rate groups (23 Cadence, budgets and backoff: "One budget per connection. Polls draw from the same rate groups as
// calls, with a share reserved for calls … A call never waits behind a poll"; 16 Rate limits and budgets: a
// debt-based token bucket per (connection, rate group), background work at most its share and behind interactive
// work).
//
// Groups holds one bucket per (connection, rate group) at the group's rate, holding the group's burst
// (manifest.RateGroup.BurstOf: the burst the service allows, by default GroupWindow seconds of the rate), which
// calls and polls both draw from:
//
//   - A call takes one token per request (Call). It is refused with rate_limited, with the wait until it would fit,
//     when the bucket holds less than one request above the claim of a poll past its cap (below).
//   - A poll takes the requests it expects (Poll), at most the poll share of the burst, only while what is left
//     keeps the calls' reserve, (1 − poll share) × burst, and an urgent poll's claim. Requests a poll used beyond what it took are charged
//     (Debit) only down to that reserve: a poll never takes the calls' reserve, so a call never waits behind an
//     ordinary poll. The excess is charged to the poll's own share (package watch).
//   - The floor of polls: a poll whose source would otherwise miss its cap is urgent. An urgent poll is admitted
//     whenever the bucket holds its requests, and one the bucket can't serve yet claims them: until it is admitted
//     (or the claim lapses, claimGrace after its last refusal), calls are refused below the claim, and a held call
//     (CallWithin) is due after it: the requests it takes ahead of time don't delay the claim's poll. So sustained
//     calls can delay a poll past its cap by at most requests ÷ rate, and calls wait at most that long behind a
//     poll at its cap; polls at their caps keep the share admission gave them (23 Admission).
//   - A background call (Background: a long read, 39 Budget) is admitted only while the bucket keeps half of its burst, the
//     calls' reserve and what a refused poll waits for. All background calls of the bucket together also have a budget of
//     their own, at half the rate. It never takes a request ahead of its time. A burst too small for the reserve and one
//     request more has a smaller reserve; a reserve below one request goes with the order of callsWaiting.
//
// Connections can share one budget (Share): the connections of one Slack app share the app's limits.

// maxGroupKeys bounds the buckets kept; when full, the fullest buckets are dropped first (a full bucket holds no
// state worth keeping: a new bucket starts full).
const maxGroupKeys = 10000

// claimGrace is how long a claim of an urgent poll outlives the wait its refusal reported: the scheduler retries
// then, a little late at worst.
const claimGrace = 5 * time.Second

// ReasonRateGroup is the reason of a call the rate group's budget refused.
const ReasonRateGroup = "rate group"

// WaitError is a rate_limited refusal (a *grant.Error through errors.As) with the wait until the request would
// fit.
type WaitError struct {
	Wait time.Duration
	err  error
}

func (e *WaitError) Error() string { return e.err.Error() }

// Unwrap returns the *grant.Error.
func (e *WaitError) Unwrap() error { return e.err }

// Hold is a held request's place in its rate (06 Held requests): the token it took ahead of its time, due after
// Wait. The zero Hold is a request that runs now.
type Hold struct {
	Wait   time.Duration // until the token is due; 0: now
	Reason string        // the limit that holds it: "rate" or ReasonRateGroup
	undo   func()
}

// Held reports whether the request must wait before it runs.
func (h Hold) Held() bool { return h.Wait > 0 }

// Cancel gives a held request's token back: it never ran (its other limit refused it, its deadline came, or the
// broker is stopping). It does nothing for a request that wasn't held. Call it at most once.
func (h Hold) Cancel() {
	if h.undo != nil {
		h.undo()
	}
}

// RetryAfter returns the wait a refusal carries (WaitError), or 0.
func RetryAfter(err error) time.Duration {
	var we *WaitError
	if errors.As(err, &we) {
		return we.Wait
	}
	return 0
}

type groupKey struct{ con, group string }

type groupBucket struct {
	tokens     float64
	last       time.Time
	rate       float64
	burst      float64
	share      float64
	claim      float64   // requests an urgent poll waits for; calls keep them
	claimUntil time.Time // the claim lapses then
	want       float64   // requests a refused poll waits for; background calls leave them
	wantUntil  time.Time
	back       float64 // what background calls may still take, refilled at BackgroundShare of the rate
	behind     float64 // requests held calls took while the claim held: due after it, so the claim's poll ignores them
	calls      callsWaiting
}

// callsWaiting holds the refused calls that wait for a token or a slot, each until claimGrace after the wait it was told.
// Where background calls can't leave a whole request to calls, they come after those.
type callsWaiting map[string]time.Time

// maxWaiting bounds the calls remembered. More add nothing: background calls stay out while one waits.
const maxWaiting = 64

// refused notes that call waits. One that comes while others wait is kept no longer than the last of them, until it is
// refused again: calls that give up one after another would otherwise keep background calls out for good.
func (c *callsWaiting) refused(call string, wait time.Duration, now time.Time) {
	end := now.Add(wait + claimGrace)
	if _, again := (*c)[call]; c.waiting(now) && !again {
		last := time.Time{}
		for _, e := range *c {
			if e.After(last) {
				last = e
			}
		}
		if last.Before(end) {
			end = last
		}
		if len(*c) >= maxWaiting {
			return
		}
	}
	if *c == nil {
		*c = callsWaiting{}
	}
	(*c)[call] = end
}

func (c *callsWaiting) served(call string) { delete(*c, call) }

// waiting reports whether a call waits, and drops those that gave up.
func (c *callsWaiting) waiting(now time.Time) bool {
	maps.DeleteFunc(*c, func(_ string, end time.Time) bool { return !now.Before(end) })
	return len(*c) > 0
}

// backReserve is what background calls must leave of a bucket of burst: reserve, but never so much that a full bucket has
// no request left for them, and a whole request while others wait.
func backReserve(reserve, burst float64, waiting bool) float64 {
	reserve = math.Min(reserve, burst-1)
	if reserve < 1 && waiting {
		return 1
	}
	return reserve
}

// backBurst is the most background calls may take at once from a bucket of burst.
func backBurst(burst float64) float64 { return math.Max(manifest.BackgroundShare*burst, 1) }

// floor is what calls must leave in the bucket now: an urgent poll's claim, while it holds.
func (b *groupBucket) floor(now time.Time) float64 {
	if b.claim > 0 && now.Before(b.claimUntil) {
		return b.claim
	}
	b.claim, b.behind = 0, 0
	return 0
}

// spare is what background calls must leave in the bucket now.
func (b *groupBucket) spare(now time.Time) float64 {
	if !now.Before(b.wantUntil) {
		b.want = 0
	}
	reserve := backReserve(math.Max(1-manifest.BackgroundShare, 1-b.share)*b.burst, b.burst, b.calls.waiting(now))
	if b.want > 0 {
		reserve = math.Max(reserve, (1-b.share)*b.burst+b.want)
	}
	return math.Max(reserve, b.floor(now))
}

// waiting notes a refused poll of n requests that is due again after wait.
func (b *groupBucket) waiting(n float64, wait time.Duration, now time.Time) {
	if !now.Before(b.wantUntil) {
		b.want = 0
	}
	b.want = math.Max(b.want, n)
	if until := now.Add(wait + claimGrace); until.After(b.wantUntil) {
		b.wantUntil = until
	}
}

// backBurst is the most background calls may take at once.
func (b *groupBucket) backBurst() float64 { return backBurst(b.burst) }

// backWait is how long until background calls may take one more.
func (b *groupBucket) backWait() time.Duration {
	if b.back >= 1 {
		return 0
	}
	return time.Duration(math.Ceil((1-b.back)/(b.rate*manifest.BackgroundShare)*1e3)) * time.Millisecond
}

// waitFor is how long until the bucket holds n, at its rate.
func (b *groupBucket) waitFor(n float64) time.Duration {
	if n <= b.tokens {
		return 0
	}
	return time.Duration(math.Ceil((n-b.tokens)/b.rate*1e3)) * time.Millisecond
}

// Groups is the rate group budget calls and polls share. It is safe for concurrent use.
type Groups struct {
	mu      sync.Mutex
	buckets map[groupKey]*groupBucket
	shared  map[string]string // connection → the budget it shares (Share)
	places  map[string]string // connection → where its app's limit is counted (Place)
}

// NewGroups returns empty rate group budgets.
func NewGroups() *Groups {
	return &Groups{buckets: map[groupKey]*groupBucket{}, shared: map[string]string{}, places: map[string]string{}}
}

// Share makes a connection draw from a budget shared by key with every other connection sharing it; "" gives the
// connection its own budget again. A connection's own budget carries into the shared one when it starts sharing: the
// shared budget starts as the connection's when it has none yet, and is charged what the connection's is short of
// its burst otherwise. The requests a connection made before its stream told the broker which app it belongs to were
// made against the app's limit, so they count against the app's budget, and joining never hands out a fresh burst.
// Leaving an app (its token now names another, or none) starts the connection's budget afresh: it no longer spends
// against that app's limit.
func (g *Groups) Share(con, shared string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	old, had := g.shared[con]
	switch {
	case shared == "":
		delete(g.shared, con)
		return
	case had && old == shared:
		return
	}
	g.shared[con] = shared
	if had {
		return // from one app's budget to another's: nothing of the old app's carries
	}
	for k, b := range g.buckets {
		if k.con == con {
			carryGroup(g.buckets, groupKey{con: "\x00" + shared, group: k.group}, b) // no connection id starts with NUL
			delete(g.buckets, k)
		}
	}
}

// Place says where the limit of a connection's app is counted, whichever app it is. Background calls of the connections of
// one place that share no budget, since their app isn't known, have one half together; what the others there take counts
// against it too. Calls and polls are not affected. "" ends it.
func (g *Groups) Place(con, place string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if place == "" {
		delete(g.places, con)
		return
	}
	g.places[con] = place
}

// carryGroup carries what was taken from bucket b into the bucket at k: a copy of b when there is none, otherwise
// b's shortfall from its burst (both brought to the later of their times) is taken from it.
func carryGroup(buckets map[groupKey]*groupBucket, k groupKey, b *groupBucket) {
	t := buckets[k]
	if t == nil {
		c := *b
		c.claim, c.claimUntil, c.want, c.wantUntil, c.calls = 0, time.Time{}, 0, time.Time{}, nil
		buckets[k] = &c
		return
	}
	at := t.last
	if b.last.After(at) {
		at = b.last
	}
	short := b.burst - math.Min(b.tokens+at.Sub(b.last).Seconds()*b.rate, b.burst)
	t.tokens = math.Min(t.tokens+at.Sub(t.last).Seconds()*t.rate, t.burst) - math.Max(short, 0)
	backShort := b.backBurst() - math.Min(b.back+at.Sub(b.last).Seconds()*b.rate*manifest.BackgroundShare, b.backBurst())
	t.back = math.Min(t.back+at.Sub(t.last).Seconds()*t.rate*manifest.BackgroundShare, t.backBurst()) - math.Max(backShort, 0)
	t.last = at
}

// bucket returns the bucket of (con, group), refilled to now under the group's rate. Callers hold g.mu.
func (g *Groups) bucket(con, group string, rg manifest.RateGroup, now time.Time) *groupBucket {
	k := groupKey{con: con, group: group}
	if sh, ok := g.shared[con]; ok {
		k.con = "\x00" + sh // no connection id starts with NUL
	}
	return g.bucketAt(k, rg, now)
}

// bucketAt returns the bucket at k, refilled to now under the group's rate. Callers hold g.mu.
func (g *Groups) bucketAt(k groupKey, rg manifest.RateGroup, now time.Time) *groupBucket {
	b := g.buckets[k]
	burst := rg.BurstOf()
	if b == nil {
		if len(g.buckets) >= maxGroupKeys {
			g.evict(now)
		}
		b = &groupBucket{tokens: burst, back: math.Inf(1), last: now} // capped below
		g.buckets[k] = b
	}
	if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens += dt * b.rate
		b.back += dt * b.rate * manifest.BackgroundShare
		b.last = now
	}
	b.rate, b.burst, b.share = rg.RPS, burst, rg.ShareOf()
	b.tokens, b.back = math.Min(b.tokens, burst), math.Min(b.back, b.backBurst())
	return b
}

// evict drops the buckets that are fullest by now (full ones hold nothing worth keeping), down to half of
// maxGroupKeys; nearly empty buckets go last, so eviction rarely restarts a drained budget full. Callers hold g.mu.
func (g *Groups) evict(now time.Time) {
	type kf struct {
		k    groupKey
		fill float64
	}
	all := make([]kf, 0, len(g.buckets))
	for k, b := range g.buckets {
		dt := now.Sub(b.last).Seconds() * b.rate
		all = append(all, kf{k, math.Min((b.tokens+dt)/b.burst, (b.back+dt*manifest.BackgroundShare)/b.backBurst())})
	}
	slices.SortFunc(all, func(a, b kf) int { return -cmpFloat(a.fill, b.fill) })
	for _, x := range all {
		if len(g.buckets) < maxGroupKeys/2 && x.fill < 1 || x.fill < 0 {
			break // a bucket in debt holds requests taken ahead of time (held calls): never dropped
		}
		delete(g.buckets, x.k)
	}
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Call charges one request of a call on connection con to rate group group of m, or refuses with rate_limited (a
// *WaitError wrapping a *grant.Error, reason ReasonRateGroup, with the wait until the call would fit) when the
// bucket holds less than one request above an urgent poll's claim. A group m doesn't declare (or "") charges
// nothing. A refused call takes nothing.
func (g *Groups) Call(con string, m *manifest.Manifest, group string, now time.Time) error {
	_, err := g.CallWithin(con, m, group, "", now, 0)
	return err
}

// CallWithin is Call for a request of the call named call that may be held up to hold for its token (06 Held requests). When the call
// would fit within hold, it takes its request ahead of time (the bucket goes into debt, so later calls and polls
// wait behind it, and an urgent poll's claim is kept: the request is due when the bucket would hold the claim and
// one more) and the returned Hold says how long until it is due; Hold.Cancel gives the request back when it
// doesn't run. Otherwise it refuses as Call does and takes nothing.
func (g *Groups) CallWithin(con string, m *manifest.Manifest, group, call string, now time.Time, hold time.Duration) (Hold, error) {
	rg, ok := m.RateGroups[group]
	if !ok || !(rg.RPS > 0) {
		return Hold{}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.bucket(con, group, rg, now)
	floor := b.floor(now)
	need := floor + 1
	var h Hold
	if b.tokens < need {
		wait := b.waitFor(need)
		if wait > hold {
			b.calls.refused(call, wait, now)
			return h, &WaitError{Wait: wait, err: limited(ReasonRateGroup)}
		}
		// Behind an urgent poll's claim, the request is due after the claim: the poll's admission doesn't count it.
		behind := floor > 0
		if behind {
			b.behind++
		}
		h = Hold{Wait: wait, Reason: ReasonRateGroup, undo: func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			b.tokens = math.Min(b.tokens+1, b.burst)
			if behind && b.behind > 0 {
				b.behind--
			}
		}}
	}
	b.tokens--
	b.calls.served(call)
	return h, nil
}

// Background charges one request of a background call as Call does, but only from what is to spare (see Groups).
func (g *Groups) Background(con string, m *manifest.Manifest, group string, now time.Time) error {
	rg, ok := m.RateGroups[group]
	if !ok || !(rg.RPS > 0) {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.bucket(con, group, rg, now)
	wait := max(b.waitFor(b.spare(now)+1), b.backWait())
	var place *groupBucket
	if at, ok := g.places[con]; ok {
		place = g.bucketAt(groupKey{con: "\x01" + at, group: group}, rg, now)
		if _, known := g.shared[con]; !known {
			wait = max(wait, place.backWait())
		}
	}
	if wait > 0 {
		return &WaitError{Wait: wait, err: limited(ReasonRateGroup)}
	}
	b.tokens--
	b.back--
	if place != nil {
		place.back = math.Max(place.back-1, 0)
	}
	return nil
}

// Poll takes the n requests a poll on connection con expects from rate group group of m (at most the poll share
// of the burst) when the calls' reserve is left afterwards. An urgent poll (its source would miss its cap waiting)
// is admitted whenever the bucket holds them, and otherwise claims them (see Groups). A poll not admitted takes
// nothing and reports how long until it would fit, without calls. A group m doesn't declare admits every poll.
func (g *Groups) Poll(con string, m *manifest.Manifest, group string, n float64, urgent bool, now time.Time) (bool, time.Duration) {
	rg, ok := m.RateGroups[group]
	if !ok || !(rg.RPS > 0) {
		return true, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.bucket(con, group, rg, now)
	n = math.Min(math.Max(n, 0), b.share*b.burst)
	reserve := (1 - b.share) * b.burst
	switch {
	case b.tokens-n >= math.Max(reserve, b.floor(now)), urgent && b.tokens+b.behind >= n:
		b.tokens -= n
		if n >= b.want { // a smaller poll leaves a larger one waiting
			b.want = 0
		}
		if urgent && n >= b.claim {
			b.claim, b.behind = 0, 0 // served, unless a larger one waits: calls may use the bucket again
		}
		return true, 0
	case urgent:
		b.claim = math.Max(b.floor(now), n)
		wait := b.waitFor(n - b.behind)
		b.claimUntil = now.Add(wait + claimGrace)
		return false, wait
	}
	wait := b.waitFor(math.Max(reserve, b.floor(now)) + n)
	b.waiting(n, wait, now)
	return false, wait
}

// Debit charges n requests a poll on connection con used beyond what Poll took, but only down to the calls'
// reserve: the rest stays with the poll's own share (package watch), and the bucket never goes into debt.
func (g *Groups) Debit(con string, m *manifest.Manifest, group string, n float64, now time.Time) {
	rg, ok := m.RateGroups[group]
	if !ok || !(rg.RPS > 0) || !(n > 0) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.bucket(con, group, rg, now)
	b.tokens -= math.Min(n, math.Max(b.tokens-math.Max((1-b.share)*b.burst, b.floor(now)), 0))
}
