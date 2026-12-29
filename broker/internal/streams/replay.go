package streams

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// A long-poll stream confirms what it reads (Telegram's offset), so an update is gone from the service once its answer
// is confirmed. A watch's source reaches the broker a moment after the watch is created (the gateway proposes it, the
// broker stores it, the stream takes it up), and a message sent in that moment would be lost: a poll source's first
// poll reads start_s back and finds it, a stream source can't. So the runner keeps the updates it confirmed for
// ReplayWindow (at most ReplayMax of them, ReplayBytes in all; pruneLoop drops them when their window ends, even on a
// quiet bot, and zeroes their bytes), each with the sources it was delivered to, and every source the stream takes up
// within an update's window gets the kept updates that match it (target and ceiling, as live updates) and it didn't
// get, once, as its first batch. A matched update is kept too: a source taken up later may match an update another
// source already got (an account-wide kind beside a per-chat one, or a second watch of a chat). The replay is
// registered in the same critical section that adds the source, so deliverUpdates, which waits for it, can't send a
// live batch of the source before it.

const (
	// ReplayWindow is how long a long-poll stream keeps an update no source matched, for a source taken up later.
	ReplayWindow = time.Minute
	// ReplayMax and ReplayBytes bound what it keeps; the oldest go first.
	ReplayMax   = 1000
	ReplayBytes = 4 << 20
)

// recentUpdate is a confirmed long-poll update, kept for ReplayWindow.
type recentUpdate struct {
	at   time.Time
	vals map[string]string
	raw  json.RawMessage // leak-scanned, as a page carries it
	acct string
	owed []string        // stored sources not taken up yet that it matched: a gap for each it is dropped unreplayed to
	sent map[string]bool // sources it was delivered or replayed to
}

// replayJob is a replay planned under r.mu and started once it is released.
type replayJob struct {
	s          source
	page       []byte // nil: the matched updates don't fit a page (a gap instead)
	n          int
	acct       string
	at         time.Time // when the stream took the source up: the receipt's read time
	prev, done chan struct{}
}

// confirmUnmatched keeps the confirmed answer's updates, and replays them at once to a
// source the stream took up while the answer was delivered (it wasn't in the answer's snapshot, and the replays
// planned when it was taken up didn't have them yet). It runs on the runner's goroutine, before its next answer.
func (r *runner) confirmUnmatched(conn brokerlocal.ConnectionRecord) {
	ups, snap := r.unconfirmed, r.unconfirmedSrcs
	r.unconfirmed, r.unconfirmedSrcs = nil, nil
	if len(ups) == 0 {
		return
	}
	r.mu.Lock()
	r.recent = append(r.recent, ups...)
	lost := r.pruneRecentLocked()
	var added []source
	for _, s := range r.srcs {
		if !slices.ContainsFunc(snap, func(o source) bool { return o.rec.ID == s.rec.ID }) {
			added = append(added, s)
		}
	}
	jobs := r.planReplaysLocked(conn, added)
	r.mu.Unlock()
	r.kept()
	r.startReplays(lost, jobs)
}

// pruneRecentLocked drops the kept updates past ReplayWindow or over the bounds, oldest first, zeroes their bytes and
// returns the sources owed one of them that didn't get it (they report a gap: markGap, once r.mu is released).
func (r *runner) pruneRecentLocked() (lost []string) {
	cut := r.h.c.Clock.Now().Add(-ReplayWindow)
	i := 0
	for i < len(r.recent) && r.recent[i].at.Before(cut) {
		i++
	}
	n := 0
	for _, u := range r.recent[i:] {
		n += len(u.raw)
	}
	for i < len(r.recent) && (len(r.recent)-i > ReplayMax || n > ReplayBytes) {
		n -= len(r.recent[i].raw)
		i++
	}
	for _, u := range r.recent[:i] {
		for _, id := range u.owed {
			if !u.sent[id] {
				lost = append(lost, id)
			}
		}
		clear(u.raw) // a page built from it was copied (json.Marshal); nothing else holds it
	}
	r.recent = slices.Delete(r.recent, 0, i)
	return lost
}

// planReplaysLocked plans, for each source in added, the replay of the kept updates that match it and weren't
// replayed to it yet, and registers it (r.replays) so deliverUpdates waits for it. The caller holds r.mu and starts
// the jobs (startReplays) once it is released.
func (r *runner) planReplaysLocked(conn brokerlocal.ConnectionRecord, added []source) []replayJob {
	var jobs []replayJob
	now := r.h.c.Clock.Now()
	for _, s := range added {
		var list []json.RawMessage
		acct := ""
		for i := range r.recent {
			u := &r.recent[i]
			if u.sent[s.rec.ID] || !r.replayMatches(s, conn, u) {
				continue
			}
			if u.sent == nil {
				u.sent = map[string]bool{}
			}
			u.sent[s.rec.ID] = true
			list = append(list, u.raw)
			acct = u.acct
		}
		if len(list) == 0 {
			continue
		}
		page, err := json.Marshal(map[string]any{"ok": true, "result": list})
		if err != nil || len(page) > watchwire.MaxPageBytes {
			page = nil
		}
		done := make(chan struct{})
		prev := r.replays[s.rec.ID] // a replay already planned for it goes first
		r.replays[s.rec.ID] = done
		jobs = append(jobs, replayJob{s: s, page: page, n: len(list), acct: acct, at: now, prev: prev, done: done})
	}
	return jobs
}

// replayMatches reports whether a kept update is for a source, as deliverUpdates would have matched it: a source
// whose kind has a stream match of its own reads the update itself (its filter, its targets), so the kept bytes
// are decoded again for it.
func (r *runner) replayMatches(s source, conn brokerlocal.ConnectionRecord, u *recentUpdate) bool {
	if s.sm == nil {
		return len(r.match([]source{s}, conn, u.vals)) > 0
	}
	doc, err := pollspec.DecodeMessage(u.raw)
	return err == nil && len(r.matchUpdate([]source{s}, conn, u.vals, doc)) > 0
}

// startReplays marks the lost sources' gaps and starts the planned replays.
func (r *runner) startReplays(lost []string, jobs []replayJob) {
	for _, id := range lost {
		r.markGap(id)
	}
	for _, j := range jobs {
		go r.replay(j)
	}
}

// replay emits a source's kept updates as one batch, after the replay before it (prev, if any), and waits for it to
// be committed (or the source to leave). Its receipt is timed when the stream took the source up (the updates were
// read before the source existed; design 23) and names the account of the newest of them.
func (r *runner) replay(j replayJob) {
	defer close(j.done)
	if j.prev != nil {
		<-j.prev
	}
	if j.page == nil {
		r.markGap(j.s.rec.ID) // can't be sent: the source's next batch reports the loss
		return
	}
	r.replayed.Add(int64(j.n))
	l := r.liveOf(j.s.rec.ID)
	ctx, cancel := context.WithTimeout(l.ctx, EmitTimeout)
	defer cancel()
	t, err := r.emit(ctx, j.s, j.acct, 200, [][]byte{j.page}, j.at)
	if err != nil {
		return // emit marked the gap
	}
	select {
	case <-t.Committed():
	case <-l.ctx.Done():
	}
}

// awaitReplay waits until a source's replay (if one runs) is done, so its live batches come after it.
func (r *runner) awaitReplay(ctx context.Context, id string) bool {
	r.mu.Lock()
	done := r.replays[id]
	r.mu.Unlock()
	if done == nil {
		return true
	}
	select {
	case <-done:
		r.mu.Lock()
		if r.replays[id] == done {
			delete(r.replays, id)
		}
		r.mu.Unlock()
		return true
	case <-ctx.Done():
		return false
	}
}

// kept wakes pruneLoop: there is something to drop when its window ends.
func (r *runner) kept() {
	select {
	case r.keptCh <- struct{}{}:
	default:
	}
}

// pruneLoop drops kept updates when their window ends, so a quiet bot's kept messages don't outlive ReplayWindow.
// It sleeps on the host's clock until the oldest kept update's window ends, or until one is kept.
func (r *runner) pruneLoop(ctx context.Context) {
	for {
		r.mu.Lock()
		lost := r.pruneRecentLocked()
		var next time.Duration
		kept := len(r.recent) > 0
		if kept {
			next = r.recent[0].at.Add(ReplayWindow).Sub(r.h.c.Clock.Now()) + time.Millisecond
		}
		r.mu.Unlock()
		r.startReplays(lost, nil)
		if kept && next <= 0 {
			continue // the clock moved past the oldest window since the prune: prune again
		}
		if !kept {
			select {
			case <-ctx.Done():
				return
			case <-r.keptCh:
			}
			continue
		}
		t := r.h.c.Clock.NewTimer(next)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}
}
