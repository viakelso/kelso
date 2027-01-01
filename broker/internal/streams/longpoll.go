package streams

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// offsetPlaceholder is the connect query value the stream's resume offset fills.
const offsetPlaceholder = "{cursor.offset}"

// metaOffset prefixes a long-poll stream's stored resume point: "<prefix><con>\x00<stream kind>".
const metaOffset = "streams/offset/"

// resumePoint is a long-poll stream's stored resume point: the next offset to ask for (decimal; "" before the
// first answer) and when the service last answered (unix seconds), so a stream down longer than the service keeps
// updates reports a gap. Owed are the sources that an update up to the offset was dropped for (Host.dropped): the service
// doesn't send it again, so their gap is stored with the offset or a restart would lose both without a word.
type resumePoint struct {
	Offset string   `json:"offset,omitempty"`
	At     int64    `json:"at,omitempty"`
	Owed   []string `json:"owed,omitempty"`
}

func (r *runner) offsetKey() string { return metaOffset + r.key.con + "\x00" + r.key.stream }

func (r *runner) loadOffset() (resumePoint, error) {
	var p resumePoint
	err := r.h.c.State.Store().View(func(tx *store.Tx) error {
		b := tx.Meta(r.offsetKey())
		if len(b) == 0 {
			return nil
		}
		return json.Unmarshal(b, &p)
	})
	return p, err
}

func (r *runner) saveOffset(p resumePoint) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return r.h.c.State.Store().Update(func(tx *store.Tx) error { return tx.PutMeta(r.offsetKey(), b) })
}

// botOf is the bot a long-poll stream consumes for: the connection's account, or the connection itself while no
// account is pinned.
func botOf(account, con string) string {
	if account != "" {
		return account
	}
	return "\x00" + con
}

// runLongPoll holds the stream's request again and again until ctx ends. Updates go to the sources whose targets
// they match, one page per source per answer ({"ok":true,"result":[…its updates…]}); the next offset is stored
// only once every source's batch of the answer is acked, so a crash re-reads the answer.
func (r *runner) runLongPoll(ctx context.Context) {
	pctx, stopPrune := context.WithCancel(ctx)
	pruned := make(chan struct{})
	go func() { defer close(pruned); r.pruneLoop(pctx) }()
	defer func() { stopPrune(); <-pruned }()
	n := 0
	var bot, connector string
	defer func() {
		if bot != "" {
			r.h.reg.releaseBot(connector, bot, r.owner)
		}
	}()
	for ctx.Err() == nil {
		st, ok := r.resolve()
		if !ok {
			return
		}
		conn, m, err := r.connection()
		if err != nil {
			if !r.wait(ctx, RescanEvery, true) {
				return
			}
			continue
		}
		if b := botOf(conn.Account, conn.ID); b != bot || connector != m.Manifest.ID {
			if bot != "" {
				r.h.reg.releaseBot(connector, bot, r.owner)
				bot = ""
			}
			if !r.h.reg.claimBot(m.Manifest.ID, b, r.owner) {
				r.setStatus(watch.StateFailing, ReasonAccountInUse, 0)
				if !r.wait(ctx, RetryRefused, true) {
					return
				}
				continue
			}
			bot, connector = b, m.Manifest.ID
		}
		wait, ok := r.hold(ctx, st, conn.Account, bot, connector)
		if ok {
			n = 0
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if wait == 0 {
			wait = r.backoff(n)
			n++
		}
		if !r.wait(ctx, wait, false) {
			return
		}
	}
}

// hold makes one held request and delivers its answer. ok is false when it failed; wait then says how long to
// wait (0: the next backoff step).
func (r *runner) hold(ctx context.Context, st stream, account, bot, connector string) (time.Duration, bool) {
	conn, m, err := r.connection()
	if err != nil {
		return RescanEvery, false
	}
	rp, err := r.loadOffset()
	if err != nil {
		return 0, false
	}
	r.h.restoreOwed(r.key, rp.Owed)
	now := r.h.c.Clock.Now()
	if rp.At != 0 && now.Sub(time.Unix(rp.At, 0)) > UpdateRetention {
		// Longer down than the service keeps updates: every source has a gap (a long-poll source commits no
		// cursor of its own, so all of them, not only those with one).
		for _, s := range r.sources() {
			r.markGap(s.rec.ID)
		}
	}
	r.up(nil)
	limit := r.limit
	q, ok := holdQuery(st.spec.Connect.Query, rp.Offset, limit)
	if !ok {
		return RetryRefused, false
	}
	u, err := connectTarget(conn, m, st.spec, q)
	if err != nil {
		return RetryRefused, false
	}
	timeout := time.Duration(min(max(st.spec.TimeoutS, 1), 60)) * time.Second
	t0 := now
	r.h.reg.beginHold(connector, bot)
	resp, err := r.h.c.Outbound.Hold(ctx, verify.Call{Grant: r.use(), Record: conn, Manifest: m, Slot: st.slot, For: r.consumers(), Method: st.spec.Connect.Method,
		URL: u.String(), Header: http.Header{}, MaxResponseBytes: watchwire.MaxPageBytes}, timeout)
	interfered := r.h.reg.endHold(connector, bot)
	if r.notPermitted(err) {
		return 0, false
	}
	if err != nil {
		r.lateStatus(rp)
		return 0, false
	}
	defer clearAll(resp.Injected)
	acct := account
	if resp.Account != "" {
		acct = resp.Account
	}
	switch {
	case resp.Status == http.StatusConflict && interfered:
		// The broker's own request (an op on the same route) ended the hold: not the source's failure.
		return MinBackoff, false
	case resp.Status == http.StatusConflict:
		// Another program reads this bot's updates (or a webhook is set): the sources can't be served.
		r.setStatus(watch.StateFailing, ReasonBotTokenInUse, 0)
		return 0, false
	case resp.Status == http.StatusUnauthorized:
		r.setStatus(watch.StateFailing, ReasonUnauthorized, 0)
		return RetryRefused, false
	case resp.Status == http.StatusForbidden:
		r.setStatus(watch.StateFailing, ReasonForbidden, 0)
		return RetryRefused, false
	case resp.Status == http.StatusTooManyRequests:
		r.setStatus(watch.StateDegraded, ReasonRetryAfter, 0)
		return retryAfter(resp), false
	case resp.Status == http.StatusOK && resp.Truncated:
		// An answer over the page limit: ask for fewer updates at once until one fits.
		if cur := currentLimit(st.spec.Connect.Query, limit); cur > 1 {
			r.limit = cur / 2
			return MinBackoff, false
		}
		r.lateStatus(rp)
		return 0, false
	case resp.Status != http.StatusOK:
		r.lateStatus(rp)
		return 0, false
	}
	updates, ok := resultList(resp.Body)
	if !ok {
		r.lateStatus(rp)
		return 0, false
	}
	next, delivered, waiting := r.deliverUpdates(ctx, st, conn, updates, resp.Injected, acct, resp.Status, t0)
	if waiting {
		// An update is for a source applied while the request was held, which the stream hasn't taken up yet:
		// nothing of the answer is confirmed; once the sources change, the service answers it again.
		if !r.wait(ctx, MinBackoff, true) {
			return 0, false
		}
		return 0, true
	}
	r.pendingSince = time.Time{}
	if !delivered {
		r.lateStatus(rp)
		return 0, false
	}
	if r.limit > 0 && len(updates) < r.limit {
		r.limit = 0 // the backlog that needed a smaller limit is through
	}
	if next == "" {
		next = rp.Offset
	}
	if err := r.saveOffset(resumePoint{Offset: next, At: r.h.c.Clock.Now().Unix(), Owed: r.h.owed(r.key)}); err != nil {
		return 0, false
	}
	r.confirmUnmatched(conn)
	r.setStatus("", "", 0)
	r.mu.Lock()
	r.coverLocked()
	r.mu.Unlock()
	return 0, true
}

// lateStatus reports the sources degraded once the stream failed for longer than a chat cap since its last answer,
// with the outage so far as the latency they meet.
func (r *runner) lateStatus(rp resumePoint) {
	if rp.At == 0 {
		r.setStatus(watch.StateDegraded, ReasonBackoff, 0)
		return
	}
	if out := r.h.c.Clock.Now().Sub(time.Unix(rp.At, 0)); out > 30*time.Second {
		r.setStatus(watch.StateDegraded, ReasonBackoff, out)
	}
}

// currentLimit is the update limit a held request asks for: the runner's override, else the query's "limit".
func currentLimit(q map[string]string, override int) int {
	if override > 0 {
		return override
	}
	n, err := strconv.Atoi(q["limit"])
	if err != nil || n < 1 {
		return 100
	}
	return n
}

// holdQuery renders the held request's query: the offset placeholder takes the stored offset (and is left out
// before the first answer); a limit override (> 0) replaces "limit"; any other placeholder can't be rendered.
func holdQuery(q map[string]string, offset string, limit int) (string, bool) {
	v := url.Values{}
	for k, s := range q {
		switch {
		case s == offsetPlaceholder:
			if offset != "" {
				v.Set(k, offset)
			}
		case strings.Contains(s, "{"):
			return "", false
		default:
			v.Set(k, s)
		}
	}
	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}
	return v.Encode(), true
}

// resultList reads a long-poll answer: {"ok": true, "result": [update, …]}.
func resultList(body []byte) ([]json.RawMessage, bool) {
	var a struct {
		OK     bool              `json:"ok"`
		Result []json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &a); err != nil || !a.OK {
		return nil, false
	}
	return a.Result, true
}

// retryAfter reads a 429's wait: the Retry-After header or the body's /parameters/retry_after, at most an hour.
func retryAfter(resp *verify.Response) time.Duration {
	s, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || s <= 0 {
		var b struct {
			Parameters struct {
				RetryAfter int `json:"retry_after"`
			} `json:"parameters"`
		}
		if json.Unmarshal(resp.Body, &b) == nil {
			s = b.Parameters.RetryAfter
		}
	}
	if s <= 0 {
		return MaxBackoff
	}
	return min(time.Duration(s)*time.Second, time.Hour)
}

// deliverUpdates filters an answer's updates, emits each matched source's page (and an empty batch to a source
// with a gap to report and nothing else, so a gap never waits for the source's next update) and waits until every
// batch is committed. It returns the next offset (one past the largest resume value; "" for an empty answer) and
// whether everything was delivered: false keeps the stored offset, so the service answers the same updates again.
// A source that leaves the stream meanwhile no longer holds it: its batch is done (its updates are no one's now).
// waiting is true, and nothing is emitted, when an update (whether a source of the stream matches it or not) matches
// a stored source the stream hasn't taken up yet (r.newSources), within PendingWindow: the caller reads the answer again once the
// sources change, instead of confirming an update the new source would lose.
func (r *runner) deliverUpdates(ctx context.Context, st stream, conn brokerlocal.ConnectionRecord, updates []json.RawMessage, secrets [][]byte, acct string, status int, t0 time.Time) (next string, delivered, waiting bool) {
	var maxID *big.Int
	per := map[string][]json.RawMessage{}
	r.unconfirmed, r.unconfirmedSrcs = nil, nil
	srcs := r.sources() // one snapshot: an update is never matched to a source this answer doesn't deliver to
	// Every update of the answer is kept once it is confirmed (replay.go), with the sources it was delivered to: a
	// source taken up later may match an update another source already got (an account-wide kind beside a per-chat
	// one), so a matched update is kept too, never replayed to a source that had it.
	var cands []map[string]string // the kept updates' stream targets
	var candDocs []any            // the kept updates decoded, for the kinds' own filters (matchUpdate)
	var keep []json.RawMessage
	var keepSent []map[string]bool // per kept update, the sources of this answer it was delivered to
	dropped := 0
	for _, u := range updates {
		if st.spec.Resume != "" {
			// Read apart from the page's own decoding, so an update the filter refuses still moves the offset.
			if v, ok := resumeOf(u, st.spec.Resume); ok && (maxID == nil || v.Cmp(maxID) > 0) {
				maxID = v
			}
		}
		doc, err := pollspec.DecodeMessage(u)
		if err != nil {
			dropped++
			continue
		}
		if ev := st.spec.Events; ev != nil {
			if typ, ok := pollspec.StreamTarget(doc, ev.Pointer); !ok || !containsString(ev.Types, typ) {
				continue
			}
		}
		vals, ok := pollspec.StreamTargets(doc, st.spec.Targets)
		if !ok {
			dropped++
			continue
		}
		to := r.matchUpdate(srcs, conn, vals, doc)
		cands = append(cands, vals)
		candDocs = append(candDocs, doc)
		keep = append(keep, u)
		if len(to) == 0 {
			keepSent = append(keepSent, nil)
			dropped++
			continue
		}
		sent := make(map[string]bool, len(to))
		for _, s := range to {
			per[s.rec.ID] = append(per[s.rec.ID], u)
			sent[s.rec.ID] = true
		}
		keepSent = append(keepSent, sent)
	}
	if len(updates) > 0 && st.spec.Resume != "" && maxID == nil {
		// No update says where the next answer starts: the same answer would come back at once, forever.
		return "", false, false
	}
	var owed map[int][]string
	if len(cands) > 0 {
		var waiting bool
		if waiting, owed = r.awaitsSource(ctx, conn, srcs, cands, candDocs); waiting {
			return "", false, true
		}
	}
	r.dropped(dropped)
	type pending struct {
		t    watch.Ticket
		live context.Context
	}
	var tickets []pending
	for _, s := range srcs {
		list := per[s.rec.ID]
		var pages [][]byte
		if len(list) > 0 {
			page, err := json.Marshal(map[string]any{"ok": true, "result": list})
			if err != nil {
				return "", false, false
			}
			page = r.scan(secrets, page)
			if len(page) > watchwire.MaxPageBytes {
				r.markGap(s.rec.ID) // can't be sent; the offset still moves on, so the source reports the gap
			} else {
				pages = [][]byte{page}
			}
		}
		if len(pages) == 0 && !r.hasGap(s.rec.ID) && !r.h.owesNow(s.rec.ID) {
			// The answer had nothing for this source: its receipt is counted in its poll summary.
			if _, seq, err := r.receipt(ctx, s, acct, status, nil, "ok", "", t0); err == nil {
				r.h.c.Summaries.Count(s.rec.ID, seq)
			}
			continue
		}
		if !r.awaitReplay(ctx, s.rec.ID) { // a replay to a new source goes out before its live batches
			return "", false, false
		}
		l := r.liveOf(s.rec.ID)
		ectx, cancel := context.WithTimeout(l.ctx, EmitTimeout)
		t, err := r.emit(ectx, s, acct, status, pages, t0)
		cancel()
		switch {
		case err == nil:
			tickets = append(tickets, pending{t, l.ctx})
		case l.ctx.Err() != nil && ctx.Err() == nil:
			// The source left: nothing to deliver to it.
		default:
			return "", false, false
		}
	}
	for _, p := range tickets {
		select {
		case <-p.t.Committed():
			continue // acked: a stop arriving now doesn't throw the ack away (select would pick at random)
		default:
		}
		select {
		case <-ctx.Done():
			return "", false, false
		case <-p.t.Committed():
		case <-p.live.Done():
			if ctx.Err() != nil {
				return "", false, false
			}
		}
	}
	if len(keep) > 0 {
		// Kept once the caller has stored the offset (confirmUnmatched), for a source taken up after them.
		now := r.h.c.Clock.Now()
		for i, u := range keep {
			r.unconfirmed = append(r.unconfirmed, recentUpdate{at: now, vals: cands[i], raw: r.scan(secrets, u), acct: acct,
				owed: owed[i], sent: keepSent[i]})
		}
		r.unconfirmedSrcs = srcs
	}
	if maxID == nil {
		return "", true, false
	}
	return maxID.Add(maxID, big.NewInt(1)).String(), true, false
}

// awaitsSource reports whether one of the answer's updates (matched to the runner's sources or not) matches a stored
// source of the stream that srcs (the runner's sources) doesn't hold yet: one applied while the request was held,
// which the host hands the runner at its next reconcile. It stops reporting so once PendingWindow has passed since it
// first did, so a source the runner never takes up can't hold the stream; the updates are then confirmed and kept
// for the source (replay.go), and owed names, per update, the stored sources it matched: should it be dropped from
// the kept updates before they are taken up, each of them reports a gap in its first batch, so the
// loss is not silent.
func (r *runner) awaitsSource(ctx context.Context, conn brokerlocal.ConnectionRecord, srcs []source, updates []map[string]string, docs []any) (waiting bool, owed map[int][]string) {
	now := r.h.c.Clock.Now()
	past := !r.pendingSince.IsZero() && now.Sub(r.pendingSince) > PendingWindow
	want, _ := r.h.desired(ctx)
	var fresh []source
	for _, rec := range want[r.key] {
		if slices.ContainsFunc(srcs, func(s source) bool { return s.rec.ID == rec.ID }) {
			continue
		}
		_, spec, ok := watch.SpecOf(r.h.c.State.Manifests(), conn, rec.Kind)
		if !ok {
			continue
		}
		args, err := watch.DecodeArgs(rec.Args)
		if err != nil {
			continue
		}
		fresh = append(fresh, source{rec: rec, op: spec.Op, args: args, sm: spec.StreamMatch})
	}
	if len(fresh) == 0 {
		return false, nil
	}
	for i, vals := range updates {
		to := r.matchUpdate(fresh, conn, vals, docs[i])
		if len(to) == 0 {
			continue
		}
		if !past {
			if r.pendingSince.IsZero() {
				r.pendingSince = now
			}
			r.heldBack.Add(1)
			return true, nil
		}
		if owed == nil {
			owed = map[int][]string{}
		}
		for _, s := range to {
			owed[i] = append(owed[i], s.rec.ID)
		}
	}
	if owed != nil {
		r.h.c.Log.Warn("streams: updates for a source the stream didn't take up within the window were confirmed; they are kept for it a while")
	}
	return false, owed
}

// resumeOf reads an update's resume value (a non-negative integer) at ptr, with a plain decoder.
func resumeOf(raw json.RawMessage, ptr string) (*big.Int, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil {
		return nil, false
	}
	id, ok := pollspec.StreamTarget(doc, ptr)
	if !ok {
		return nil, false
	}
	v, ok := new(big.Int).SetString(id, 10)
	return v, ok && v.Sign() >= 0
}
