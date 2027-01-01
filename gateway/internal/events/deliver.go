package events

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/aead"
)

// connectionStateType is the system event about one connection's state (admin.SystemConnectionState). Its audience
// (core.Audience.Reach) is chosen per subscription owner when it is queued; the reader is checked at delivery.
const connectionStateType = "connection.state.changed"

// connectionGrantedType is the system event about a connection that joined an app's grant
// (apps.SystemConnectionGranted); its reader is checked like connectionStateType's.
const connectionGrantedType = "connection.granted"

// connectionEventAllowed reports whether reader p may receive an event about one connection
// (connection.state.changed, connection.granted): it holds a scope that
// lists connections (GET /v1/connections: catalog:read, ops:read or audit:read) and sees the event's connection there
// (tokens.Seen). A body that doesn't parse is refused.
func connectionEventAllowed(ctx context.Context, q *store.Queries, p core.Principal, body []byte) (bool, error) {
	if !p.HasScope(core.ScopeCatalogRead) && !p.HasScope(core.ScopeOpsRead) && !p.HasScope(core.ScopeAuditRead) {
		return false, nil
	}
	var ev struct {
		Data struct {
			Connection string `json:"connection"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &ev) != nil || ev.Data.Connection == "" {
		return false, nil
	}
	id, scope := ev.Data.Connection, ""
	rows, err := q.ConnectionGet(ctx, string(p.Workspace), id)
	if err != nil {
		return false, err
	}
	for _, c := range rows {
		if c.ID == id { // never one whose label is this id
			scope = c.Scope
		}
	}
	seen, err := tokens.SeenBy(ctx, q, p, []string{id})
	return seen.Has(id, scope), err
}

// item is one delivered event with its position and cursor.
type item struct {
	id     string
	pos    uint64
	cursor string
	body   json.RawMessage
	taint  core.Taint
}

// readFrom says where a delivery starts: after a client cursor, after a known position (a stream), or after the
// last acked position (the oldest unacked event; redelivery after a crash).
type readFrom struct {
	cursor string
	pos    *uint64
	// begun is when the reader began to prepare this delivery. Past Recheck it ends with errOutdated and has changed nothing.
	// Zero: however long it takes.
	begun time.Time
	// few ends the delivery before the second source that the policy has to be asked about. After a preparation that took too
	// long or failed, the next one is made so: a source that always takes long holds up no event queued before its own.
	few bool
}

// errOutdated ends a delivery that took too long to prepare: the policy's first answers in it are too old to go by.
var errOutdated = errors.New("events: prepared for too long")

// taintRank orders taints; an unknown value ranks highest (fails closed).
func taintRank(t core.Taint) int {
	switch t {
	case core.TaintNone, "":
		return 0
	case core.TaintBase:
		return 1
	default:
		return 2
	}
}

func maxTaintOf(a, b core.Taint) core.Taint {
	if taintRank(b) > taintRank(a) {
		if taintRank(b) == 2 {
			return core.TaintHigh
		}
		return b
	}
	return a
}

// deliver prepares up to limit events of a subscription for its owner in one transaction (23 Pull and long-poll;
// Who sees what). They are delivered, and counted, by handOut:
//
//   - events delivered MaxDeliveries times already go to the dead letters (subscription.dead_lettered);
//   - a system event addressed to admins goes only to a reader holding its scope, and is dropped otherwise;
//   - a source event goes only when DeliveryPolicy allows it now. One that it holds back stays queued, out of the way of
//     what comes after it, and goes to the end of the queue once a reader may have it; one that it refuses is dropped and
//     counted in the audit; without a DeliveryPolicy it stays queued, undelivered;
//   - an approval event that reached an app's approval inbox (visibility scope approvals:read_all) goes only to a
//     reader that sees the approval now (QueueConfig.Approvals: GET's rule, the app's setting included), and is
//     dropped otherwise;
//   - connection.state.changed and connection.granted not addressed to admins go only to a reader that finds the
//     connection in its list (catalog:read, ops:read or audit:read, and tokens.Seen, its token's connection limits
//     included: a narrowed token shares its client's subscriptions), and are dropped otherwise;
//   - the rest is decrypted with its taint, for the last delivery boundary.
//
// Preparation changes no reader session or read reference. handOut marks only what it selects, using the last checked
// principal. epoch, when not 0, is the stream's: a newer stream makes the call fail with core.ErrStreamReplaced.
func (s *Queue) deliver(ctx context.Context, p core.Principal, id core.SubscriptionID,
	from readFrom, limit int, epoch int64) (items []item, more bool, back []core.HeldBack, err error) {
	may := verdicts{}
	for {
		items, more, err = s.deliverTx(ctx, p, id, from, limit, epoch, may)
		var ask *undecided
		if !errors.As(err, &ask) {
			break
		}
		if from.few {
			ask.sources = ask.sources[:1]
		}
		for _, src := range ask.sources {
			v, err := s.cfg.Delivery.Deliverable(ctx, p, id, src)
			if ke, ok := errors.AsType[*kelso.Error](err); ok && ke.Code == problem.ProviderRule {
				may[src] = verdict{is: Hold, why: ke}
				continue
			}
			may[src] = verdict{is: v, err: err}
		}
	}
	if err != nil {
		return nil, false, nil, err
	}
	return items, more, may.heldBack(), nil
}

// verdicts are the DeliveryPolicy's answers of one deliver call, by source.
type verdicts map[core.SourceID]verdict

type verdict struct {
	is  Verdict
	err error        // fails the read only when the scan reaches an event of the source
	why *kelso.Error // why it is held, when the reader is to hear it
}

// heldBack are the sources held for a reason that the reader is to hear. The policy was asked about them because events of them
// are queued.
func (vs verdicts) heldBack() []core.HeldBack {
	var back []core.HeldBack
	for src, v := range vs {
		if v.why != nil {
			back = append(back, core.HeldBack{Source: src, Code: v.why.Code, Detail: v.why.Detail})
		}
	}
	slices.SortFunc(back, func(a, b core.HeldBack) int { return strings.Compare(string(a.Source), string(b.Source)) })
	return back
}

// undecided ends deliverTx when it reaches a source event with no verdict yet; it has written nothing by then. The
// policy is asked with no transaction open: it reads the database through transactions of its own, and describing
// the read op may send a lookup to the service, whose audit entry must stand whatever becomes of this read and which
// must not run while the subscription is locked.
type undecided struct{ sources []core.SourceID }

func (*undecided) Error() string { return "events: delivery policy not asked yet" }

// deliverTx is one attempt of deliver in one transaction, with the policy answers known so far.
func (s *Queue) deliverTx(ctx context.Context, p core.Principal, id core.SubscriptionID, from readFrom, limit int,
	epoch int64, may verdicts) (items []item, more bool, err error) {
	wsp := p.Workspace
	another := false // than before read it, and could take its watches
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		items, more, another = nil, false, false
		rows, err := q.SubGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0]) {
			return subNotFound()
		}
		r := rows[0]
		if epoch != 0 && r.StreamEpoch != epoch {
			return core.ErrStreamReplaced
		}
		ck, err := s.cursorKeysFor(ctx, q, wsp, id)
		if err != nil {
			return err
		}
		defer ck.clear()
		// The oldest unacked: below acked_through only events scoped to a scope the acking reader lacked are left.
		var start uint64
		switch {
		case from.cursor != "":
			pos, _, err := ck.parse(from.cursor) // reading after a replaced stream's cursor is fine; acking isn't
			if err != nil {
				return err
			}
			if pos > uint64(r.DeliveredThrough) { //nolint:gosec // CHECK >= 0
				return kelso.New(problem.CursorInvalid, "")
			}
			start = pos
		case from.pos != nil:
			start = *from.pos
		}
		if err := s.deliverRows(ctx, q, p, r, ck, epoch, start, from, limit, may, &items, &more); err != nil {
			return err
		}
		if !from.begun.IsZero() && s.outdated(from.begun) {
			return errOutdated
		}
		if another = p.Family != "" && (r.ReadBy == nil || *r.ReadBy != string(p.Family)) && mayOwn(p) == nil; another {
			return q.SubSetReadBy(ctx, string(p.Family), string(wsp), string(id))
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if another && s.cfg.Reader != nil {
		s.cfg.Reader(wsp)
	}
	return items, more, nil
}

// handOut counts and records only selected deliveries, then marks the last checked reader's session before returning them.
// A failed mark hands out nothing and takes back the count. It
// has no longer than AccessTimeout, and not past the time for which what was prepared since begun is good: then it ends with
// errOutdated, and the events are to be prepared again. For a reader that is asked for its access again (rd) it ends with the
// token too, since that check came before the wait for the rows.
//
// That time doesn't cut off the commit: whether the count stands would be unknown then, and the event, prepared again, would be
// counted twice. So the commit has AccessTimeout more, and a count that it made too late is taken back, as best it can: another
// reader that comes in between still sees it, and at the very last delivery may end the event.
func (s *Queue) handOut(ctx context.Context, p core.Principal, sess core.SessionID, id core.SubscriptionID, items []item, epoch int64,
	begun time.Time, rd *reader) ([]item, error) {
	wsp := p.Workspace
	pos := make([]int64, len(items))
	for i, it := range items {
		pos[i] = int64(it.pos) //nolint:gosec // CHECK >= 1
	}
	most, late := s.cfg.AccessTimeout, error(kelso.New(problem.Transient, ""))
	if !begun.IsZero() {
		if left := s.cfg.Recheck - time.Since(begun); left < most {
			most, late = left, errOutdated
		}
	}
	if rd != nil && !rd.p.TokenExpiresAt.IsZero() {
		if left := rd.p.TokenExpiresAt.Sub(s.now()); left < most {
			most, late = left, kelso.New(problem.Unauthenticated, "expired")
		}
	}
	hctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	tctx, end := context.WithTimeout(ctx, most+s.cfg.AccessTimeout)
	defer end()
	inTime := context.AfterFunc(hctx, end)
	var out []int64
	var selected []item
	err := s.tx(tctx, wsp, func(q *store.Queries) (err error) {
		out, err = q.EventHandOut(tctx, store.EventHandOutParams{WorkspaceID: string(wsp), SubscriptionID: string(id),
			Positions: pos, Epoch: epoch, Max: int32(s.lim.MaxDeliveries)}) //nolint:gosec // a small limit
		if err != nil {
			return err
		}
		selected = slices.DeleteFunc(slices.Clone(items), func(it item) bool { return !slices.Contains(out, int64(it.pos)) }) //nolint:gosec // CHECK >= 1
		if err := s.recordReadTaints(tctx, q, p, selected); err != nil {
			return err
		}
		if !inTime() {
			return context.DeadlineExceeded
		}
		return nil // from here on hctx ends nothing
	})
	tooLate := hctx.Err() != nil && ctx.Err() == nil
	switch {
	case err != nil && tooLate:
		return nil, late // not wrapped: a caller takes an expired deadline for its own
	case err != nil:
		return nil, err
	}
	items = selected
	if tooLate {
		s.takeBack(context.WithoutCancel(ctx), wsp, id, items)
		return nil, late
	}
	raise := core.TaintNone
	for _, it := range items {
		raise = maxTaintOf(raise, it.taint)
	}
	if sess != "" && s.cfg.Taints != nil && raise != core.TaintNone {
		if err := s.cfg.Taints.RaiseTo(hctx, wsp, sess, raise); err != nil {
			// A caller that ended while marking still gets a bounded attempt to undo its undelivered count.
			s.takeBack(context.WithoutCancel(ctx), wsp, id, items)
			if hctx.Err() != nil && ctx.Err() == nil {
				return nil, late
			}
			return nil, queueInternal("raise reader session", err)
		}
	}
	if deadline, _ := hctx.Deadline(); hctx.Err() != nil || !time.Now().Before(deadline) {
		s.takeBack(context.WithoutCancel(ctx), wsp, id, items)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, late
	}
	return items, nil
}

// takeBack undoes the count of items, which didn't go out. If it fails they stay used up, as when the gateway dies before sending.
func (s *Queue) takeBack(ctx context.Context, wsp core.WorkspaceID, id core.SubscriptionID, items []item) {
	if len(items) == 0 {
		return
	}
	evs := make([]string, len(items))
	for i, it := range items {
		evs[i] = it.id
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.AccessTimeout)
	defer cancel()
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		return q.EventTakeBack(ctx, string(wsp), evs, string(id))
	}); err != nil {
		s.cfg.Log.WarnContext(ctx, "events: a delivery that didn't go out stays counted", "subscription", string(id), "err", err.Error())
	}
}

// deliverRows is deliver's work inside the transaction, with the subscription row locked.
func (s *Queue) deliverRows(ctx context.Context, q *store.Queries, p core.Principal, r store.Subscription,
	ck *cursorKeys, epoch int64, start uint64, from readFrom, limit int, may verdicts, items *[]item, more *bool) error {
	wsp, id := p.Workspace, core.SubscriptionID(r.ID)
	now := s.now()
	var (
		dek     []byte
		dropped []int64
		held    []int64
		dead    []store.EventPageRow
		denied  = map[string]int{} // per source
		kept    []lost             // withheld from every reader
	)
	defer func() { clear(dek) }()
	scan := start
	budget := 4*limit + 16      // rows looked at per call, dropped ones included
	bytes := s.lim.MaxPageBytes // plaintext bytes per call: the first event comes however large
	exhausted, looked := false, false
scanLoop:
	for len(*items) < limit && budget > 0 && bytes > 0 {
		want := limit - len(*items) + 1
		pageMax := bytes
		page, err := q.EventPage(ctx, store.EventPageParams{WorkspaceID: string(wsp), SubscriptionID: string(id),
			After: int64(scan), Now: now, Lim: int32(want), MaxBytes: pageMax, //nolint:gosec // bounded
			SystemOnly: s.cfg.Delivery == nil, Scopes: scopesOf(p)})
		if err != nil {
			return err
		}
		var pageBytes int64
		for _, e := range page {
			pageBytes += int64(e.BodyBytes)
		}
		for i, e := range page {
			if len(*items) == limit {
				*more = true
				break scanLoop
			}
			if bytes <= 0 { // the rest of the page is past the byte bound
				break scanLoop
			}
			budget--
			bytes -= int64(e.BodyBytes)
			scan = uint64(e.Position) //nolint:gosec // CHECK >= 1
			switch {
			case int(e.Deliveries) >= s.lim.MaxDeliveries:
				dead = append(dead, e)
				continue
			case e.VisibilityScope != nil && !p.HasScope(*e.VisibilityScope):
				continue // EventPage skips them already: they stay queued for a reader with the scope
			case e.SourceID != nil:
				if s.cfg.Delivery == nil { // EventPage skips them already (SystemOnly)
					continue
				}
				v, seen := may[core.SourceID(*e.SourceID)]
				if !seen {
					if from.few && len(*items)+len(dropped)+len(held)+len(dead) > 0 {
						*more = true
						break scanLoop
					}
					return &undecided{sources: s.undecidedIn(p, page[i:], may)}
				}
				if v.is != Withhold && v.err != nil {
					return queueInternal("delivery policy", v.err)
				}
				switch v.is {
				case Allow:
				case Withhold:
					kept = append(kept, lost{typ: e.Type, src: e.SourceID, at: e.CreatedAt, why: consents.Withheld(v.err)})
					dropped = append(dropped, e.Position)
					continue
				case Refuse:
					denied[*e.SourceID]++
					dropped = append(dropped, e.Position)
					continue
				default:
					held = append(held, e.Position)
					continue
				}
			}
			if dek == nil {
				var err error
				if dek, err = s.openSubKey(ctx, q, wsp, r); err != nil {
					return err
				}
			}
			body, err := aead.OpenWithKey(dek, e.BodyEnc, eventAAD(wsp, id, e.EventID))
			if err != nil {
				// A row that doesn't open (tampered or moved) can never be delivered: dead-letter it, never loop on it.
				s.cfg.Log.Error("events: queued event does not open", "subscription", r.ID, "event", e.EventID)
				dead = append(dead, e)
				continue
			}
			if (e.Type == connectionStateType || e.Type == connectionGrantedType) && e.VisibilityScope == nil {
				ok, err := connectionEventAllowed(ctx, q, p, body)
				if err != nil {
					return err
				}
				if !ok {
					dropped = append(dropped, e.Position) // never this reader's: it may not see the connection
					continue
				}
			}
			if e.VisibilityScope != nil && *e.VisibilityScope == core.ScopeApprovalsReadAll {
				ok, err := s.inboxVisible(ctx, q, p, body)
				if err != nil {
					return err
				}
				if !ok {
					dropped = append(dropped, e.Position) // not this reader's approval, or its app lost the setting
					continue
				}
			}
			*items = append(*items, item{id: e.EventID, pos: uint64(e.Position), cursor: ck.format(uint64(e.Position), epoch), //nolint:gosec // >= 1
				body: json.RawMessage(body), taint: core.Taint(e.Taint)})
		}
		if len(page) < want {
			// Short because the queue ends, unless the byte bound cut it (then EventCountAfter tells).
			exhausted = pageBytes < pageMax
			if !exhausted || looked || s.cfg.Delivery == nil {
				break
			}
			// At the end of the queue: what an earlier read held back comes after it.
			looked = true
			free, err := s.releaseHeld(ctx, q, r, from.few && len(*items)+len(dropped)+len(held)+len(dead) > 0, may, denied, &kept, more)
			if err != nil {
				return err
			}
			if !free {
				break
			}
			exhausted = false
		}
	}
	if !*more && !exhausted {
		n, err := q.EventCountAfter(ctx, store.EventCountAfterParams{WorkspaceID: string(wsp), SubscriptionID: string(id),
			After: int64(scan), Now: now, SystemOnly: s.cfg.Delivery == nil, Scopes: scopesOf(p)}) //nolint:gosec // bounded
		if err != nil {
			return err
		}
		*more = n > 0
	}
	if err := s.deadLetter(ctx, q, wsp, r, dead, now); err != nil {
		return err
	}
	if len(held) > 0 {
		if err := q.EventHold(ctx, string(wsp), r.ID, held); err != nil {
			return err
		}
	}
	if len(dropped) > 0 {
		if err := q.EventDeletePositions(ctx, string(wsp), r.ID, dropped); err != nil {
			return err
		}
	}
	if len(kept) > 0 {
		if err := s.gap(ctx, q, wsp, r, dek, kept, gapWithheld, now); err != nil {
			return err
		}
		*more = true // the gap
	}
	if n := sumCounts(denied); n > 0 {
		srcs := make([]string, 0, len(denied))
		for src := range denied {
			srcs = append(srcs, src)
		}
		if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
			Event: core.EventSubscriptionDeadLetter, Time: now, Fields: map[string]any{
				"subscription": r.ID, "reason": "policy_denied", "dropped": n, "sources": sortedStrings(srcs),
			}}); err != nil {
			return err
		}
	}

	return nil
}

// releaseHeld puts the events that earlier reads held back, and that this reader may have now, at the end of the queue, and drops
// those that nobody gets any more. It reports whether some may be read now. A source with no verdict yet ends the read, to
// ask; with later it is left to the next read (more). One whose check fails stays held.
func (s *Queue) releaseHeld(ctx context.Context, q *store.Queries, r store.Subscription, later bool, may verdicts, denied map[string]int, kept *[]lost,
	more *bool) (bool, error) {
	rows, err := q.EventHeldSources(ctx, r.WorkspaceID, r.ID)
	if err != nil {
		return false, err
	}
	var ask []core.SourceID
	var free, gone []string
	n := 0
	for _, h := range rows {
		switch v, seen := may[core.SourceID(h.SourceID)]; {
		case !seen:
			ask = append(ask, core.SourceID(h.SourceID))
		case v.is == Withhold:
			gone = append(gone, h.SourceID)
			for i := range h.N {
				l := lost{src: &h.SourceID, at: h.FirstAt, why: consents.Withheld(v.err)}
				if i > 0 {
					l.at = h.LastAt
				}
				*kept = append(*kept, l)
			}
		case v.err != nil:
		case v.is == Allow:
			free, n = append(free, h.SourceID), n+int(h.N)
		case v.is == Refuse:
			gone = append(gone, h.SourceID)
			denied[h.SourceID] += int(h.N)
		}
	}
	if len(ask) > 0 {
		if later {
			*more = true
			return false, nil
		}
		return false, &undecided{sources: ask}
	}
	if len(gone) > 0 {
		if err := q.EventDropHeld(ctx, r.WorkspaceID, r.ID, gone); err != nil {
			return false, err
		}
	}
	if len(free) == 0 {
		return false, nil
	}
	first, err := q.SubReserve(ctx, int64(n), r.WorkspaceID, r.ID)
	if err != nil {
		return false, err
	}
	return true, q.EventRelease(ctx, first, r.WorkspaceID, r.ID, free)
}

// undecidedIn returns the sources of page's deliverable events that have no verdict yet, each once.
func (s *Queue) undecidedIn(p core.Principal, page []store.EventPageRow, may verdicts) []core.SourceID {
	var out []core.SourceID
	for _, e := range page {
		if e.SourceID == nil || int(e.Deliveries) >= s.lim.MaxDeliveries ||
			(e.VisibilityScope != nil && !p.HasScope(*e.VisibilityScope)) {
			continue // the scan never asks about it
		}
		src := core.SourceID(*e.SourceID)
		if _, seen := may[src]; !seen && !slices.Contains(out, src) {
			out = append(out, src)
		}
	}
	return out
}

func sumCounts(m map[string]int) int {
	n := 0
	for _, c := range m {
		n += c
	}
	return n
}

// deadLetter moves events out of the queue into the dead letters (metadata only) with one audit entry each.
func (s *Queue) deadLetter(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription,
	dead []store.EventPageRow, now time.Time) error {
	if len(dead) == 0 {
		return nil
	}
	exp := now.Add(time.Duration(r.TtlS) * time.Second)
	pos := make([]int64, 0, len(dead))
	for _, e := range dead {
		pos = append(pos, e.Position)
		if err := q.DeadLetterInsert(ctx, store.DeadLetterInsertParams{WorkspaceID: string(wsp), SubscriptionID: r.ID,
			EventID: e.EventID, Type: e.Type, SourceID: e.SourceID, Deliveries: e.Deliveries, Now: now,
			ExpiresAt: exp}); err != nil {
			return err
		}
		f := map[string]any{"subscription": r.ID, "event_id": e.EventID, "type": e.Type,
			"deliveries": int(e.Deliveries)}
		if e.SourceID != nil {
			f["source"] = *e.SourceID
		}
		if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
			Event: core.EventSubscriptionDeadLetter, Time: now, Fields: f}); err != nil {
			return err
		}
	}
	return q.EventDeletePositions(ctx, string(wsp), r.ID, pos)
}

// Read implements core.SubscriptionStore. limit is clamped to 1..MaxReadLimit (0: DefaultReadLimit) and wait to
// MaxWait. A waiting read holds a long-poll slot of the caller's owner and workspace (limit_exceeded long_polls) but
// no database connection while it waits. A waiting read is checked like a stream: before each further read of the queue,
// and before it answers events. Events that took longer than Recheck to prepare are prepared again, fewer at a time; if
// even those took too long and the wait is over, the answer has none and says that there are more. Only what is answered
// counts as delivered.
func (s *Queue) Read(ctx context.Context, p core.Principal, id core.SubscriptionID, after string, limit int,
	wait time.Duration) (core.EventPage, error) {
	switch {
	case limit <= 0:
		limit = DefaultReadLimit
	case limit > MaxReadLimit:
		limit = MaxReadLimit
	}
	wait = min(max(wait, 0), MaxWait)
	sess, err := s.deliverySession(ctx, p)
	if err != nil {
		return core.EventPage{}, err
	}
	if wait > 0 {
		release, err := s.acquirePoll(p)
		if err != nil {
			return core.EventPage{}, err
		}
		defer release()
	}
	var rd *reader
	if wait > 0 {
		if rd, err = s.newReader(p); err != nil {
			return core.EventPage{}, err
		}
		defer rd.Close()
	}
	w := s.hub.watch(p.Workspace, id)
	defer w.done()
	deadline, few := time.Now().Add(wait), false
	for {
		ch, from := w.c(), readFrom{cursor: after, few: few}
		if rd != nil {
			from.begun = time.Now()
		}
		items, more, back, err := s.deliver(ctx, p, id, from, limit, 0)
		old := errors.Is(err, errOutdated)
		if err != nil && !old {
			return core.EventPage{}, err
		}
		if rd != nil && (old || len(items) > 0) {
			if p, sess, err = rd.allowed(ctx); err != nil {
				return core.EventPage{}, err
			}
			old = old || s.outdated(from.begun)
		}
		if !old && len(items) > 0 {
			items, err = s.handOut(ctx, p, sess, id, items, 0, from.begun, rd)
			switch old = errors.Is(err, errOutdated); {
			case err != nil && !old:
				return core.EventPage{}, err
			case !old && len(items) == 0: // other readers got or acked them all meanwhile
				continue
			}
		}
		left := time.Until(deadline)
		if old {
			if left > 0 || !few {
				few = true
				continue
			}
			items, more = nil, true
		}
		if len(items) > 0 || left <= 0 {
			page := core.EventPage{Events: make([]json.RawMessage, len(items)), More: more, HeldBack: back}
			for i, it := range items {
				page.Events[i] = it.body
			}
			if len(items) > 0 {
				page.Cursor = items[len(items)-1].cursor
			}
			return page, nil
		}
		if !more { // else the events before were all dropped
			if err := rd.Wait(ctx, ch, left); err != nil {
				return core.EventPage{}, err
			}
		}
		if p, sess, err = rd.allowed(ctx); err != nil {
			return core.EventPage{}, err
		}
	}
}

// Ack implements core.SubscriptionStore: every event up to the cursor is deleted (cumulative). A cursor beyond the
// last delivered position is cursor_invalid; one at or before the last ack changes nothing. A cursor an SSE stream
// handed out acks only while that stream is the subscription's current one: after a newer stream replaced it, the
// ack is a conflict (stream_replaced).
func (s *Queue) Ack(ctx context.Context, p core.Principal, id core.SubscriptionID, cursor string) error {
	return s.ack(ctx, p, id, cursor, 0, false)
}

// ack is Ack for the stream of epoch (0: none); takeover (a stream opened with ack=on_resume) accepts a cursor of
// the stream being replaced.
func (s *Queue) ack(ctx context.Context, p core.Principal, id core.SubscriptionID, cursor string, epoch int64,
	takeover bool) error {
	wsp := p.Workspace
	moved := false
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		moved = false
		rows, err := q.SubGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0]) {
			return subNotFound()
		}
		r := rows[0]
		if epoch != 0 && r.StreamEpoch != epoch {
			return core.ErrStreamReplaced
		}
		ck, err := s.cursorKeysFor(ctx, q, wsp, id)
		if err != nil {
			return err
		}
		defer ck.clear()
		pos, from, err := ck.parse(cursor)
		if err != nil {
			return err
		}
		if from != 0 && from != r.StreamEpoch && !takeover { // a replaced stream's cursor, acked over HTTP or by the stream
			return kelso.New(problem.Conflict, "stream_replaced")
		}
		if pos > uint64(r.DeliveredThrough) { //nolint:gosec // CHECK >= 0
			return kelso.New(problem.CursorInvalid, "")
		}
		if _, err := q.EventAck(ctx, string(wsp), r.ID, int64(pos), scopesOf(p)); err != nil { //nolint:gosec // <= delivered
			return err
		}
		if pos <= uint64(r.AckedThrough) { //nolint:gosec // CHECK >= 0
			return nil // only scoped events left behind by an earlier ack went
		}
		if err := q.SubSetAcked(ctx, int64(pos), string(wsp), r.ID); err != nil { //nolint:gosec // <= delivered
			return err
		}
		moved = true
		return s.auditAck(ctx, q, wsp, id, pos)
	})
	if err == nil && moved {
		accessuse.Count(ctx)
	}
	return err
}

// auditAck appends subscription.acked at most once a minute per subscription, with the number of acks since the
// last entry (23 Audit: coalesced per minute).
func (s *Queue) auditAck(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.SubscriptionID, pos uint64) error {
	now := s.now()
	s.mu.Lock()
	a := s.ackAudits[id]
	a.wsp, a.pos = wsp, pos
	a.n++
	write := a.last.IsZero() || now.Sub(a.last) >= time.Minute
	n := a.n
	if write {
		a = ackAudit{wsp: wsp, last: now}
	}
	s.ackAudits[id] = a
	s.mu.Unlock()
	if !write {
		return nil // Sweep (flushAcks) or the deletion writes it
	}
	return s.appendAcked(ctx, q, wsp, id, n, pos, now)
}

// inboxVisible reports whether reader p sees the approval an approval-inbox event (visibility scope
// approvals:read_all) is about, asked now: the GET rule, the app's setting included. Without
// QueueConfig.Approvals, or for a body that doesn't name an approval, it doesn't.
func (s *Queue) inboxVisible(ctx context.Context, q *store.Queries, p core.Principal, body []byte) (bool, error) {
	var ev struct {
		Subject string `json:"subject"`
	}
	if s.cfg.Approvals == nil || json.Unmarshal(body, &ev) != nil || ev.Subject == "" {
		return false, nil
	}
	ok, err := s.cfg.Approvals.InboxVisible(ctx, q, p, core.ApprovalID(ev.Subject))
	if err != nil {
		return false, queueInternal("approval visibility", err)
	}
	return ok, nil
}

// scopesOf is the scopes a reader holds, for the queries that skip or keep events scoped to a scope (an event with a
// visibility_scope goes only to a reader that holds it; a reader without it neither receives nor acks it away).
func scopesOf(p core.Principal) []string {
	if p.Scopes == nil {
		return []string{}
	}
	return p.Scopes
}

// recordReadTaints remembers only the items selected for this delivery, in the same transaction as their count.
func (s *Queue) recordReadTaints(ctx context.Context, q *store.Queries, p core.Principal, items []item) error {
	wsp := p.Workspace
	if s.cfg.Taints != nil {
		owner := core.OwnerOf(p)
		byTaint := map[core.Taint][]core.Ref{}
		for _, it := range items {
			byTaint[it.taint] = append(byTaint[it.taint], core.Ref(it.id))
		}
		for _, t := range []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh} {
			if refs := byTaint[t]; len(refs) > 0 {
				if err := s.cfg.Taints.Record(ctx, q, wsp, owner, refs, t); err != nil {
					return queueInternal("record read taints", err)
				}
			}
		}
		for t, refs := range byTaint { // an unknown taint value fails closed: recorded as high
			if t != core.TaintNone && t != core.TaintBase && t != core.TaintHigh {
				if err := s.cfg.Taints.Record(ctx, q, wsp, owner, refs, core.TaintHigh); err != nil {
					return queueInternal("record read taints", err)
				}
			}
		}
	}
	return nil
}
