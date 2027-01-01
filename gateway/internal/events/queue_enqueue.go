package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/latency"
)

// TypeGap is the system event that names what a subscription lost (23 The queue).
const TypeGap = "subscription.gap"

// gapReserve is room kept for the gap event when a subscription's byte cap is enforced.
const gapReserve = 64 << 10

// checkQueued validates an event before it is queued: a well-formed evt_ id, a known type, a known taint, a source
// id when set, and a JSON object body within MaxEventBytes.
func checkQueued(e core.QueuedEvent) error {
	bad := func(what string) error { return kelso.New(problem.InvalidInput, "event "+what) }
	switch {
	case ids.Check(ids.PrefixEvent, e.ID) != nil:
		return bad("id")
	case e.Source != "" && ids.Check(ids.PrefixSource, string(e.Source)) != nil:
		return bad("source")
	case taintRank(e.Taint) == 2 && e.Taint != core.TaintHigh:
		return bad("taint")
	case len(e.Body) == 0 || len(e.Body) > MaxEventBytes:
		return bad("size")
	}
	if !latency.IsSystemType(e.Type) {
		if _, err := latency.ClassOf(e.Type); err != nil {
			return bad("type")
		}
	}
	if _, err := jsonObject(e.Body); err != nil {
		return bad("body")
	}
	return nil
}

// thinEvent reduces a service event to what a content: none subscription delivers (23 Who sees what): id, type,
// source, subject (type, id and version only), time, seen and taint, and in changes the mark, the fixed word its id was
// made with (core.QueuedEvent.Mark; "" for none). Everything else, the item above all, never reaches the queue.
func thinEvent(body []byte, mark string) ([]byte, error) {
	m, err := jsonObject(body)
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	for _, k := range []string{"id", "type", "source", "time", "seen", "taint"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	if subj, ok := m["subject"]; ok {
		var s struct {
			Type    json.RawMessage `json:"type"`
			ID      json.RawMessage `json:"id"`
			Version json.RawMessage `json:"version"`
		}
		if err := json.Unmarshal(subj, &s); err != nil {
			return nil, errors.New("events: subject is not an object")
		}
		t := map[string]json.RawMessage{}
		if s.Type != nil {
			t["type"] = s.Type
		}
		if s.ID != nil {
			t["id"] = s.ID
		}
		if s.Version != nil {
			t["version"] = s.Version
		}
		b, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		out["subject"] = b
	}
	if mark != "" {
		b, err := json.Marshal([]string{mark})
		if err != nil {
			return nil, err
		}
		out["changes"] = b
	}
	return json.Marshal(out)
}

// Enqueue implements core.EventSink in the caller's transaction (WatchIntake's), so events are queued exactly when
// their batch is accepted. An event id already queued on the subscription is skipped (overlapping watches and
// re-sent batches give one copy). Past the subscription's caps the oldest events are dropped with one
// subscription.gap event. A deleted subscription is subscription_gone.
func (s *Queue) Enqueue(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, sub core.SubscriptionID, events []core.QueuedEvent) error {
	if q == nil {
		return queueInternal("enqueue", errors.New("no transaction"))
	}
	for _, e := range events {
		if err := checkQueued(e); err != nil {
			return err
		}
	}
	rows, err := q.SubGetForUpdate(ctx, string(wsp), string(sub))
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return kelso.New(problem.SubscriptionGone, "")
	}
	return s.enqueueLocked(ctx, q, wsp, rows[0], events, nil)
}

// enqueueLocked queues events on a subscription whose row the caller locked. scope, when set, is the
// visibility scope of system events for admins.
func (s *Queue) enqueueLocked(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription,
	events []core.QueuedEvent, scope *string) error {
	if len(events) == 0 {
		return nil
	}
	seen := map[string]bool{}
	idsIn := make([]string, 0, len(events))
	for _, e := range events {
		idsIn = append(idsIn, e.ID)
	}
	have, err := q.EventExisting(ctx, string(wsp), r.ID, idsIn)
	if err != nil {
		return err
	}
	for _, id := range have {
		seen[id] = true
	}
	fresh := make([]core.QueuedEvent, 0, len(events))
	for _, e := range events {
		if !seen[e.ID] {
			seen[e.ID] = true
			fresh = append(fresh, e)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	dek, err := s.openSubKey(ctx, q, wsp, r)
	if err != nil {
		return err
	}
	defer clear(dek)
	first, err := q.SubReserve(ctx, int64(len(fresh)), string(wsp), r.ID)
	if err != nil {
		return err
	}
	now := s.now()
	exp := now.Add(time.Duration(r.TtlS) * time.Second)
	for i, e := range fresh {
		body := e.Body
		if r.Content == string(core.ContentNone) && e.Source != "" {
			if body, err = thinEvent(body, e.Mark); err != nil {
				return kelso.New(problem.InvalidInput, "event body")
			}
		}
		if err := s.insertEvent(ctx, q, wsp, r, dek, first+int64(i), e, body, scope, now, exp); err != nil {
			return err
		}
	}
	if s.cfg.Queued != nil {
		store.AfterCommit(store.Join(ctx, q), func(context.Context) { s.cfg.Queued(wsp) })
	}
	return s.capSubscription(ctx, q, wsp, r, dek, now)
}

func (s *Queue) insertEvent(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription, dek []byte,
	pos int64, e core.QueuedEvent, body []byte, scope *string, now, exp time.Time) error {
	ct, err := aead.SealWithKey(dek, body, eventAAD(wsp, core.SubscriptionID(r.ID), e.ID))
	if err != nil {
		return queueInternal("seal event", err)
	}
	var src *string
	if e.Source != "" {
		v := string(e.Source)
		src = &v
	}
	taint := e.Taint
	if taint == "" {
		taint = core.TaintNone
	}
	return q.EventInsert(ctx, store.EventInsertParams{WorkspaceID: string(wsp), SubscriptionID: r.ID, Position: pos,
		EventID: e.ID, Type: e.Type, SourceID: src, Taint: string(taint), BodyEnc: ct, BodyBytes: int32(len(body)), //nolint:gosec // <= MaxEventBytes
		Now: now, ExpiresAt: exp, VisibilityScope: scope})
}

// lost is what a drop or an expiry took from a subscription, for its gap event.
type lost struct {
	typ  string
	src  *string
	at   time.Time
	size int64
	// id and gapEnc are set for a gap event no reader had been given: its sealed body, whose dropped count and
	// sources the new gap carries on.
	id     string
	gapEnc []byte
	why    *core.Withheld // set if it was withheld from its readers
}

// capSubscription enforces the per-subscription caps (23 The queue: 10 000 unacked events or 50 MB): the oldest
// events go, and one gap event says which sources lost which time range.
func (s *Queue) capSubscription(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription,
	dek []byte, now time.Time) error {
	st, err := q.EventStats(ctx, string(wsp), r.ID)
	if err != nil {
		return err
	}
	maxN, maxB := int64(s.lim.MaxEventsPerSub), s.lim.MaxBytesPerSub
	if int64(st.N) <= maxN && st.Bytes <= maxB {
		return nil
	}
	if dek == nil {
		if dek, err = s.openSubKey(ctx, q, wsp, r); err != nil {
			return err
		}
		defer clear(dek)
	}
	// The gap takes a place of its own unless the drop merges into an overflow gap already queued (which then
	// only moves to the tail): the events keep that place. Dropping the oldest can take that gap itself, and then
	// the drop makes room for a new one.
	merge, err := s.pendingOverflowGap(ctx, q, wsp, r, dek)
	if err != nil {
		return err
	}
	n, b := int64(st.N), st.Bytes
	var gone []lost
	for {
		keep := maxN - 1
		if merge {
			keep = maxN
		}
		for n > keep || b > max(maxB-gapReserve, 0) {
			k := max(n-keep, 1)
			if b > maxB-gapReserve && n > 0 {
				k = max(k, (n+9)/10) // drop a tenth at a time until the bytes fit
			}
			rows, err := q.EventDropOldest(ctx, string(wsp), r.ID, int32(min(k, 1<<20)))
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				break
			}
			for _, d := range rows {
				gone = append(gone, lost{typ: d.Type, src: d.SourceID, at: d.CreatedAt, size: int64(d.BodyBytes),
					id: d.EventID, gapEnc: d.GapBodyEnc})
				n--
				b -= int64(d.BodyBytes)
			}
		}
		if !merge || n == 0 {
			break
		}
		if merge, err = s.pendingOverflowGap(ctx, q, wsp, r, dek); err != nil {
			return err
		}
		if merge {
			break
		}
	}
	return s.gap(ctx, q, wsp, r, dek, gone, gapOverflow, now)
}

// pendingOverflowGap reports whether the subscription holds an overflow gap no reader has been given, which the
// next overflow merges into (mergeOverflowGap).
func (s *Queue) pendingOverflowGap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription,
	dek []byte) (bool, error) {
	row, err := q.EventPendingGap(ctx, string(wsp), r.ID)
	if store.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	d, err := openGap(dek, wsp, r, row.EventID, row.BodyEnc)
	if err != nil {
		return false, err
	}
	return d.Reason == gapOverflow, nil
}

// gap queues one subscription.gap event naming the sources and time ranges lost, and audits it. A lost gap event
// isn't counted as a lost event: one no reader had been given passes its dropped count and source ranges on to
// the new gap (so what it reported is never lost), and one a reader was given is gone with nothing to pass on. An
// overflow while the subscription still holds an overflow gap no reader has been given merges into that gap (its
// dropped count and source ranges grow), so one overflow, however many batches it spans, is one gap event; each batch's
// drop is still audited.
func (s *Queue) gap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription, dek []byte,
	gone []lost, reason string, now time.Time) error {
	type span struct {
		from, to time.Time
		why      *core.Withheld
	}
	spans := map[string]*span{}
	dropped := 0
	var carried []lost
	for _, g := range gone {
		if g.typ == TypeGap {
			if g.gapEnc != nil {
				carried = append(carried, g)
			}
			continue
		}
		dropped++
		if g.src == nil {
			continue
		}
		sp := spans[*g.src]
		if sp == nil {
			spans[*g.src] = &span{g.at, g.at, g.why}
			continue
		}
		if g.at.Before(sp.from) {
			sp.from = g.at
		}
		if g.at.After(sp.to) {
			sp.to = g.at
		}
	}
	if dropped == 0 && len(carried) == 0 {
		return nil
	}
	srcIDs := make([]string, 0, len(spans))
	for id := range spans {
		srcIDs = append(srcIDs, id)
	}
	sort.Strings(srcIDs)
	kinds := map[string]string{}
	if len(srcIDs) > 0 {
		ks, err := q.SourceKinds(ctx, string(wsp), srcIDs)
		if err != nil {
			return err
		}
		for _, k := range ks {
			kinds[k.ID] = k.Kind
		}
	}
	sources := make([]map[string]any, 0, len(srcIDs))
	for _, id := range srcIDs {
		e := map[string]any{"source": id, "from": spans[id].from.UTC().Format(time.RFC3339Nano),
			"to": spans[id].to.UTC().Format(time.RFC3339Nano)}
		if k := kinds[id]; k != "" {
			e["kind"] = k
		}
		if w := spans[id].why; w != nil {
			e["withheld"] = w
		}
		sources = append(sources, e)
	}
	if dek == nil {
		var err error
		if dek, err = s.openSubKey(ctx, q, wsp, r); err != nil {
			return err
		}
		defer clear(dek)
	}
	for _, g := range carried {
		d, err := openGap(dek, wsp, r, g.id, g.gapEnc)
		if err != nil {
			return err
		}
		dropped += d.Dropped
		sources = mergeSources(sources, d.Sources)
	}
	audit := func(eventID string, merged bool) error {
		f := map[string]any{"subscription": r.ID, "event_id": eventID, "dropped": dropped, "reason": reason,
			"sources": sources}
		if merged {
			f["merged"] = true
		}
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
			Event: core.EventSubscriptionGap, Time: now, Fields: f})
	}
	if reason == gapOverflow {
		id, ok, err := s.mergeOverflowGap(ctx, q, wsp, r, dek, sources, dropped, now)
		if err != nil {
			return err
		}
		if ok {
			return audit(id, true)
		}
	}
	data := map[string]any{"sources": sources, "dropped": dropped, "reason": reason}
	ev, err := systemEvent(TypeGap, r.ID, data, now)
	if err != nil {
		return err
	}
	pos, err := q.SubReserve(ctx, 1, string(wsp), r.ID)
	if err != nil {
		return err
	}
	if err := s.insertEvent(ctx, q, wsp, r, dek, pos, ev, ev.Body, nil, now,
		now.Add(time.Duration(r.TtlS)*time.Second)); err != nil {
		return err
	}
	return audit(ev.ID, false)
}

// gapOverflow is the reason of a gap the subscription's caps made.
const gapOverflow = "overflow"

// gapWithheld is the reason of a gap for events that came for somebody who may no longer use the connection's credential;
// each source says why (withheld).
const gapWithheld = grant.RefusalUseNotPermitted

// mergeOverflowGap merges an overflow's losses (sources as gap builds them, dropped) into the subscription's newest
// gap event no reader has been given, if that is an overflow gap: dropped adds up, each source's range widens, and
// the gap moves to the tail.
// It reports the gap's event id and whether it merged.
func (s *Queue) mergeOverflowGap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription,
	dek []byte, sources []map[string]any, dropped int, now time.Time) (string, bool, error) {
	row, err := q.EventPendingGap(ctx, string(wsp), r.ID)
	if store.IsNotFound(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	ev, err := openGapEvent(dek, wsp, r, row.EventID, row.BodyEnc)
	if err != nil {
		return "", false, err
	}
	if ev.Data.Reason != gapOverflow {
		return "", false, nil
	}
	merged := mergeSources(ev.Data.Sources, sources)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"id": ev.ID, "type": ev.Type, "time": ev.Time, "subject": ev.Subject,
		"data": map[string]any{"sources": merged, "dropped": ev.Data.Dropped + dropped, "reason": gapOverflow}}); err != nil {
		return "", false, queueInternal("gap event", err)
	}
	// The merged gap moves to the tail (same event id, a new position), so a long overflow, which drops the oldest
	// events first, doesn't drop the gap with the count it carries.
	if err := q.EventDeletePositions(ctx, string(wsp), r.ID, []int64{row.Position}); err != nil {
		return "", false, err
	}
	pos, err := q.SubReserve(ctx, 1, string(wsp), r.ID)
	if err != nil {
		return "", false, err
	}
	gap := core.QueuedEvent{ID: row.EventID, Type: TypeGap, Taint: core.TaintNone, Body: bytes.TrimRight(buf.Bytes(), "\n")}
	if err := s.insertEvent(ctx, q, wsp, r, dek, pos, gap, gap.Body, nil, now,
		now.Add(time.Duration(r.TtlS)*time.Second)); err != nil {
		return "", false, err
	}
	return row.EventID, true, nil
}

// gapEvent is a subscription.gap event's body.
type gapEvent struct {
	ID      string  `json:"id"`
	Type    string  `json:"type"`
	Time    string  `json:"time"`
	Subject string  `json:"subject"`
	Data    gapData `json:"data"`
}

// gapData is a gap event's data.
type gapData struct {
	Sources []map[string]any `json:"sources"`
	Dropped int              `json:"dropped"`
	Reason  string           `json:"reason"`
}

// openGapEvent opens and decodes a queued gap event's sealed body.
func openGapEvent(dek []byte, wsp core.WorkspaceID, r store.Subscription, eventID string, enc []byte) (gapEvent, error) {
	body, err := aead.OpenWithKey(dek, enc, eventAAD(wsp, core.SubscriptionID(r.ID), eventID))
	if err != nil {
		return gapEvent{}, queueInternal("open gap event", err)
	}
	var ev gapEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return gapEvent{}, queueInternal("gap event", err)
	}
	return ev, nil
}

// openGap is openGapEvent's data.
func openGap(dek []byte, wsp core.WorkspaceID, r store.Subscription, eventID string, enc []byte) (gapData, error) {
	ev, err := openGapEvent(dek, wsp, r, eventID, enc)
	return ev.Data, err
}

// mergeSources merges a gap's source ranges (as gap builds them: source, from, to, kind) with more: a source in
// both gets the earlier from and the later to. The result is sorted by source id.
func mergeSources(base, more []map[string]any) []map[string]any {
	byID := map[string]map[string]any{}
	for _, e := range base {
		if id, _ := e["source"].(string); id != "" {
			byID[id] = e
		}
	}
	for _, e := range more {
		id, _ := e["source"].(string)
		if id == "" {
			continue
		}
		old := byID[id]
		if old == nil {
			byID[id] = e
			continue
		}
		if f, _ := old["from"].(string); earlier(asString(e["from"]), f) {
			old["from"] = e["from"]
		}
		if t, _ := old["to"].(string); earlier(t, asString(e["to"])) {
			old["to"] = e["to"]
		}
		if _, ok := old["kind"]; !ok && e["kind"] != nil {
			old["kind"] = e["kind"]
		}
	}
	merged := make([]map[string]any, 0, len(byID))
	for _, id := range sortedStrings(slices.Collect(maps.Keys(byID))) {
		merged = append(merged, byID[id])
	}
	return merged
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// earlier reports whether RFC 3339 time a is before b (a malformed b counts as later than any a).
func earlier(a, b string) bool {
	ta, err := time.Parse(time.RFC3339Nano, a)
	if err != nil {
		return false
	}
	tb, err := time.Parse(time.RFC3339Nano, b)
	return err != nil || ta.Before(tb)
}

// systemEvent builds one of kelso's own events (api/schemas/event.v1.json, system_event) with a random id.
func systemEvent(typ, subject string, data map[string]any, now time.Time) (core.QueuedEvent, error) {
	return systemEventWithID(ids.New(ids.PrefixEvent), typ, subject, data, now)
}

// systemEventWithID is systemEvent with the given id.
func systemEventWithID(id, typ, subject string, data map[string]any, now time.Time) (core.QueuedEvent, error) {
	if data == nil {
		data = map[string]any{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"id": id, "type": typ, "time": now.UTC().Format(time.RFC3339Nano),
		"subject": subject, "data": data}); err != nil {
		return core.QueuedEvent{}, kelso.New(problem.InvalidInput, "system event data")
	}
	return core.QueuedEvent{ID: id, Type: typ, Taint: core.TaintNone, Body: bytes.TrimRight(buf.Bytes(), "\n")}, nil
}

func sortedStrings(s []string) []string {
	slices.Sort(s)
	return s
}
