package events_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

func TestCreateValidatesAndDefaults(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{Name: "board", SystemTypes: []string{"approval.requested", "approval.requested"}})
	if sub.TTL != events.DefaultTTL || sub.Content != core.ContentFull || !slices.Equal(sub.SystemTypes, []string{"approval.requested"}) ||
		sub.Root != core.PrincipalID(w.ownerID) || sub.Client != "app_x" || sub.ReaderSession != w.appX.Session {
		t.Fatalf("created %+v", sub)
	}
	if got := w.auditEvents(core.EventSubscriptionCreated); len(got) != 1 {
		t.Fatalf("subscription.created entries: %d", len(got))
	}
	for name, req := range map[string]core.SubscriptionRequest{
		"unknown system type": {SystemTypes: []string{"issue.updated"}},
		"ttl too short":       {TTL: time.Minute},
		"ttl too long":        {TTL: 8 * 24 * time.Hour},
		"ttl fraction":        {TTL: 2*time.Hour + time.Millisecond},
		"control in name":     {Name: "a\x1bb"},
		"long name":           {Name: strings.Repeat("x", events.MaxNameChars+1)},
		"bad content":         {Content: "some"},
	} {
		_, err := w.q.Create(w.ctx, w.appX, req)
		wantCode(t, err, problem.InvalidInput, name)
	}
	_, err := w.q.Create(w.ctx, w.appX, core.SubscriptionRequest{Content: core.ContentNone})
	wantCode(t, err, problem.InsufficientScope, "content none by a non-admin")
}

// SubscriptionRequest.Created runs in the creating transaction: it sees the new subscription, and its error undoes
// the creation.
func TestSubscriptionCreatedHook(t *testing.T) {
	w := newWorld(t, nil)
	seen := ""
	_, err := w.q.Create(w.ctx, w.appX, core.SubscriptionRequest{Created: func(ctx context.Context, q *store.Queries, id string) error {
		rows, err := q.SubGet(ctx, string(w.wsp), id)
		if err != nil || len(rows) != 1 {
			t.Errorf("the hook doesn't see the subscription: %d %v", len(rows), err)
		}
		seen = id
		return errors.New("undo")
	}})
	if err == nil || seen == "" {
		t.Fatalf("created: %q %v", seen, err)
	}
	if page, err := w.q.List(w.ctx, w.appX, 10, ""); err != nil || len(page.Items) != 0 {
		t.Fatalf("left behind: %+v %v", page, err)
	}
}

// isolation: app Z, a PAT of the same user, an agent minted by app X, and another user
// can't read, ack, stream, change, delete or list app X's subscription for the user; an admin sees its metadata
// and may delete it, never read it.
func TestOnlyTheCreatingChainSeesASubscription(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	w.enqueue(sub.ID, w.event(src, "1", "v1", "hello", core.TaintNone))
	page := w.read(w.appX, sub.ID, "", 10)
	if len(page.Events) != 1 {
		t.Fatalf("owner read %d events", len(page.Events))
	}
	name := "x"
	for who, p := range map[string]core.Principal{"app Z": w.appZ, "PAT": w.pat, "agent of X": w.agentX, "other user": w.other} {
		_, err := w.q.Get(w.ctx, p, sub.ID)
		wantCode(t, err, problem.NotFound, who+" get")
		_, err = w.q.Read(w.ctx, p, sub.ID, "", 10, 0)
		wantCode(t, err, problem.NotFound, who+" read")
		_, err = w.q.Read(w.ctx, p, sub.ID, page.Cursor, 10, 0)
		wantCode(t, err, problem.NotFound, who+" read with the owner's cursor")
		wantCode(t, w.q.Ack(w.ctx, p, sub.ID, page.Cursor), problem.NotFound, who+" ack")
		_, err = w.q.Stream(w.ctx, p, sub.ID, "", false)
		wantCode(t, err, problem.NotFound, who+" stream")
		_, err = w.q.Update(w.ctx, p, sub.ID, core.SubscriptionPatch{Name: &name})
		wantCode(t, err, problem.NotFound, who+" update")
		_, err = w.q.DeadLetters(w.ctx, p, sub.ID, 10, "")
		wantCode(t, err, problem.NotFound, who+" dead letters")
		wantCode(t, w.q.Delete(w.ctx, p, sub.ID), problem.NotFound, who+" delete")
		list, err := w.q.List(w.ctx, p, 100, "")
		if err != nil || len(list.Items) != 0 {
			t.Fatalf("%s lists %d subscriptions (%v)", who, len(list.Items), err)
		}
	}
	// The admin: metadata yes, events no.
	if got, err := w.q.Get(w.ctx, w.admin, sub.ID); err != nil || got.Unacked != 1 {
		t.Fatalf("admin get: %+v, %v", got, err)
	}
	if list, err := w.q.List(w.ctx, w.admin, 100, ""); err != nil || len(list.Items) != 1 {
		t.Fatalf("admin list: %+v, %v", list, err)
	}
	_, err := w.q.Read(w.ctx, w.admin, sub.ID, "", 10, 0)
	wantCode(t, err, problem.NotFound, "admin read")
	wantCode(t, w.q.Ack(w.ctx, w.admin, sub.ID, page.Cursor), problem.NotFound, "admin ack")
	if err := w.q.Delete(w.ctx, w.admin, sub.ID); err != nil {
		t.Fatalf("admin delete: %v", err)
	}
	_, err = w.q.Get(w.ctx, w.appX, sub.ID)
	wantCode(t, err, problem.NotFound, "get after delete")
}

// Cursors: a cursor of another subscription, a changed cursor and an ack beyond the last
// delivered position are cursor_invalid.
func TestCursorsAreBoundToTheirSubscription(t *testing.T) {
	w := newWorld(t, nil)
	a := w.create(w.appX, core.SubscriptionRequest{})
	b := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	evs := []core.QueuedEvent{w.event(src, "1", "v1", "one", core.TaintNone), w.event(src, "2", "v1", "two", core.TaintNone),
		w.event(src, "3", "v1", "three", core.TaintNone)}
	w.enqueue(a.ID, evs...)
	w.enqueue(b.ID, evs...)
	pa := w.read(w.appX, a.ID, "", 1)
	pb := w.read(w.appX, b.ID, "", 3)
	if len(pa.Events) != 1 || !pa.More || len(pb.Events) != 3 || pb.More {
		t.Fatalf("pages: a %d more %v, b %d more %v", len(pa.Events), pa.More, len(pb.Events), pb.More)
	}
	_, err := w.q.Read(w.ctx, w.appX, a.ID, pb.Cursor, 10, 0)
	wantCode(t, err, problem.CursorInvalid, "another subscription's cursor")
	wantCode(t, w.q.Ack(w.ctx, w.appX, a.ID, pb.Cursor), problem.CursorInvalid, "ack with another subscription's cursor")

	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(pa.Cursor, "cur_"))
	for i := range raw {
		c := slices.Clone(raw)
		c[i] ^= 0x01
		_, err := w.q.Read(w.ctx, w.appX, a.ID, "cur_"+base64.RawURLEncoding.EncodeToString(c), 10, 0)
		wantCode(t, err, problem.CursorInvalid, "changed cursor")
	}
	for _, bad := range []string{"cur_", "cur_!!", "x" + pa.Cursor, pa.Cursor + "A", strings.Repeat("a", 200)} {
		wantCode(t, w.q.Ack(w.ctx, w.appX, a.ID, bad), problem.CursorInvalid, "malformed cursor "+bad)
	}
	// A cursor at the last delivered position acks; one behind the last ack changes nothing.
	all := w.read(w.appX, a.ID, pa.Cursor, 10)
	if err := w.q.Ack(w.ctx, w.appX, a.ID, all.Cursor); err != nil {
		t.Fatalf("ack at the last delivered position: %v", err)
	}
	if err := w.q.Ack(w.ctx, w.appX, a.ID, pa.Cursor); err != nil {
		t.Fatalf("ack behind the last ack: %v", err)
	}
}

func TestAckBeyondTheLastDeliveredPositionIsRefused(t *testing.T) {
	w := newWorld(t, nil)
	src := newSource()
	evs := []core.QueuedEvent{w.event(src, "1", "v1", "one", core.TaintNone), w.event(src, "2", "v1", "two", core.TaintNone)}
	sub := w.create(w.appX, core.SubscriptionRequest{})
	w.enqueue(sub.ID, evs...)
	p1 := w.read(w.appX, sub.ID, "", 1)
	// A well-formed cursor at position 2, which was never delivered.
	beyond, err := w.q.CursorAt(w.ctx, w.wsp, sub.ID, 2)
	if err != nil || beyond == p1.Cursor {
		t.Fatalf("CursorAt: %q, %v", beyond, err)
	}
	wantCode(t, w.q.Ack(w.ctx, w.appX, sub.ID, beyond), problem.CursorInvalid, "ack beyond delivered")
	_, err = w.q.Read(w.ctx, w.appX, sub.ID, beyond, 10, 0)
	wantCode(t, err, problem.CursorInvalid, "read after an undelivered position")
}

// at-least-once: the same event ids queued again keep one copy; a consumer that crashes
// before acking gets the events again; acks are cumulative.
func TestAtLeastOnceWithCumulativeAcks(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	evs := []core.QueuedEvent{w.event(src, "1", "v1", "one", core.TaintNone), w.event(src, "2", "v1", "two", core.TaintNone),
		w.event(src, "3", "v1", "three", core.TaintNone)}
	w.enqueue(sub.ID, evs...)
	w.enqueue(sub.ID, evs[1], evs[2], evs[1])                                  // a re-sent batch, and a duplicate within it
	w.enqueue(sub.ID, evs[2], w.event(src, "4", "v1", "four", core.TaintNone)) // a re-poll with an extra item
	if n := w.queued([]core.SubscriptionID{sub.ID}); n != 4 {
		t.Fatalf("queued %d, want 4", n)
	}
	first := w.read(w.appX, sub.ID, "", 2)
	want := fmtIDs(evs[0], evs[1])
	if got := pageIDs(t, first); !slices.Equal(got, want) || !first.More {
		t.Fatalf("first page %v more %v", got, first.More)
	}
	// The consumer crashes: the next read without a cursor delivers the same events again.
	again := w.read(w.appX, sub.ID, "", 2)
	if got := pageIDs(t, again); !slices.Equal(got, want) {
		t.Fatalf("redelivery %v", got)
	}
	rest := w.read(w.appX, sub.ID, again.Cursor, 10)
	if len(rest.Events) != 2 || rest.More {
		t.Fatalf("rest %d more %v", len(rest.Events), rest.More)
	}
	if err := w.q.Ack(w.ctx, w.appX, sub.ID, rest.Cursor); err != nil { // cumulative: all four
		t.Fatal(err)
	}
	if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 0 || page.Cursor != "" || page.More {
		t.Fatalf("after ack: %+v", page)
	}
	if n := w.queued([]core.SubscriptionID{sub.ID}); n != 0 {
		t.Fatalf("rows after ack: %d", n)
	}
	if got := w.auditEvents(core.EventSubscriptionAcked); len(got) != 1 {
		t.Fatalf("subscription.acked entries %d", len(got))
	}
	// An ack coalescing holds back is written by the sweep once a minute has passed.
	w.enqueue(sub.ID, w.event(src, "5", "v1", "five", core.TaintNone))
	if err := w.q.Ack(w.ctx, w.appX, sub.ID, w.read(w.appX, sub.ID, "", 10).Cursor); err != nil {
		t.Fatal(err)
	}
	if got := w.auditEvents(core.EventSubscriptionAcked); len(got) != 1 {
		t.Fatalf("the second ack within a minute was written: %d", len(got))
	}
	// Nothing else tells the runner of it, and it is nobody else's.
	if due, others := w.q.AcksDue(w.wsp), w.q.AcksDue("wsp_other"); due <= 0 || due > time.Minute || others != 0 {
		t.Fatalf("due in %s, for another workspace in %s", due, others)
	}
	w.clock.Advance(2 * time.Minute)
	if _, err := w.q.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	got := w.auditEvents(core.EventSubscriptionAcked)
	if len(got) != 2 || got[1].Fields["acks"] != 1 {
		t.Fatalf("after the sweep: %+v", got)
	}
}

// The job that keeps a workspace's queues within their limits hears of events once they are committed, and only then.
func TestQueuedIsToldAfterTheCommit(t *testing.T) {
	var told []core.WorkspaceID
	w := newWorld(t, func(c *events.QueueConfig) { c.Queued = func(wsp core.WorkspaceID) { told = append(told, wsp) } })
	sub := w.create(w.appX, core.SubscriptionRequest{})
	told = nil
	ev, undo := w.event(newSource(), "1", "v1", "one", core.TaintNone), errors.New("undo")
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if err := w.q.Enqueue(w.ctx, q, w.wsp, sub.ID, []core.QueuedEvent{ev}); err != nil {
			return err
		}
		return undo
	}); !errors.Is(err, undo) || len(told) != 0 {
		t.Fatalf("told %v of events that were undone: %v", told, err)
	}
	w.enqueue(sub.ID, ev)
	if !slices.Equal(told, []core.WorkspaceID{w.wsp}) {
		t.Fatalf("told %v", told)
	}
}

func TestEnqueueRefusesMalformedEventsAndGoneSubscriptions(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	good := w.event(newSource(), "1", "v1", "one", core.TaintNone)
	for name, mod := range map[string]func(*core.QueuedEvent){
		"id":     func(e *core.QueuedEvent) { e.ID = "evt_x" },
		"type":   func(e *core.QueuedEvent) { e.Type = "issue.exploded" },
		"taint":  func(e *core.QueuedEvent) { e.Taint = "medium" },
		"source": func(e *core.QueuedEvent) { e.Source = "src_" },
		"body":   func(e *core.QueuedEvent) { e.Body = []byte(`[1]`) },
		"json":   func(e *core.QueuedEvent) { e.Body = []byte(`{`) },
		"size": func(e *core.QueuedEvent) {
			e.Body = []byte(`{"a":"` + strings.Repeat("x", events.MaxEventBytes) + `"}`)
		},
	} {
		e := good
		mod(&e)
		wantCode(t, w.enqueueErr(sub.ID, e), problem.InvalidInput, name)
	}
	wantCode(t, w.enqueueErr(core.SubscriptionID(ids.New(ids.PrefixSubscription)), good), problem.SubscriptionGone, "unknown")
}

// thin events (23 Who sees what): a content: none subscription gets ids, types and subjects only.
func TestThinSubscriptionsStoreNoContent(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.admin, core.SubscriptionRequest{Content: core.ContentNone})
	secret := canary.New("thin")
	w.enqueue(sub.ID, w.event(newSource(), "1", "v1", secret, core.TaintBase))
	page := w.read(w.admin, sub.ID, "", 10)
	if len(page.Events) != 1 {
		t.Fatalf("events %d", len(page.Events))
	}
	var ev map[string]any
	if err := json.Unmarshal(page.Events[0], &ev); err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "thin event", page.Events[0])
	subj, _ := ev["subject"].(map[string]any)
	if _, ok := ev["item"]; ok || len(subj) != 2 || subj["id"] != "1" || ev["type"] != "issue.updated" || ev["taint"] != "base" {
		t.Fatalf("thin event %s", page.Events[0])
	}
}

// canary: no canary secret in a queue row's stored bytes, a log or an audit body.
func TestNoContentInRowsLogsOrAudit(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	secret := canary.GitHubPAT("queue")
	src := newSource()
	w.enqueue(sub.ID, w.event(src, "1", "v1", secret, core.TaintHigh))
	page := w.read(w.appX, sub.ID, "", 10)
	if len(page.Events) != 1 || !strings.Contains(string(page.Events[0]), secret) {
		t.Fatal("the owner doesn't get the event back")
	}
	bodies, dump := w.sdb.EventBodies(w.wsp), w.sdb.SubscriptionRows(w.wsp)
	if len(bodies) == 0 {
		t.Fatal("no queue rows to check")
	}
	for _, b := range bodies {
		canary.AssertAbsent(t, "queue row", b)
	}
	canary.AssertAbsent(t, "subscription row", []byte(dump))
	// Dead-letter and gap paths write audit and logs too.
	w.policy.set(src, true)
	w.enqueue(sub.ID, w.event(src, "2", "v1", secret, core.TaintHigh))
	w.read(w.appX, sub.ID, page.Cursor, 10)
	b, _ := json.Marshal(w.audit.Entries())
	canary.AssertAbsent(t, "audit", b)
	canary.AssertAbsent(t, "logs", w.logs.Bytes())
}

// revocation: DeleteForChain leaves no queue row and no key, and nothing deliverable.
func TestDeleteForChainShredsTheQueue(t *testing.T) {
	w := newWorld(t, nil)
	x1 := w.create(w.appX, core.SubscriptionRequest{})
	x2 := w.create(w.appX, core.SubscriptionRequest{})
	z := w.create(w.appZ, core.SubscriptionRequest{})
	src := newSource()
	for _, s := range []core.SubscriptionID{x1.ID, x2.ID, z.ID} {
		w.enqueue(s, w.event(src, "1", "v1", "one", core.TaintNone))
	}
	n, err := w.q.DeleteForChain(w.ctx, w.wsp, core.PrincipalID(w.ownerID), "app_x")
	if err != nil || n != 2 {
		t.Fatalf("DeleteForChain = %d, %v", n, err)
	}
	if n := w.queued([]core.SubscriptionID{x1.ID, x2.ID}); n != 0 {
		t.Fatalf("queue rows left: %d", n)
	}
	if left := w.sdb.Subscriptions(w.wsp, subStrings([]core.SubscriptionID{x1.ID, x2.ID})); left != 0 {
		t.Fatalf("subscriptions (and their wrapped keys) left: %d", left)
	}
	_, err = w.q.Read(w.ctx, w.appX, x1.ID, "", 10, 0)
	wantCode(t, err, problem.NotFound, "read after revocation")
	wantCode(t, w.enqueueErr(x1.ID, w.event(src, "2", "v1", "two", core.TaintNone)), problem.SubscriptionGone, "enqueue after revocation")
	if page := w.read(w.appZ, z.ID, "", 10); len(page.Events) != 1 {
		t.Fatal("app Z's subscription went too")
	}
	if n, err := w.q.DeleteForChain(w.ctx, w.wsp, core.PrincipalID(w.ownerID), ""); err != nil || n != 1 {
		t.Fatalf("DeleteForChain of the root = %d, %v", n, err)
	}
}

// A disabled event-queue key version makes the queue unreadable at once (crypto-shredding).
func TestDisabledKeyStopsDelivery(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	w.enqueue(sub.ID, w.event(newSource(), "1", "v1", "one", core.TaintNone))
	if _, err := w.keys.Rotate(w.ctx, w.wsp, keywrap.PurposeEventQueue); err != nil {
		t.Fatal(err)
	}
	if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 1 {
		t.Fatal("a retiring key version still opens")
	}
	if err := w.keys.DisableVersion(w.ctx, w.wsp, keywrap.PurposeEventQueue, 1); err != nil {
		t.Fatal(err)
	}
	_, err := w.q.Read(w.ctx, w.appX, sub.ID, "", 10, 0)
	wantCode(t, err, problem.Internal, "read under a disabled key")
}

// Updates and deletes are audited: by the owner (user), by an admin on another member's subscription (admin), and on
// revocation (revoked), with the events dropped.
func TestUpdatesAndDeletesAreAudited(t *testing.T) {
	w := newWorld(t, nil)
	src := newSource()
	mine := w.create(w.appX, core.SubscriptionRequest{})
	name := "secret board name"
	if _, err := w.q.Update(w.ctx, w.appX, mine.ID, core.SubscriptionPatch{Name: &name,
		SystemTypes: []string{"approval.requested"}}); err != nil {
		t.Fatal(err)
	}
	up := w.auditEvents(core.EventSubscriptionUpdated)
	if len(up) != 1 || up[0].Fields["name_changed"] != true || up[0].Fields["actor"] != string(w.appX.ID) {
		t.Fatalf("update audit %+v", up)
	}
	if b, _ := json.Marshal(up[0]); strings.Contains(string(b), name) {
		t.Fatal("the audit entry carries the name")
	}
	theirs := w.create(w.other, core.SubscriptionRequest{})
	w.enqueue(theirs.ID, w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "b", core.TaintNone))
	if err := w.q.Delete(w.ctx, w.admin, theirs.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.q.Delete(w.ctx, w.appX, mine.ID); err != nil {
		t.Fatal(err)
	}
	app := w.create(w.appZ, core.SubscriptionRequest{})
	if n, err := w.q.DeleteForChain(w.ctx, w.wsp, core.PrincipalID(w.ownerID), core.OwnerOf(w.appZ).Client); err != nil || n != 1 {
		t.Fatalf("DeleteForChain = %d, %v", n, err)
	}
	got := map[string]map[string]any{}
	for _, e := range w.auditEvents(core.EventSubscriptionDeleted) {
		got[e.Fields["subscription"].(string)] = e.Fields
	}
	if f := got[string(theirs.ID)]; f["reason"] != "admin" || f["actor"] != string(w.admin.ID) || f["events_dropped"] != 2 ||
		f["owner"] != string(w.other.ID) {
		t.Fatalf("admin delete %+v", f)
	}
	if f := got[string(mine.ID)]; f["reason"] != "user" || f["events_dropped"] != 0 {
		t.Fatalf("owner delete %+v", f)
	}
	if f := got[string(app.ID)]; f["reason"] != "revoked" || f["actor"] != nil {
		t.Fatalf("revocation %+v", f)
	}
}

// Event cursors name nothing but their tag; they check under the active event-cursor key and the retiring ones
// inside their overlap (ADR-0053): a cursor handed out before keys rotate-mac acks during the overlap and not after
// it, and not at all once the previous key is revoked.
func TestEventCursorsOutliveARotationForTheOverlap(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	w.enqueue(sub.ID, w.event(src, "1", "v1", "one", core.TaintNone))
	first := w.read(w.appX, sub.ID, "", 1)
	if _, err := w.keys.RotateMAC(w.ctx, w.wsp, keywrap.PurposeEventCursor, keys.RotateSigningOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.q.Ack(w.ctx, w.appX, sub.ID, first.Cursor); err != nil {
		t.Fatalf("a cursor from before the rotation, inside the overlap: %v", err)
	}
	w.enqueue(sub.ID, w.event(src, "2", "v1", "two", core.TaintNone))
	second := w.read(w.appX, sub.ID, "", 1)
	w.enqueue(sub.ID, w.event(src, "3", "v1", "three", core.TaintNone))
	// Past the overlap, the previous key no longer checks; the current one still does.
	w.clock.Advance(keys.Overlap[keywrap.PurposeEventCursor] + time.Minute)
	if _, err := w.keys.RotateMAC(w.ctx, w.wsp, keywrap.PurposeEventCursor, keys.RotateSigningOptions{RevokePrevious: true}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, w.q.Ack(w.ctx, w.appX, sub.ID, second.Cursor), problem.CursorInvalid, "a cursor under a revoked key")
	third := w.read(w.appX, sub.ID, "", 10)
	if err := w.q.Ack(w.ctx, w.appX, sub.ID, third.Cursor); err != nil {
		t.Fatalf("a cursor under the new key: %v", err)
	}
}
