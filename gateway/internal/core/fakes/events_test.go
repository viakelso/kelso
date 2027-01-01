package fakes

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/screen"
)

func codeOf(err error) problem.Code {
	var k *kelso.Error
	if errors.As(err, &k) {
		return k.Code
	}
	return ""
}

func appPrincipal(user, app string) core.Principal {
	return core.Principal{Workspace: "wsp_a", ID: core.PrincipalID(app), Kind: ids.KindApp, App: app,
		Scopes: []string{core.ScopeEventsRead, core.ScopeEventsWatch}, Session: "ws_app",
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user), core.PrincipalID(app)}}}
}

func TestChainOwner(t *testing.T) {
	agent := core.Principal{ID: "agt_1", Kind: ids.KindAgent, App: "app_x",
		Chain: core.Chain{IDs: []core.PrincipalID{"usr_1", "app_x", "agt_1"}}}
	for name, c := range map[string]struct {
		p            core.Principal
		root, client string
	}{
		"app":   {appPrincipal("usr_1", "app_x"), "usr_1", "app_x"},
		"agent": {agent, "usr_1", "agt_1"},
		"pat":   {core.Principal{ID: "usr_1", ClientID: "pat_1", Chain: core.Chain{IDs: []core.PrincipalID{"usr_1"}}}, "usr_1", "pat_1"},
		"web":   {core.Principal{ID: "usr_1", Chain: core.Chain{IDs: []core.PrincipalID{"usr_1"}}}, "usr_1", "usr_1"},
	} {
		if r, cl := core.ChainOwner(c.p); string(r) != c.root || cl != c.client {
			t.Errorf("%s: %s %s", name, r, cl)
		}
	}
}

// forgeCursor flips one bit of a cursor's MAC. (Overwriting the encoded text's last characters is not a forgery:
// they may already hold those characters, or differ only in padding bits the decoder ignores.)
func forgeCursor(t *testing.T, c string) string {
	t.Helper()
	raw, ok := strings.CutPrefix(c, string(ids.PrefixCursor))
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if !ok || err != nil || len(b) == 0 {
		t.Fatalf("cursor %q: %v", c, err)
	}
	b[len(b)-1] ^= 1
	return string(ids.PrefixCursor) + base64.RawURLEncoding.EncodeToString(b)
}

func TestSubscriptionsOwnershipCursorsAndDelivery(t *testing.T) {
	ctx := context.Background()
	taints := &Taints{}
	s := &Subscriptions{Taints: taints, MaxDeliveries: 2}
	x := appPrincipal("usr_1", "app_x")
	z := appPrincipal("usr_1", "app_z")
	sub, err := s.Create(ctx, x, core.SubscriptionRequest{SystemTypes: []string{"approval.requested"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, z, sub.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("another app's chain sees the subscription: %v", err)
	}
	if _, err := s.Create(ctx, x, core.SubscriptionRequest{Content: core.ContentNone}); err == nil {
		t.Fatal("thin subscription for a non-admin")
	}
	ev := func(id string, taint core.Taint) core.QueuedEvent {
		b, _ := json.Marshal(map[string]string{"id": id})
		return core.QueuedEvent{ID: id, Type: "issue.updated", Taint: taint, Body: b}
	}
	if err := s.Enqueue(ctx, nil, "wsp_a", sub.ID, []core.QueuedEvent{ev("evt_1", core.TaintNone), ev("evt_2", core.TaintHigh), ev("evt_1", core.TaintNone)}); err != nil {
		t.Fatal(err)
	}
	page, err := s.Read(ctx, x, sub.ID, "", 1, 0)
	if err != nil || len(page.Events) != 1 || !page.More {
		t.Fatalf("first read: %+v %v", page, err)
	}
	if tt, _ := taints.Current(ctx, "wsp_a", x.Session); tt != core.TaintNone {
		t.Fatalf("taint after a clean event: %s", tt)
	}
	page2, err := s.Read(ctx, x, sub.ID, page.Cursor, 10, 0)
	if err != nil || len(page2.Events) != 1 || page2.More {
		t.Fatalf("read after cursor: %+v %v", page2, err)
	}
	if tt, _ := taints.Current(ctx, "wsp_a", x.Session); tt != core.TaintHigh {
		t.Fatalf("delivery didn't raise the reader session: %s", tt)
	}
	other, _ := s.Create(ctx, x, core.SubscriptionRequest{})
	if _, err := s.Read(ctx, x, other.ID, page.Cursor, 10, 0); codeOf(err) != problem.CursorInvalid {
		t.Fatalf("cursor of another subscription: %v", err)
	}
	if err := s.Ack(ctx, x, sub.ID, forgeCursor(t, page.Cursor)); codeOf(err) != problem.CursorInvalid {
		t.Fatalf("forged cursor: %v", err)
	}
	if err := s.Ack(ctx, x, sub.ID, page.Cursor); err != nil {
		t.Fatal(err)
	}
	// evt_2 was delivered once; one more delivery, then it is dead-lettered.
	if p, _ := s.Read(ctx, x, sub.ID, "", 10, 0); len(p.Events) != 1 {
		t.Fatalf("redelivery: %+v", p)
	}
	if p, _ := s.Read(ctx, x, sub.ID, "", 10, 0); len(p.Events) != 0 {
		t.Fatalf("delivered past the limit: %+v", p)
	}
	if dl, _ := s.DeadLetters(ctx, x, sub.ID, 10, ""); len(dl.Items) != 1 || dl.Items[0].Event != "evt_2" {
		t.Fatalf("dead letters: %+v", dl)
	}
	// A system event reaches only its audience.
	if err := s.System(ctx, "wsp_a", core.Audience{Root: "usr_other"}, "approval.requested", "apr_0", nil); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Read(ctx, x, sub.ID, "", 10, 0); len(p.Events) != 0 {
		t.Fatalf("another root's system event was delivered: %+v", p)
	}
	if err := s.System(ctx, "wsp_a", core.Audience{Root: "usr_1"}, "approval.requested", "apr_1", map[string]any{"op": "x"}); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Read(ctx, x, sub.ID, "", 10, 0); len(p.Events) != 1 {
		t.Fatalf("system event: %+v", p)
	}
	if n, _ := s.DeleteForChain(ctx, "wsp_a", "usr_1", "app_x"); n != 2 {
		t.Fatalf("DeleteForChain removed %d", n)
	}
	if _, err := s.Get(ctx, x, sub.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("after revocation: %v", err)
	}
}

func TestSubscriptionsLongPollAndStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := &Subscriptions{}
	x := appPrincipal("usr_1", "app_x")
	sub, _ := s.Create(ctx, x, core.SubscriptionRequest{})
	done := make(chan core.EventPage)
	go func() {
		p, _ := s.Read(ctx, x, sub.ID, "", 10, 3*time.Second)
		done <- p
	}()
	time.Sleep(20 * time.Millisecond)
	_ = s.Enqueue(ctx, nil, "wsp_a", sub.ID, []core.QueuedEvent{{ID: "evt_1", Body: json.RawMessage(`{}`)}})
	if p := <-done; len(p.Events) != 1 {
		t.Fatalf("long-poll: %+v", p)
	}
	st, err := s.Stream(ctx, x, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.Next(ctx)
	if err != nil || d.Cursor == "" {
		t.Fatalf("stream: %+v %v", d, err)
	}
	if _, err := s.Stream(ctx, x, sub.ID, d.Cursor, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Next(ctx); !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("old stream after replacement: %v", err)
	}
	if err := st.Ack(ctx, d.Cursor); !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("old stream acked: %v", err)
	}
}

func TestWatchesAndSources(t *testing.T) {
	ctx := context.Background()
	w := &Watches{Decide: func(_ core.Principal, r core.WatchRequest) core.Outcome {
		if r.Kind == "gitlab.issue.changed" {
			return core.OutcomeAllow
		}
		return core.OutcomeAsk
	}}
	x := appPrincipal("usr_1", "app_x")
	req := core.WatchRequest{Connection: "con_1", Kind: "gitlab.issue.changed", Events: []string{"issue.created"}, Subscription: "sub_1"}
	wt, err := w.Create(ctx, x, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Kind = "gitlab.mr.changed"
	if _, err := w.Create(ctx, x, req); codeOf(err) != problem.WatchNotAllowed {
		t.Fatalf("ask created a watch: %v", err)
	}
	if _, err := w.Get(ctx, appPrincipal("usr_1", "app_z"), wt.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("foreign chain: %v", err)
	}
	if n, _ := w.PauseForChain(ctx, "wsp_a", "usr_1", "app_x", nil, core.PauseRevoked); n != 1 {
		t.Fatalf("paused %d", n)
	}

	src := &Sources{Budget: 1}
	r := core.SourceRequest{Connection: "con_1", Kind: "gitlab.issue.changed", Args: []byte{0xa0}, Root: "usr_1", CapS: 60, MinS: 30, MaxS: 60}
	a, err := src.Ensure(ctx, nil, "wsp_a", r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := src.Ensure(ctx, nil, "wsp_a", r)
	if a.ID != b.ID {
		t.Fatal("equal keys got two sources")
	}
	r.Root = "usr_2"
	if _, err := src.Ensure(ctx, nil, "wsp_a", r); codeOf(err) != problem.LimitExceeded {
		t.Fatalf("over budget: %v", err)
	}
	_ = src.Release(ctx, nil, "wsp_a", a.ID)
	if _, err := src.Get(ctx, "wsp_a", a.ID); err != nil {
		t.Fatal("released while held")
	}
	_ = src.Release(ctx, nil, "wsp_a", a.ID)
	if _, err := src.Get(ctx, "wsp_a", a.ID); err == nil {
		t.Fatal("not removed with its last hold")
	}
}

func TestIntakeDedupe(t *testing.T) {
	in := &Intake{}
	b := &brokerv1.WatchBatch{SourceId: "src_1", Epoch: 1, Seq: 1, BatchHash: []byte{1}}
	for range 2 {
		if ack, _ := in.Batch(context.Background(), "wsp_a", "brk_1", b); ack == nil || ack.GetSeq() != 1 {
			t.Fatal("no ack")
		}
	}
	if len(in.Batches) != 1 {
		t.Fatal("a re-sent batch was accepted twice")
	}
	// A known key with another hash is processed anyway, counted, and acked (watch.batch_mismatch).
	if ack, _ := in.Batch(context.Background(), "wsp_a", "brk_1", &brokerv1.WatchBatch{SourceId: "src_1", Epoch: 1, Seq: 1, BatchHash: []byte{2}}); ack == nil || in.Mismatches != 1 || len(in.Batches) != 2 {
		t.Fatal("a mismatching batch was not processed and acked")
	}
	// A source held by another broker is rejected, so that broker doesn't re-send it.
	in.Brokers = map[string]core.BrokerID{"src_1": "brk_1"}
	if ack, _ := in.Batch(context.Background(), "wsp_a", "brk_2", b); !ack.GetRejected() || ack.GetReason() != "foreign_source" {
		t.Fatalf("foreign source: %v", ack)
	}
	if in.Summary(context.Background(), "wsp_a", "brk_2", &brokerv1.PollSummary{SourceId: "src_1"}) == nil {
		t.Fatal("a foreign summary was taken")
	}
}

func TestAppsTaintsAndChildren(t *testing.T) {
	ctx := context.Background()
	apps := &Apps{}
	admin := core.Principal{Workspace: "wsp_a", ID: "usr_admin"}
	if _, err := apps.Register(ctx, admin, core.AppRegistration{Name: "board"}, nil); codeOf(err) != problem.InvalidInput {
		t.Fatalf("registered without automation: %v", err)
	}
	if _, err := apps.Register(ctx, admin, core.AppRegistration{Name: "board", Automation: core.AutomationAutomated,
		Scopes: []string{core.ScopeAgentsMint}}, nil); codeOf(err) != problem.InvalidInput {
		t.Fatalf("agents:mint without a floor: %v", err)
	}
	a, err := apps.Register(ctx, admin, core.AppRegistration{Name: "board", Automation: core.AutomationAutomated,
		Scopes: []string{core.ScopeEventsRead}, MintTaintFloor: core.TaintBase}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inter, none := core.AutomationInteractive, core.TaintNone
	if w, _ := apps.Changed(ctx, admin, a.App, core.AppPatch{Automation: &inter, MintTaintFloor: &none}); !w.Widening || len(w.Reasons) != 2 {
		t.Fatalf("widening: %+v", w)
	}
	if _, err := apps.AuthenticateClient(ctx, "wsp_a", "jwt-bearer", "x"); codeOf(err) != problem.InvalidClient {
		t.Fatalf("client auth without a verifier: %v", err)
	}

	clock := &fixedClock{t: time.Unix(1_800_000_000, 0)}
	taints := &Taints{Clock: clock}
	chain := core.Chain{IDs: []core.PrincipalID{"usr_1", "app_x"}}
	owner := core.OwnerKey{Root: "usr_1", Client: "app_x"}
	_ = taints.Record(ctx, nil, "wsp_a", owner, []core.Ref{"evt_a"}, core.TaintHigh)
	child := func(o core.OwnerKey, refs []core.Ref) core.ChildRequest {
		return core.ChildRequest{Parent: "ws_parent", Owner: o, Subject: chain, TaintFrom: refs}
	}
	children := &ChildSessions{Taints: taints, Floor: core.TaintBase}
	ws, err := children.Mint(ctx, nil, "wsp_a", child(owner, []core.Ref{"evt_a"}))
	if err != nil || ws.Taint != core.TaintHigh {
		t.Fatalf("child: %+v %v", ws, err)
	}
	if _, err := children.Mint(ctx, nil, "wsp_a", child(core.OwnerKey{Root: "usr_2", Client: "app_x"}, []core.Ref{"evt_a"})); codeOf(err) != problem.TaintSourceUnknown {
		t.Fatalf("foreign reference: %v", err)
	}
	clock.t = clock.t.Add(core.ReadTaintTTL)
	if _, err := children.Mint(ctx, nil, "wsp_a", child(owner, []core.Ref{"evt_a"})); codeOf(err) != problem.TaintSourceUnknown {
		t.Fatalf("expired reference: %v", err)
	}
	if ws, _ := children.Mint(ctx, nil, "wsp_a", child(owner, nil)); ws.Taint != core.TaintBase {
		t.Fatalf("floor: %s", ws.Taint)
	}
}

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }

// TestWithheldOwners: a value withheld from an event is released once, only to its subscription (then it is gone);
// a call's value only to its session; an owner naming both or neither, or no connection, is refused.
func TestWithheldOwners(t *testing.T) {
	ctx := context.Background()
	var w Withheld
	wsp := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	vals := []screen.WithheldValue{{Path: "body", Reason: "otp", Value: []byte(`"123456"`)}}
	ev := core.WithheldOwner{Subscription: "sub_a", Event: "evt_a", Connection: "con_a"}
	call := core.WithheldOwner{Session: "ws_a", Call: "call_a", Connection: "con_a"}
	for _, bad := range []core.WithheldOwner{{}, {Session: "ws_a", Subscription: "sub_a", Connection: "con_a"},
		{Session: "ws_a", Call: "call_a"}} {
		if err := w.Put(ctx, nil, wsp, bad, core.CameBy("con_a", ""), vals); err == nil {
			t.Fatalf("owner %+v accepted", bad)
		}
	}
	if err := w.Put(ctx, nil, wsp, ev, core.CameBy("con_a", ""), vals); err != nil {
		t.Fatal(err)
	}
	if err := w.Put(ctx, nil, wsp, call, core.CameBy("con_a", ""), vals); err != nil {
		t.Fatal(err)
	}
	evID, callID := w.IDs[0], w.IDs[1]
	for _, other := range []core.WithheldOwner{{Subscription: "sub_b", Event: "evt_a"}, call} {
		if _, err := w.Release(ctx, nil, wsp, other, evID); codeOf(err) != problem.NotFound {
			t.Fatalf("event value released to %+v: %v", other, err)
		}
	}
	if _, err := w.Release(ctx, nil, wsp, ev, callID); codeOf(err) != problem.NotFound {
		t.Fatalf("call value released to the event: %v", err)
	}
	if v, err := w.Release(ctx, nil, wsp, ev, evID); err != nil || string(v) == "" {
		t.Fatalf("release: %s %v", v, err)
	}
	if _, err := w.Release(ctx, nil, wsp, ev, evID); codeOf(err) != problem.NotFound {
		t.Fatalf("second release: %v", err)
	}
	if _, err := w.Release(ctx, nil, wsp, call, callID); err != nil {
		t.Fatalf("call release: %v", err)
	}
}

// Like the real store's primary key, the fake refuses a withheld id it holds already, whoever the owner (two
// subscribers sharing one screening must each get their own ids), and such a Put stores nothing.
func TestWithheldRefusesDuplicateIDs(t *testing.T) {
	ctx := context.Background()
	var w Withheld
	wsp := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	vals := []screen.WithheldValue{{ID: "w_abcdefghijklmnop", Path: "body", Reason: "bodies", Value: []byte(`"x"`)}}
	a := core.WithheldOwner{Subscription: "sub_a", Event: "evt_a", Connection: "con_a"}
	b := core.WithheldOwner{Subscription: "sub_b", Event: "evt_a", Connection: "con_a"}
	if err := w.Put(ctx, nil, wsp, a, core.CameBy("con_a", ""), vals); err != nil {
		t.Fatal(err)
	}
	fresh := screen.WithheldValue{ID: "w_qrstuvwxyzabcdef", Path: "title", Reason: "bodies", Value: []byte(`"y"`)}
	if err := w.Put(ctx, nil, wsp, b, core.CameBy("con_a", ""), append([]screen.WithheldValue{fresh}, vals...)); err == nil {
		t.Fatal("a second subscriber's Put reused an id")
	}
	if err := w.Put(ctx, nil, wsp, b, core.CameBy("con_a", ""), []screen.WithheldValue{fresh, fresh}); err == nil {
		t.Fatal("one Put repeated an id")
	}
	if len(w.IDs) != 1 {
		t.Fatalf("refused Puts stored %v", w.IDs)
	}
	if _, err := w.Release(ctx, nil, wsp, b, core.WithheldID(fresh.ID)); codeOf(err) != problem.NotFound {
		t.Fatalf("a refused Put's value was kept: %v", err)
	}
}
