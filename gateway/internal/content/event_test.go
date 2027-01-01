package content_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
)

// minter is a core.ChildSessions that creates the child session row, as the token service's does.
type minter struct{ w *world }

func (m minter) Mint(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r core.ChildRequest) (core.WorkSession, error) {
	id := ids.New(ids.PrefixSession)
	par := string(r.Parent)
	exp := m.w.clock.Now().Add(24 * time.Hour)
	_, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: id,
		RootPrincipalID: string(r.Subject.Root()), ParentSessionID: &par, Taint: "none", ConfMax: "public",
		CreatedAt: m.w.clock.Now(), ExpiresAt: exp})
	return core.WorkSession{ID: core.SessionID(id), ExpiresAt: exp}, err
}

// eventWorld adds a subscription owned by the owner's device, with a reader session, and one event's withheld
// value.
type eventWorld struct {
	*world
	device core.Principal
	reader core.SessionID
	sub    core.SubscriptionID
	event  string
	id     core.WithheldID
}

func newEventWorld(t *testing.T) *eventWorld {
	w := newWorld(t)
	e := &eventWorld{world: w, reader: w.session("", w.owner.ID), sub: core.SubscriptionID(ids.New(ids.PrefixSubscription)),
		event: ids.New(ids.PrefixEvent)}
	e.device = w.agentIn(w.session("", w.owner.ID))
	e.device.Kind = "device"
	e.device.Chain.IDs = e.device.Chain.IDs[:2]
	e.device.ID = e.device.Chain.IDs[1]
	root, client := core.ChainOwner(e.device)
	reader := string(e.reader)
	w.tx(func(q *store.Queries) error {
		return q.SubInsert(w.ctx, store.SubInsertParams{WorkspaceID: string(w.wsp), ID: string(e.sub), RootPrincipalID: string(root),
			Client: client, ReaderSessionID: &reader, Content: "full", SystemTypes: []string{}, TtlS: 259200,
			KeyWdek: []byte{1}, KeyKref: "k", Now: w.clock.Now()})
	})
	vals := w.filtered("an event body")
	w.tx(func(q *store.Queries) error {
		return w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Subscription: e.sub, Event: e.event, Connection: w.con.Ref.ID}, core.CameBy(w.con.Ref.ID, ""), vals)
	})
	e.id = core.WithheldID(vals[0].ID)
	return e
}

// An event's value may be asked for by the chain that owns the subscription, by a principal working in its reader
// session, and by a child session that was handed the event (kelso_taint_from, recorded by HandedEvents); by no
// one else.
func TestEventValueWhoMayAsk(t *testing.T) {
	e := newEventWorld(t)
	w := e.world
	children := content.HandedEvents(minter{w})
	mint := func(refs ...core.Ref) core.Principal {
		var ws core.WorkSession
		w.tx(func(q *store.Queries) error {
			var err error
			ws, err = children.Mint(w.ctx, q, w.wsp, core.ChildRequest{Parent: e.device.Session, Subject: e.device.Chain,
				TaintFrom: refs})
			return err
		})
		return w.agentIn(ws.ID)
	}
	handed := mint(core.Ref(e.event), core.Ref(e.event), core.Ref("itm_"+string(ids.New(ids.PrefixEvent))[4:]))
	notHanded := mint(core.Ref(ids.New(ids.PrefixEvent)))
	inReader := w.agentIn(e.reader)
	stranger := w.agentIn(w.session("", core.PrincipalID(ids.New(ids.PrefixUser))))
	stranger.Chain.IDs[0] = core.PrincipalID(ids.New(ids.PrefixUser))

	for name, p := range map[string]core.Principal{"owner chain": e.device, "reader session": inReader, "handed child": handed} {
		if _, err := w.svc.Request(w.ctx, p, e.id); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, p := range map[string]core.Principal{"child not handed": notHanded, "other root": stranger,
		"same root, other client": w.agentIn(w.session("", w.owner.ID))} {
		if _, err := w.svc.Request(w.ctx, p, e.id); code(err) != problem.NotFound {
			t.Errorf("%s: %v, want not_found", name, err)
		}
	}
}

// Release through the port: exactly the subscription and event it was withheld from, once; a subscription that is
// deleted takes its values with it.
func TestEventValueReleaseAndSubscriptionDelete(t *testing.T) {
	e := newEventWorld(t)
	w := e.world
	var err error
	w.tx(func(q *store.Queries) error {
		_, err = w.svc.Release(w.ctx, q, w.wsp, core.WithheldOwner{Subscription: e.sub, Event: ids.New(ids.PrefixEvent)}, e.id)
		return nil
	})
	if code(err) != problem.NotFound {
		t.Fatalf("another event: %v", err)
	}
	w.tx(func(q *store.Queries) error {
		_, err = w.svc.Release(w.ctx, q, w.wsp, core.WithheldOwner{Subscription: e.sub, Event: e.event}, e.id)
		return err
	})
	if err != nil || w.stored(e.id) {
		t.Fatalf("release: %v (still stored: %v)", err, w.stored(e.id))
	}

	e2 := newEventWorld(t)
	e2.exec(`DELETE FROM subscriptions WHERE id = '` + string(e2.sub) + `'`)
	if e2.stored(e2.id) {
		t.Fatal("a deleted subscription's withheld value stayed")
	}
}

// Put refuses owners that aren't exactly a call or an event, and a missing connection; values with malformed ids
// are refused; nothing is stored.
func TestPutRefusesMalformedOwners(t *testing.T) {
	w := newWorld(t)
	vals := w.filtered("body")
	call := core.CallID(ids.New(ids.PrefixCall))
	for name, o := range map[string]core.WithheldOwner{
		"nothing":            {Connection: w.con.Ref.ID},
		"no connection":      {Session: w.agent.Session, Call: call},
		"no call":            {Session: w.agent.Session, Connection: w.con.Ref.ID},
		"both":               {Session: w.agent.Session, Call: call, Subscription: "sub_x", Event: "evt_x", Connection: w.con.Ref.ID},
		"subscription only":  {Subscription: core.SubscriptionID(ids.New(ids.PrefixSubscription)), Connection: w.con.Ref.ID},
		"malformed session":  {Session: "ws_x", Call: call, Connection: w.con.Ref.ID},
		"malformed event id": {Subscription: core.SubscriptionID(ids.New(ids.PrefixSubscription)), Event: "evt_X", Connection: w.con.Ref.ID},
	} {
		var err error
		_ = w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			err = w.svc.Put(w.ctx, q, w.wsp, o, core.CameBy(w.con.Ref.ID, ""), vals)
			return err
		})
		if err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	bad := []screen.WithheldValue{{ID: "w_short", Value: []byte("x")}}
	var err error
	_ = w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		err = w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session, Call: call, Connection: w.con.Ref.ID}, core.CameBy(w.con.Ref.ID, ""), bad)
		return err
	})
	if err == nil {
		t.Error("a malformed id was stored")
	}
}
