package tunnelhub_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/poolwire"
)

// open returns the orders that nobody confirmed at the pool's present connection.
func (p *poolWorld) open(workspace string) []tunnelhub.Order {
	p.t.Helper()
	all, err := p.hub.Orders(p.ctx, core.WorkspaceID(workspace))
	if err != nil {
		p.t.Fatal(err)
	}
	var out []tunnelhub.Order
	for _, o := range all.Orders {
		if o.ConfirmedAt == nil {
			out = append(out, o)
		}
	}
	return out
}

// A confirmation counts at the connection of the pool at which it was given: the store or its keys may have come back from a
// backup before the next one. A higher number is another order.
func TestAConfirmationCountsAtOneConnection(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, s := p.joinPool(), newBroker(t)
	c := p.connectPool(pool)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	ref := c.offer(s.poolKeys(t), enrolment, workspace, app)
	c.binding()
	order := func(connection string, upTo uint64) {
		t.Helper()
		if err := p.hub.RecordOrder(p.ctx, core.WorkspaceID(workspace), connection, "default", upTo); err != nil {
			t.Fatal(err)
		}
	}
	order("con_a", 3)
	order("con_b", 5)
	if n := len(p.open(workspace)); n != 2 {
		t.Fatalf("%d orders are open before the store heard of them, want 2", n)
	}
	c.catchUp(ref)
	if o := p.open(workspace); len(o) != 0 {
		t.Fatalf("open after the store caught up with them: %+v", o)
	}
	order("con_a", 3) // known already
	if o := p.open(workspace); len(o) != 0 {
		t.Errorf("the same order again opened %+v", o)
	}
	order("con_a", 4)
	if o := p.open(workspace); len(o) != 1 || o[0].Connection != "con_a" || o[0].UpTo != 4 {
		t.Errorf("open after a higher number: %+v, want con_a up to 4", o)
	}

	c = p.connectPool(pool)
	if n := len(p.open(workspace)); n != 2 {
		t.Errorf("%d orders are open at the pool's next connection, want both", n)
	}
	c.catchUp(ref)
	if o := p.open(workspace); len(o) != 0 {
		t.Errorf("open after it caught up again: %+v", o)
	}
}

// hears is what the store hears before it is used.
func (c *poolClient) hears(ref *brokerv1.StoreRef) *brokerv1.StoreWord {
	c.t.Helper()
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
	return c.word()
}

func (c *poolClient) word() *brokerv1.StoreWord {
	c.t.Helper()
	w := c.next().GetWord()
	if w == nil {
		c.t.Fatal("no word")
	}
	return w
}

func (c *poolClient) did(ref *brokerv1.StoreRef, w *brokerv1.StoreWord) {
	c.t.Helper()
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: ref, Digest: w.GetDigest()}}})
}

func (c *poolClient) permitted() {
	c.t.Helper()
	if f := c.next(); f.GetPermit() == nil {
		c.t.Fatalf("%v, want a permit", f)
	}
}

func connectionsOf(w *brokerv1.StoreWord) string {
	var out []string
	for _, r := range w.GetOrders() {
		out = append(out, r.GetConnectionId())
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// A pool that connects while an order waits for scheduled drafts would destroy the credential that deletes them if it heard of the
// order. It hears the others, and this one counts as unconfirmed until the drafts are done. The first confirmation is kept.
func TestAnOrderThatWaitsForDraftsIsNotHeard(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, _, wsp, brk := p.inUse(true)
	ref := refOf(wsp, brk)
	now := time.Now()
	p.qIn(wsp, func(q *store.Queries) error {
		if err := q.KeptPut(p.ctx, store.KeptPutParams{WorkspaceID: string(wsp), ConnectionID: conA, Op: "slack.draft.renew", Item: "Q1", Input: json.RawMessage(`{}`),
			RenewAt: now.Add(24 * time.Hour), CallID: "call_x", Chain: []string{"usr_x"}, Now: now}); err != nil {
			return err
		}
		_, err := q.ConnectionEnd(p.ctx, now, string(wsp), conA)
		return err
	})
	p.order(wsp, conA)
	p.order(wsp, conB)
	draft := func(code string) {
		t.Helper()
		if err := storetest.TryAdmin(t, p.db, `UPDATE kept_items SET left_code = `+code); err != nil {
			t.Fatal(err)
		}
	}
	both := conA + " " + conB
	if conB < conA {
		both = conB + " " + conA
	}

	c := p.connectPool(pool)
	w := c.hears(ref)
	if got := connectionsOf(w); got != conB {
		t.Fatalf("heard of %q, want the order that waits for nothing", got)
	}
	c.did(ref, w)
	c.permitted()
	if o := p.open(string(wsp)); len(o) != 1 || o[0].Connection != conA {
		t.Errorf("open: %+v, want the order that waits", o)
	}

	c = p.connectPool(pool)
	w = c.hears(ref)
	draft(`'timeout'`) // given up between the word and the answer
	c.did(ref, w)
	if w = c.word(); connectionsOf(w) != both {
		t.Fatalf("heard of %q once the draft is done, want both", connectionsOf(w))
	}
	c.did(ref, w)
	c.permitted()
	first, err := p.hub.Orders(p.ctx, wsp)
	if err != nil || len(p.open(string(wsp))) != 0 || len(first.Destroyed) != 1 || first.Destroyed[conA].IsZero() || !first.Behind.IsZero() {
		t.Fatalf("%+v %v, want both confirmed, and the ended connection noted", first, err)
	}

	draft(`NULL`) // whatever comes after a confirmation, the store may be from before it
	c = p.connectPool(pool)
	if of, err := p.hub.Orders(p.ctx, wsp); err != nil || of.Behind.IsZero() || !of.Destroyed[conA].Equal(first.Destroyed[conA]) {
		t.Errorf("before it caught up: %+v %v", of, err)
	}
	if w = c.hears(ref); connectionsOf(w) != both {
		t.Errorf("heard of %q, want the confirmed order again", connectionsOf(w))
	}
	c.did(ref, w)
	c.permitted()
	p.order(wsp, conA)
	of, err := p.hub.Orders(p.ctx, wsp)
	if err != nil || !of.Destroyed[conA].Equal(first.Destroyed[conA]) {
		t.Errorf("after a repeat: %+v %v, want the first time", of, err)
	}
}

// inUse is a workspace with a store that has its permit.
func (p *poolWorld) inUse(managed bool) (pool *fakeBroker, c *poolClient, workspace core.WorkspaceID, brk core.BrokerID) {
	p.t.Helper()
	pool, s := p.joinPool(), newBroker(p.t)
	c = p.connectPool(pool)
	ws, app := p.want(p.t, managed)
	c.wanted(ws)
	p.offerAgain = func(c *poolClient) { c.offer(s.poolKeys(p.t), enrolment, ws, app) }
	ref := c.offer(s.poolKeys(p.t), enrolment, ws, app)
	c.binding()
	c.catchUp(ref)
	p.connection(core.WorkspaceID(ws), s.id, conA)
	p.connection(core.WorkspaceID(ws), s.id, conB)
	return pool, c, core.WorkspaceID(ws), s.id
}

func (p *poolWorld) connection(wsp core.WorkspaceID, brk core.BrokerID, id string) {
	p.t.Helper()
	p.connectionAs(wsp, brk, id, "active")
}

func (p *poolWorld) connectionAs(wsp core.WorkspaceID, brk core.BrokerID, id, status string) {
	p.t.Helper()
	p.qIn(wsp, func(q *store.Queries) error {
		b, err := q.BrokerGet(p.ctx, string(wsp), string(brk))
		if err != nil || len(b) != 1 {
			return fmt.Errorf("%d brokers %w", len(b), err)
		}
		_, err = q.ConnectionInsert(p.ctx, store.ConnectionInsertParams{WorkspaceID: string(wsp), ID: id, Label: id[:8], Connector: "github",
			BrokerGroupID: &b[0].GroupID, BrokerID: &b[0].ID,
			ConnectorMajor: 1, Scope: "shared", Config: json.RawMessage(`{}`), Status: status, Health: "ok", Origin: "tunnel", Now: time.Now()})
		return err
	})
}

func (p *poolWorld) order(wsp core.WorkspaceID, connection string) {
	p.t.Helper()
	if err := p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
		st, err := q.StoreStandingGet(ctx, string(wsp))
		if err != nil || len(st) != 1 {
			return fmt.Errorf("%d stores %w", len(st), err)
		}
		_, err = p.hub.OrderDestroyed(ctx, q, wsp, core.BrokerID(st[0].BrokerID), connection, []string{"default"})
		return err
	}); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolWorld) hubTx(wsp core.WorkspaceID, fn func(ctx context.Context, q *store.Queries) error) error {
	return p.st.WithWorkspace(p.ctx, wsp, func(q *store.Queries) error { return fn(p.ctx, q) })
}

func (p *poolWorld) qIn(wsp core.WorkspaceID, fn func(q *store.Queries) error) {
	p.t.Helper()
	if err := p.st.WithWorkspace(p.ctx, wsp, fn); err != nil {
		p.t.Fatal(err)
	}
}

const (
	conA = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	conC = "con_cccccccccccccccccccccccccc"
	conB = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// The store's OK over its tunnel counts only for the order that was sent, at the connection of the pool at which it was sent.
func TestAnAnswerOverTheTunnelConfirmsOneOrder(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, _, wsp, _ := p.inUse(true)
	p.order(wsp, conA)
	before, err := p.hub.Orders(p.ctx, wsp)
	if err != nil || before.Epoch == 0 || len(before.Orders) != 1 || !before.Orders[0].Unheard {
		t.Fatalf("%+v %v, want one order to send", before, err)
	}
	confirm := func(of tunnelhub.StoreOrders, want bool, what string) {
		t.Helper()
		if noted, err := p.hub.OrderConfirmed(p.ctx, wsp, of, of.Orders[0], 0); err != nil || noted != want {
			t.Errorf("%s: noted %t %v, want %t", what, noted, err, want)
		}
	}
	p.order(wsp, conA) // a sign-in may have begun since the first one
	confirm(before, false, "an order with a lower number")
	now, _ := p.hub.Orders(p.ctx, wsp)
	confirm(now, true, "the order")
	if o := p.open(string(wsp)); len(o) != 0 {
		t.Errorf("still open: %+v", o)
	}
	p.order(wsp, conA)
	now, _ = p.hub.Orders(p.ctx, wsp)
	c := p.connectPool(pool)
	away, err := p.hub.Orders(p.ctx, wsp)
	if err != nil || away.Epoch != 0 {
		t.Errorf("an order may go to a store that hasn't caught up: %+v %v", away, err)
	}
	confirm(away, false, "a store that hasn't caught up")
	if _, err := p.hub.OrderConfirmed(p.ctx, wsp, now, now.Orders[0], 0); err != nil { // sent before the pool connected again
		t.Fatal(err)
	}
	if o := p.open(string(wsp)); len(o) != 1 {
		t.Errorf("an answer from before the pool's newest connection counts: %+v open", o)
	}
	_ = c
}

func (p *poolWorld) begins(wsp core.WorkspaceID, brk core.BrokerID) *core.SignInStart {
	p.t.Helper()
	began, err := p.hub.SignInBegins(p.ctx, wsp, brk, conA, "default")
	if err != nil {
		p.t.Fatal(err)
	}
	return &began
}

// signsIn is a whole sign-in that gets this number.
func (p *poolWorld) signsIn(wsp core.WorkspaceID, brk core.BrokerID, number uint64) {
	p.t.Helper()
	if err := p.hub.SignInNumbered(p.ctx, wsp, brk, conA, "default", p.begins(wsp, brk), number); err != nil {
		p.t.Fatal(err)
	}
}

// later moves every sign-in under way into the past.
func (p *poolWorld) later(d time.Duration) {
	p.t.Helper()
	if err := storetest.TryAdmin(p.t, p.db, fmt.Sprintf(`UPDATE sign_ins_under_way SET begun_at = begun_at - interval '%d seconds'`, int(d.Seconds()))); err != nil {
		p.t.Fatal(err)
	}
}

// underWay is how many sign-ins the database has under way.
func (p *poolWorld) underWay(want int) {
	p.t.Helper()
	if n := storetest.Count(p.t, p.db, "sign_ins_under_way"); n != want {
		p.t.Errorf("%d sign-ins are kept as under way, want %d", n, want)
	}
}

// another is a second gateway, whose clock is ahead.
func (p *poolWorld) another(ahead time.Duration) *poolWorld {
	other := *p.world
	other.srv = nil
	other.start(func(c *tunnelhub.Config) {
		c.Pools = brokerpools.New(p.idn)
		quick(c)
		if ahead > 0 {
			c.Clock = fakes.NewClock(time.Now().Add(ahead))
		}
	})
	return &poolWorld{world: &other, pool: p.pool}
}

// Whatever the store may come to hold can be ordered destroyed, also a sign-in whose number wasn't known when the order came.
func TestAnOrderCoversASignInUnderWay(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	numbered := func(began *core.SignInStart, n uint64) error {
		return p.hub.SignInNumbered(p.ctx, wsp, brk, conA, "default", began, n)
	}
	if err := numbered(&core.SignInStart{}, 1); err == nil {
		t.Error("a sign-in that never began has a number")
	}
	if err := numbered(p.begins(wsp, brk), 0); err == nil {
		t.Error("a store that gives no number is trusted with a sign-in")
	}
	p.signsIn(wsp, brk, 4)
	p.order(wsp, conA)
	if o := p.open(string(wsp)); len(o) != 1 || o[0].UpTo <= 4 {
		t.Fatalf("%+v doesn't cover sign-in 4", o)
	}

	first := p.begins(wsp, brk)
	p.order(wsp, conA) // before the store's answer is here
	second := p.begins(wsp, brk)
	if err := numbered(first, 9); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a sign-in that was ordered destroyed goes on, because another one began: %v", err)
	}
	if o := p.open(string(wsp)); len(o) != 1 || o[0].UpTo != 9 {
		t.Errorf("%+v, want the order raised to sign-in 9", o)
	}
	if err := numbered(second, 9); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a number that the store will retire when it hears the order: %v", err)
	}
	if err := numbered(second, 10); err != nil {
		t.Errorf("a sign-in after the order: %v", err)
	}
	if o := p.open(string(wsp)); len(o) != 1 || o[0].UpTo != 9 {
		t.Errorf("%+v: the next sign-in is covered by the old order", o)
	}
}

// catchUpFrom is catchUp for a store that says this of itself.
func (c *poolClient) catchUpFrom(ref *brokerv1.StoreRef, l poolwire.List) {
	c.t.Helper()
	st := &brokerv1.StoreStanding{Store: ref, Parts: 1, Highest: l.Highest}
	for _, r := range l.Retired {
		st.Retired = append(st.Retired, &brokerv1.Retirement{ConnectionId: r.Connection, Slot: r.Slot, UpTo: r.UpTo})
	}
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: st}})
	w := c.next().GetWord()
	if w == nil {
		c.t.Fatal("no word")
	}
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: ref, Digest: w.GetDigest()}}})
	if f := c.next(); f.GetPermit() == nil {
		c.t.Fatalf("%v, want a permit", f)
	}
}

func refOf(wsp core.WorkspaceID, brk core.BrokerID) *brokerv1.StoreRef {
	return &brokerv1.StoreRef{EnrolmentId: enrolment, Workspace: string(wsp), BrokerId: string(brk)}
}

// upTo is the one order there is, confirmed or not.
func (p *poolWorld) upTo(wsp core.WorkspaceID) (upTo uint64, confirmed bool) {
	p.t.Helper()
	all, err := p.hub.Orders(p.ctx, wsp)
	if err != nil || len(all.Orders) != 1 {
		p.t.Fatalf("%+v %v, want one order", all, err)
	}
	return all.Orders[0].UpTo, all.Orders[0].ConfirmedAt != nil
}

// The pool connects again while a person is at the service's page. The store then says that the slot is retired up to the number
// before the credential it holds. Taken for an order, that would destroy the new credential, and the old one is replaced by then.
func TestAReportDuringASignInDestroysNothing(t *testing.T) {
	inSlot5 := poolwire.List{Highest: 6, Retired: []poolwire.Retirement{{Connection: conA, Slot: "default", UpTo: 4}}}
	for name, tc := range map[string]struct{ ordered, numbered, refused bool }{
		"while the person is at the service":        {numbered: true},
		"before the store's answer is here":         {},
		"after an order, at the service":            {ordered: true, numbered: true, refused: true},
		"after an order, before the store's answer": {ordered: true, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPoolWorld(t, quick)
			pool, _, wsp, brk := p.inUse(true)
			p.signsIn(wsp, brk, 5)
			began := p.begins(wsp, brk)
			if tc.numbered {
				if err := p.hub.SignInNumbered(p.ctx, wsp, brk, conA, "default", began, 6); err != nil {
					t.Fatal(err)
				}
				began = nil
			}
			if tc.ordered {
				p.order(wsp, conA)
			}
			p.connectPool(pool).catchUpFrom(refOf(wsp, brk), inSlot5)
			err := p.hub.SignInNumbered(p.ctx, wsp, brk, conA, "default", began, 6)
			upTo, _ := p.upTo(wsp)
			if refused := kelso.CodeOf(err) == problem.Conflict; refused != tc.refused || !refused && err != nil || (upTo >= 6) != tc.refused {
				t.Errorf("sign-in 6: %v, and the slot is retired up to %d; want it refused and destroyed: %t", err, upTo, tc.refused)
			}
		})
	}
}

// The gateway doesn't know every number that a store gave: it came back from a backup, or the pool's host set a credential. An
// order covers these too, or it would be confirmed while the credential can still be read.
func TestAnOrderCoversWhatTheGatewayDidNotKnow(t *testing.T) {
	inSlot8 := poolwire.List{Highest: 8, Retired: []poolwire.Retirement{{Connection: conA, Slot: "default", UpTo: 7}}}
	t.Run("after a restore of the gateway", func(t *testing.T) {
		p := newPoolWorld(t, quick)
		pool, _, wsp, brk := p.inUse(true)
		p.signsIn(wsp, brk, 4) // the newest one in the backup
		p.order(wsp, conA)
		p.connectPool(pool).catchUpFrom(refOf(wsp, brk), inSlot8)
		if upTo, confirmed := p.upTo(wsp); upTo != 8 || !confirmed {
			t.Errorf("up to %d, confirmed %t, want sign-in 8 destroyed", upTo, confirmed)
		}
	})
	t.Run("two set on the pool's host", func(t *testing.T) {
		p := newPoolWorld(t, quick)
		_, _, wsp, _ := p.inUse(true)
		p.order(wsp, conA)
		answers := func(newer uint64) bool {
			t.Helper()
			of, err := p.hub.Orders(p.ctx, wsp)
			if err != nil {
				t.Fatal(err)
			}
			noted, err := p.hub.OrderConfirmed(p.ctx, wsp, of, of.Orders[0], newer)
			if err != nil {
				t.Fatal(err)
			}
			return noted
		}
		if noted := answers(2); noted {
			t.Error("the store still holds sign-in 2, and that counts as destroyed")
		}
		if upTo, confirmed := p.upTo(wsp); upTo != 2 || confirmed {
			t.Errorf("up to %d, confirmed %t, want an open order up to 2", upTo, confirmed)
		}
		if noted := answers(0); !noted {
			t.Error("nothing is left, and that doesn't count")
		}
	})
	t.Run("the next connection finds one that the host set", func(t *testing.T) {
		p := newPoolWorld(t, quick)
		pool, _, wsp, brk := p.inUse(true)
		p.order(wsp, conA)
		// Meanwhile another slot's sign-in had a higher number than the host's, so the store's highest is no news.
		if err := p.hub.RecordOrder(p.ctx, wsp, conA, "stream", 8); err != nil {
			t.Fatal(err)
		}
		p.connectPool(pool).catchUpFrom(refOf(wsp, brk), inSlot8)
		all, err := p.hub.Orders(p.ctx, wsp)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range all.Orders {
			if o.UpTo != 8 {
				t.Errorf("%s is ordered up to %d, and the store may hold 8 there", o.Slot, o.UpTo)
			}
		}
	})
	t.Run("a sign-in after the order stays", func(t *testing.T) {
		p := newPoolWorld(t, quick)
		pool, _, wsp, brk := p.inUse(true)
		p.order(wsp, conA)
		p.signsIn(wsp, brk, 8)
		of, err := p.hub.Orders(p.ctx, wsp)
		if err != nil {
			t.Fatal(err)
		}
		if noted, err := p.hub.OrderConfirmed(p.ctx, wsp, of, of.Orders[0], 8); err != nil || !noted {
			t.Errorf("the order doesn't count, because somebody signed in again: %t %v", noted, err)
		}
		p.connectPool(pool).catchUpFrom(refOf(wsp, brk), inSlot8)
		if upTo, _ := p.upTo(wsp); upTo >= 8 {
			t.Errorf("sign-in 8 came after the order and is ordered destroyed with it: up to %d", upTo)
		}
	})
}

// A sign-in that the gateway let in after an order isn't the order's, also while its number isn't known here. What nobody can explain is.
func TestAnOrderLeavesTheSignInAfterIt(t *testing.T) {
	inSlot8 := poolwire.List{Highest: 8, Retired: []poolwire.Retirement{{Connection: conA, Slot: "default", UpTo: 7}}}
	type world struct {
		*poolWorld
		pool *fakeBroker
		wsp  core.WorkspaceID
		brk  core.BrokerID
	}
	// answers is the store's answer to the order: it holds this sign-in.
	answers := func(w world, newer uint64) (noted bool) {
		t.Helper()
		of, err := w.hub.Orders(w.ctx, w.wsp)
		if err != nil || len(of.Orders) != 1 {
			t.Fatalf("%+v %v", of, err)
		}
		if noted, err = w.hub.OrderConfirmed(w.ctx, w.wsp, of, of.Orders[0], newer); err != nil {
			t.Fatal(err)
		}
		return noted
	}
	reconnects := func(w world) { w.connectPool(w.pool).catchUpFrom(refOf(w.wsp, w.brk), inSlot8) }
	replies := func(w world) {
		if answers(w, 8) {
			t.Error("the order counts as carried out, and nobody knows yet whose sign-in 8 is")
		}
	}
	for name, sees := range map[string]func(world){"the pool connects again": reconnects, "the store answers the order late": replies} {
		for _, confirmed := range []bool{false, true} {
			setUp := func(t *testing.T) world {
				w := world{poolWorld: newPoolWorld(t, quick)}
				w.pool, _, w.wsp, w.brk = w.inUse(true)
				w.signsIn(w.wsp, w.brk, 4)
				w.order(w.wsp, conA)
				if confirmed && !answers(w, 0) {
					t.Fatal("the order isn't confirmed")
				}
				return w
			}
			numbered := func(w world, began *core.SignInStart, n uint64) error {
				return w.hub.SignInNumbered(w.ctx, w.wsp, w.brk, conA, "default", began, n)
			}
			refused := func(w world, began *core.SignInStart) {
				t.Helper()
				if err := w.hub.SignInRefused(w.ctx, w.wsp, w.brk, conA, "default", *began); err != nil {
					t.Fatal(err)
				}
			}
			stays := func(t *testing.T, w world) {
				t.Helper()
				if upTo, _ := w.upTo(w.wsp); upTo >= 8 {
					t.Errorf("the order from before sign-in 8 is raised to %d", upTo)
				}
			}
			covers := func(t *testing.T, w world) {
				t.Helper()
				sees(w)
				if upTo, _ := w.upTo(w.wsp); upTo != 8 {
					t.Errorf("ordered up to %d, and nobody can explain sign-in 8", upTo)
				}
			}
			for what, run := range map[string]func(*testing.T, world){
				"its number comes late": func(t *testing.T, w world) {
					began := w.begins(w.wsp, w.brk)
					sees(w)
					stays(t, w)
					if o := w.open(string(w.wsp)); len(o) != 1 && !confirmed {
						t.Errorf("open: %+v, want the order", o)
					}
					if err := numbered(w, began, 8); err != nil {
						t.Errorf("a sign-in after the order: %v", err)
					}
					if !answers(w, 8) {
						t.Error("the order doesn't count, though sign-in 8 is known")
					}
					stays(t, w)
				},
				"another one was refused": func(t *testing.T, w world) {
					first, second := w.begins(w.wsp, w.brk), w.begins(w.wsp, w.brk)
					refused(w, second)
					sees(w)
					stays(t, w)
					if err := numbered(w, first, 8); err != nil {
						t.Errorf("a sign-in after the order: %v", err)
					}
				},
				"it is refused, and the host set one": func(t *testing.T, w world) {
					refused(w, w.begins(w.wsp, w.brk))
					covers(t, w)
				},
				"another order comes": func(t *testing.T, w world) {
					old := w.begins(w.wsp, w.brk)
					w.order(w.wsp, conA)
					w.underWay(0)
					covers(t, w)
					began := w.begins(w.wsp, w.brk)
					refused(w, old) // isn't counted any more, and mustn't take the new one's place
					w.connectPool(w.pool).catchUpFrom(refOf(w.wsp, w.brk), poolwire.List{Highest: 9})
					if err := numbered(w, began, 9); err != nil {
						t.Errorf("a sign-in after the second order: %v", err)
					}
				},
				"its gateway stops, and another one goes on": func(t *testing.T, w world) {
					w.begins(w.wsp, w.brk)
					there := w
					there.poolWorld = w.another(0)
					sees(there)
					stays(t, w)
					w.later(5 * time.Minute)
					covers(t, there)
				},
				"its gateway stops, and others are refused meanwhile": func(t *testing.T, w world) {
					w.begins(w.wsp, w.brk)
					w.later(3 * time.Minute)
					refused(w, w.begins(w.wsp, w.brk))
					sees(w)
					stays(t, w)
					w.later(3 * time.Minute)
					refused(w, w.begins(w.wsp, w.brk))
					covers(t, w) // the first one's time is over
				},
				"another one's refusal arrives late, at a gateway whose clock is behind": func(t *testing.T, w world) {
					late := w.begins(w.wsp, w.brk)
					w.later(3*time.Minute + 30*time.Second)
					began := w.another(time.Minute).begins(w.wsp, w.brk) // there the first one's time is over
					refused(w, late)
					sees(w)
					stays(t, w)
					if err := numbered(w, began, 8); err != nil {
						t.Errorf("a sign-in after the order: %v", err)
					}
				},
				"it is given up, and the next one is not": func(t *testing.T, w world) {
					w.begins(w.wsp, w.brk)
					w.later(5 * time.Minute)
					began := w.begins(w.wsp, w.brk)
					sees(w)
					stays(t, w)
					w.underWay(1)
					refused(w, began)
					w.underWay(0)
					covers(t, w)
				},
			} {
				t.Run(fmt.Sprintf("%s, order confirmed %t: %s", name, confirmed, what), func(t *testing.T) { run(t, setUp(t)) })
			}
		}
	}
}

// A store that has no place left takes no new sign-in. What it holds can still be ordered destroyed.
func TestASignInKeepsThePlaceOfItsOrder(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	if _, err := p.hub.SignInBegins(p.ctx, wsp, brk, conA, "default"); err != nil {
		t.Fatal(err)
	}
	// As many places as a store can keep orders, less than one more.
	n := (4<<20)/(len(conA)+len("default")+8) - 1
	if err := storetest.TryAdmin(t, p.db, fmt.Sprintf(`INSERT INTO sign_in_places (workspace_id, connection_id, slot, after)
		SELECT '%s', 'con_7' || translate(lpad(to_hex(i), 25, '0'), '0189', 'ghij'), 'default', 0 FROM generate_series(1, %d) i`, wsp, n)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.hub.SignInBegins(p.ctx, wsp, brk, conB, "default"); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a sign-in without a place for its order: %v", err)
	}
	if _, err := p.hub.SignInBegins(p.ctx, wsp, brk, conA, "default"); err != nil {
		t.Errorf("another sign-in in a slot that has its place: %v", err)
	}
	p.order(wsp, conA)
	if err := p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
		_, err := p.hub.OrderDestroyed(ctx, q, wsp, brk, conB, []string{"default"})
		return err
	}); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("an order for a slot nobody signed in to takes another's place: %v", err)
	}
}

// Every other broker numbers nothing, and an ordinary workspace's store takes no order.
func TestOnlyAManagedStoreTakesOrders(t *testing.T) {
	p := newPoolWorld(t, quick)
	b := newBroker(t)
	p.join(b)
	if _, err := p.hub.SignInBegins(p.ctx, p.wsp, b.id, conA, "default"); err != nil {
		t.Errorf("an ordinary broker's sign-in: %v", err)
	}
	if err := p.hub.SignInNumbered(p.ctx, p.wsp, b.id, conA, "default", nil, 0); err != nil {
		t.Errorf("an ordinary broker's sign-in without a number: %v", err)
	}
	order := func(wsp core.WorkspaceID, brk core.BrokerID) error {
		return p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
			_, err := p.hub.OrderDestroyed(ctx, q, wsp, brk, conA, []string{"default"})
			return err
		})
	}
	if err := order(p.wsp, b.id); !errors.Is(err, brokerpools.ErrUnknown) {
		t.Errorf("an order without a store in a pool: %v", err)
	}
	_, _, wsp, brk := p.inUse(false)
	if err := order(wsp, brk); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("an order for an ordinary workspace's store: %v", err)
	}
}

// Whoever ends a connection orders its credentials destroyed. A sign-in that began after that would leave one that nobody orders.
func TestAnEndedConnectionBeginsNoSignIn(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	begin := func(con string) error {
		_, err := p.hub.SignInBegins(p.ctx, wsp, brk, con, "default")
		return err
	}
	end := func(con, how string) {
		t.Helper()
		if err := storetest.TryAdmin(t, p.db, fmt.Sprintf(`UPDATE connections SET %s WHERE workspace_id = '%s' AND id = '%s'`, how, wsp, con)); err != nil {
			t.Fatal(err)
		}
	}
	end(conA, "status = 'disabled'") // a sign-in is how it comes back
	if err := begin(conA); err != nil {
		t.Errorf("a disabled connection: %v", err)
	}
	end(conA, "status = 'removed'")
	end(conB, "status = 'disabled', end_stop = 1")
	for con, what := range map[string]string{conA: "a removed connection", conB: "one whose owner left", conA[:29] + "b": "one that never was"} {
		if err := begin(con); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// The sign-in looks after the order is written, and not at a connection that is just about to end.
func TestASignInWaitsForTheEndOfItsConnection(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	began := make(chan error, 1)
	if err := p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
		if _, err := p.hub.OrderDestroyed(ctx, q, wsp, brk, conA, []string{"default"}); err != nil {
			return err
		}
		go func() {
			_, err := p.hub.SignInBegins(p.ctx, wsp, brk, conA, "default")
			began <- err
		}()
		select {
		case err := <-began:
			return fmt.Errorf("the sign-in doesn't wait for the order: %w", err)
		case <-time.After(300 * time.Millisecond):
		}
		_, err := q.ConnectionEnd(ctx, time.Now(), string(wsp), conA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-began; kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a sign-in that began while its connection ended: %v", err)
	}
}

// In a workspace that is being deleted no sign-in begins, whether its slot had one before or not. An order is still kept.
func TestAClosedWorkspaceBeginsNoSignIn(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	if _, err := p.hub.SignInBegins(p.ctx, wsp, brk, conA, "default"); err != nil {
		t.Fatal(err)
	}
	if err := p.st.CloseWorkspace(p.ctx, wsp, 1, time.Hour, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, con := range []string{conA, conB} {
		if _, err := p.hub.SignInBegins(p.ctx, wsp, brk, con, "default"); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("a sign-in begins in a closed workspace: %v", err)
		}
	}
	p.order(wsp, conA)
}

// When the pool is revoked nobody can tell what became of the store, so another pool gives the workspace a new one, and nothing of
// the old one counts for it.
func TestAWorkspaceLeavesARevokedPool(t *testing.T) {
	p := newPoolWorld(t, quick)
	old, _, wsp, brk := p.inUse(true)
	p.order(wsp, conA)
	p.begins(wsp, brk)
	other := p.joinPool()
	if err := p.hub.WantStore(p.ctx, wsp, other.id); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a second store while the first one is there: %v", err)
	}
	if err := p.pools().Revoke(p.ctx, old.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	c := p.connectPool(other)
	if err := p.hub.WantStore(p.ctx, wsp, other.id); err != nil {
		t.Fatal(err)
	}
	f := c.next()
	if f.GetEnrol().GetWorkspace() != string(wsp) || f.GetEnrol().GetAfter() != "" {
		t.Fatalf("%v, want the wish for a store that follows none at this pool", f)
	}
	s := newBroker(t)
	ref := c.offer(s.poolKeys(t), "enr_bbbbbbbbbbbbbbbbbbbbbbbbbb", string(wsp), f.GetEnrol().GetApp())
	c.binding()
	c.catchUp(ref)
	if all, err := p.hub.Orders(p.ctx, wsp); err != nil || len(all.Orders) != 0 || all.Broker != s.id {
		t.Errorf("%+v %v: the new store seems to have confirmed what was ordered of the old one", all, err)
	}
	p.underWay(0)
	var was store.Broker
	p.qIn(wsp, func(q *store.Queries) error {
		rows, err := q.BrokerGet(p.ctx, string(wsp), string(brk))
		was = rows[0]
		return err
	})
	// The app repeats its order for an account of the old store. The new one would confirm it, and the credential is still in the old.
	if err := p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
		if _, err := q.ConnectionEnd(ctx, time.Now(), string(wsp), conA); err != nil {
			return err
		}
		if ordered, err := p.hub.OrderDestroyed(ctx, q, wsp, brk, conA, []string{"default"}); err != nil || ordered {
			return fmt.Errorf("ordered %t %w", ordered, err)
		}
		return nil
	}); err != nil {
		t.Errorf("an order for what the old store held: %v", err)
	}
	c = p.connectPool(other)
	c.catchUp(ref)
	if all, err := p.hub.Orders(p.ctx, wsp); err != nil || len(all.Orders) != 0 || len(all.Destroyed) != 0 {
		t.Errorf("%+v %v: the new store confirmed what it never had", all, err)
	}
	p.connection(wsp, s.id, conC)
	p.order(wsp, conC)
	if o := p.open(string(wsp)); len(o) != 1 || o[0].Connection != conC {
		t.Errorf("open: %+v, want the order for an account of the new store", o)
	}
	if was.Status != "revoked" {
		t.Errorf("the old store is a broker of the workspace still: %s", was.Status)
	}
	if _, err := p.hub.SignInBegins(p.ctx, wsp, brk, conA, "default"); err == nil {
		t.Error("a sign-in begins at the old store")
	}
}

// A workspace gets its store from the pool that was paired first, and waits for that one however long it is away. Only when the pool is
// revoked another one is asked. The creation goes on as soon as there is a pool, and as soon as the store is there.
func TestAWorkspaceIsGivenAStore(t *testing.T) {
	p := newPoolWorld(t, quick)
	wsp, app := storetest.NewWorkspace(t, p.db, p.st, "given", p.km.Provision).ID, ids.New(ids.PrefixApp)
	storetest.ManagingApp(t, p.db, app)
	storetest.Manage(t, p.db, string(wsp), app)
	waits := func() {
		t.Helper()
		storetest.SetManaged(t, p.db, string(wsp), `state = 'creating', unsettled_since = now(), next_settle = now() + interval '1 hour', settle_tries = 9`)
	}
	provide := func(want bool) {
		t.Helper()
		if ready, err := p.hub.ProvideStore(p.ctx, wsp); err != nil || ready != want {
			t.Fatalf("ready %v %v, want %v", ready, err, want)
		}
	}
	at := func(pool *fakeBroker) {
		t.Helper()
		if st, err := p.pools().Store(p.ctx, wsp); err != nil || st == nil || st.PoolID != string(pool.id) {
			t.Fatalf("%+v %v, want it at %s", st, err, pool.id)
		}
	}
	if _, err := p.hub.ProvideStore(p.ctx, wsp); !errors.Is(err, tunnelhub.ErrNoPool) {
		t.Fatalf("without a pool: %v", err)
	}
	waits()
	p.due(0)
	first := p.joinPool()
	p.due(1)
	second := p.joinPool()
	provide(false)
	at(first)
	p.connectPool(second)
	provide(false) // the first one is away
	at(first)
	if err := p.pools().Revoke(p.ctx, first.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	provide(false)
	at(second)
	waits()
	p.due(0)
	c := p.connectPool(second)
	c.wanted(string(wsp))
	s := newBroker(t)
	c.offer(s.poolKeys(t), enrolment, string(wsp), app)
	c.binding()
	p.due(1)
	provide(true)
	p.qIn(wsp, func(q *store.Queries) error {
		return q.BrokerRevoke(p.ctx, string(wsp), string(s.id))
	})
	if _, err := p.hub.ProvideStore(p.ctx, wsp); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("with a revoked store: %v, want a conflict", err)
	}
}

// A store that is enrolled while a deletion can still be taken back is there after the restore, and the creation goes on at once.
func TestAStoreEnrolledDuringADeletion(t *testing.T) {
	p := newPoolWorld(t, quick)
	c := p.connectPool(p.joinPool())
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	wsp := core.WorkspaceID(workspace)
	storetest.SetManaged(t, p.db, workspace, `state = 'creating', unsettled_since = now(), next_settle = now() + interval '1 hour'`)
	if err := p.idn.BeginRemoval(p.ctx, wsp, 1, time.Hour, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := p.idn.MarkDeleting(p.ctx, wsp, 1, false, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	c.offer(newBroker(t).poolKeys(t), enrolment, workspace, app)
	c.binding()
	p.due(0)
	if err := errors.Join(p.idn.UndoRemoval(p.ctx, wsp, 2, nil, store.HomeEntry{}), p.idn.MarkRestored(p.ctx, wsp, 2)); err != nil {
		t.Fatal(err)
	}
	p.due(1)
	if ready, err := p.hub.ProvideStore(p.ctx, wsp); err != nil || !ready {
		t.Errorf("restored: ready %v %v", ready, err)
	}
}

// due checks how many creations the next round takes up.
func (p *poolWorld) due(want int) {
	p.t.Helper()
	if n := storetest.CreationsDue(p.t, p.db); n != want {
		p.t.Fatalf("%d creations are due, want %d", n, want)
	}
}

// A store whose broker an admin revoked is removed before there is another one.
func TestARevokedStoreIsRemovedFirst(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, c, wsp, brk := p.inUse(true)
	p.qIn(wsp, func(q *store.Queries) error { return q.BrokerRevoke(p.ctx, string(wsp), string(brk)) })
	if err := p.hub.WantStore(p.ctx, wsp, pool.id); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a revoked store: %v", err)
	}
	if err := p.hub.EndStore(p.ctx, wsp); err != nil {
		t.Fatal(err)
	}
	f := c.next()
	if f.GetRemove() == nil {
		t.Fatalf("%v, want the order to remove it", f)
	}
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: f.GetRemove().GetStore()}}})
	for limit := time.Now().Add(20 * time.Second); p.hub.WantStore(p.ctx, wsp, pool.id) != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(limit) {
			t.Fatal("no new store after the old one was removed")
		}
	}
	if f := c.next(); f.GetEnrol().GetAfter() != enrolment {
		t.Errorf("%v, want the wish for the store after %s", f, enrolment)
	}
}

// ends reads StoreEnded until it answers want.
func (p *poolWorld) ends(wsp core.WorkspaceID, want bool) *time.Time {
	p.t.Helper()
	for limit := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		at, err := p.hub.StoreEnded(p.ctx, wsp)
		if err != nil {
			p.t.Fatal(err)
		}
		if (at != nil) == want {
			return at
		}
		if time.Now().After(limit) {
			p.t.Fatalf("the store ended at %v, want an end: %t", at, want)
		}
	}
}

func (c *poolClient) removed(ref *brokerv1.StoreRef) {
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: ref}}})
}

func (c *poolClient) told(ref *brokerv1.StoreRef) {
	c.t.Helper()
	if f := c.next(); f.GetRemove().GetStore().GetEnrolmentId() != ref.GetEnrolmentId() {
		c.t.Fatalf("%v, want the order to remove the store", f)
	}
}

// The end of a deleted workspace's store. That the keys are gone holds only while the pool that said so is still connected as it was.
func TestTheEndOfAStore(t *testing.T) {
	p := newPoolWorld(t, quick)
	if err := p.hub.EndStore(p.ctx, p.wsp); !errors.Is(err, brokerpools.ErrUnknown) {
		t.Errorf("a workspace without a store: %v", err)
	}
	if _, err := p.hub.StoreEnded(p.ctx, p.wsp); !errors.Is(err, brokerpools.ErrUnknown) {
		t.Errorf("a workspace without a store: %v", err)
	}
	pool, c, wsp, brk := p.inUse(true)
	ref := refOf(wsp, brk)
	if err := p.idn.BeginRemoval(p.ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	const conC = "con_cccccccccccccccccccccccccc"
	p.connectionAs(wsp, brk, conC, "pending")
	p.qIn(wsp, func(q *store.Queries) error {
		if _, err := q.ConnectionEnd(p.ctx, time.Now(), string(wsp), conA); err != nil { // this ends nothing at the service
			return err
		}
		return q.ConnectionAbandon(p.ctx, time.Now(), string(wsp), conC) // the broker never made it one
	})
	end := func() {
		t.Helper()
		if err := p.hub.EndStore(p.ctx, wsp); err != nil {
			t.Fatal(err)
		}
	}
	p.ends(wsp, false)
	end()
	c.told(ref)
	end() // it is repeated, and is one order
	p.ends(wsp, false)
	if f := storetest.OutboxFields(t, p.db, brokerpools.EventRemoval); len(f) != 1 || f[0]["not_ended_at_service"] != 2.0 || f[0]["ended_at_service"] != 0.0 {
		t.Errorf("%v, want one entry that says that two connections aren't ended at their service", f)
	}
	c.removed(ref)
	first := p.ends(wsp, true)
	c.removed(ref)
	if again := p.ends(wsp, true); !again.Equal(*first) {
		t.Errorf("gone at %s, and said again at %s", first, again)
	}

	c = p.connectPool(pool)
	p.ends(wsp, false)
	c.removed(ref) // a pool names what it removed at each connection
	p.ends(wsp, true)

	c = p.connectPool(pool) // this one says nothing of it
	end()
	c.told(ref)
	c.removed(ref)
	p.ends(wsp, true)

	// A backup of the pool brings the store back.
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
	c.told(ref)
	p.ends(wsp, false)
	c.removed(ref)
	p.ends(wsp, true)

	// The same after the deletion has recorded that the credentials are destroyed, and has sealed the workspace.
	word := ""
	note := func(credentials string, _ json.RawMessage) (store.HomeEntry, error) {
		word = credentials
		return store.HomeEntry{}, nil
	}
	if err := errors.Join(p.idn.NoteRemoval(p.ctx, wsp, 1, store.RemovalNote{Step: store.StepFinal}), p.idn.NoteOutside(p.ctx, wsp, 1, false, nil, nil, note)); err != nil || word != "destroyed" {
		t.Fatalf("the record says %q, %v", word, err)
	}
	fix := team.New(t, p.db)
	fix.Exec(`DELETE FROM `+fix.Ident("audit_outbox")+` WHERE workspace_id = $1`, string(wsp)) // delivered
	if err := p.idn.SealRemoval(p.ctx, wsp, 1); err != nil {
		t.Fatal(err)
	}
	c = p.connectPool(pool)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
	c.told(ref)
	p.ends(wsp, false)
	c.removed(ref)
	p.ends(wsp, true)
}

// A store that the workspace had before counts as gone only by its pool's word, and no longer once the pool has it again. So a deletion
// doesn't say that the credentials are destroyed when one of those was only settled, or came back and nobody confirmed anew.
func TestAFormerStoreIsGoneOnlyByItsPoolsWord(t *testing.T) {
	back := func(c *poolClient, ref *brokerv1.StoreRef) {
		c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
		c.told(ref)
	}
	for name, tc := range map[string]struct {
		settled bool
		stale   bool
		then    func(p *poolWorld, pool *fakeBroker, c *poolClient, old *brokerv1.StoreRef)
		former  string
		want    string
	}{
		"its pool removed it":                {false, false, nil, "removed", "destroyed"},
		"the operator settled it":            {true, false, nil, "active", "not_confirmed"},
		"the present confirmation was stale": {false, true, nil, "active", "waiting"},
		"a settled store came back": {true, false, func(_ *poolWorld, _ *fakeBroker, c *poolClient, old *brokerv1.StoreRef) {
			back(c, old)
		}, "removing", "waiting"},
		"it came back": {false, false, func(p *poolWorld, pool *fakeBroker, _ *poolClient, old *brokerv1.StoreRef) {
			back(p.connectPool(pool), old)
		}, "removing", "waiting"},
		"it came back and was removed again": {false, false, func(p *poolWorld, pool *fakeBroker, _ *poolClient, old *brokerv1.StoreRef) {
			c := p.connectPool(pool)
			back(c, old)
			c.removed(old)
		}, "removed", "destroyed"},
		"the operator was wrong, and its pool removed it": {true, false, func(_ *poolWorld, _ *fakeBroker, c *poolClient, old *brokerv1.StoreRef) {
			back(c, old)
			c.removed(old)
		}, "removed", "destroyed"},
		"an older connection's word comes late": {false, false, func(p *poolWorld, pool *fakeBroker, _ *poolClient, old *brokerv1.StoreRef) {
			back(p.connectPool(pool), old)
			if err := p.pools().FormerGone(p.ctx, core.WorkspaceID(old.GetWorkspace()), old.GetEnrolmentId(), 1, nil); err != nil {
				p.t.Fatal(err)
			}
		}, "removing", "waiting"},
		"an older connection names it late": {false, false, func(p *poolWorld, pool *fakeBroker, _ *poolClient, old *brokerv1.StoreRef) {
			p.connectPool(pool)
			if err := p.pools().FormerBack(p.ctx, core.WorkspaceID(old.GetWorkspace()), old.GetEnrolmentId(), 1); err != nil {
				p.t.Fatal(err)
			}
		}, "removed", "waiting"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPoolWorld(t, quick)
			pool, c, wsp, brk := p.inUse(true)
			old := refOf(wsp, brk)
			if err := p.hub.EndStore(p.ctx, wsp); err != nil {
				t.Fatal(err)
			}
			c.told(old)
			if tc.settled {
				c.notHere(old)
				p.missing(true)
				if err := p.pools().Settle(p.ctx, wsp, time.Now()); err != nil {
					t.Fatal(err)
				}
			} else {
				c.removed(old)
			}
			p.ends(wsp, true)
			if tc.stale {
				c = p.connectPool(pool)
			}
			if err := p.hub.WantStore(p.ctx, wsp, pool.id); err != nil {
				t.Fatal(err)
			}
			f := c.next()
			if f.GetEnrol().GetAfter() != enrolment {
				t.Fatalf("%v, want the wish for the store after %s", f, enrolment)
			}
			next := c.offer(newBroker(t).poolKeys(t), "enr_bbbbbbbbbbbbbbbbbbbbbbbbbb", string(wsp), f.GetEnrol().GetApp())
			c.binding()
			c.catchUp(next)
			if tc.then != nil {
				tc.then(p, pool, c, old)
			}
			fix := team.New(t, p.db)
			state := func() string {
				s, _ := fix.Scalar(`SELECT state FROM `+fix.Ident("former_pool_stores")+` WHERE enrolment_id = $1`, enrolment).(string)
				return s
			}
			for limit := time.Now().Add(20 * time.Second); state() != tc.former; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(limit) {
					t.Fatalf("the former store is %s, want %s", state(), tc.former)
				}
			}

			// The present store is gone by the pool's word at its present connection, so what is left to judge is the former one.
			fix.Exec(`UPDATE `+fix.Ident("pool_stores")+` s SET state = 'removed', gone_at = now(), gone_epoch = p.epoch FROM `+fix.Ident("broker_pools")+` p
				WHERE p.id = s.pool_id AND s.workspace_id = $1`, string(wsp))
			word := ""
			err := errors.Join(p.idn.BeginRemoval(p.ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}),
				p.idn.NoteRemoval(p.ctx, wsp, 1, store.RemovalNote{Step: store.StepFinal}),
				p.idn.NoteOutside(p.ctx, wsp, 1, false, nil, nil, func(credentials string, _ json.RawMessage) (store.HomeEntry, error) {
					word = credentials
					return store.HomeEntry{}, nil
				}))
			if tc.want == "waiting" {
				if err == nil || !strings.Contains(err.Error(), "hasn't ended") || word != "" {
					t.Errorf("the unconfirmed former store did not stop outside cleanup: %q, %v", word, err)
				}
			} else if err != nil || word != tc.want {
				t.Errorf("the record says %q %v, want %s", word, err, tc.want)
			}
		})
	}
}

// After the deletion is sealed a former store that comes back is still ordered removed, although its row takes no change any more.
func TestAFormerStoreComesBackAfterTheSeal(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, c, wsp, brk := p.inUse(true)
	old := refOf(wsp, brk)
	if err := p.hub.EndStore(p.ctx, wsp); err != nil {
		t.Fatal(err)
	}
	c.told(old)
	c.removed(old)
	p.ends(wsp, true)
	if err := p.hub.WantStore(p.ctx, wsp, pool.id); err != nil {
		t.Fatal(err)
	}
	fix := team.New(t, p.db)
	if err := p.idn.BeginRemoval(p.ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	fix.Exec(`UPDATE `+fix.Ident("pool_stores")+` SET state = 'removed' WHERE workspace_id = $1`, string(wsp))
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET state = 'sealed', sealed_at = now() WHERE workspace_id = $1`, string(wsp))
	c = p.connectPool(pool)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: old, Parts: 1}}})
	c.told(old)
}

// A pool that doesn't have the store can't say that it is gone. Only the operator may, for this store alone.
func TestTheOperatorSettlesAStore(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, c, wsp, brk := p.inUse(true)
	settle := func() error { return p.pools().Settle(p.ctx, wsp, time.Now()) }
	if err := settle(); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("a store in use: %v", err)
	}
	if err := p.hub.EndStore(p.ctx, wsp); err != nil {
		t.Fatal(err)
	}
	ref := refOf(wsp, brk)
	c.told(ref)
	if err := settle(); kelso.CodeOf(err) != problem.InvalidInput {
		t.Errorf("a store that its pool hasn't answered for: %v", err)
	}
	c.notHere(ref)
	p.missing(true)
	p.ends(wsp, false)
	if err := settle(); err != nil {
		t.Fatal(err)
	}
	p.ends(wsp, true)
	if w, err := p.pools().Waiting(p.ctx); err != nil || len(w) != 0 {
		t.Errorf("%+v %v still wait", w, err)
	}
	c = p.connectPool(pool)
	p.ends(wsp, true) // no word of the pool made it so
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
	c.told(ref)
	p.ends(wsp, false) // the operator was wrong
}

func (c *poolClient) notHere(ref *brokerv1.StoreRef) {
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: brokerv1.StoreRefusal_CODE_NOT_HERE}}})
}

// missing reads what the operator sees of the one store that waits, until its pool doesn't have it, or has it again.
func (p *poolWorld) missing(want bool) {
	p.t.Helper()
	for limit := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		w, err := p.pools().Waiting(p.ctx)
		if err != nil || len(w) != 1 {
			p.t.Fatalf("%+v %v, want the one store", w, err)
		}
		if (w[0].PoolStore.MissingAt != nil) == want {
			return
		}
		if time.Now().After(limit) {
			p.t.Fatalf("the pool doesn't have the store: %t, want %t", !want, want)
		}
	}
}

// A pool said that it doesn't have the store, and names it later: its files were replaced, or its host took the folder in. The
// operator can't take the store for gone then, until the pool says anew that it doesn't have it.
func TestAStoreThatItsPoolNamesAgainIsNotSettled(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, c, wsp, brk := p.inUse(true)
	if err := p.hub.EndStore(p.ctx, wsp); err != nil {
		t.Fatal(err)
	}
	ref := refOf(wsp, brk)
	c.told(ref)
	c.notHere(ref)
	p.missing(true)
	refused := func(when string) {
		t.Helper()
		if err := p.pools().Settle(p.ctx, wsp, time.Now()); kelso.CodeOf(err) != problem.InvalidInput {
			t.Fatalf("settled %s: %v", when, err)
		}
		p.ends(wsp, false)
	}

	c = p.connectPool(pool)
	c.told(ref)
	refused("with an answer from the pool's connection before")
	c.notHere(ref)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
	c.told(ref) // the order comes again
	p.missing(false)
	refused("after the pool named the store")

	c.notHere(ref)
	p.missing(true)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: brokerv1.StoreRefusal_CODE_CONFLICT}}})
	p.missing(false)
	refused("after another answer of the pool")

	c.notHere(ref)
	p.missing(true)
	p.offerAgain(c)
	if f := c.next(); f.GetRefusal().GetCode() != brokerv1.StoreRefusal_CODE_REMOVED {
		t.Fatalf("%v, want the offer refused", f)
	}
	c.told(ref)
	p.missing(false)
	refused("after the pool offered the store")

	c.notHere(ref)
	p.missing(true)
	// Another gateway only now handles what the pool said at its connection before.
	before, is := int64(c.epoch)-1, func(brokerpools.Store) bool { return true }
	if err := p.pools().Missing(p.ctx, wsp, before, time.Now(), is); err != nil {
		t.Fatal(err)
	}
	p.missing(true)
	if noted, err := p.pools().CameBack(p.ctx, wsp, before, time.Now(), is); noted || err != nil {
		t.Errorf("a store named at a connection that is over: noted %t, %v", noted, err)
	}
	p.missing(true)
	if err := p.pools().Settle(p.ctx, wsp, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.ends(wsp, true)
}

// Of a revoked pool nobody hears any more.
func TestTheOperatorSettlesAStoreOfARevokedPool(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, _, wsp, _ := p.inUse(true)
	if err := errors.Join(p.pools().Revoke(p.ctx, pool.id, time.Now()), p.hub.EndStore(p.ctx, wsp)); err != nil {
		t.Fatal(err)
	}
	p.ends(wsp, false)
	if err := p.pools().Settle(p.ctx, wsp, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.ends(wsp, true)
}

// A closed workspace gets no other store either.
func TestAClosedWorkspaceGetsNoOtherStore(t *testing.T) {
	p := newPoolWorld(t, quick)
	old, _, wsp, _ := p.inUse(true)
	if err := p.pools().Revoke(p.ctx, old.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := p.idn.BeginRemoval(p.ctx, wsp, 1, time.Hour, 7*24*time.Hour, "test", nil, store.HomeEntry{}); err != nil {
		t.Fatal(err)
	}
	if err := p.hub.WantStore(p.ctx, wsp, p.joinPool().id); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a closed workspace asks for a store: %v", err)
	}
}

// A late activation is cleanup through its own number, never a request to destroy somebody's later sign-in.
func TestRetiringALateActivationLeavesANewerSignIn(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	p.signsIn(wsp, brk, 4)
	began := p.begins(wsp, brk)
	err := p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
		return p.hub.RetireGeneration(ctx, q, wsp, brk, conA, "default", 4)
	})
	if err != nil {
		t.Fatal(err)
	}
	// The fixed retirement must not cover an in-flight sign-in or grow to the newly learned highest number.
	if err = p.hub.SignInNumbered(p.ctx, wsp, brk, conA, "default", began, 8); err != nil {
		t.Fatal(err)
	}
	orders, err := p.hub.Orders(p.ctx, wsp)
	if err != nil || len(orders.Orders) != 1 || orders.Orders[0].UpTo != 4 || orders.Orders[0].Stands {
		t.Fatalf("fixed retirement changed: %+v, %v", orders, err)
	}
	if err = p.hubTx(wsp, func(ctx context.Context, q *store.Queries) error {
		return p.hub.RetireGeneration(ctx, q, wsp, brk, conA, "default", 4)
	}); err != nil {
		t.Fatal(err)
	}
	orders, err = p.hub.Orders(p.ctx, wsp)
	if err != nil || orders.Orders[0].UpTo != 4 {
		t.Fatal("repeating cleanup retired a newer credential")
	}
}

// A public broker id locates one live pool store, never its pool or a store whose removal has begun.
func TestOAuthLocatorNamesOnlyTheLivePoolStore(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, _, wsp, brk := p.inUse(true)
	got, err := p.pools().WorkspaceForBroker(p.ctx, brk)
	if err != nil || got != wsp {
		t.Fatalf("pool store location = %s, error %v", got, err)
	}
	for _, id := range []core.BrokerID{pool.id, core.BrokerID(ids.New(ids.PrefixBroker))} {
		if _, err = p.pools().WorkspaceForBroker(p.ctx, id); !errors.Is(err, brokerpools.ErrUnknown) {
			t.Fatalf("another broker located a store: %v", err)
		}
	}
	if _, err = p.pools().Remove(p.ctx, wsp, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err = p.pools().WorkspaceForBroker(p.ctx, brk); !errors.Is(err, brokerpools.ErrUnknown) {
		t.Fatalf("removing store located: %v", err)
	}
}

// Refused callbacks for a real slot cannot consume a new durable place on every try.
func TestRefusedSignInsKeepOnePlaceAndNoWorkUnderWay(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	for range 64 {
		began := p.begins(wsp, brk)
		if err := p.hub.SignInRefused(p.ctx, wsp, brk, conA, "default", *began); err != nil {
			t.Fatal(err)
		}
	}
	p.underWay(0)
	if n := storetest.Count(t, p.db, "sign_in_places"); n != 1 {
		t.Fatalf("%d places after refused callbacks, want 1", n)
	}
}

// A host-begun sign-in keeps its broker generation: reserving at its return cannot escape an earlier retirement.
func TestACallbackCannotPublishARetiredSignIn(t *testing.T) {
	p := newPoolWorld(t, quick)
	_, _, wsp, brk := p.inUse(true)
	const generation = 5
	if err := p.hub.RecordOrder(p.ctx, wsp, conA, "default", generation); err != nil {
		t.Fatal(err)
	}
	began := p.begins(wsp, brk)
	if err := p.hub.SignInNumbered(p.ctx, wsp, brk, conA, "default", began, generation); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("retired callback: %s", kelso.CodeOf(err))
	}
	p.underWay(0)
	if orders := p.open(string(wsp)); len(orders) != 1 || orders[0].UpTo != generation {
		t.Fatal("the return changed the retirement boundary")
	}
}
