package tunnelhub_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// recordSink is a gateway that has the record of no connection reported to it. It follows up an answer with todo, and
// fails to store the first failures of them.
type recordSink struct {
	answered  chan string
	disabled  chan string   // the disablings to audit
	confirmed chan string   // the others
	deleted   chan string   // the connections the broker said it doesn't have
	unknown   atomic.Int32  // how many times more the record behind a disabling isn't known
	reported  chan struct{} // if set, takes one for each report
	todo      core.RecordFollowUp
	disable   atomic.Pointer[[]byte] // the record of the disabling to send, nil for none
	stop      atomic.Int64           // which of the gateway's disablings that is
	confirms  atomic.Int64           // the last one the hub said the broker made
	looked    chan struct{}          // if set, takes one each time the hub has looked for a disabling
	failures  int
	failure   error // of the failures, nil for a database that is away

	answeredAt atomic.Pointer[core.RecordPlace] // of the last answer
	made       atomic.Pointer[core.Disabled]    // the last disabling the hub said the broker made
}

func newRecordSink() *recordSink {
	return &recordSink{answered: make(chan string, 16), disabled: make(chan string, 16), confirmed: make(chan string, 16),
		deleted: make(chan string, 16)}
}

func (n *recordSink) BrokerState(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, _ int64, r *brokerv1.StateReport) (core.RecordFollowUp, error) {
	if n.reported != nil {
		n.reported <- struct{}{}
	}
	return core.RecordFollowUp{Unknown: r.GetObjects()}, nil
}

// BrokerRecord is called by the receive loop only.
func (n *recordSink) BrokerRecord(_ context.Context, wsp core.WorkspaceID, _ core.BrokerID, con string, object []byte, at core.RecordPlace) (core.RecordFollowUp, error) {
	n.answeredAt.Store(&at)
	n.answered <- string(wsp) + " " + con + " " + string(object)
	if n.failures > 0 {
		n.failures--
		return core.RecordFollowUp{}, cmp.Or(n.failure, errors.New("the database is away"))
	}
	return n.todo, nil
}

func (n *recordSink) Disabling(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, con string) (*brokerv1.ChangeProposal, int64, bool, error) {
	if n.looked != nil {
		defer func() { n.looked <- struct{}{} }()
	}
	if n.unknown.Add(-1) >= 0 {
		return nil, 0, true, nil
	}
	obj := n.disable.Load()
	if obj == nil {
		return nil, 0, false, nil
	}
	return &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: con, Object: *obj}, n.stop.Load(), false, nil
}

func (n *recordSink) BrokerDisabled(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, con string, d core.Disabled) error {
	n.confirms.Store(d.Stop)
	n.made.Store(&d)
	if d.Deleted {
		n.deleted <- con
	} else if d.Entry {
		n.disabled <- con
	} else {
		n.confirmed <- con
	}
	return nil
}

// recordBroker is a connected broker whose frames the test reads and sends itself.
type recordBroker struct {
	*world
	b *fakeBroker
	s interface {
		Send(*brokerv1.BrokerFrame) error
		Receive() (*brokerv1.GatewayFrame, error)
	}
}

func (w *world) recordBroker() *recordBroker {
	w.t.Helper()
	b := newBroker(w.t)
	w.join(b)
	return &recordBroker{world: w, b: b, s: w.session(b)}
}

func (r *recordBroker) report(con, digest string, changes ...*brokerv1.ChangeOutcome) {
	r.t.Helper()
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: con, Sha256: []byte(digest)}}, Changes: changes}}}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *recordBroker) answer(con, object string) {
	r.t.Helper()
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
		ConnectionId: con, Object: []byte(object), RecordRevision: 1}}}); err != nil {
		r.t.Fatal(err)
	}
}

// receive gives up after a while, so that a frame that doesn't come fails the step that waits for it.
func (r *recordBroker) receive() (*brokerv1.GatewayFrame, error) {
	type received struct {
		f   *brokerv1.GatewayFrame
		err error
	}
	came := make(chan received, 1)
	go func() {
		f, err := r.s.Receive()
		came <- received{f, err}
	}()
	select {
	case c := <-came:
		return c.f, c.err
	case <-time.After(10 * time.Second):
		return nil, errors.New("no frame came")
	}
}

// asked reads the next frame, which must be a request for con: one request too many fails the step after it.
func (r *recordBroker) asked(con string) {
	r.t.Helper()
	f, err := r.receive()
	if err != nil || f.GetRecordRequest().GetConnectionId() != con {
		r.t.Fatalf("got %v, %v; want a request for %s", f, err, con)
	}
}

func (r *recordBroker) proposed() *brokerv1.ChangeProposal {
	r.t.Helper()
	f, err := r.receive()
	if err != nil || f.GetChange() == nil {
		r.t.Fatalf("got %v, %v; want a proposal", f, err)
	}
	return f.GetChange()
}

func take(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("nothing came, want %q", want)
	}
}

// The hub asks for the record behind a digest the gateway doesn't know: once, so a broker that doesn't answer isn't asked
// by every report, and not while a caller waits for the change, who stores its record itself. An answer to nothing is
// dropped. The broker is of the second workspace: the answer is recorded there, not in the one the gateway was set up with.
func TestAnUnknownRecordIsAskedForOnce(t *testing.T) {
	sink := newRecordSink()
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = sink })
	o := w.second()
	r := o.recordBroker()
	r.report("con_a", "one")
	r.asked("con_a")
	r.report("con_a", "one")
	r.report("con_a", "two")
	r.asked("con_a")

	done := make(chan error, 1)
	go func() {
		_, err := w.hub.Propose(w.ctx, o.wsp, r.b.id, &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: "con_a"})
		done <- err
	}()
	r.report("con_a", "three", &brokerv1.ChangeOutcome{ChangeId: r.proposed().GetChangeId(), Id: "con_a", Status: "applied"})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.report("con_b", "one")
	r.asked("con_b")

	r.answer("con_c", "never asked for")
	r.answer("con_b", "record")
	r.answer("con_b", "a second answer")
	r.answer("con_a", "record")
	take(t, sink.answered, string(o.wsp)+" con_b record")
	take(t, sink.answered, string(o.wsp)+" con_a record")
}

// A broker that reports more unknown records than the send queue holds, and reads none of the requests, holds up neither
// its own reports nor a person who tries to change a connection; it gets every request once when it reads.
func TestRequestsForRecordsHoldUpNothing(t *testing.T) {
	const cons, rounds = 200, 5
	sink := newRecordSink()
	sink.reported = make(chan struct{}, cons*rounds)
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = sink })
	r := w.recordBroker()
	for i := range rounds {
		for c := range cons {
			r.report(fmt.Sprintf("con_%d", c), fmt.Sprint(i))
		}
	}
	for i := range cons * rounds {
		select {
		case <-sink.reported:
		case <-time.After(20 * time.Second):
			t.Fatalf("the hub stopped at report %d", i)
		}
	}
	tried := make(chan error, 1)
	go func() { tried <- w.hub.AskRecord(w.wsp, r.b.id, "con_0") }()
	select {
	case err := <-tried:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a person's try waits for the broker")
	}
	seen := map[string]bool{}
	for len(seen) < cons {
		f, err := r.s.Receive()
		if err != nil || f.GetRecordRequest() == nil {
			t.Fatalf("%v, %v", f, err)
		}
		seen[f.GetRecordRequest().GetConnectionId()] = true
	}
}

// Storing an answer failed: the hub asks again after a while, and gives up after some tries.
func TestAFailedAnswerIsAskedForAgain(t *testing.T) {
	sink := newRecordSink()
	sink.failures = 100
	w := newWorld(t, func(c *tunnelhub.Config) { c.State, c.AskAgain = sink, 10*time.Millisecond })
	r := w.recordBroker()
	r.report("con_a", "one")
	for range 4 { // the first request and three more
		r.asked("con_a")
		r.answer("con_a", "record")
		take(t, sink.answered, string(w.wsp)+" con_a record")
	}
	time.Sleep(100 * time.Millisecond)
	r.report("con_b", "one")
	r.asked("con_b")
}

// A record the gateway can't store is not asked for again, however often the broker reports it, until it changes.
func TestARefusedRecordIsNotAskedForAgain(t *testing.T) {
	sink := newRecordSink()
	sink.failures, sink.failure = 1, fmt.Errorf("%w: its owner", core.ErrRecordRefused)
	w := newWorld(t, func(c *tunnelhub.Config) { c.State, c.AskAgain = sink, 10*time.Millisecond })
	r := w.recordBroker()
	r.report("con_a", "one")
	r.asked("con_a")
	r.answer("con_a", "record")
	take(t, sink.answered, string(w.wsp)+" con_a record")
	time.Sleep(100 * time.Millisecond)
	r.report("con_a", "one")
	r.report("con_b", "one")
	r.asked("con_b")
	r.report("con_a", "two")
	r.asked("con_a")
}

// disablingWorld is a connected broker that holds connections the gateway disabled while it couldn't tell the broker.
type disablingWorld struct {
	*recordBroker
	sink *recordSink
	off  []byte // the record of the disabling
}

func newDisablingWorld(t *testing.T, cons ...string) *disablingWorld {
	t.Helper()
	off, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: "con_a", Connector: "github", Major: 1,
		Config: map[string]string{}, Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Status: brokerlocal.StatusDisabled,
		Ceiling: brokerlocal.Ceiling{Access: "read", Ops: []string{"*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny}})
	if err != nil {
		t.Fatal(err)
	}
	sink := newRecordSink()
	sink.todo.Disable = cons
	sink.disable.Store(&off)
	w := newWorld(t, func(c *tunnelhub.Config) { c.State, c.AskAgain = sink, 10*time.Millisecond })
	return &disablingWorld{recordBroker: w.recordBroker(), sink: sink, off: off}
}

// learn has the gateway ask for con_a's record and get it, which says what to disable.
func (w *disablingWorld) learn(digest string) {
	w.t.Helper()
	w.report("con_a", digest)
	w.asked("con_a")
	w.answer("con_a", "on")
	take(w.t, w.sink.answered, string(w.wsp)+" con_a on")
}

func (w *disablingWorld) proposedDisabling() *brokerv1.ChangeProposal {
	w.t.Helper()
	p := w.proposed()
	if p.GetKind() != brokerv1.ChangeProposal_NARROW || string(p.GetObject()) != string(w.off) {
		w.t.Fatalf("proposed %v", p)
	}
	return p
}

func (w *disablingWorld) outcome(status string, ps ...*brokerv1.ChangeProposal) {
	w.t.Helper()
	r := &brokerv1.StateReport{RecordRevision: 1}
	for _, p := range ps {
		r.Changes = append(r.Changes, &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Id: p.GetConnectionId(), Status: status})
	}
	if err := w.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: r}}); err != nil {
		w.t.Fatal(err)
	}
}

// disableAs has a caller disable con_a, as an admin does; the channel gives its error.
func (w *disablingWorld) disableAs() <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := w.hub.Propose(w.ctx, w.wsp, w.b.id, &brokerv1.ChangeProposal{ChangeId: "chg_caller",
			Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: "con_a", Object: w.off})
		done <- err
	}()
	return done
}

// A connection was disabled while its broker couldn't be told. Once the gateway has the record, the hub sends the broker
// the disabling and records that the broker made it. One the broker refuses isn't sent again by every report.
func TestALateDisablingIsSent(t *testing.T) {
	w := newDisablingWorld(t, "con_a")
	w.learn("one")
	w.outcome("applied", w.proposedDisabling())
	take(t, w.sink.disabled, "con_a")
	w.learn("two") // the same connection, enabled and disabled again
	w.outcome("refused", w.proposedDisabling())
	w.learn("three")
	w.learn("four") // a second proposal would come before this request
	if len(w.sink.disabled) != 0 {
		t.Error("a refused disabling is recorded as made")
	}
}

// The broker refused a disabling. The gateway disables the connection again, with the same record: that is another
// disabling, which the broker is sent, and the hub says which one it made.
func TestALaterDisablingIsSentToo(t *testing.T) {
	w := newDisablingWorld(t, "con_a")
	w.sink.looked = make(chan struct{}, 16)
	w.sink.stop.Store(1)
	w.learn("one")
	w.outcome("refused", w.proposedDisabling())
	w.learn("two")
	for range 2 { // after "one" and after "two": the next disabling comes later
		select {
		case <-w.sink.looked:
		case <-time.After(10 * time.Second):
			t.Fatal("the hub didn't look for a disabling")
		}
	}
	w.sink.stop.Store(2)
	w.learn("three")
	w.outcome("applied", w.proposedDisabling())
	take(t, w.sink.disabled, "con_a")
	if n := w.sink.confirms.Load(); n != 2 {
		t.Errorf("confirmed the disabling %d, want 2", n)
	}
}

// While one disabling is with the broker, the host enables the next connection for good: its disabling isn't sent.
func TestAQueuedDisablingIsCheckedAgain(t *testing.T) {
	w := newDisablingWorld(t, "con_a", "con_b")
	w.learn("one")
	first := w.proposedDisabling()
	w.sink.disable.Store(nil)
	w.outcome("applied", first)
	take(t, w.sink.disabled, first.GetConnectionId())
	w.learn("two") // a proposal would come before this request
}

// A caller's change of the connection has just been made, and its record isn't stored yet: the disabling is looked at again
// instead of being left to the next report, though not for ever.
func TestADisablingWaitsForTheRecord(t *testing.T) {
	w := newDisablingWorld(t, "con_a")
	w.sink.unknown.Store(3)
	w.learn("one")
	w.outcome("applied", w.proposedDisabling())
	take(t, w.sink.disabled, "con_a")
	w.sink.unknown.Store(4)
	w.learn("two")
	time.Sleep(100 * time.Millisecond)
	w.learn("three") // a proposal would come before this request
	w.outcome("applied", w.proposedDisabling())
	take(t, w.sink.disabled, "con_a")
}

// A caller disables the connection too: its entry says that the broker did, so the hub adds none.
func TestOneDisablingHasOneEntry(t *testing.T) {
	t.Run("the caller first", func(t *testing.T) {
		w := newDisablingWorld(t, "con_a")
		done := w.disableAs()
		p := w.proposed()
		w.learn("one") // the hub's own proposal would come before the next request
		w.report("con_b", "one")
		w.asked("con_b")
		w.sink.disable.Store(nil) // the broker made it
		w.outcome("applied", p)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		w.report("con_c", "one")
		w.asked("con_c")
		if len(w.sink.disabled) != 0 {
			t.Error("a second entry")
		}
	})
	t.Run("the caller's change fails", func(t *testing.T) {
		w := newDisablingWorld(t, "con_a")
		done := w.disableAs()
		p := w.proposed()
		w.learn("one")
		w.outcome("refused", p)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		w.outcome("applied", w.proposedDisabling())
		take(t, w.sink.disabled, "con_a")
	})
	t.Run("the hub first", func(t *testing.T) {
		w := newDisablingWorld(t, "con_a")
		w.learn("one")
		p := w.proposedDisabling()
		done := w.disableAs()
		w.outcome("applied", p, w.proposed())
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		take(t, w.sink.confirmed, "con_a")
		if len(w.sink.disabled) != 0 {
			t.Error("a second entry")
		}
	})
	t.Run("the hub first, and the caller's fails", func(t *testing.T) {
		w := newDisablingWorld(t, "con_a")
		w.learn("one")
		p := w.proposedDisabling()
		done := w.disableAs()
		callers := w.proposed()
		w.outcome("applied", p)
		take(t, w.sink.confirmed, "con_a")
		w.outcome("refused", callers)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		take(t, w.sink.disabled, "con_a")
	})
}

// A session keeps a place only for what isn't settled: after more connections than it has places, all answered, it still
// asks for the next one's record.
func TestPlacesAreFreedByAnswers(t *testing.T) {
	const places, batch = 4096, 512
	sink := newRecordSink()
	sink.answered = make(chan string, places+batch)
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = sink })
	r := w.recordBroker()
	for from := 0; from < places+batch; from += batch {
		rep := &brokerv1.StateReport{RecordRevision: 1}
		for i := range batch {
			rep.Objects = append(rep.Objects, &brokerv1.ObjectDigest{Kind: "connection", Id: fmt.Sprintf("con_%d", from+i), Sha256: []byte("one")})
		}
		if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: rep}}); err != nil {
			t.Fatal(err)
		}
		for range batch {
			f, err := r.s.Receive()
			if err != nil || f.GetRecordRequest() == nil {
				t.Fatalf("%v, %v", f, err)
			}
			r.answer(f.GetRecordRequest().GetConnectionId(), "record")
		}
		for range batch {
			<-sink.answered // so the places are free before the next report
		}
	}
}

// An answer without a record settles the request like any other.
func TestAnEmptyAnswerFreesThePlace(t *testing.T) {
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = newRecordSink() })
	r := w.recordBroker()
	for range 2 { // with its place, the hub would remember that it asked for this digest
		r.report("con_a", "one")
		r.asked("con_a")
		r.answer("con_a", "")
	}
}

// A broker that answers nothing gets no more requests in a session than there are places.
func TestPlacesAreBounded(t *testing.T) {
	const places = 4096
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = newRecordSink() })
	r := w.recordBroker()
	rep := &brokerv1.StateReport{RecordRevision: 1}
	for i := range places + 100 {
		rep.Objects = append(rep.Objects, &brokerv1.ObjectDigest{Kind: "connection", Id: fmt.Sprintf("con_%d", i), Sha256: []byte("one")})
	}
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: rep}}); err != nil {
		t.Fatal(err)
	}
	for range places {
		if f, err := r.s.Receive(); err != nil || f.GetRecordRequest() == nil {
			t.Fatalf("%v, %v", f, err)
		}
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.hub.Propose(w.ctx, w.wsp, r.b.id, &brokerv1.ChangeProposal{ChangeId: "chg_x", Kind: brokerv1.ChangeProposal_SETTINGS})
		done <- err
	}()
	p := r.proposed() // one request too many would come before it
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		Changes: []*brokerv1.ChangeOutcome{{ChangeId: p.GetChangeId(), Status: "applied"}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// What a broker says of a record goes on with its place in the broker's order: the run of the session and the revision the
// broker names. Without it a gateway that is behind can't tell an old record from a new one.
func TestARecordsPlaceIsPassedOn(t *testing.T) {
	w := newDisablingWorld(t, "con_a")
	run := w.proposedAt(3)
	if run <= 0 {
		t.Fatalf("run %d", run)
	}
	w.report("con_a", "one")
	w.asked("con_a")
	if err := w.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
		ConnectionId: "con_a", Object: []byte("on"), RecordRevision: 7}}}); err != nil {
		t.Fatal(err)
	}
	take(t, w.sink.answered, string(w.wsp)+" con_a on")
	if at := *w.sink.answeredAt.Load(); at != (core.RecordPlace{Run: run, Revision: 7}) {
		t.Errorf("the answer is from %+v", at)
	}
	p := w.proposedDisabling()
	if err := w.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		Changes: []*brokerv1.ChangeOutcome{{ChangeId: p.GetChangeId(), Id: "con_a", Status: "applied", RecordRevision: 8}}}}}); err != nil {
		t.Fatal(err)
	}
	take(t, w.sink.disabled, "con_a")
	if d := w.sink.made.Load(); d.Place != (core.RecordPlace{Run: run, Revision: 8}) || string(d.Object) != string(w.off) {
		t.Errorf("the disabling is from %+v, or its record is missing", d.Place)
	}
}

// A record revision no order can have ends the session, and nothing of its frame counts: taken as it comes, a negative one
// would pass for a broker without an order, and after the highest one no later change of the run would count.
func TestAnImpossibleRevisionEndsTheSession(t *testing.T) {
	state := func(r *brokerv1.StateReport) *brokerv1.BrokerFrame {
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: r}}
	}
	frames := map[string]func(int64) *brokerv1.BrokerFrame{
		"state report": func(r int64) *brokerv1.BrokerFrame { return state(&brokerv1.StateReport{RecordRevision: r}) },
		"change outcome": func(r int64) *brokerv1.BrokerFrame {
			return state(&brokerv1.StateReport{RecordRevision: 5, Changes: []*brokerv1.ChangeOutcome{{RecordRevision: 5}, {RecordRevision: r}}})
		},
		"record answer": func(r int64) *brokerv1.BrokerFrame {
			return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
				ConnectionId: "con_a", Object: []byte("on"), RecordRevision: r}}}
		},
	}
	for name, frame := range frames {
		t.Run(name, func(t *testing.T) {
			sink := newRecordSink()
			sink.reported = make(chan struct{}, 8)
			w := newWorld(t, func(c *tunnelhub.Config) { c.State = sink })
			for _, revision := range []int64{-1, math.MaxInt64, math.MaxInt64 - 1} {
				r := w.recordBroker()
				r.report("con_a", "one")
				r.asked("con_a")
				<-sink.reported
				if err := r.s.Send(frame(revision)); err != nil {
					t.Fatal(err)
				}
				if revision == math.MaxInt64-1 { // the highest that counts
					select {
					case <-sink.reported:
					case <-sink.answered:
					case <-time.After(10 * time.Second):
						t.Error("the highest possible revision doesn't count")
					}
					continue
				}
				_, err := r.receive()
				if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), name+": record_revision") {
					t.Errorf("revision %d: %v", revision, err)
				}
				if len(sink.reported)+len(sink.answered) != 0 {
					t.Errorf("revision %d: the frame counts", revision)
				}
			}
		})
	}
}

// A broker that doesn't say where in its order a record stands is refused, with what to do: taken as it comes, an old record
// of it would replace a newer one. An outcome that wrote no record needs no place.
func TestABrokerWithoutPlacesIsRefused(t *testing.T) {
	state := func(revision int64, cs ...*brokerv1.ChangeOutcome) *brokerv1.BrokerFrame {
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: revision, Changes: cs}}}
	}
	refused := func(t *testing.T, missing string, err error) {
		t.Helper()
		if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), missing) ||
			!strings.Contains(err.Error(), "update kelso-broker") {
			t.Errorf("%v, want a refusal that names its %s", err, missing)
		}
	}
	sink := newRecordSink()
	sink.reported = make(chan struct{}, 8)
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = sink })
	t.Run("run", func(t *testing.T) {
		b := newBroker(t)
		w.join(b)
		s := w.client(b.tlsCert()).Connect(w.ctx)
		defer func() { _ = s.CloseRequest(); _ = s.CloseResponse() }()
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
			BrokerId: string(b.id), ProtocolVersions: []uint32{1}}}}); err != nil {
			t.Fatal(err)
		}
		_, err := receive(t, s, "the refusal")
		refused(t, "run", err)
	})
	const create, narrow, credential = brokerv1.ChangeProposal_CREATE, brokerv1.ChangeProposal_NARROW, brokerv1.ChangeProposal_CREDENTIAL
	for name, c := range map[string]struct {
		f       *brokerv1.BrokerFrame
		missing string // "" when the frame counts
	}{
		"report":              {state(0), "state report"},
		"clipped creation":    {state(5, &brokerv1.ChangeOutcome{Kind: create, Status: "clipped", Object: []byte("on")}), "change outcome"},
		"applied as proposed": {state(5, &brokerv1.ChangeOutcome{Kind: narrow, Status: "applied"}), "change outcome"},
		"pinned account":      {state(5, &brokerv1.ChangeOutcome{Kind: credential, Status: "applied", Object: []byte("on")}), "change outcome"},
		"answer": {&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
			ConnectionId: "con_a", Object: []byte("on")}}}, "record answer"},
		"answer that there is none": {&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
			ConnectionId: "con_a", NoConnection: true}}}, "record answer"},
		"no record written": {state(5, &brokerv1.ChangeOutcome{Kind: narrow, Status: "refused"}, &brokerv1.ChangeOutcome{Kind: narrow, Status: "applied_locally"},
			&brokerv1.ChangeOutcome{Kind: credential, Status: "applied"}, &brokerv1.ChangeOutcome{Kind: brokerv1.ChangeProposal_SETTINGS, Status: "applied"},
			&brokerv1.ChangeOutcome{Kind: brokerv1.ChangeProposal_SOURCE, Status: "clipped", Object: []byte("source")}), ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := w.recordBroker()
			if err := r.s.Send(c.f); err != nil {
				t.Fatal(err)
			}
			if c.missing == "" {
				select {
				case <-sink.reported:
				case <-time.After(10 * time.Second):
					t.Error("the report doesn't count")
				}
				return
			}
			_, err := r.receive()
			refused(t, "record_revision in a "+c.missing, err)
			if len(sink.reported) != 0 {
				t.Error("the frame counts")
			}
		})
	}
}

// proposedAt has the broker apply a caller's change with that revision, and returns the run the caller learns.
func (w *disablingWorld) proposedAt(revision int64) int64 {
	w.t.Helper()
	type answer struct {
		out core.ChangeOutcome
		err error
	}
	done := make(chan answer, 1)
	go func() {
		out, err := w.hub.Propose(w.ctx, w.wsp, w.b.id, &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: "con_b"})
		done <- answer{out, err}
	}()
	id := w.proposed().GetChangeId()
	if err := w.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		Changes: []*brokerv1.ChangeOutcome{{ChangeId: id, Id: "con_b", Status: "applied", RecordRevision: revision}}}}}); err != nil {
		w.t.Fatal(err)
	}
	a := <-done
	if a.err != nil || a.out.Place().Revision != revision {
		w.t.Fatalf("the change is from %+v, %v", a.out.Place(), a.err)
	}
	return a.out.Place().Run
}

// A broker that says it has no such connection has nothing to disable: the gateway is told that, with its place, and not of
// a disabling. Any other refusal, one without its place or of another connection, says nothing of the kind.
func TestADisablingOfADeletedConnection(t *testing.T) {
	refused := func(p *brokerv1.ChangeProposal, edit func(o *brokerv1.ChangeOutcome)) *brokerv1.BrokerFrame {
		o := &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Id: p.GetConnectionId(), Kind: p.GetKind(), Status: "refused",
			Code: "connection_unknown", RecordRevision: 7}
		edit(o)
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 7,
			Changes: []*brokerv1.ChangeOutcome{o}}}}
	}
	for name, c := range map[string]struct {
		edit    func(o *brokerv1.ChangeOutcome)
		deleted bool
	}{
		"deleted":            {func(*brokerv1.ChangeOutcome) {}, true},
		"an older broker":    {func(o *brokerv1.ChangeOutcome) { o.Code, o.RecordRevision = "invalid_object", 0 }, false},
		"another refusal":    {func(o *brokerv1.ChangeOutcome) { o.Code = "invalid_object" }, false},
		"no place":           {func(o *brokerv1.ChangeOutcome) { o.RecordRevision = 0 }, false},
		"another connection": {func(o *brokerv1.ChangeOutcome) { o.Id = "con_b" }, false},
		"another change":     {func(o *brokerv1.ChangeOutcome) { o.Kind = brokerv1.ChangeProposal_REFRESH }, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDisablingWorld(t, "con_a")
			w.learn("one")
			if err := w.s.Send(refused(w.proposedDisabling(), c.edit)); err != nil {
				t.Fatal(err)
			}
			if c.deleted {
				take(t, w.sink.deleted, "con_a")
				if d := w.sink.made.Load(); d.Place.Revision != 7 || d.Place.Run == 0 || d.Entry || d.Stop != 0 {
					t.Errorf("told %+v", d)
				}
			}
			w.report("con_c", "one") // whatever the refusal does comes before the next request's answer
			w.asked("con_c")
			w.answer("con_c", "on")
			take(t, w.sink.answered, string(w.wsp)+" con_c on")
			if len(w.sink.deleted)+len(w.sink.disabled)+len(w.sink.confirmed) != 0 {
				t.Error("the refusal counts as a confirmation")
			}
		})
	}
}

// The broker's answer to a request for a record says that there is no such connection, or only that it sends none.
func TestAnAnswerThatThereIsNoConnection(t *testing.T) {
	sink := newRecordSink()
	r := newWorld(t, func(c *tunnelhub.Config) { c.State = sink }).recordBroker()
	r.report("con_a", "one")
	r.asked("con_a")
	r.answer("con_a", "")
	r.report("con_b", "one")
	r.asked("con_b")
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
		ConnectionId: "con_b", RecordRevision: 7, NoConnection: true}}}); err != nil {
		t.Fatal(err)
	}
	take(t, sink.deleted, "con_b")
	if d := sink.made.Load(); d.Place.Revision != 7 || d.Place.Run == 0 {
		t.Errorf("told %+v", d)
	}
}
