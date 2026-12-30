package tunnelhub_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// recordSink is a gateway that has the record of no connection reported to it. It follows up an answer with todo, and
// fails to store the first failures of them.
type recordSink struct {
	answered chan string
	disabled chan string
	reported chan struct{} // if set, takes one for each report
	todo     core.RecordFollowUp
	failures int
}

func newRecordSink() *recordSink {
	return &recordSink{answered: make(chan string, 16), disabled: make(chan string, 16)}
}

func (n *recordSink) BrokerState(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, r *brokerv1.StateReport) (core.RecordFollowUp, error) {
	if n.reported != nil {
		n.reported <- struct{}{}
	}
	return core.RecordFollowUp{Unknown: r.GetObjects()}, nil
}

// BrokerRecord is called by the receive loop only.
func (n *recordSink) BrokerRecord(_ context.Context, wsp core.WorkspaceID, _ core.BrokerID, con string, object []byte) (core.RecordFollowUp, error) {
	n.answered <- string(wsp) + " " + con + " " + string(object)
	if n.failures > 0 {
		n.failures--
		return core.RecordFollowUp{}, errors.New("the database is away")
	}
	return n.todo, nil
}

func (n *recordSink) BrokerDisabled(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, con string) error {
	n.disabled <- con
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
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{
		Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: con, Sha256: []byte(digest)}}, Changes: changes}}}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *recordBroker) answer(con, object string) {
	r.t.Helper()
	if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
		ConnectionId: con, Object: []byte(object)}}}); err != nil {
		r.t.Fatal(err)
	}
}

// asked reads the next frame, which must be a request for con: one request too many fails the step after it.
func (r *recordBroker) asked(con string) {
	r.t.Helper()
	f, err := r.s.Receive()
	if err != nil || f.GetRecordRequest().GetConnectionId() != con {
		r.t.Fatalf("got %v, %v; want a request for %s", f, err, con)
	}
}

func (r *recordBroker) proposed() *brokerv1.ChangeProposal {
	r.t.Helper()
	f, err := r.s.Receive()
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

// A connection was disabled while its broker couldn't be told. Once the gateway has the record, the hub sends the broker
// the disabling and records that the broker made it. One the broker refuses isn't sent again by every report.
func TestALateDisablingIsSent(t *testing.T) {
	sink := newRecordSink()
	sink.todo.Disable = []*brokerv1.ChangeProposal{{Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: "con_a", Object: []byte("off")}}
	w := newWorld(t, func(c *tunnelhub.Config) { c.State = sink })
	r := w.recordBroker()
	outcome := func(status string) {
		t.Helper()
		p := r.proposed()
		if p.GetKind() != brokerv1.ChangeProposal_NARROW || p.GetConnectionId() != "con_a" || string(p.GetObject()) != "off" {
			t.Fatalf("proposed %v", p)
		}
		if err := r.s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{
			Changes: []*brokerv1.ChangeOutcome{{ChangeId: p.GetChangeId(), Id: "con_a", Status: status}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(digest string) {
		t.Helper()
		r.report("con_a", digest)
		r.asked("con_a")
		r.answer("con_a", "on")
		take(t, sink.answered, string(w.wsp)+" con_a on")
	}
	ask("one")
	outcome("applied")
	take(t, sink.disabled, "con_a")
	ask("two") // the same connection, enabled and disabled again
	outcome("refused")
	ask("three")
	ask("four") // a second proposal would come before this request
	if len(sink.disabled) != 0 {
		t.Error("a refused disabling is recorded as made")
	}
}
