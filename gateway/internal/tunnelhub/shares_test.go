package tunnelhub_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/tunnelwire"
)

func httpExec(w *world, b *fakeBroker, id string) core.ExecRequest {
	return core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{ExecId: id,
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET", Url: "https://api.github.com/x"}}}}
}

// A workspace alone may hold every session. When another one's broker comes, the largest gives up a session, but no more
// than its part, and its own brokers don't push each other out.
func TestSessionsAreShared(t *testing.T) {
	w := newWorld(t, func(c *tunnelhub.Config) { c.MaxSessions = 4 })
	o := w.second()
	count := func(a, b int) func() bool {
		return func() bool { return len(w.hub.Connected(w.wsp)) == a && len(w.hub.Connected(o.wsp)) == b }
	}
	refused := func(w *world, b *fakeBroker) {
		t.Helper()
		if err := ends(t, w.hello(b), 10*time.Second); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Fatalf("a broker of a workspace that has its part: %v", err)
		}
	}
	mine := make([]*fakeBroker, 5)
	for i := range mine {
		mine[i] = newBroker(t)
		w.join(mine[i])
	}
	for i, b := range mine[:4] {
		w.session(b)
		eventually(t, 10*time.Second, count(i+1, 0))
	}
	refused(w, mine[4])
	w.session(mine[0]) // the same broker again takes its own place
	eventually(t, 10*time.Second, count(4, 0))

	// A session with work in flight isn't the one that goes.
	working := w.session(mine[1])
	go func() { _, _ = w.hub.Execute(w.ctx, httpExec(w, mine[1], "working")) }()
	if f, err := working.Receive(); err != nil || f.GetExec() == nil {
		t.Fatalf("%v %v", f, err)
	}
	theirs := make([]*fakeBroker, 3)
	for i := range theirs {
		theirs[i] = newBroker(t)
		o.join(theirs[i])
	}
	o.session(theirs[0])
	eventually(t, 10*time.Second, count(3, 1))
	o.session(theirs[1])
	eventually(t, 10*time.Second, count(2, 2))
	refused(o, theirs[2])
	refused(w, mine[4])
	if !count(2, 2)() {
		t.Fatal("a refused broker cost a session")
	}
	if _, ok := w.hub.Management(w.wsp, mine[1].id); !ok {
		t.Fatal("the session with work in flight was ended")
	}
}

// Once the response memory is used up, a call of the workspace that uses it is refused before it reaches the broker, a
// call of another one goes through, and the first goes on when its answer is complete.
func TestResponseMemoryRefusesBeforeSending(t *testing.T) {
	const size = tunnelwire.MinMaxResponse
	w := newWorld(t, func(c *tunnelhub.Config) { c.MaxResponse, c.ResponseMemory = size, size })
	o := w.second()
	a, b := newBroker(t), newBroker(t)
	w.join(a)
	o.join(b)
	sa, sb := w.session(a), o.session(b)
	type out struct {
		res core.ExecResult
		err error
	}
	run := func(w *world, b *fakeBroker, id string) chan out {
		ch := make(chan out, 1)
		go func() {
			r, err := w.hub.Execute(w.ctx, httpExec(w, b, id))
			ch <- out{r, err}
		}()
		return ch
	}
	big := run(w, a, "big")
	if f, err := sa.Receive(); err != nil || f.GetExec().GetExecId() != "big" {
		t.Fatalf("%v %v", f, err)
	}
	body := bytes.Repeat([]byte("f"), size)
	chunk := func(from int) *brokerv1.BrokerFrame {
		end := from + tunnelhub.ChunkSize
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{ExecId: "big",
			Seq: uint32(from / tunnelhub.ChunkSize), Data: body[from:end], Last: end == size}}}
	}
	if err := sa.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "big",
		Status: brokerv1.ExecResult_OK, Http: &brokerv1.HttpResponse{Status: 200, BodySize: size}}}}); err != nil {
		t.Fatal(err)
	}
	limited := func(err error) bool {
		var ke *kelso.Error
		return errors.As(err, &ke) && ke.Code == problem.RateLimited && ke.Detail == tunnelhub.ResponseMemoryDetail && ke.RetryAfter > 0
	}
	// Frames are taken in order: once this one shows, the answer before it is counted.
	if err := sa.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{ManagementMode: "local"}}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() bool { m, _ := w.hub.Management(w.wsp, a.id); return m.Mode == "local" })
	if _, err := w.hub.ExecuteStream(w.ctx, httpExec(w, a, "stream")); !limited(err) {
		t.Fatalf("a stream past the memory: %v", err)
	}
	if _, err := w.hub.Execute(w.ctx, httpExec(w, a, "refused")); !limited(err) {
		t.Fatalf("a call past the memory: %v", err)
	}
	other := run(o, b, "other")
	if f, err := sb.Receive(); err != nil || f.GetExec().GetExecId() != "other" {
		t.Fatalf("the other workspace's call: %v %v", f, err)
	}
	if err := sb.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "other",
		Status: brokerv1.ExecResult_OK, Http: &brokerv1.HttpResponse{Status: 204}}}}); err != nil {
		t.Fatal(err)
	}
	if r := <-other; r.err != nil {
		t.Fatal(r.err)
	}
	for from := 0; from < size; from += tunnelhub.ChunkSize {
		if err := sa.Send(chunk(from)); err != nil {
			t.Fatal(err)
		}
	}
	if r := <-big; r.err != nil || !bytes.Equal(r.res.Body, body) {
		t.Fatalf("the answer that used the memory: %v, %d bytes", r.err, len(r.res.Body))
	}
	go func() { _, _ = w.hub.Execute(w.ctx, httpExec(w, a, "after")) }()
	// The next frame is that of the call after: none of the refused ones was sent.
	if f, err := sa.Receive(); err != nil || f.GetExec().GetExecId() != "after" {
		t.Fatalf("the first call after it: %v %v", f, err)
	}
}

// The locator of a join token ends with the token: with its time while nobody used it, not while its broker waits for the
// approval, and at once when the broker has joined.
func TestJoinTokenLocatorEndsWithTheToken(t *testing.T) {
	w := newWorld(t)
	token := func() tunnelhub.IssuedJoinToken {
		t.Helper()
		jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return jt
	}
	unused, waiting := token(), token()
	b := newBroker(t)
	register := func() brokerv1.RegisterResult_Status {
		t.Helper()
		r, err := w.client(nil).Register(w.ctx, connect.NewRequest(b.registerRequest(t, waiting.Token)))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetStatus()
	}
	register()
	if _, err := w.idn.SweepLocators(w.ctx, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	has := func(want ...string) {
		t.Helper()
		got, err := w.idn.Located(w.ctx, store.LocatorJoinToken)
		if err != nil || len(got) != len(want) || (len(want) == 1 && got[0] != want[0]) {
			t.Fatalf("locators %v %v, want %v (unused %s)", got, err, want, unused.ID)
		}
	}
	has(waiting.ID)
	if st := register(); st != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("the waiting broker: %v", st)
	}
	w.q(func(q *store.Queries) error {
		return q.BrokerApprove(w.ctx, "usr_test", time.Now(), string(w.wsp), string(b.id))
	})
	if st := register(); st != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("the approved broker: %v", st)
	}
	has()
}
