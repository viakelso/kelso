package tunnelhub_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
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
		// Refused before the Welcome, so before it is recorded as connected.
		if _, err := receive(t, w.hello(b), "the refusal of a session"); connect.CodeOf(err) != connect.CodeResourceExhausted {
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
	if f, err := receive(t, working, "the call on the broker's new session"); err != nil || f.GetExec() == nil {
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

// A broker whose place goes to another one between the check for room and the start of its session is refused, isn't left
// recorded as connected, and gets in once there is room.
func TestTheLastPlaceGoesMeanwhile(t *testing.T) {
	recorded, taken := make(chan struct{}), make(chan struct{})
	var waited atomic.Bool
	var late atomic.Pointer[fakeBroker]
	w := newWorld(t, func(c *tunnelhub.Config) {
		c.MaxSessions = 1
		tx := c.Tx
		c.Tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(*store.Queries) error) error {
			said := false
			err := tx(ctx, wsp, func(q *store.Queries) error {
				if err := fn(q); err != nil {
					return err
				}
				if b := late.Load(); b != nil {
					rows, err := q.BrokerGet(ctx, string(wsp), string(b.id))
					said = err == nil && len(rows) == 1 && rows[0].LastSeen != nil
				}
				return nil
			})
			if said && waited.CompareAndSwap(false, true) { // its Hello is recorded, so there was room for it
				close(recorded)
				<-taken
			}
			return err
		}
	})
	first, second := newBroker(t), newBroker(t)
	w.join(first)
	w.join(second)
	late.Store(second)
	s := w.hello(second)
	select {
	case <-recorded:
	case <-time.After(10 * time.Second):
		t.Fatal("the late broker's Hello was not recorded")
	}
	other := w.session(first)
	close(taken)
	if err := ends(t, s, 10*time.Second); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("the late broker: %v", err)
	}
	connected := func() (yes bool) {
		w.q(func(q *store.Queries) error {
			rows, err := q.BrokerGet(w.ctx, string(w.wsp), string(second.id))
			yes = err == nil && len(rows) == 1 && rows[0].DisconnectedAt == nil
			return err
		})
		return yes
	}
	if connected() {
		t.Fatal("the refused broker stays recorded as connected")
	}
	if at := w.hub.Connected(w.wsp); len(at) != 1 || at[0] != first.id {
		t.Fatalf("connected: %v", at)
	}
	_ = other.CloseRequest()
	eventually(t, 10*time.Second, func() bool { return len(w.hub.Connected(w.wsp)) == 0 })
	w.session(second)
	if !connected() {
		t.Fatal("the broker didn't get in")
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
	sb := o.session(b)
	sa := w.client(a.tlsCert()).Connect(w.ctx) // takes uploads
	t.Cleanup(func() { _ = sa.CloseRequest(); _ = sa.CloseResponse() })
	if err := sa.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: string(a.id),
		Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8, FileProtocol: grant.UploadProtocol}}}); err != nil {
		t.Fatal(err)
	}
	if f, err := receive(t, sa, "the Welcome"); err != nil || f.GetWelcome() == nil {
		t.Fatalf("%v %v", f, err)
	}
	eventually(t, 10*time.Second, func() bool { return len(w.hub.Connected(w.wsp)) == 1 })
	type out struct {
		res core.ExecResult
		err error
	}
	run := func(w *world, b *fakeBroker, id string) chan out {
		ch := make(chan out, 1)
		go func() {
			ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second) // a call that gets no answer fails the test
			defer cancel()
			r, err := w.hub.Execute(ctx, httpExec(w, b, id))
			ch <- out{r, err}
		}()
		return ch
	}
	big := run(w, a, "big")
	if f, err := receive(t, sa, "the call with a large answer"); err != nil || f.GetExec().GetExecId() != "big" {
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
	if err := sa.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1, ManagementMode: "local"}}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() bool { m, _ := w.hub.Management(w.wsp, a.id); return m.Mode == "local" })
	ctx, cancel := context.WithTimeout(w.ctx, 5*time.Second) // one that is sent gets no answer
	defer cancel()
	if _, err := w.hub.ExecuteStream(ctx, httpExec(w, a, "stream")); !limited(err) {
		t.Fatalf("a stream past the memory: %v", err)
	}
	if _, err := w.hub.Execute(ctx, httpExec(w, a, "refused")); !limited(err) {
		t.Fatalf("a call past the memory: %v", err)
	}
	if _, err := w.hub.ExecuteUpload(ctx, httpExec(w, a, "upload"), bytes.NewReader(nil)); !limited(err) {
		t.Fatalf("an upload past the memory: %v", err)
	}
	other := run(o, b, "other")
	if f, err := receive(t, sb, "the other workspace's call"); err != nil || f.GetExec().GetExecId() != "other" {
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
	if f, err := receive(t, sa, "the call after the memory came back"); err != nil || f.GetExec().GetExecId() != "after" {
		t.Fatalf("the first call after it: %v %v", f, err)
	}
}

// An answer counts until the request it was for has been answered, not only until it arrived.
func TestAnswerCountsUntilItIsWritten(t *testing.T) {
	const size = tunnelwire.MinMaxResponse
	w := newWorld(t, func(c *tunnelhub.Config) { c.MaxResponse, c.ResponseMemory = size, size })
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	go func() {
		for {
			f, err := s.Receive()
			if err != nil {
				return
			}
			id := f.GetExec().GetExecId()
			_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: id,
				Status: brokerv1.ExecResult_OK, Http: &brokerv1.HttpResponse{Status: 200, BodySize: size}}}})
			for from := 0; from < size; from += tunnelhub.ChunkSize {
				_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{ExecId: id,
					Seq: uint32(from / tunnelhub.ChunkSize), Data: make([]byte, tunnelhub.ChunkSize), Last: from+tunnelhub.ChunkSize == size}}})
			}
		}
	}()
	call := func(ctx context.Context, id string) error {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, err := w.hub.Execute(ctx, httpExec(w, b, id))
		return err
	}
	request, answered := core.HoldAnswers(w.ctx, 1)
	if err := call(request, "first"); err != nil {
		t.Fatal(err)
	}
	if err := call(w.ctx, "while it is written"); kelso.CodeOf(err) != problem.RateLimited {
		t.Fatalf("a call while the memory is used up: %v", err)
	}
	answered()
	// Work of no request, and of one that has been answered, counts until its answer arrived.
	for _, ctx := range []context.Context{w.ctx, request, w.ctx} {
		if err := call(ctx, "after"); err != nil {
			t.Fatal(err)
		}
	}
}

// An answer that would take a workspace past twice the memory is given up alone, and an answer of another workspace still
// gets in.
func TestAnswersEndAtTwiceTheMemory(t *testing.T) {
	const size = tunnelwire.MinMaxResponse
	w := newWorld(t, func(c *tunnelhub.Config) { c.MaxResponse, c.ResponseMemory = size, size })
	o := w.second()
	type out struct {
		res core.ExecResult
		err error
	}
	// call sends calls to a broker of its own; the function it returns announces the full answer of one.
	call := func(w *world, ids ...string) (map[string]chan out, func(id string)) {
		b := newBroker(t)
		w.join(b)
		s, got := w.session(b), map[string]chan out{}
		for _, id := range ids {
			ch := make(chan out, 1)
			got[id] = ch
			go func() {
				r, err := w.hub.Execute(w.ctx, httpExec(w, b, id))
				ch <- out{r, err}
			}()
			if f, err := receive(t, s, "the call "+id); err != nil || f.GetExec().GetExecId() != id {
				t.Fatalf("%v %v", f, err)
			}
		}
		return got, func(id string) {
			t.Helper()
			for _, f := range []*brokerv1.BrokerFrame{
				{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: id, Status: brokerv1.ExecResult_OK,
					Http: &brokerv1.HttpResponse{Status: 200, BodySize: size}}}},
				{Frame: &brokerv1.BrokerFrame_KeysetRequest{KeysetRequest: &brokerv1.KeysetRequest{}}},
			} {
				if err := s.Send(f); err != nil {
					t.Fatal(err)
				}
			}
			// Frames are taken in order: with the keyset here, the answer before it is counted.
			if f, err := receive(t, s, "the keyset"); err != nil || f.GetKeyset() == nil {
				t.Fatalf("%v %v", f, err)
			}
		}
	}
	_, first := call(w, "a1", "a2")
	second, answer := call(w, "a3")
	third, others := call(o, "b1")
	first("a1")
	first("a2")
	answer("a3")
	select {
	case r := <-second["a3"]:
		if r.err != nil || r.res.Result.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME ||
			r.res.Result.GetRefusal() != grant.RefusalResponseTooLarge {
			t.Fatalf("%v %v", r.res.Result, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the answer past twice the memory is still received")
	}
	others("b1")
	select {
	case r := <-third["b1"]:
		t.Fatalf("the other workspace's answer was given up: %v %v", r.res.Result, r.err)
	default:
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
