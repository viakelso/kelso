package tunnel_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// get sends a GET execution without a request body.
func get(t *testing.T, s *tunneltest.Session, id string) {
	t.Helper()
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: id,
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET", Url: "https://api.github.com/x"}}}}}); err != nil {
		t.Fatal(err)
	}
}

// waitQueued waits until the session queued n results. The executor being done is not enough: its result is queued
// after that, so one asked for next could pass it.
func waitQueued(t *testing.T, b *broker, n int) {
	t.Helper()
	waitFor(t, func() bool { return tunnel.Queued(b.client) >= n })
}

// lastFrame returns the index, in frames, of the last frame of execution id: its result, or its last body chunk.
func lastFrame(t *testing.T, frames []*brokerv1.BrokerFrame, id string) int {
	t.Helper()
	for i, f := range slices.Backward(frames) {
		if f.GetResult().GetExecId() == id || f.GetBody().GetExecId() == id {
			return i
		}
	}
	t.Fatalf("no frame of %s", id)
	return -1
}

func firstFrame(t *testing.T, frames []*brokerv1.BrokerFrame, id string) int {
	t.Helper()
	for i, f := range frames {
		if f.GetResult().GetExecId() == id {
			return i
		}
	}
	t.Fatalf("no result of %s", id)
	return -1
}

// TestSmallResultsDoNotWaitForALargeOne: a multi-MB answer is sent a chunk at a time in turn with the results that
// finish after it, so small answers arrive while the large one is still on its way (no head-of-line blocking), and
// every body arrives whole.
func TestSmallResultsDoNotWaitForALargeOne(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	big := bytes.Repeat([]byte("b"), 8<<20)
	b.exec.reply("big", big)
	small := map[string][]byte{"s1": []byte("one"), "s2": bytes.Repeat([]byte("2"), 100<<10), "s3": nil}
	for id, body := range small {
		b.exec.reply(id, body)
	}
	// The gateway stops reading: the large answer's chunks back up behind the flow control, as on a slow link.
	s.Pause()
	get(t, s, "big")
	waitQueued(t, b, 1)
	for id := range small {
		get(t, s, id)
	}
	waitQueued(t, b, 1+len(small))
	s.Resume()
	r, got := s.Result(t, "big")
	if r.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(got, big) {
		t.Fatalf("big: %v, %d bytes", r.GetStatus(), len(got))
	}
	frames := s.Frames()
	bigLast := lastFrame(t, frames, "big")
	for id, body := range small {
		r, got := s.Result(t, id)
		if r.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(got, body) {
			t.Fatalf("%s: %v, %d bytes", id, r.GetStatus(), len(got))
		}
		if l := lastFrame(t, frames, id); l > bigLast {
			t.Fatalf("%s finished at frame %d, after the large answer's last chunk at %d", id, l, bigLast)
		}
	}
}

// TestResultsKeepToTheGatewaysWindow: the bodies in transit at once stay within the window of the gateway's
// response size (twice it), so a third large answer waits for one of two before it starts while a small one
// still goes at once; an answer over the gateway's response size fails alone (response_too_large, the call ran:
// UNKNOWN_OUTCOME); and the executor is told the announced size.
func TestResultsKeepToTheGatewaysWindow(t *testing.T) {
	// Well over what HTTP/2's flow control lets through to a gateway that doesn't read, so no large answer can end
	// before Resume.
	const maxr = 4 << 20
	gw := tunneltest.Start(t)
	gw.MaxResponseBody = maxr
	told := make(chan uint64, 4)
	b := newBroker(t, gw, func(c *tunnel.Config) { c.MaxResponse = func(n uint64) { told <- n } })
	s := gw.Session(t)
	select {
	case n := <-told:
		if n != maxr {
			t.Fatalf("told %d", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the executor was not told the response size")
	}
	full := bytes.Repeat([]byte("f"), maxr)
	for _, id := range []string{"a", "b", "c"} {
		b.exec.reply(id, full)
	}
	b.exec.reply("over", append(bytes.Clone(full), 'x'))
	b.exec.reply("small", []byte("small"))
	s.Pause()
	for i, id := range []string{"a", "b", "c", "small"} {
		get(t, s, id)
		waitQueued(t, b, i+1)
	}
	if n := tunnel.Waiting(b.client); n != 1 {
		t.Fatalf("%d answers wait for room in the window, want the third large one", n)
	}
	s.Resume()
	for _, id := range []string{"a", "b", "c"} {
		if r, got := s.Result(t, id); r.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(got, full) {
			t.Fatalf("%s: %v, %d bytes", id, r.GetStatus(), len(got))
		}
	}
	if r, got := s.Result(t, "small"); !bytes.Equal(got, []byte("small")) {
		t.Fatalf("small: %v", r)
	}
	frames := s.Frames()
	if c, first := firstFrame(t, frames, "c"), min(lastFrame(t, frames, "a"), lastFrame(t, frames, "b")); c < first {
		t.Fatalf("the third large answer started at frame %d, before either of the first two ended (%d)", c, first)
	}
	if l := lastFrame(t, frames, "small"); l > lastFrame(t, frames, "c") {
		t.Fatal("the small answer waited for the large one queued before it")
	}
	// Past the response size: this call alone fails, and the session goes on.
	get(t, s, "over")
	if r, got := s.Result(t, "over"); r.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME ||
		r.GetRefusal() != grant.RefusalResponseTooLarge || got != nil {
		t.Fatalf("over: %v, %d bytes", r, len(got))
	}
	get(t, s, "after")
	if r, _ := s.Result(t, "after"); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("after: %v", r)
	}
}

// cancel sends Cancel{exec_id}.
func cancel(t *testing.T, s *tunneltest.Session, id string) {
	t.Helper()
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{Cancel: &brokerv1.Cancel{ExecId: id}}}); err != nil {
		t.Fatal(err)
	}
}

// TestCancelledResultsFreeTheWindow: the result of a cancelled execution is dropped at once, whether it is part sent
// or still waiting for room, so it frees its room in the window and its in-flight slot: a result waiting behind it
// starts, the rest of the cancelled one never comes, and new executions are taken.
func TestCancelledResultsFreeTheWindow(t *testing.T) {
	const maxr = 4 << 20
	gw := tunneltest.Start(t)
	gw.MaxResponseBody = maxr
	b := newBroker(t, gw)
	s := gw.Session(t)
	full := bytes.Repeat([]byte("f"), maxr)
	for _, id := range []string{"a", "b", "c", "d"} {
		b.exec.reply(id, full)
	}
	s.Pause()
	for i, id := range []string{"a", "b", "c", "d"} { // a and b fill the window; c and d wait
		get(t, s, id)
		waitQueued(t, b, i+1)
	}
	cancel(t, s, "a") // part sent: the rest is dropped and c starts
	cancel(t, s, "d") // waiting: never sent
	waitFor(t, func() bool { return tunnel.Running(b.client) == 2 })
	for _, id := range []string{"e", "f"} { // the four slots were full
		b.exec.reply(id, []byte(id))
		get(t, s, id)
	}
	s.Resume()
	for _, id := range []string{"b", "c"} {
		if r, got := s.Result(t, id); r.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(got, full) {
			t.Fatalf("%s: %v, %d bytes", id, r.GetStatus(), len(got))
		}
	}
	for _, id := range []string{"e", "f"} {
		if r, got := s.Result(t, id); r.GetStatus() != brokerv1.ExecResult_OK || string(got) != id {
			t.Fatalf("%s: %v %q", id, r, got)
		}
	}
	for _, f := range s.Frames() {
		if f.GetResult().GetExecId() == "d" || f.GetBody().GetExecId() == "d" {
			t.Fatal("a frame of the cancelled waiting result was sent")
		}
		if f.GetBody().GetExecId() == "a" && f.GetBody().GetLast() {
			t.Fatal("the cancelled result in transit was sent to its end")
		}
	}
}

// TestBrokerResponseCeiling: the broker's own ceiling caps the gateway's response size, whichever is smaller
// applies, and the executor is told the result.
func TestBrokerResponseCeiling(t *testing.T) {
	for _, c := range []struct{ announced, ceiling, want uint64 }{
		{0, 0, tunnelwire.LegacyMaxResponse},
		{0, 1 << 20, 1 << 20},
		{8 << 20, 0, 8 << 20},
		{8 << 20, 2 << 20, 2 << 20},
		{2 << 20, 8 << 20, 2 << 20},
		{tunnelwire.MaxMaxResponse + 1, 0, tunnelwire.MaxMaxResponse},
	} {
		if got := tunnel.ResponseSize(c.announced, c.ceiling); got != c.want {
			t.Errorf("ResponseSize(%d, %d) = %d, want %d", c.announced, c.ceiling, got, c.want)
		}
	}
	const ceiling = tunnelwire.MinMaxResponse
	gw := tunneltest.Start(t)
	gw.MaxResponseBody = 8 << 20
	told := make(chan uint64, 4)
	b := newBroker(t, gw, func(c *tunnel.Config) {
		c.MaxResponseCeiling = ceiling
		c.MaxResponse = func(n uint64) { told <- n }
	})
	s := gw.Session(t)
	select {
	case n := <-told:
		if n != ceiling {
			t.Fatalf("told %d", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the executor was not told the response size")
	}
	b.exec.reply("fits", bytes.Repeat([]byte("f"), ceiling))
	b.exec.reply("over", bytes.Repeat([]byte("o"), ceiling+1))
	get(t, s, "fits")
	if r, got := s.Result(t, "fits"); r.GetStatus() != brokerv1.ExecResult_OK || len(got) != ceiling {
		t.Fatalf("fits: %v, %d bytes", r.GetStatus(), len(got))
	}
	get(t, s, "over")
	if r, _ := s.Result(t, "over"); r.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME ||
		r.GetRefusal() != grant.RefusalResponseTooLarge {
		t.Fatalf("over: %v", r)
	}
}

// TestRequestsKeepToTheGatewaysSize: a request body over the size the Welcome announced is refused by its declared
// size, before any of it is held; one at the size runs; and the executor is told both sizes.
func TestRequestsKeepToTheGatewaysSize(t *testing.T) {
	gw := tunneltest.Start(t)
	gw.MaxRequestBody, gw.MaxRequestHeaders = tunnelwire.MinMaxRequest, tunnelwire.MinMaxHeaders
	told := make(chan [2]uint64, 4)
	b := newBroker(t, gw, func(c *tunnel.Config) {
		c.RequestLimits = func(body, headers uint64) { told <- [2]uint64{body, headers} }
	})
	s := gw.Session(t)
	select {
	case n := <-told:
		if n != [2]uint64{tunnelwire.MinMaxRequest, tunnelwire.MinMaxHeaders} {
			t.Fatalf("told %v", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the executor was not told the request sizes")
	}
	req := func(id string, size uint64) *brokerv1.ExecRequest {
		return &brokerv1.ExecRequest{ExecId: id, Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "POST", BodySize: size}}}
	}
	if r, _ := s.Exec(t, req("over", tunnelwire.MinMaxRequest+1), nil); r.GetStatus() != brokerv1.ExecResult_REFUSED ||
		r.GetRefusal() != grant.RefusalRequestMismatch {
		t.Fatalf("over the size: %v", r)
	}
	body := bytes.Repeat([]byte("q"), tunnelwire.MinMaxRequest)
	b.exec.reply("full", []byte("ok"))
	if r, _ := s.Exec(t, req("full", tunnelwire.MinMaxRequest), body); r.GetStatus() != brokerv1.ExecResult_OK ||
		!bytes.Equal(b.exec.body("full"), body) {
		t.Fatalf("at the size: %v, %d bytes", r, len(b.exec.body("full")))
	}
}

// TestBrokerRequestCeiling: the broker's own ceiling caps the size of a request body the gateway may send, and the
// executor is told the result.
func TestBrokerRequestCeiling(t *testing.T) {
	for _, c := range []struct{ announced, ceiling, want uint64 }{
		{tunnelwire.MaxMaxRequest, 2 << 20, 2 << 20},
		{2 << 20, tunnelwire.MaxMaxRequest, 2 << 20},
	} {
		gw := tunneltest.Start(t)
		gw.MaxRequestBody = c.announced
		told := make(chan uint64, 4)
		newBroker(t, gw, func(cfg *tunnel.Config) {
			cfg.MaxRequestCeiling = c.ceiling
			cfg.RequestLimits = func(body, _ uint64) { told <- body }
		})
		s := gw.Session(t)
		select {
		case n := <-told:
			if n != c.want {
				t.Fatalf("announced %d, ceiling %d: told %d, want %d", c.announced, c.ceiling, n, c.want)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the executor was not told the request size")
		}
		if r, _ := s.Exec(t, &brokerv1.ExecRequest{ExecId: "over", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: "POST", BodySize: c.want + 1}}}, nil); r.GetStatus() != brokerv1.ExecResult_REFUSED ||
			r.GetRefusal() != grant.RefusalRequestMismatch {
			t.Fatalf("over the size: %v", r)
		}
	}
}

// questionExec answers each execution with a result whose delivery is reported.
type questionExec struct {
	hold map[string]chan struct{} // the executions that end when told
	sent chan string
	ends chan *brokerv1.ServiceQuestionEnd // gets a notice for each result whose way is unknown
	body []byte
}

func (e *questionExec) Exec(_ context.Context, req *brokerv1.ExecRequest, _ []byte) verify.Result {
	id := req.GetExecId()
	if gate := e.hold[id]; gate != nil {
		<-gate
	}
	r := verify.Result{Frame: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK}}
	if id == "large" || strings.HasPrefix(id, "slow") {
		r.Body = e.body
	}
	r.Sent = func(d verify.Delivery) {
		if e.ends != nil && d == verify.SentUnknown {
			e.ends <- &brokerv1.ServiceQuestionEnd{Continuation: id, Reason: brokerv1.ServiceQuestionEnd_SESSION_GONE}
		}
		e.sent <- id + map[verify.Delivery]string{verify.NotSent: " not sent", verify.Sent: " sent", verify.SentUnknown: " unknown"}[d]
	}
	return r
}

// A live question is over when nobody was sent it: cancelled, replaced by an error, or without a session.
func TestAnExecutorLearnsWhetherItsResultWasSent(t *testing.T) {
	const maxr = 1 << 20
	gw := tunneltest.Start(t)
	gw.MaxResponseBody = maxr
	ex := &questionExec{hold: map[string]chan struct{}{"cancelled": make(chan struct{}), "late": make(chan struct{})}, sent: make(chan string, 1), body: make([]byte, maxr+1)}
	newBroker(t, gw, func(c *tunnel.Config) { c.Exec = ex })
	s := gw.Session(t)
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-ex.sent:
			if got != want {
				t.Fatalf("%q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no report, want %q", want)
		}
	}
	get(t, s, "plain")
	expect("plain sent")
	get(t, s, "large")
	expect("large not sent")
	get(t, s, "cancelled")
	cancel(t, s, "cancelled")
	get(t, s, "after") // the broker reads its frames in order: it has seen the Cancel
	expect("after sent")
	close(ex.hold["cancelled"])
	expect("cancelled not sent")
	get(t, s, "late")
	get(t, s, "last")
	expect("last sent")
	s.Drop()
	gw.Session(t) // the broker is on its next session
	close(ex.hold["late"])
	expect("late unknown")
}

// A question cancelled while its result is on its way or waits for room was not sent, and one a session's end caught
// halfway may have been: its notice waits for the next session.
func TestAResultCutOffOnItsWayIsNotCalledSent(t *testing.T) {
	const maxr = 4 << 20
	gw := tunneltest.Start(t)
	gw.MaxResponseBody = maxr
	ex := &questionExec{sent: make(chan string, 4), ends: make(chan *brokerv1.ServiceQuestionEnd, 4), body: make([]byte, maxr)}
	b := newBroker(t, gw, func(c *tunnel.Config) { c.Exec, c.ServiceQuestionEnds = ex, ex.ends })
	next := func() string {
		t.Helper()
		select {
		case got := <-ex.sent:
			return got
		case <-time.After(10 * time.Second):
			t.Fatal("no report")
			return ""
		}
	}
	s := gw.Session(t)
	s.Pause() // no large result can end
	for i, id := range []string{"slow 1", "slow 2", "slow 3"} {
		get(t, s, id)
		waitQueued(t, b, i+1)
	}
	for _, id := range []string{"slow 3", "slow 1"} { // waiting, and in transit
		cancel(t, s, id)
		if got := next(); got != id+" not sent" {
			t.Fatal("a cancelled result was called sent: ", got)
		}
	}
	s.Drop()
	if got := next(); got != "slow 2 unknown" {
		t.Fatal("a result cut off was called known: ", got)
	}
	s = gw.Session(t)
	end := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetHealth().GetServiceQuestionEnd() != nil }).GetHealth().GetServiceQuestionEnd()
	if end.GetContinuation() != "slow 2" {
		t.Fatal("wrong notice", end)
	}
}

// A session may take a notice just as it ends. It is not lost with it: the next session sends it, once.
func TestANoticeTakenByAnEndedSessionGoesOutOnTheNext(t *testing.T) {
	gw := tunneltest.Start(t)
	clients := make(chan *tunnel.Client, 1)
	b := newBroker(t, gw, func(c *tunnel.Config) {
		c.Permit = func(context.Context) ([]byte, error) {
			select {
			case cl := <-clients:
				if tunnel.TakeQuestionEnd(cl, &brokerv1.ServiceQuestionEnd{Continuation: "late", Reason: brokerv1.ServiceQuestionEnd_SESSION_GONE}) {
					t.Error("an ended session sent a notice")
				}
			default: // the first session
			}
			return nil, nil
		}
	})
	s := gw.Session(t)
	clients <- b.client
	s.Drop()
	s = gw.Session(t)
	isNotice := func(f *brokerv1.BrokerFrame) bool { return f.GetHealth().GetServiceQuestionEnd() != nil }
	if end := s.Next(t, isNotice).GetHealth().GetServiceQuestionEnd(); end.GetContinuation() != "late" {
		t.Fatal("wrong notice", end)
	}
	get(t, s, "after")
	s.Result(t, "after")
	n := 0
	for _, f := range s.Frames() {
		if isNotice(f) {
			n++
		}
	}
	if n != 1 {
		t.Fatal("the notice went out more than once", n)
	}
}
