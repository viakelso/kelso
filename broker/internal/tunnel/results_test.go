package tunnel_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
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

// waitDone waits until the executor finished each of ids (in any order).
func waitDone(t *testing.T, b *broker, ids ...string) {
	t.Helper()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for len(want) > 0 {
		select {
		case id := <-b.exec.done:
			delete(want, id)
		case <-time.After(10 * time.Second):
			t.Fatalf("not executed: %v", want)
		}
	}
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
	waitDone(t, b, "big")
	for id := range small {
		get(t, s, id)
	}
	waitDone(t, b, "s1", "s2", "s3")
	time.Sleep(50 * time.Millisecond) // the small results reach the writer's queue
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
	const maxr = tunnelwire.MinMaxResponse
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
	for _, id := range []string{"a", "b"} {
		get(t, s, id)
		waitDone(t, b, id)
	}
	get(t, s, "c")
	waitDone(t, b, "c")
	time.Sleep(50 * time.Millisecond)
	get(t, s, "small")
	waitDone(t, b, "small")
	time.Sleep(50 * time.Millisecond)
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
	for _, id := range []string{"a", "b", "c", "d"} { // a and b fill the window; c and d wait
		get(t, s, id)
		waitDone(t, b, id)
		time.Sleep(20 * time.Millisecond)
	}
	cancel(t, s, "a") // part sent: the rest is dropped and c starts
	cancel(t, s, "d") // waiting: never sent
	time.Sleep(100 * time.Millisecond)
	for _, id := range []string{"e", "f"} { // the four slots were full: the cancelled ones' are free again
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
