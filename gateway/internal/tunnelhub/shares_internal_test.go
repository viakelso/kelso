package tunnelhub

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// A workspace alone may use all the response memory. Once it is used up, only a workspace that has its part is refused,
// and the refusal ends when memory comes back.
func TestResponseMemoryIsShared(t *testing.T) {
	m := newMemory(100)
	if !m.take("a", 0, 90) || m.admit("a", 0) != nil || !m.take("a", 0, 20) {
		t.Fatal("a workspace alone was refused below the limit")
	}
	err := m.admit("a", 0)
	if kelso.CodeOf(err) != problem.RateLimited {
		t.Fatalf("a call past the limit: %v", err)
	}
	if err := m.admit("b", 30); err != nil {
		t.Fatalf("a workspace that holds nothing: %v", err)
	}
	if err := m.admit("b", 0); err != nil {
		t.Fatalf("a workspace below its part: %v", err)
	}
	if m.admit("a", 0) == nil {
		t.Fatal("a workspace above its part got another call through")
	}
	// An answer to a call that was sent has more room, up to twice the limit.
	if !m.take("a", 0, 50) || m.take("a", 0, 20) {
		t.Fatal("the bound for answers is not twice the limit")
	}
	if !m.take("c", 0, 300) || m.take("c", 0, 1) {
		t.Fatal("a workspace that holds nothing gets one answer in, and one only")
	}
	if !m.take("a", 30, 30) {
		t.Fatal("an answer no larger than its call counted was refused")
	}
	m.give("c", 300)
	m.give("a", 160)
	m.give("b", 30)
	if m.all != 0 || len(m.held) != 0 || m.admit("a", 0) != nil {
		t.Fatalf("left behind: %d %v", m.all, m.held)
	}
}

// A small response size doesn't make the memory small: a streamed file counts the same whatever that size is, and a
// gateway with one workspace must not refuse its calls after a few downloads.
func TestResponseMemoryHasAFloor(t *testing.T) {
	for size, want := range map[uint64]uint64{1 << 20: 320 << 20, 20 << 20: 320 << 20, 100 << 20: 1600 << 20} {
		if got := responseMemory(size); got != want {
			t.Errorf("%d MiB for responses of %d MiB, want %d", got>>20, size>>20, want>>20)
		}
	}
}

// Two workspaces whose sessions differ by one leave it at that: a swap would only turn the difference around, and their
// brokers would push each other out for ever.
func TestSessionsAreNotSwapped(t *testing.T) {
	h := &Hub{cfg: Config{MaxSessions: 3}, sessions: map[sessionKey]*session{}}
	for _, k := range []sessionKey{{"a", "1"}, {"a", "2"}, {"b", "1"}} {
		h.sessions[k] = &session{wsp: k.wsp, brk: k.brk}
	}
	if out, ok := h.makeRoom("b"); ok || out != nil {
		t.Fatal("b pushed out a session of a and then has as many as a had")
	}
	if out, ok := h.makeRoom("c"); !ok || out == nil || out.wsp != "a" {
		t.Fatal("a new workspace gets no place from the largest")
	}
}

// What an answer counts comes back however it ends. If it didn't, each such end would take a piece of the workspace's part
// until the gateway restarts.
func TestMemoryComesBack(t *testing.T) {
	const size = 1 << 20
	counted := func(p *streamPeer) uint64 {
		p.s.h.responses.mu.Lock()
		defer p.s.h.responses.mu.Unlock()
		return p.s.h.responses.all
	}
	// start begins a call, or an upload, of a request whose answers count three times, and announces its answer.
	start := func(t *testing.T, upload bool) (p *streamPeer, answered, cancel func(), done chan struct{}) {
		p = newStreamPeer(t, &brokerv1.Hello{})
		p.s.h.cfg.MaxResponse = tunnelwire.DefaultMaxResponse
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		ctx, answered = core.HoldAnswers(ctx, 3)
		done = make(chan struct{})
		go func() {
			defer close(done)
			if upload {
				_, _ = p.s.executeUpload(ctx, core.ExecRequest{Exec: &brokerv1.ExecRequest{ExecId: "c",
					Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{BodySize: 1}}}}, strings.NewReader("x"))
				return
			}
			_, _ = p.s.execute(ctx, core.ExecRequest{Exec: &brokerv1.ExecRequest{ExecId: "c"}})
		}()
		p.next()
		if upload {
			p.next()
		}
		if err := p.s.onResult(&brokerv1.ExecResult{ExecId: "c", Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, BodySize: size}}); err != nil {
			t.Fatal(err)
		}
		if n := counted(p); n != 3*size {
			t.Fatalf("%d bytes counted for an answer of %d", n, size)
		}
		return p, answered, cancel, done
	}
	wait := func(t *testing.T, done chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("waited 10s for the call to end")
		}
	}
	send := func(p *streamPeer) (err error) {
		for seq := range uint32(size / ChunkSize) {
			err = p.s.onBody(&brokerv1.ExecBody{ExecId: "c", Seq: seq, Data: make([]byte, ChunkSize), Last: seq == size/ChunkSize-1})
		}
		return err
	}
	for kind, upload := range map[string]bool{"call": false, "upload": true} {
		t.Run(kind+" whole", func(t *testing.T) {
			p, answered, _, done := start(t, upload)
			if err := send(p); err != nil {
				t.Fatal(err)
			}
			wait(t, done)
			if n := counted(p); n != 3*size {
				t.Fatalf("%d bytes counted before the request is answered", n)
			}
			answered()
			if n := counted(p); n != 0 {
				t.Fatalf("%d bytes left behind", n)
			}
		})
		t.Run(kind+" cut half way", func(t *testing.T) {
			p, answered, _, done := start(t, upload)
			defer answered()
			if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c", Seq: 7, Data: []byte("x")}); err == nil {
				t.Fatal("a chunk out of order was taken")
			}
			wait(t, done)
			if n := counted(p); n != 0 { // the request may go on for long
				t.Fatalf("%d bytes left behind", n)
			}
		})
		t.Run(kind+" cancelled", func(t *testing.T) {
			p, answered, cancel, done := start(t, upload)
			defer answered()
			cancel()
			wait(t, done)
			if n := counted(p); n != 0 {
				t.Fatalf("%d bytes left behind", n)
			}
		})
	}
	t.Run("a file whose request can't be sent", func(t *testing.T) {
		p := newStreamPeer(t, &brokerv1.Hello{})
		p.s.close()
		if _, err := p.s.executeStream(context.Background(), core.ExecRequest{Exec: &brokerv1.ExecRequest{ExecId: "f"}}); err == nil {
			t.Fatal("sent on a session that ended")
		}
		if n := counted(p); n != 0 {
			t.Fatalf("%d bytes left behind", n)
		}
	})
}

// Small answers count too, or any number of them could wait for slow clients. They are never refused, but calls after them
// are.
func TestSmallAnswersCount(t *testing.T) {
	for name, res := range map[string]*brokerv1.ExecResult{
		"in a body":     {Http: &brokerv1.HttpResponse{Status: 200, BodySize: 100}},
		"in the result": {Mcp: &brokerv1.McpResult{Result: make([]byte, 100)}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newStreamPeer(t, &brokerv1.Hello{})
			p.s.h.cfg.MaxResponse = tunnelwire.DefaultMaxResponse
			p.s.h.responses.most = 500
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ctx, answered := core.HoldAnswers(ctx, 6)
			done := make(chan error, 1)
			call := func() {
				r, err := p.s.execute(ctx, core.ExecRequest{Exec: &brokerv1.ExecRequest{ExecId: "c"}})
				if err == nil && r.Result.GetStatus() != brokerv1.ExecResult_OK {
					err = errors.New(r.Result.GetRefusal())
				}
				done <- err
			}
			go call()
			p.next()
			res.ExecId, res.Status = "c", brokerv1.ExecResult_OK
			if err := p.s.onResult(res); err != nil {
				t.Fatal(err)
			}
			if res.GetHttp() != nil {
				if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c", Data: make([]byte, 100), Last: true}); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != nil {
				t.Fatalf("a small answer past the memory: %v", err)
			}
			go call()
			if err := <-done; kelso.CodeOf(err) != problem.RateLimited {
				t.Fatalf("a call while the memory is used up: %v", err)
			}
			answered()
			if err := p.s.h.responses.admit(p.s.wsp, 0); err != nil || p.s.h.responses.all != 0 {
				t.Fatalf("%v, %d bytes left behind", err, p.s.h.responses.all)
			}
		})
	}
}

// An execution that says nothing about the copies of its answer counts the most, never nothing. Nothing is also what may be
// given back first.
func TestCountsWithoutCopies(t *testing.T) {
	if n := (&pending{}).counts(10); n != 10*core.MCPCopies {
		t.Fatal(n)
	}
	m := newMemory(100)
	m.give("a", 0)
	if m.all != 0 || len(m.held) != 0 {
		t.Fatalf("%d %v", m.all, m.held)
	}
}

// However many calls a broker lets the gateway send before it answers any, or says it takes, their small answers stay
// within the memory: a call counts one before it is sent. And no broker gets more calls than the gateway's own limit.
func TestCallsWithoutAnswersAreBounded(t *testing.T) {
	begin := func(s *session, copies int64, id int) error {
		ctx, answered := core.HoldAnswers(context.Background(), copies)
		p, err := s.begin(ctx, strconv.Itoa(id), nil)
		if err == nil {
			t.Cleanup(func() { s.finish(ctx, strconv.Itoa(id), p); answered() }) // before the peer looks for what is left
		}
		return err
	}
	for says, most := range map[uint32]int{0: 1024, 8: 8, 1024: 1024, 1025: 1024, 1 << 31: 1024, math.MaxUint32: 1024} {
		s := newStreamPeer(t, &brokerv1.Hello{MaxInflight: says}).s
		n := 0
		var err error
		for ; n <= 1024 && err == nil; n++ {
			err = begin(s, 1, n)
		}
		var ke *kelso.Error
		if n-1 != most || !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.Detail != InflightLimitDetail {
			t.Errorf("a broker that says %d got %d calls, want %d: %v", says, n-1, most, err)
		}
		if got := s.h.responses.all; got != uint64(most)*tunnelwire.SmallBody {
			t.Errorf("%d bytes counted for %d calls: the refused one counts", got, most)
		}
	}

	// Two brokers of each of two workspaces, none of which answers before the gateway refuses.
	const mib = 1 << 20
	h := newStreamPeer(t, &brokerv1.Hello{}).s.h
	h.cfg.MaxResponse, h.responses = tunnelwire.DefaultMaxResponse, newMemory(8*mib)
	h.cfg.Log = slog.New(slog.DiscardHandler)
	sent := map[*session][]string{}
	for _, wsp := range []core.WorkspaceID{"a", "b"} {
		for range 2 {
			s := newSession(h, peer{wsp: wsp}, "", &brokerv1.Hello{})
			for n := 0; ; n++ {
				if err := begin(s, core.MCPCopies, n); err != nil {
					break
				}
				sent[s] = append(sent[s], strconv.Itoa(n))
			}
		}
	}
	held := h.responses.all
	if most := uint64(12*mib + 2*core.MCPCopies*tunnelwire.SmallBody); held < 8*mib || held > most {
		t.Fatalf("%d bytes counted before any answer, want at most %d", held, most)
	}
	// Now a third workspace takes the rest and more. That leaves a over its part.
	if !h.responses.take("c", 0, 100*mib) {
		t.Fatal("the first answer of a workspace is refused")
	}
	defer h.responses.give("c", 100*mib)
	held = h.responses.all
	for s, ids := range sent {
		if s.wsp == "a" {
			// The protocol sends an MCP answer above SmallBody in chunks. A broker that puts one into the result gains nothing.
			large := ids[0]
			if err := s.onResult(&brokerv1.ExecResult{ExecId: large, Status: brokerv1.ExecResult_OK,
				Mcp: &brokerv1.McpResult{Result: make([]byte, tunnelwire.SmallBody+1)}}); err != nil {
				t.Fatal(err)
			}
			if r := <-s.execs[large].out; r.Result.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME {
				t.Fatalf("an answer larger than its call counted got past the ceiling: %v", r.Result.GetStatus())
			}
			ids = ids[1:]
		}
		for _, id := range ids {
			if err := s.onResult(&brokerv1.ExecResult{ExecId: id, Status: brokerv1.ExecResult_OK,
				Mcp: &brokerv1.McpResult{Result: make([]byte, tunnelwire.SmallBody)}}); err != nil {
				t.Fatal(err)
			}
			if r := <-s.execs[id].out; r.Result.GetStatus() != brokerv1.ExecResult_OK {
				t.Fatalf("a small answer was given up: %v", r.Result)
			}
		}
	}
	if h.responses.all != held {
		t.Fatalf("the answers brought %d bytes to %d", held, h.responses.all)
	}
}
