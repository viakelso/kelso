package tunnelhub

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
)

// streamPeer is a session driven by the test as the broker: it reads the gateway's frames from the send queue and
// feeds broker frames to the session's handlers, as the receive loop would.
type streamPeer struct {
	t *testing.T
	s *session
	// running counts what the test runs beside itself on the session (p.running.Go): the reader has a body's end before
	// its sender is done, and only then is the stream's memory given back.
	running sync.WaitGroup
}

func newStreamPeer(t *testing.T, hello *brokerv1.Hello) *streamPeer {
	t.Helper()
	h := &Hub{responses: newMemory(1 << 30)}
	s := newSession(h, peer{wsp: "wsp_01", brk: "brk_aaaa"}, "grp", hello)
	p := &streamPeer{t: t, s: s}
	t.Cleanup(func() {
		s.close()
		p.running.Wait()
		h.responses.mu.Lock()
		all := h.responses.all
		h.responses.mu.Unlock()
		if open := s.streams.len(); all != uint64(open)*streamMemory {
			t.Errorf("%d bytes counted for %d open streams", all, open)
		}
	})
	return p
}

// next returns the gateway's next frame.
func (p *streamPeer) next() *brokerv1.GatewayFrame {
	p.t.Helper()
	select {
	case f := <-p.s.send:
		return f
	case <-time.After(5 * time.Second):
		p.t.Fatal("no gateway frame")
		return nil
	}
}

// start sends a file step and answers it with res; it returns the stream.
func (p *streamPeer) start(id string, res *brokerv1.ExecResult) (*Stream, error) {
	p.t.Helper()
	req := core.ExecRequest{Workspace: "wsp_01", Broker: "brk_aaaa", Exec: &brokerv1.ExecRequest{ExecId: id,
		Grant: signedGrant(p.t, grant.XferBody), DeadlineUnixMs: time.Now().Add(5 * time.Second).UnixMilli()}}
	type out struct {
		st  *Stream
		err error
	}
	ch := make(chan out, 1)
	p.running.Go(func() {
		st, err := p.s.executeStream(context.Background(), req)
		ch <- out{st, err}
	})
	if f := p.next(); f.GetExec().GetExecId() != id {
		p.t.Fatalf("first frame = %v, want the exec", f)
	}
	if res != nil {
		res.ExecId = id
		if err := p.s.onResult(res); err != nil {
			p.t.Fatal(err)
		}
	}
	o := <-ch
	return o.st, o.err
}

func streamResult() *brokerv1.ExecResult {
	return &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Stream: true,
		Http: &brokerv1.HttpResponse{Status: 200}}
}

func trailerFor(id string, body []byte, hosts ...string) *brokerv1.ExecTrailer {
	sum := sha256.Sum256(body)
	return &brokerv1.ExecTrailer{ExecId: id, Status: brokerv1.ExecResult_OK, BodySize: uint64(len(body)),
		BodySha256: sum[:], Hosts: hosts, Receipt: []byte{0xd2}}
}

// sendBody feeds body as chunks of size n (the last marked) and the trailer.
func (p *streamPeer) sendBody(id string, body []byte, n int, tr *brokerv1.ExecTrailer) {
	p.t.Helper()
	seq := uint32(0)
	for off := 0; off < len(body); off += n {
		end := min(off+n, len(body))
		if err := p.s.onBody(&brokerv1.ExecBody{ExecId: id, Seq: seq, Data: body[off:end], Last: end == len(body)}); err != nil {
			p.t.Error(err) // may run in a goroutine: no Fatal
			return
		}
		seq++
	}
	if tr != nil {
		if err := p.s.onTrailer(tr); err != nil {
			p.t.Error(err)
		}
	}
}

func TestStreamDeliversBodyAndTrailer(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	body := bytes.Repeat([]byte("kelso file "), 9000) // ~99 KiB: two chunks
	st, err := p.start("call_1.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p.running.Go(func() {
		p.sendBody("call_1.f1", body, ChunkSize, trailerFor("call_1.f1", body, "api.example", "media.example"))
	})
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %d bytes, want %d", len(got), len(body))
	}
	tr, ok := st.Trailer()
	if !ok || tr.Size != uint64(len(body)) || tr.SHA256 != sha256.Sum256(body) || len(tr.Hosts) != 2 {
		t.Fatalf("trailer = %+v, %v", tr, ok)
	}
	p.running.Wait()
	if p.s.streams.len() != 0 {
		t.Fatal("finished stream still registered")
	}
}

func TestStreamEmptyBody(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	st, err := p.start("c.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.s.onTrailer(trailerFor("c.f1", nil, "api.example")); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(st); err != nil || len(b) != 0 {
		t.Fatalf("ReadAll = %d bytes, %v", len(b), err)
	}
	if _, ok := st.Trailer(); !ok {
		t.Fatal("no trailer")
	}
}

func TestStreamRefusalWithoutBody(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	st, err := p.start("c.f1", &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: "ceiling_denied"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Result().GetRefusal() != "ceiling_denied" {
		t.Fatalf("result = %v", st.Result())
	}
	if b, err := io.ReadAll(st); err != nil || len(b) != 0 {
		t.Fatalf("ReadAll = %d, %v", len(b), err)
	}
	if _, ok := st.Trailer(); ok {
		t.Fatal("a refusal has no trailer")
	}
}

func TestStreamTrailerRefusalCuts(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	st, err := p.start("c.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("part of a file")
	tr := trailerFor("c.f1", body)
	tr.Status, tr.Refusal = brokerv1.ExecResult_REFUSED, grant.RefusalSecretInFile
	p.running.Go(func() { p.sendBody("c.f1", body, 4, tr) })
	_, err = io.ReadAll(st)
	var te *TrailerError
	if !errors.As(err, &te) || te.Refusal != grant.RefusalSecretInFile {
		t.Fatalf("ReadAll err = %v, want the trailer's refusal", err)
	}
	if _, ok := st.Trailer(); ok {
		t.Fatal("a refused transfer has no OK trailer")
	}
}

func TestStreamCreditKeepsBufferBounded(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	st, err := p.start("c.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	chunk := bytes.Repeat([]byte{7}, ChunkSize)
	seq := uint32(0)
	// The implicit window: 16 chunks fit, the 17th is beyond the credit.
	for range InitialWindow / ChunkSize {
		if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Seq: seq, Data: chunk}); err != nil {
			t.Fatal(err)
		}
		seq++
	}
	// The reader consumes 256 KiB: the gateway credits it back.
	buf := make([]byte, ChunkSize)
	for range CreditStep / ChunkSize {
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatal(err)
		}
	}
	f := p.next()
	if c := f.GetBodyCredit(); c == nil || c.GetExecId() != "c.f1" || c.GetBytes() != CreditStep {
		t.Fatalf("frame = %v, want a credit of %d", f, CreditStep)
	}
	for range CreditStep / ChunkSize {
		if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Seq: seq, Data: chunk}); err != nil {
			t.Fatal(err)
		}
		seq++
	}
	if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Seq: seq, Data: []byte{1}}); err == nil {
		t.Fatal("a byte beyond the credit was accepted")
	}
	if _, err := st.Read(buf); !errors.Is(err, ErrStreamCut) {
		t.Fatalf("Read after a credit violation = %v, want cut", err)
	}
}

func TestStreamProtocolViolations(t *testing.T) {
	body := []byte("0123456789")
	for _, c := range []struct {
		name string
		feed func(p *streamPeer) error
	}{
		{"out of order", func(p *streamPeer) error {
			return p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Seq: 1, Data: body})
		}},
		{"oversized chunk", func(p *streamPeer) error {
			return p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: make([]byte, ChunkSize+1)})
		}},
		{"chunk after last", func(p *streamPeer) error {
			_ = p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: body, Last: true})
			return p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Seq: 1, Data: body})
		}},
		{"OK trailer before last", func(p *streamPeer) error {
			_ = p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: body})
			return p.s.onTrailer(trailerFor("c.f1", body))
		}},
		{"refusal trailer with a wrong size", func(p *streamPeer) error {
			_ = p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: body})
			tr := trailerFor("c.f1", body[:5])
			tr.Status, tr.Refusal = brokerv1.ExecResult_REFUSED, grant.RefusalSecretInFile
			return p.s.onTrailer(tr)
		}},
		{"trailer size differs", func(p *streamPeer) error {
			_ = p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: body, Last: true})
			tr := trailerFor("c.f1", body)
			tr.BodySize++
			return p.s.onTrailer(tr)
		}},
		{"trailer digest differs", func(p *streamPeer) error {
			_ = p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: body, Last: true})
			return p.s.onTrailer(trailerFor("c.f1", []byte("other bytes")))
		}},
		{"second result", func(p *streamPeer) error {
			return p.s.onResult(&brokerv1.ExecResult{ExecId: "c.f1", Status: brokerv1.ExecResult_OK, Stream: true})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
			st, err := p.start("c.f1", streamResult())
			if err != nil {
				t.Fatal(err)
			}
			if err := c.feed(p); err == nil {
				t.Fatal("violation accepted")
			}
			if _, err := io.ReadAll(st); !errors.Is(err, ErrStreamCut) {
				t.Fatalf("ReadAll = %v, want cut", err)
			}
			if _, ok := st.Trailer(); ok {
				t.Fatal("a cut stream has a trailer")
			}
		})
	}
}

func TestStreamTunnelDropCuts(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	st, err := p.start("c.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: []byte("half")}); err != nil {
		t.Fatal(err)
	}
	p.s.close()
	got, err := io.ReadAll(st)
	if !errors.Is(err, ErrStreamCut) {
		t.Fatalf("ReadAll = %q, %v, want cut", got, err)
	}
}

func TestStreamCloseCancels(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	st, err := p.start("c.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if f := p.next(); f.GetCancel().GetExecId() != "c.f1" {
		t.Fatalf("frame = %v, want a cancel", f)
	}
	if _, err := st.Read(make([]byte, 8)); !errors.Is(err, ErrStreamCut) {
		t.Fatalf("Read after Close = %v", err)
	}
	st.Close() // idempotent
	// Late frames of the cancelled execution are dropped, never an error.
	if err := p.s.onBody(&brokerv1.ExecBody{ExecId: "c.f1", Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := p.s.onTrailer(trailerFor("c.f1", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestStreamHeadTimeout(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
	req := core.ExecRequest{Workspace: "wsp_01", Broker: "brk_aaaa", Exec: &brokerv1.ExecRequest{ExecId: "c.f1",
		Grant: signedGrant(t, grant.XferBody), DeadlineUnixMs: time.Now().Add(50 * time.Millisecond).UnixMilli()}}
	go func() { <-p.s.send; <-p.s.send }() // the exec, then the cancel
	if _, err := p.s.executeStream(context.Background(), req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the deadline", err)
	}
	if p.s.streams.len() != 0 {
		t.Fatal("timed-out stream still registered")
	}
}

func TestExecuteStreamRefusesOldBroker(t *testing.T) {
	h := &Hub{responses: newMemory(1 << 30), sessions: map[sessionKey]*session{}}
	s := newSession(h, peer{wsp: "wsp_01", brk: "brk_aaaa"}, "grp", &brokerv1.Hello{FileProtocol: 0})
	h.sessions[s.key()] = s
	_, err := h.ExecuteStream(context.Background(), core.ExecRequest{Workspace: "wsp_01", Broker: "brk_aaaa",
		Exec: &brokerv1.ExecRequest{ExecId: "c.f1", Grant: signedGrant(t, grant.XferBody)}})
	if kelso.CodeOf(err) != problem.BrokerUpgradeNeeded {
		t.Fatalf("err = %v", err)
	}
	select {
	case f := <-s.send:
		t.Fatalf("sent %v to a broker without the file protocol", f)
	default:
	}
	if p, ok := h.FileProtocol("wsp_01", "brk_aaaa"); !ok || p != 0 {
		t.Fatalf("FileProtocol = %d, %v", p, ok)
	}
	if _, ok := h.FileProtocol("wsp_01", "brk_none"); ok {
		t.Fatal("FileProtocol of an unconnected broker")
	}
}

func TestStreamInflightLimit(t *testing.T) {
	p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1, MaxInflight: 1})
	st, err := p.start("c.f1", streamResult())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, err = p.s.executeStream(context.Background(), core.ExecRequest{Exec: &brokerv1.ExecRequest{ExecId: "c.f2"}})
	if kelso.CodeOf(err) != problem.RateLimited {
		t.Fatalf("err = %v, want rate_limited", err)
	}
}

// TestStreamRandomChunking: whatever the chunking of a body (within the chunk size), the reader gets it whole and
// the trailer matches.
func TestStreamRandomChunking(t *testing.T) {
	for i := range 30 {
		p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
		body := make([]byte, randN(t, 300<<10))
		_, _ = rand.Read(body)
		st, err := p.start("c.f1", streamResult())
		if err != nil {
			t.Fatal(err)
		}
		n := 1 + randN(t, ChunkSize)
		p.running.Go(func() { p.sendBody("c.f1", body, n, trailerFor("c.f1", body)) })
		got, err := io.ReadAll(st)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("case %d (%d bytes in %d): %v", i, len(body), n, err)
		}
		st.Close()
	}
}

// randN is a uniform integer in [0, n) from crypto/rand.
func randN(t *testing.T, n int) int {
	t.Helper()
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		t.Fatal(err)
	}
	return int(v.Int64())
}

// pumpFrames feeds body the way the broker pump does (broker/internal/tunnel/stream.go): it holds one
// chunk back and marks it last only when the body reached its end; when the body fails after sent bytes, it stops
// without a last chunk and sends the trailer with the failure, whose body_size and body_sha256 cover what was sent.
// fail is the trailer's status and refusal; a zero status is a complete body.
func (p *streamPeer) pumpFrames(id string, body []byte, chunk int, failAt int, status brokerv1.ExecResult_Status, refusal string) {
	p.t.Helper()
	var prev []byte
	seq := uint32(0)
	sent := 0
	send := func(b []byte, last bool) bool {
		if err := p.s.onBody(&brokerv1.ExecBody{ExecId: id, Seq: seq, Data: b, Last: last}); err != nil {
			p.t.Error(err)
			return false
		}
		seq++
		sent += len(b)
		return true
	}
	end := len(body)
	if status != brokerv1.ExecResult_OK {
		end = failAt
	}
	for off := 0; off < end; off += chunk {
		b := body[off:min(off+chunk, end)]
		if prev != nil && !send(prev, false) {
			return
		}
		prev = b
	}
	if status == brokerv1.ExecResult_OK && prev != nil && !send(prev, true) {
		return
	}
	tr := trailerFor(id, body[:sent])
	tr.Status, tr.Refusal = status, refusal
	if err := p.s.onTrailer(tr); err != nil {
		p.t.Error(err)
	}
}

// A refusal or failure mid-body, in the broker's frame order, ends the stream with the trailer's refusal: the session
// stays up and the reader sees the bytes that arrived, then a TrailerError.
func TestStreamBrokerFrameOrder(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320000 bytes, several chunks
	cases := []struct {
		status  brokerv1.ExecResult_Status
		refusal string
		failAt  int
	}{
		{brokerv1.ExecResult_OK, "", 0},
		{brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge, 3 * ChunkSize},
		{brokerv1.ExecResult_REFUSED, grant.RefusalSecretInFile, ChunkSize + 17},
		{brokerv1.ExecResult_FAILED, grant.RefusalStalled, 2*ChunkSize + 1},
		{brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError, ChunkSize},
		{brokerv1.ExecResult_FAILED, grant.RefusalCanceled, 5},
		{brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError, 0}, // fails before any byte
	}
	for _, c := range cases {
		t.Run(c.status.String()+"/"+c.refusal, func(t *testing.T) {
			p := newStreamPeer(t, &brokerv1.Hello{FileProtocol: 1})
			st, err := p.start("c.f1", streamResult())
			if err != nil {
				t.Fatal(err)
			}
			p.running.Go(func() { p.pumpFrames("c.f1", body, ChunkSize, c.failAt, c.status, c.refusal) })
			got, err := io.ReadAll(st)
			if c.status == brokerv1.ExecResult_OK {
				if err != nil || !bytes.Equal(got, body) {
					t.Fatalf("complete body: %d bytes, %v", len(got), err)
				}
				return
			}
			var te *TrailerError
			if !errors.As(err, &te) || te.Status != c.status || te.Refusal != c.refusal {
				t.Fatalf("err = %v, want the trailer's %s %s", err, c.status, c.refusal)
			}
			if !bytes.Equal(got, body[:len(got)]) || len(got) > c.failAt {
				t.Fatalf("read %d bytes of %d sent", len(got), c.failAt)
			}
			if end := st.End(); end == nil || end.GetRefusal() != c.refusal {
				t.Fatalf("trailer %v", end)
			}
			select {
			case <-p.s.done:
				t.Fatal("the session ended")
			default:
			}
		})
	}
}
