package tunnel_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// fakeBody is a streamed body: its chunks, then either the end or (stall) a wait until it is aborted.
type fakeBody struct {
	chunks [][]byte
	stall  bool
	i      int

	mu        sync.Mutex
	abortCode string
	aborted   chan struct{}
	delivered []byte
	finished  int
}

func newFakeBody(data []byte, chunk int, stall bool) *fakeBody {
	b := &fakeBody{stall: stall, aborted: make(chan struct{})}
	for len(data) > 0 {
		n := min(chunk, len(data))
		b.chunks = append(b.chunks, data[:n])
		data = data[n:]
	}
	return b
}

func (b *fakeBody) Next() ([]byte, error) {
	if b.i < len(b.chunks) {
		b.i++
		return b.chunks[b.i-1], nil
	}
	if b.stall {
		<-b.aborted
		return nil, errors.New("aborted")
	}
	return nil, io.EOF
}

func (b *fakeBody) Delivered(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.delivered = append(b.delivered, p...)
}

func (b *fakeBody) Abort(code string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.abortCode == "" {
		b.abortCode = code
		close(b.aborted)
	}
}

func (b *fakeBody) Finish(context.Context) *brokerv1.ExecTrailer {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.finished++
	sum := sha256.Sum256(b.delivered)
	tr := &brokerv1.ExecTrailer{Status: brokerv1.ExecResult_OK, BodySize: uint64(len(b.delivered)), BodySha256: sum[:],
		Hosts: []string{"api.example.test"}, Receipt: []byte{1}}
	if b.abortCode != "" {
		tr.Status, tr.Refusal = brokerv1.ExecResult_FAILED, b.abortCode
	}
	return tr
}

// streamExec answers every execution with a stream over the next body.
type streamExec struct {
	mu     sync.Mutex
	bodies map[string]*fakeBody
}

func (e *streamExec) Exec(_ context.Context, req *brokerv1.ExecRequest, _ []byte) verify.Result {
	e.mu.Lock()
	b := e.bodies[req.GetExecId()]
	e.mu.Unlock()
	return verify.Result{Frame: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Stream: true,
		Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/pdf"}}}},
		Stream: b}
}

func streamBroker(t *testing.T, bodies map[string]*fakeBody) (*tunneltest.Session, *streamExec) {
	t.Helper()
	gw := tunneltest.Start(t)
	ex := &streamExec{bodies: bodies}
	newBroker(t, gw, func(c *tunnel.Config) { c.Exec = ex })
	return gw.Session(t), ex
}

func execReq(id string) *brokerv1.GatewayFrame {
	return &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: &brokerv1.ExecRequest{ExecId: id,
		Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET", Url: "https://api.example.test/f"}}}}}
}

func of(id string) func(*brokerv1.BrokerFrame) bool {
	return func(f *brokerv1.BrokerFrame) bool {
		return f.GetResult().GetExecId() == id || f.GetBody().GetExecId() == id || f.GetTrailer().GetExecId() == id
	}
}

// collect reads an execution's frames until its trailer, crediting each body chunk unless credit is false.
func collect(t *testing.T, s *tunneltest.Session, id string, credit bool) (*brokerv1.ExecResult, []byte, *brokerv1.ExecTrailer, []bool) {
	t.Helper()
	res := s.Next(t, of(id)).GetResult()
	if res == nil || !res.GetStream() {
		t.Fatal("first frame is not a stream result")
	}
	var body []byte
	var lasts []bool
	seq := uint32(0)
	for {
		f := s.Next(t, of(id))
		if tr := f.GetTrailer(); tr != nil {
			return res, body, tr, lasts
		}
		b := f.GetBody()
		if b.GetSeq() != seq {
			t.Fatalf("seq %d, want %d", b.GetSeq(), seq)
		}
		seq++
		body = append(body, b.GetData()...)
		lasts = append(lasts, b.GetLast())
		if credit {
			if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_BodyCredit{BodyCredit: &brokerv1.BodyCredit{
				ExecId: id, Bytes: uint64(len(b.GetData()))}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestHelloAnnouncesFileProtocol(t *testing.T) {
	s, _ := streamBroker(t, nil)
	if s.Hello.GetFileProtocol() != grant.MailFilesProtocol { // up to mail parts and mail uploads
		t.Fatalf("file_protocol %d", s.Hello.GetFileProtocol())
	}
}

// The gateway orders a destruction only from a broker that says it can carry one out. A broker people run themselves must
// never say so, and neither must an ordinary workspace's store in a pool.
func TestHelloAnnouncesDestruction(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*store.Options)
		want uint32
	}{
		"a broker of its own": {nil, 0},
		"a managed workspace": {func(o *store.Options) { o.Managed = true }, 1},
		"an ordinary workspace in a pool": {func(o *store.Options) {
			o.Managed = true
			o.Enrolment = &store.Enrolment{ID: "enr_1", Pool: "brk_pool", Broker: "brk_store", Ordinary: true, KeySpace: store.NewKeySpace()}
			o.Create = true
		}, 0},
	} {
		gw := tunneltest.Start(t)
		newBrokerStore(t, gw, tc.edit)
		hello := gw.Session(t).Hello
		if got := hello.GetDestroyProtocol(); got != tc.want {
			t.Errorf("%s: destroy_protocol %d, want %d", name, got, tc.want)
		}
		if got := hello.GetConsumerProtocol(); got != grant.SourceUseProtocol {
			t.Errorf("%s: consumer_protocol %d: no sign-in through the gateway would get a consent", name, got)
		}
	}
}

func TestStreamWithinCredit(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 3<<16) // 3 MiB
	b := newFakeBody(data, 64<<10, false)
	s, _ := streamBroker(t, map[string]*fakeBody{"e1": b})
	if err := s.Send(execReq("e1")); err != nil {
		t.Fatal(err)
	}
	if res := s.Next(t, of("e1")).GetResult(); !res.GetStream() || res.GetReceipt() != nil {
		t.Fatal("stream result")
	}
	// Without credit, the broker sends exactly the implicit window and waits.
	var got []byte
	for len(got) < tunnel.InitialWindow {
		got = append(got, s.Next(t, of("e1")).GetBody().GetData()...)
	}
	if len(got) != tunnel.InitialWindow {
		t.Fatalf("sent %d bytes in the first window", len(got))
	}
	if f := s.Recv(150 * time.Millisecond); f != nil {
		t.Fatalf("a frame beyond the window: %v", f)
	}
	// Credit lets the rest flow; the last chunk carries last, then the trailer.
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_BodyCredit{BodyCredit: &brokerv1.BodyCredit{
		ExecId: "e1", Bytes: 1 << 30}}}); err != nil {
		t.Fatal(err)
	}
	var tr *brokerv1.ExecTrailer
	lastSeen := false
	for tr == nil {
		f := s.Next(t, of("e1"))
		if bd := f.GetBody(); bd != nil {
			if lastSeen {
				t.Fatal("a body chunk after last")
			}
			got = append(got, bd.GetData()...)
			lastSeen = bd.GetLast()
			continue
		}
		tr = f.GetTrailer()
	}
	if !lastSeen || !bytes.Equal(got, data) || tr.GetStatus() != brokerv1.ExecResult_OK || tr.GetBodySize() != uint64(len(data)) {
		t.Fatalf("stream: last %v, %d bytes, trailer %v", lastSeen, len(got), tr)
	}
	if !bytes.Equal(b.delivered, data) || b.finished != 1 {
		t.Fatal("delivered bytes or finish count")
	}
}

func TestStreamEmptyBody(t *testing.T) {
	s, _ := streamBroker(t, map[string]*fakeBody{"e0": newFakeBody(nil, 1, false)})
	if err := s.Send(execReq("e0")); err != nil {
		t.Fatal(err)
	}
	_, body, tr, lasts := collect(t, s, "e0", true)
	if len(body) != 0 || len(lasts) != 0 || tr.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatal("an empty body sent body frames")
	}
}

func TestStreamCreditIdleStalls(t *testing.T) {
	t.Cleanup(tunnel.SetStreamLimits(150*time.Millisecond, time.Hour, 0, 10*time.Millisecond))
	s, _ := streamBroker(t, map[string]*fakeBody{"e2": newFakeBody(make([]byte, 2<<20), 64<<10, false)})
	if err := s.Send(execReq("e2")); err != nil {
		t.Fatal(err)
	}
	_, body, tr, lasts := collect(t, s, "e2", false)
	if tr.GetStatus() != brokerv1.ExecResult_FAILED || tr.GetRefusal() != grant.RefusalStalled {
		t.Fatalf("trailer %v", tr)
	}
	if len(body) != tunnel.InitialWindow || (len(lasts) > 0 && lasts[len(lasts)-1]) {
		t.Fatalf("sent %d bytes (last %v) without credit", len(body), lasts)
	}
}

func TestStreamBelowMinimumThroughputIsCut(t *testing.T) {
	t.Cleanup(tunnel.SetStreamLimits(time.Hour, 200*time.Millisecond, 1<<20, 10*time.Millisecond))
	s, _ := streamBroker(t, map[string]*fakeBody{"e3": newFakeBody([]byte("a little"), 64<<10, true)})
	if err := s.Send(execReq("e3")); err != nil {
		t.Fatal(err)
	}
	_, _, tr, _ := collect(t, s, "e3", true)
	if tr.GetStatus() != brokerv1.ExecResult_FAILED || tr.GetRefusal() != grant.RefusalStalled {
		t.Fatalf("trailer %v", tr)
	}
}

func TestStreamCancel(t *testing.T) {
	s, _ := streamBroker(t, map[string]*fakeBody{"e4": newFakeBody([]byte("partial"), 64<<10, true)})
	if err := s.Send(execReq("e4")); err != nil {
		t.Fatal(err)
	}
	s.Next(t, of("e4"))
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Cancel{Cancel: &brokerv1.Cancel{ExecId: "e4"}}}); err != nil {
		t.Fatal(err)
	}
	tr := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetTrailer().GetExecId() == "e4" }).GetTrailer()
	if tr.GetStatus() != brokerv1.ExecResult_FAILED || tr.GetRefusal() != grant.RefusalCanceled {
		t.Fatalf("trailer %v", tr)
	}
}

// TestStreamsInterleave: two streams share the tunnel, each within its own credit.
func TestStreamsInterleave(t *testing.T) {
	a, b := bytes.Repeat([]byte("a"), 300000), bytes.Repeat([]byte("b"), 200000)
	s, _ := streamBroker(t, map[string]*fakeBody{"ea": newFakeBody(a, 64<<10, false), "eb": newFakeBody(b, 64<<10, false)})
	_ = s.Send(execReq("ea"))
	_ = s.Send(execReq("eb"))
	_, ga, ta, _ := collect(t, s, "ea", true)
	_, gb, tb, _ := collect(t, s, "eb", true)
	if !bytes.Equal(ga, a) || !bytes.Equal(gb, b) || ta.GetStatus() != brokerv1.ExecResult_OK || tb.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatal("interleaved streams")
	}
}

// The broker learns the gateway's OAuth callback from Welcome (its redirect URI when the tunnel has its own
// origin); a gateway that names none tells it nothing.
func TestWelcomeNamesTheOAuthCallback(t *testing.T) {
	for _, want := range []string{"https://kelso.example.org:8443/oauth/callback", ""} {
		gw := tunneltest.Start(t)
		gw.OAuthCallback = want
		got := make(chan string, 1)
		newBroker(t, gw, func(c *tunnel.Config) {
			c.Exec = &streamExec{}
			c.OAuthCallback = func(u string) { got <- u }
		})
		gw.Session(t)
		select {
		case u := <-got:
			if u != want || want == "" {
				t.Fatalf("told %q, want %q", u, want)
			}
		case <-time.After(300 * time.Millisecond):
			if want != "" {
				t.Fatal("the broker was not told the callback")
			}
		}
	}
}

// Both sides say which receipts they know. Every session tells the broker, also one of a gateway that says nothing: after a
// gateway went back to an older release, the next receipts must again be ones it reads.
func TestSessionAgreesOnTheReceiptVersion(t *testing.T) {
	for _, reads := range []uint32{0, grant.ReceiptV4} {
		gw := tunneltest.Start(t)
		gw.ReceiptVersion = reads
		got := make(chan uint32, 1)
		newBroker(t, gw, func(c *tunnel.Config) {
			c.Exec = &streamExec{}
			c.ReceiptVersion = func(v uint32) { got <- v }
		})
		if v := gw.Session(t).Hello.GetReceiptVersion(); v != grant.ReceiptV4 {
			t.Errorf("the hello says receipt version %d", v)
		}
		if v := <-got; v != reads {
			t.Errorf("told %d, want %d", v, reads)
		}
	}
}
