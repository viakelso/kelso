package tunnelhub_test

import (
	"bytes"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// TestResponseSizeIsOneSetting: the hub's response size defaults to tunnelwire.DefaultMaxResponse, refuses a value
// outside its bounds, and is what the Welcome tells the broker (sessionWith checks that).
func TestResponseSizeIsOneSetting(t *testing.T) {
	w := newWorld(t)
	if w.hub.MaxResponse() != tunnelwire.DefaultMaxResponse {
		t.Fatalf("default %d", w.hub.MaxResponse())
	}
	for _, n := range []uint64{tunnelwire.MinMaxResponse - 1, tunnelwire.MaxMaxResponse + 1} {
		cfg := tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: w.idn, Data: w.km, Grant: w.km, GID: w.gid, MaxResponse: n}
		if _, err := tunnelhub.New(cfg); err == nil {
			t.Fatalf("MaxResponse %d accepted", n)
		}
	}
}

// TestRequestSizesAreTheGateways: the hub's request sizes have defaults and bounds, a call over either is refused before
// it leaves the gateway, and the Welcome tells both to the broker.
func TestRequestSizesAreTheGateways(t *testing.T) {
	w := newWorld(t, func(c *tunnelhub.Config) {
		c.MaxRequest, c.MaxHeaders = tunnelwire.MinMaxRequest, tunnelwire.MinMaxHeaders
	})
	for _, set := range []func(*tunnelhub.Config){
		func(c *tunnelhub.Config) { c.MaxRequest = tunnelwire.MinMaxRequest - 1 },
		func(c *tunnelhub.Config) { c.MaxRequest = tunnelwire.MaxMaxRequest + 1 },
		func(c *tunnelhub.Config) { c.MaxHeaders = tunnelwire.MinMaxHeaders - 1 },
		func(c *tunnelhub.Config) { c.MaxHeaders = tunnelwire.MaxMaxHeaders + 1 },
	} {
		cfg := tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: w.idn, Data: w.km, Grant: w.km, GID: w.gid}
		set(&cfg)
		if _, err := tunnelhub.New(cfg); err == nil {
			t.Fatalf("%d %d accepted", cfg.MaxRequest, cfg.MaxHeaders)
		}
	}
	exec := func(body, header int) error {
		_, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: "brk_none", Body: make([]byte, body),
			Exec: &brokerv1.ExecRequest{ExecId: "x", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
				Headers: []*brokerv1.Header{{Name: "a", Value: strings.Repeat("v", header)}}}}}})
		return err
	}
	if err := exec(tunnelwire.MinMaxRequest, tunnelwire.MinMaxHeaders-1); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Fatalf("at the limits: %v", err)
	}
	if err := exec(tunnelwire.MinMaxRequest+1, 0); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a body over the limit: %v", err)
	}
	if err := exec(0, tunnelwire.MinMaxHeaders); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("headers over the limit: %v", err)
	}

	b := newBroker(t)
	w.join(b)
	s := w.client(b.tlsCert()).Connect(w.ctx)
	t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8}}}); err != nil {
		t.Fatal(err)
	}
	f, err := s.Receive()
	if err != nil || f.GetWelcome().GetMaxRequestBody() != tunnelwire.MinMaxRequest ||
		f.GetWelcome().GetMaxRequestHeaders() != tunnelwire.MinMaxHeaders {
		t.Fatalf("welcome %v %v", f, err)
	}
}

// TestResponseBodiesKeepToTheWindow: with a response size of 1 MiB, an answer one byte over it fails alone; the
// bodies being assembled on a session stay within the window (twice the size), so a third large answer announced
// while two are still arriving fails alone, while a small one beside them completes; once one of the two is done,
// a large answer fits again; and the session goes on through all of it.
func TestResponseBodiesKeepToTheWindow(t *testing.T) {
	const maxr = tunnelwire.MinMaxResponse
	w := newWorld(t, func(c *tunnelhub.Config) { c.MaxResponse = maxr })
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	execs := make(chan string, 8)
	go func() {
		for {
			f, err := s.Receive()
			if err != nil {
				return
			}
			if e := f.GetExec(); e != nil {
				execs <- e.GetExecId()
			}
		}
	}()
	send := func(fs ...*brokerv1.BrokerFrame) {
		t.Helper()
		for _, f := range fs {
			if err := s.Send(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	result := func(id string, size int) *brokerv1.BrokerFrame {
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: id,
			Status: brokerv1.ExecResult_OK, Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(size)},
			Receipt: []byte("receipt"), ReceiptOpening: &brokerv1.ReceiptOpening{Salt: []byte("salt")}}}}
	}
	chunks := func(id string, data []byte) []*brokerv1.BrokerFrame {
		var out []*brokerv1.BrokerFrame
		for i, seq := 0, uint32(0); i < len(data); i, seq = i+tunnelhub.ChunkSize, seq+1 {
			end := min(i+tunnelhub.ChunkSize, len(data))
			out = append(out, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{ExecId: id,
				Seq: seq, Data: data[i:end], Last: end == len(data)}}})
		}
		return out
	}
	type out struct {
		res core.ExecResult
		err error
	}
	start := func(id string) chan out {
		ch := make(chan out, 1)
		go func() {
			r, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{
				ExecId: id, Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET",
					Url: "https://api.github.com/x"}}}})
			ch <- out{r, err}
		}()
		if got := <-execs; got != id {
			t.Fatalf("exec %s, want %s", got, id)
		}
		return ch
	}
	tooLarge := func(id string, ch chan out) {
		t.Helper()
		o := <-ch
		if o.err != nil || o.res.Result.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME ||
			o.res.Result.GetRefusal() != grant.RefusalResponseTooLarge {
			t.Fatalf("%s: %v %v", id, o.res.Result, o.err)
		}
		// The call ran: its entry needs both, or reconciliation can't compare it.
		if len(o.res.Result.GetReceipt()) == 0 || o.res.Result.GetReceiptOpening() == nil {
			t.Fatalf("%s: the receipt or its opening is gone: %v", id, o.res.Result)
		}
	}
	whole := func(id string, ch chan out, want []byte) {
		t.Helper()
		o := <-ch
		if o.err != nil || o.res.Result.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(o.res.Body, want) {
			t.Fatalf("%s: %v %v, %d bytes", id, o.res.Result, o.err, len(o.res.Body))
		}
	}
	full := bytes.Repeat([]byte("f"), maxr)

	over := start("over")
	send(result("over", maxr+1))
	tooLarge("over", over)

	a, bb := start("a"), start("b")
	ac, bc := chunks("a", full), chunks("b", full)
	send(result("a", maxr), result("b", maxr))
	send(ac[:3]...)
	send(bc[:3]...)
	c := start("c")
	send(result("c", maxr))
	tooLarge("c", c)
	small := start("small")
	sb := bytes.Repeat([]byte("s"), tunnelwire.SmallBody)
	send(result("small", len(sb)))
	send(chunks("small", sb)...)
	whole("small", small, sb)
	send(ac[3:]...)
	whole("a", a, full)
	d := start("d")
	send(result("d", maxr))
	send(chunks("d", full)...)
	send(bc[3:]...)
	whole("b", bb, full)
	whole("d", d, full)
	if len(w.hub.Connected(w.wsp)) != 1 {
		t.Fatal("the session ended")
	}
}
