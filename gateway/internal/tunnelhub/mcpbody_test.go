package tunnelhub_test

import (
	"bytes"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
)

// TestLargeMCPAnswersFollowInChunks: an MCP answer of several MB (a vendor's tool listing) follows its result in
// ExecBody frames and arrives whole; one announced beyond what the hub assembles fails alone (response_too_large),
// its chunks dropped; and a call running beside both on the same session completes, so neither ends the tunnel.
func TestLargeMCPAnswersFollowInChunks(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.session(b) // the Welcome says this gateway takes MCP answers in chunks (checked below)
	listing := bytes.Repeat([]byte("t"), 3<<20)
	small := []byte(`{"ok":true}`)
	var sendMu sync.Mutex
	send := func(fs ...*brokerv1.BrokerFrame) {
		sendMu.Lock()
		defer sendMu.Unlock()
		for _, f := range fs {
			if err := s.Send(f); err != nil {
				return
			}
		}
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
	execs := make(chan string, 3)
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
	go func() {
		seen := map[string]bool{}
		for len(seen) < 3 {
			seen[<-execs] = true
		}
		// The oversized answer first: it fails at once (the call ran: outcome unknown), and a few of its chunks still
		// arrive.
		send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "huge",
			Mcp: &brokerv1.McpResult{ResultSize: w.hub.MaxResponse() + 1}}}})
		send(chunks("huge", bytes.Repeat([]byte("h"), 3*tunnelhub.ChunkSize))[:2]...)
		// The listing's chunks interleave with the small call's result.
		lf := append([]*brokerv1.BrokerFrame{{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "list",
			Mcp: &brokerv1.McpResult{ResultSize: uint64(len(listing))}}}}}, chunks("list", listing)...)
		send(lf[:len(lf)/2]...)
		send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "small",
			Mcp: &brokerv1.McpResult{Result: small}}}})
		send(lf[len(lf)/2:]...)
	}()
	mcp := func(id string) core.ExecRequest {
		return core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{ExecId: id,
			Action: &brokerv1.ExecRequest_Mcp{Mcp: &brokerv1.McpCall{Server: "notion", Tool: "tools/list"}}}}
	}
	type out struct {
		res core.ExecResult
		err error
	}
	results := map[string]chan out{"huge": make(chan out, 1), "list": make(chan out, 1), "small": make(chan out, 1)}
	for id, ch := range results {
		go func() {
			r, err := w.hub.Execute(w.ctx, mcp(id))
			ch <- out{r, err}
		}()
	}
	h := <-results["huge"]
	if h.err != nil || h.res.Result.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME || h.res.Result.GetRefusal() != grant.RefusalResponseTooLarge {
		t.Fatalf("oversized answer: %v %v", h.res.Result, h.err)
	}
	l := <-results["list"]
	if l.err != nil || l.res.Result.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(l.res.Result.GetMcp().GetResult(), listing) ||
		l.res.Result.GetMcp().GetResultSize() != 0 || len(l.res.Body) != 0 {
		t.Fatalf("listing: %v err %v, %d bytes", l.res.Result.GetStatus(), l.err, len(l.res.Result.GetMcp().GetResult()))
	}
	sm := <-results["small"]
	if sm.err != nil || !bytes.Equal(sm.res.Result.GetMcp().GetResult(), small) {
		t.Fatalf("small: %v %v", sm.res.Result, sm.err)
	}
	if len(w.hub.Connected(w.wsp)) != 1 {
		t.Fatal("the session ended")
	}
}
