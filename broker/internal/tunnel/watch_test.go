package tunnel_test

import (
	"bytes"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/broker/internal/watch/watchfake"
	"viakelso.com/kelso/pkg/watchwire"

	"google.golang.org/protobuf/proto"
)

// Without a Scheduler the broker announces watch_protocol 0 and ignores watch frames; the session goes on.
func TestWatchProtocolOffByDefault(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	s := gw.Session(t)
	if s.Hello.GetWatchProtocol() != 0 {
		t.Fatalf("watch_protocol %d", s.Hello.GetWatchProtocol())
	}
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil })
	for _, f := range []*brokerv1.GatewayFrame{
		{Frame: &brokerv1.GatewayFrame_WatchAck{WatchAck: &brokerv1.WatchAck{SourceId: "src_x", Epoch: 1, Seq: 1}}},
		{Frame: &brokerv1.GatewayFrame_SourceRenew{SourceRenew: &brokerv1.SourceRenew{SourceId: "src_x"}}},
	} {
		if err := s.Send(f); err != nil {
			t.Fatal(err)
		}
	}
	b.client.Notify()
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetState() != nil })
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWatchSchedulerWired(t *testing.T) {
	gw := tunneltest.Start(t)
	sch := watchfake.NewScheduler()
	newBroker(t, gw, func(c *tunnel.Config) { c.Watch = sch })
	s := gw.Session(t)
	if s.Hello.GetWatchProtocol() != watch.Protocol {
		t.Fatalf("watch_protocol %d", s.Hello.GetWatchProtocol())
	}
	<-sch.ConnectedC()
	// The emitter's batches reach the gateway on the session.
	em := &watchfake.Emitter{Epoch: 3, Out: sch.Sender()}
	if _, err := em.Emit(t.Context(), "src_x", watch.Batch{Pages: [][]byte{[]byte("{}")}, CursorAfter: []byte("c1")}); err != nil {
		t.Fatal(err)
	}
	wb := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetWatchBatch() != nil }).GetWatchBatch()
	if wb.GetSourceId() != "src_x" || wb.GetEpoch() != 3 || wb.GetSeq() != 1 || len(wb.GetBatchHash()) != 32 {
		t.Fatalf("batch %v", wb)
	}
	if err := sch.Sender().SendPollSummary(&brokerv1.PollSummary{SourceId: "src_x", Polls: 2}); err != nil {
		t.Fatal(err)
	}
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetPollSummary() != nil })
	// Acks and renewals go to the scheduler.
	_ = s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_WatchAck{WatchAck: &brokerv1.WatchAck{SourceId: "src_x", Epoch: 3, Seq: 1}}})
	_ = s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_SourceRenew{SourceRenew: &brokerv1.SourceRenew{SourceId: "src_x"}}})
	eventually(t, func() bool { a, r, _ := sch.Recorded(); return len(a) == 1 && len(r) == 1 })
	// A dropped session takes the sender away; the next one gives a new one.
	s.Drop()
	gw.Session(t)
	<-sch.ConnectedC()
	if _, _, n := sch.Recorded(); n != 2 {
		t.Fatalf("connects %d", n)
	}
}

// A batch at watchwire.MaxBatchBytes leaves as a header and chunks that each fit a tunnel message (128 KiB), and
// the chunks reassemble to the pages.
func TestWatchBatchFramesChunkAtTheCap(t *testing.T) {
	pages := make([][]byte, 4)
	for i := range pages {
		pages[i] = bytes.Repeat([]byte{byte('a' + i)}, watchwire.MaxPageBytes)
	}
	b := &brokerv1.WatchBatch{SourceId: "src_x", Epoch: 2, Seq: 9, Pages: pages, CursorAfter: []byte("c"),
		Receipt: make([]byte, 2048)}
	frames, err := tunnel.WatchBatchFrames(b)
	if err != nil {
		t.Fatal(err)
	}
	hdr := frames[0].GetWatchBatch()
	if hdr == nil || len(hdr.GetPages()) != 0 || int(hdr.GetChunks()) != len(frames)-1 || hdr.GetSeq() != 9 {
		t.Fatalf("header %v", hdr)
	}
	a, err := watchwire.NewAssembly(hdr.GetChunks())
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for i, f := range frames {
		if n := proto.Size(f); n > 128<<10 {
			t.Fatalf("frame %d is %d bytes", i, n)
		}
		if i == 0 {
			continue
		}
		c := f.GetWatchBatchChunk()
		if c.GetSourceId() != "src_x" || c.GetSeq() != 9 || c.GetEpoch() != 2 {
			t.Fatalf("chunk %v", c.GetIndex())
		}
		if got, _, err = a.Add(c.GetIndex(), c.GetData()); err != nil {
			t.Fatal(err)
		}
	}
	for i := range pages {
		if !bytes.Equal(got[i], pages[i]) {
			t.Fatalf("page %d differs", i)
		}
	}
	// A small batch goes inline; one beyond the bounds is refused before anything is sent.
	if f, err := tunnel.WatchBatchFrames(&brokerv1.WatchBatch{SourceId: "src_x", Pages: [][]byte{[]byte("{}")}}); err != nil || len(f) != 1 {
		t.Fatalf("inline: %d %v", len(f), err)
	}
	if _, err := tunnel.WatchBatchFrames(&brokerv1.WatchBatch{Pages: [][]byte{make([]byte, watchwire.MaxPageBytes+1)}}); err == nil {
		t.Fatal("an oversize page was framed")
	}
}

// TestWatchSettingsAgree: a scheduler without a SourceStore (or the reverse) is refused, so a broker never
// announces watch_protocol 1 and then refuses SOURCE proposals.
func TestWatchSettingsAgree(t *testing.T) {
	gw := tunneltest.Start(t)
	b := newBroker(t, gw)
	_, err := tunnel.NewClient(tunnel.Config{Gateway: gateway(gw), Certificates: b.certs, Exec: b.exec, State: b.state,
		Keys: b.keys, BrokerID: b.joined.BrokerID, Watch: watchfake.NewScheduler()})
	if err == nil {
		t.Fatal("a scheduler without a SourceStore was accepted")
	}
}
