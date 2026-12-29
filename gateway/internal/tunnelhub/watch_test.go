package tunnelhub_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/watchwire"
)

type stream = *connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame]

func sendBatch(t *testing.T, s stream, seq uint64) {
	t.Helper()
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: &brokerv1.WatchBatch{
		SourceId: "src_1", Epoch: 1, Seq: seq, BatchHash: make([]byte, 32)}}}); err != nil {
		t.Fatal(err)
	}
}

// nextFrame returns the next gateway frame, or nil when none comes within d.
func nextFrame(s stream, d time.Duration) *brokerv1.GatewayFrame {
	ch := make(chan *brokerv1.GatewayFrame, 1)
	go func() {
		f, err := s.Receive()
		if err != nil {
			f = nil
		}
		ch <- f
	}()
	select {
	case f := <-ch:
		return f
	case <-time.After(d):
		return nil
	}
}

// With an intake and a broker that speaks the watch protocol, a batch is acked after the intake took it.
func TestWatchBatchGoesToTheIntake(t *testing.T) {
	in := &fakes.Intake{}
	src := &fakes.Sources{}
	w := newWorld(t, func(c *tunnelhub.Config) { c.Intake, c.Sources = in, src })
	b := newBroker(t)
	w.join(b)
	s := w.sessionWith(b, 1)
	sendBatch(t, s, 1)
	f := nextFrame(s, 5*time.Second)
	if f.GetWatchAck().GetSeq() != 1 || f.GetWatchAck().GetSourceId() != "src_1" {
		t.Fatalf("ack: %v", f)
	}
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_PollSummary{PollSummary: &brokerv1.PollSummary{
		SourceId: "src_1", Polls: 3}}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, sums, _ := in.Counts(); sums == 0 && time.Now().Before(deadline); _, sums, _ = in.Counts() {
		time.Sleep(5 * time.Millisecond)
	}
	if batches, sums, _ := in.Counts(); batches != 1 || sums != 1 {
		t.Fatalf("intake saw %d batches, %d summaries", batches, sums)
	}
	for _, ok := src.ProtocolOf(b.id); !ok && time.Now().Before(deadline); _, ok = src.ProtocolOf(b.id) {
		time.Sleep(5 * time.Millisecond)
	}
	if p, _ := src.ProtocolOf(b.id); p != 1 {
		t.Fatalf("source replay: protocol %d", p)
	}
}

// The defaults: without an intake, or from a broker without the watch protocol, a batch gets no ack.
func TestWatchBatchRefusedByDefault(t *testing.T) {
	for name, c := range map[string]struct {
		intake core.WatchIntake
		proto  uint32
	}{"no intake": {nil, 1}, "watch protocol 0": {&fakes.Intake{}, 0}} {
		w := newWorld(t, func(cfg *tunnelhub.Config) { cfg.Intake = c.intake })
		b := newBroker(t)
		w.join(b)
		s := w.sessionWith(b, c.proto)
		sendBatch(t, s, 1)
		if f := nextFrame(s, 300*time.Millisecond); f != nil {
			t.Fatalf("%s: got %v", name, f)
		}
	}
}

// A broker whose Hello.watch_protocol is 0 gets no sources: SOURCE proposals are refused before they are sent, and
// SourceRenew isn't sent.
func TestNoSourcesWithoutTheWatchProtocol(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.sessionWith(b, 0)
	out, err := w.hub.Propose(w.ctx, w.wsp, b.id, &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_SOURCE})
	if err != nil || out.GetStatus() != "refused" || out.GetCode() != "unsupported" {
		t.Fatalf("%v %v", out, err)
	}
	if err := w.hub.RenewSource(w.ctx, w.wsp, b.id, &brokerv1.SourceRenew{SourceId: "src_1"}); err == nil {
		t.Fatal("renewed a source at a broker without the watch protocol")
	}
	if f := nextFrame(s, 300*time.Millisecond); f != nil {
		t.Fatalf("sent %v", f)
	}
}

// blockingIntake blocks every Batch until release is closed.
type blockingIntake struct {
	entered   chan struct{}
	release   chan struct{}
	mu        sync.Mutex
	batches   []*brokerv1.WatchBatch
	summaries []*brokerv1.PollSummary
	batchesAt []int // batches the intake had taken when each summary came
	statuses  []*brokerv1.SourceStatus
	shares    []*brokerv1.BudgetShare
}

func (b *blockingIntake) Batch(ctx context.Context, _ core.WorkspaceID, _ core.BrokerID, wb *brokerv1.WatchBatch) (*brokerv1.WatchAck, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	b.mu.Lock()
	b.batches = append(b.batches, wb)
	b.mu.Unlock()
	return &brokerv1.WatchAck{SourceId: wb.GetSourceId(), Epoch: wb.GetEpoch(), Seq: wb.GetSeq()}, nil
}

func (b *blockingIntake) Summary(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, s *brokerv1.PollSummary) error {
	b.mu.Lock()
	b.summaries = append(b.summaries, s)
	b.batchesAt = append(b.batchesAt, len(b.batches))
	b.mu.Unlock()
	return nil
}

func (b *blockingIntake) SourceStatus(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, s *brokerv1.SourceStatus) error {
	b.mu.Lock()
	b.statuses = append(b.statuses, s)
	b.mu.Unlock()
	return nil
}

func (b *blockingIntake) BudgetShare(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, s *brokerv1.BudgetShare) error {
	b.mu.Lock()
	b.shares = append(b.shares, s)
	b.mu.Unlock()
	return nil
}

func (b *blockingIntake) controls() (statuses []*brokerv1.SourceStatus, shares []*brokerv1.BudgetShare) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.statuses), slices.Clone(b.shares)
}

func (b *blockingIntake) summarised() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.summaries)
}

// A slow intake doesn't hold up call results: the receive loop only queues watch frames, and a full queue drops
// batches without an ack instead of waiting.
func TestIntakeOffTheReceiveLoop(t *testing.T) {
	in := &blockingIntake{entered: make(chan struct{}, 1), release: make(chan struct{})}
	w := newWorld(t, func(c *tunnelhub.Config) { c.Intake = in })
	b := newBroker(t)
	w.join(b)
	s := w.sessionWith(b, 1)
	sendBatch(t, s, 1)
	<-in.entered
	for seq := uint64(2); seq <= tunnelhub.IntakeQueue+5; seq++ {
		sendBatch(t, s, seq)
	}
	type res struct {
		r   core.ExecResult
		err error
	}
	done := make(chan res, 1)
	go func() {
		r, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id,
			Exec: &brokerv1.ExecRequest{ExecId: "call.1", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET"}}}})
		done <- res{r, err}
	}()
	f := nextFrame(s, 5*time.Second)
	if f.GetExec().GetExecId() != "call.1" {
		t.Fatalf("expected the exec, got %v", f)
	}
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "call.1",
		Http: &brokerv1.HttpResponse{Status: 200}}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.r.Result.GetHttp().GetStatus() != 200 {
			t.Fatalf("call: %v %v", r.r.Result, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call result waited behind the intake")
	}
	close(in.release)
	acks := 0
	for f := nextFrame(s, 2*time.Second); f != nil; f = nextFrame(s, 500*time.Millisecond) {
		if f.GetWatchAck() != nil {
			acks++
		}
	}
	// The one in the intake plus a full queue were taken; the rest were dropped for the broker to re-send.
	if acks != tunnelhub.IntakeQueue+1 {
		t.Fatalf("%d acks", acks)
	}
}

func sendFrame(t *testing.T, s stream, f *brokerv1.BrokerFrame) {
	t.Helper()
	if err := s.Send(f); err != nil {
		t.Fatal(err)
	}
}

// A batch at watchwire.MaxBatchBytes travels chunked under the tunnel's 128 KiB message limit and reaches the
// intake whole; broken chunking and oversize inline batches are rejected so the broker doesn't re-send them forever.
func TestChunkedWatchBatch(t *testing.T) {
	in := &fakes.Intake{}
	w := newWorld(t, func(c *tunnelhub.Config) { c.Intake = in })
	b := newBroker(t)
	w.join(b)
	s := w.sessionWith(b, 1)
	pages := make([][]byte, 4)
	for i := range pages {
		pages[i] = bytes.Repeat([]byte{byte('a' + i)}, watchwire.MaxPageBytes)
	}
	enc, err := watchwire.EncodePages(pages)
	if err != nil {
		t.Fatal(err)
	}
	chunks := watchwire.Split(enc)
	h, _ := watchwire.BatchHash(nil, pages, false)
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: &brokerv1.WatchBatch{
		SourceId: "src_1", Epoch: 1, Seq: 1, BatchHash: h[:], Chunks: uint32(len(chunks))}}})
	for i, c := range chunks {
		sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatchChunk{WatchBatchChunk: &brokerv1.WatchBatchChunk{
			SourceId: "src_1", Epoch: 1, Seq: 1, Index: uint32(i), Data: c}}})
	}
	f := nextFrame(s, 10*time.Second)
	if a := f.GetWatchAck(); a.GetSeq() != 1 || a.GetRejected() {
		t.Fatalf("ack %v", f)
	}
	if got := in.Batch0Pages(); len(got) != 4 || !bytes.Equal(got[3], pages[3]) {
		t.Fatalf("intake got %d pages", len(got))
	}
	// A chunk out of order: rejected, and the session lives on.
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: &brokerv1.WatchBatch{
		SourceId: "src_1", Epoch: 1, Seq: 2, Chunks: 3}}})
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatchChunk{WatchBatchChunk: &brokerv1.WatchBatchChunk{
		SourceId: "src_1", Epoch: 1, Seq: 2, Index: 1, Data: chunks[1]}}})
	if a := nextFrame(s, 5*time.Second).GetWatchAck(); !a.GetRejected() || a.GetReason() != "chunking" || a.GetSeq() != 2 {
		t.Fatalf("broken chunking: %v", a)
	}
	// Too many pages inline (each small enough for the message limit): rejected as too large.
	many := make([][]byte, watchwire.MaxPages+1)
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: &brokerv1.WatchBatch{
		SourceId: "src_1", Epoch: 1, Seq: 3, Pages: many}}})
	if a := nextFrame(s, 5*time.Second).GetWatchAck(); !a.GetRejected() || a.GetReason() != "too_large" {
		t.Fatalf("too many pages: %v", a)
	}
	sendBatch(t, s, 4)
	if a := nextFrame(s, 5*time.Second).GetWatchAck(); a.GetSeq() != 4 || a.GetRejected() {
		t.Fatalf("after rejections: %v", a)
	}
}

// Summaries, source states and budget shares have their own queue, drained first: behind a full batch queue and a
// slow intake, a summary neither holds up the broker's call results nor is dropped, and it reaches the intake before
// the queued batches.
func TestSummariesDontWaitBehindBatches(t *testing.T) {
	in := &blockingIntake{entered: make(chan struct{}, 1), release: make(chan struct{})}
	w := newWorld(t, func(c *tunnelhub.Config) { c.Intake = in })
	b := newBroker(t)
	w.join(b)
	s := w.sessionWith(b, 1)
	sendBatch(t, s, 1)
	<-in.entered
	for seq := uint64(2); seq <= tunnelhub.IntakeQueue+1; seq++ { // the batch queue is full
		sendBatch(t, s, seq)
	}
	const n = 3
	for i := range n {
		sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_PollSummary{PollSummary: &brokerv1.PollSummary{
			SourceId: "src_1", FirstReceipt: uint64(10*i + 1), LastReceipt: uint64(10*i + 10), Polls: 10,
			ReceiptsHash: make([]byte, 32)}}})
	}
	// A source's state and a connection's budget share take the same queue: the broker doesn't re-send them either.
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_SourceStatus{SourceStatus: &brokerv1.SourceStatus{
		SourceId: "src_1", State: "degraded", Reason: "poll_budget_shared"}}})
	share := strings.Repeat("ab", 32)
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_BudgetShare{BudgetShare: &brokerv1.BudgetShare{
		ConnectionId: "con_1", Share: share}}})
	// The receive loop is free: a call's result comes through while the intake is still blocked.
	done := make(chan error, 1)
	go func() {
		r, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id,
			Exec: &brokerv1.ExecRequest{ExecId: "call.1", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "GET"}}}})
		if err == nil && r.Result.GetHttp().GetStatus() != 200 {
			err = errors.New("wrong result")
		}
		done <- err
	}()
	if f := nextFrame(s, 5*time.Second); f.GetExec().GetExecId() != "call.1" {
		t.Fatalf("expected the exec, got %v", f)
	}
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: "call.1",
		Http: &brokerv1.HttpResponse{Status: 200}}}})
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call result waited behind the intake")
	}
	close(in.release)
	deadline := time.Now().Add(10 * time.Second)
	for in.summarised() < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	for st, sh := in.controls(); (len(st) == 0 || len(sh) == 0) && time.Now().Before(deadline); st, sh = in.controls() {
		time.Sleep(10 * time.Millisecond)
	}
	st, sh := in.controls()
	if len(st) != 1 || st[0].GetReason() != "poll_budget_shared" || len(sh) != 1 || sh[0].GetShare() != share {
		t.Fatalf("the intake saw states %v and shares %v", st, sh)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.summaries) != n {
		t.Fatalf("%d of %d summaries reached the intake", len(in.summaries), n)
	}
	for i, x := range in.summaries {
		if x.GetFirstReceipt() != uint64(10*i+1) {
			t.Fatalf("summary %d covers %d..", i, x.GetFirstReceipt())
		}
		if in.batchesAt[i] > 1 { // only the batch already in the intake went first
			t.Fatalf("summary %d waited behind %d batches", i, in.batchesAt[i])
		}
	}
}

// rejectingIntake is an intake that audits the hub's rejections (tunnelhub.BatchRejecter).
type rejectingIntake struct {
	fakes.Intake
	mu      sync.Mutex
	reasons []string
	receipt [][]byte
}

func (r *rejectingIntake) Rejected(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, b *brokerv1.WatchBatch, reason string) (*brokerv1.WatchAck, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reasons = append(r.reasons, reason)
	r.receipt = append(r.receipt, b.GetReceipt())
	return &brokerv1.WatchAck{SourceId: b.GetSourceId(), Epoch: b.GetEpoch(), Seq: b.GetSeq(), Rejected: true,
		Reason: reason}, nil
}

// The hub's rejections of a batch whose header it has go through the intake's Rejected (audited, with the receipt)
// before the ack; a stray chunk, with no header and so no receipt, is rejected directly.
func TestHubRejectionsAudited(t *testing.T) {
	in := &rejectingIntake{}
	w := newWorld(t, func(c *tunnelhub.Config) { c.Intake = in })
	b := newBroker(t)
	w.join(b)
	s := w.sessionWith(b, 1)
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: &brokerv1.WatchBatch{
		SourceId: "src_1", Epoch: 1, Seq: 1, Pages: make([][]byte, watchwire.MaxPages+1), Receipt: []byte("r1")}}})
	if a := nextFrame(s, 5*time.Second).GetWatchAck(); !a.GetRejected() || a.GetReason() != "too_large" || a.GetSeq() != 1 {
		t.Fatalf("too large: %v", a)
	}
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: &brokerv1.WatchBatch{
		SourceId: "src_1", Epoch: 1, Seq: 2, Chunks: 3, Receipt: []byte("r2")}}})
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatchChunk{WatchBatchChunk: &brokerv1.WatchBatchChunk{
		SourceId: "src_1", Epoch: 1, Seq: 2, Index: 2, Data: []byte("x")}}})
	if a := nextFrame(s, 5*time.Second).GetWatchAck(); !a.GetRejected() || a.GetReason() != "chunking" || a.GetSeq() != 2 {
		t.Fatalf("broken chunking: %v", a)
	}
	sendFrame(t, s, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatchChunk{WatchBatchChunk: &brokerv1.WatchBatchChunk{
		SourceId: "src_1", Epoch: 1, Seq: 3, Index: 0, Data: []byte("x")}}})
	if a := nextFrame(s, 5*time.Second).GetWatchAck(); !a.GetRejected() || a.GetSeq() != 3 {
		t.Fatalf("stray chunk: %v", a)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.reasons) != 2 || in.reasons[0] != "too_large" || in.reasons[1] != "chunking" ||
		string(in.receipt[0]) != "r1" || string(in.receipt[1]) != "r2" {
		t.Fatalf("audited %v %q", in.reasons, in.receipt)
	}
}
