package watch_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/watchwire"
)

// pathReqs returns the recorded requests for path, in order.
func pathReqs(h *harness, path string) []recorded {
	var out []recorded
	for _, r := range h.svc.requests() {
		if r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// maxGap returns the longest time between consecutive requests.
func maxGap(rs []recorded) time.Duration {
	var g time.Duration
	for i := 1; i < len(rs); i++ {
		g = max(g, rs[i].At.Sub(rs[i-1].At))
	}
	return g
}

func TestPollDeliversCommitsAndReceipts(t *testing.T) {
	h := newHarness(t)
	h.svc.putIssue("p1", 1, "one")
	h.svc.putIssue("p1", 2, "two")
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	b, _, _ := h.gw.received()
	if got := itemIDs(t, b, rec.ID, "", "/id"); len(got) != 2 {
		t.Fatalf("items %v", got)
	}
	if b[0].GetEpoch() == 0 || b[0].GetSeq() != 1 || b[0].GetGap() {
		t.Fatalf("batch %d/%d gap %v", b[0].GetEpoch(), b[0].GetSeq(), b[0].GetGap())
	}
	r := verifyReceipt(t, h, b[0].GetReceipt())
	if r.V != grant.ReceiptV2 || r.Call != grant.ReceiptCallPoll || r.Src != rec.ID || r.Con != h.conA ||
		r.Op != "sample.issue.list@1" || r.Out != "ok" || r.St != http.StatusOK || len(r.Gid) != 16 || len(r.RH) != 32 {
		t.Fatalf("receipt %+v", r)
	}
	enc, err := watchwire.EncodePages(b[0].GetPages())
	if err != nil {
		t.Fatal(err)
	}
	if d := sha256Sum(enc); !bytes.Equal(r.RespD, d) {
		t.Fatal("respd isn't the hash of the batch's pages")
	}
	// Each version comes once, though the overlap returns it again: one edit per poll, polled within the cap.
	for i := range 6 {
		h.advance(time.Minute, 5*time.Second)
		h.svc.putIssue("p1", 1, fmt.Sprintf("one, edit %d", i))
	}
	h.advance(5*time.Minute, 5*time.Second)
	b, _, _ = h.gw.received()
	got := itemIDs(t, b, rec.ID, "", "/id")
	if len(got) != 8 {
		t.Fatalf("items %v, want 2 + 6 versions", got)
	}
	cur, _, _, err := h.srcs.Committed(h.st, rec.ID)
	if err != nil || len(cur) == 0 {
		t.Fatalf("committed %x %v", cur, err)
	}
	if !bytes.Equal(cur, b[len(b)-1].GetCursorAfter()) {
		t.Fatal("the committed cursor isn't the last acked batch's")
	}
}

func TestSourceRefusals(t *testing.T) {
	h := newHarness(t)
	const agent, app = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	owned, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "sample", Major: 1,
		Scope: brokerlocal.ScopePersonal, Owner: usrB, AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(r *brokerlocal.SourceRecord)
		code string
	}{
		{"ceiling denies the root", func(r *brokerlocal.SourceRecord) { r.Con, r.Root = h.conB, usrA }, grant.RefusalCeilingDenied},
		{"an agent that isn't listed", func(r *brokerlocal.SourceRecord) { r.Con, r.Root = h.conB, agent }, grant.RefusalCeilingDenied},
		{"an agent on a personal connection", func(r *brokerlocal.SourceRecord) { r.Con, r.Root = owned.ID, agent }, grant.RefusalCeilingDenied},
		{"an app on a personal connection", func(r *brokerlocal.SourceRecord) { r.Con, r.Root = owned.ID, app }, grant.RefusalCeilingDenied},
		{"unknown kind", func(r *brokerlocal.SourceRecord) { r.Kind = "sample.issue.vanished" }, watch.CodeWatchKindUnknown},
		{"cadence under min_s", func(r *brokerlocal.SourceRecord) { r.Cadence.MinS = 15 }, brokerlocal.CodeInvalidObject},
		{"cap under the class", func(r *brokerlocal.SourceRecord) { r.CapS, r.Cadence.MaxS = 45, 39 }, brokerlocal.CodeInvalidObject},
		{"cap over the record's", func(r *brokerlocal.SourceRecord) { r.CapS = 901 }, brokerlocal.CodeInvalidObject},
		{"unknown connection", func(r *brokerlocal.SourceRecord) { r.Con = "con_zzzzzzzzzzzzzzzzzzzzzzzzzz" }, grant.RefusalConnectionUnknown},
		{"args miss the template", func(r *brokerlocal.SourceRecord) { r.Args = args(t, map[string]any{"other": "x"}) }, brokerlocal.CodeInvalidObject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := h.issueSource(h.conA, usrA, "p1", 60)
			tc.edit(&rec)
			o := h.source(rec)
			if o.GetStatus() != brokerlocal.OutcomeRefused || o.GetCode() != tc.code {
				t.Fatalf("outcome %s %s, want rejected %s", o.GetStatus(), o.GetCode(), tc.code)
			}
		})
	}
	if rs := h.svc.requests(); len(rs) != 0 {
		t.Fatalf("refused sources polled: %v", rs)
	}
	for _, root := range []string{agent, app} { // where the connection isn't limited to anybody
		if o := h.source(h.issueSource(h.conA, root, "p1", 60)); o.GetStatus() != brokerlocal.OutcomeApplied {
			t.Errorf("a source of %s: %s %s", root, o.GetStatus(), o.GetCode())
		}
	}
	// A cap looser than the kind's event caps is an owner's accepted latency (a watch's max_latency_s): applied.
	loose := h.issueSource(h.conA, usrA, "p1", 900)
	loose.Cadence.MaxS = 894
	expectApplied(t, h.source(loose))
}

// An app's source stands beside the workspace's of the same key. A source from before it was known whose it is may get its
// consumer, and polls on from its cursor; nothing changes or takes away the consumer it has.
func TestSourceConsumer(t *testing.T) {
	h := newHarness(t)
	h.svc.putIssue("p1", 1, "one")
	old := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(old))
	h.advance(2*time.Minute, 5*time.Second)
	before, _, _, err := h.srcs.Committed(h.st, old.ID)
	if err != nil || len(before) == 0 {
		t.Fatalf("committed %x %v", before, err)
	}
	named := old
	named.Consumer = "app_one"
	expectApplied(t, h.source(named))
	if cur, _, _, err := h.srcs.Committed(h.st, old.ID); err != nil || !bytes.Equal(cur, before) {
		t.Errorf("the source lost its place: %x, was %x, %v", cur, before, err)
	}
	other := named
	other.Consumer = "app_two"
	for _, r := range []brokerlocal.SourceRecord{other, old} {
		if o := h.source(r); o.GetStatus() != brokerlocal.OutcomeRefused || o.GetCode() != brokerlocal.CodeInvalidObject {
			t.Errorf("consumer %q instead of app_one: %s %s", r.Consumer, o.GetStatus(), o.GetCode())
		}
	}
	for _, consumer := range []string{"", "app_two"} {
		r := h.issueSource(h.conA, usrA, "p1", 60)
		r.Consumer = consumer
		expectApplied(t, h.source(r))
		r.ID = h.issueSource(h.conA, usrA, "p1", 60).ID
		if o := h.source(r); o.GetCode() != watch.CodeSourceExists {
			t.Errorf("a second source of %q: %s %s", consumer, o.GetStatus(), o.GetCode())
		}
	}
}

// TestFence checks that no poll leaves the fence, the kind's read routes or the source's connection's credentials,
// whatever the service's Link header says.
func TestFence(t *testing.T) {
	for _, link := range []string{
		`<https://evil.sample.test/api/projects/p1/issues?page=2>; rel="next"`,
		`<https://api.sample.test/stream/projects/p1/issues?page=2>; rel="next"`,
		`<https://api.sample.test/api/channels/c1/messages>; rel="next"`,
		`<http://api.sample.test/api/projects/p1/issues?page=2>; rel="next"`,
		`<https://api.sample.test:8443/api/projects/p1/issues?page=2>; rel="next"`,
		`<https://user@api.sample.test/api/projects/p1/issues?page=2>; rel="next"`,
		`<https://api.sample.test/api/projects/p1/issues/../../channels/c1/messages>; rel="next"`,
		`<//evil.sample.test/x>; rel="next"`,
	} {
		t.Run(link, func(t *testing.T) {
			h := newHarness(t)
			h.svc.putIssue("p1", 1, "one")
			h.svc.link = func(*http.Request) string { return link }
			a := h.issueSource(h.conA, usrA, "p1", 60)
			b := h.issueSource(h.conB, usrB, "p1", 60)
			expectApplied(t, h.source(a))
			expectApplied(t, h.source(b))
			h.advance(5*time.Minute, 5*time.Second)
			for _, r := range h.svc.requests() {
				if r.Host != host || r.Path != "/api/projects/p1/issues" || r.Method != http.MethodGet {
					t.Fatalf("request left the routes: %+v", r)
				}
				if r.Auth != "Bearer "+h.tokA && r.Auth != "Bearer "+h.tokB {
					t.Fatalf("request with a foreign credential: %q", r.Auth)
				}
			}
			for _, id := range []string{a.ID, b.ID} {
				st, _ := h.sch.Status(id)
				if st.State != watch.StateFailing || st.Reason != grant.RefusalRouteMismatch {
					t.Fatalf("status %+v", st)
				}
			}
			bs, _, sts := h.gw.received()
			if len(bs) != 0 {
				t.Fatalf("a refused poll emitted %d batches", len(bs))
			}
			if len(sts) != 2 || sts[0].GetState() != watch.StateFailing {
				t.Fatalf("statuses %v", sts)
			}
		})
	}
}

// TestCredentialsPerConnection checks that each source's polls carry its own connection's credential.
func TestCredentialsPerConnection(t *testing.T) {
	h := newHarness(t)
	a := h.issueSource(h.conA, usrA, "pa", 60)
	b := h.issueSource(h.conB, usrB, "pb", 60)
	expectApplied(t, h.source(a))
	expectApplied(t, h.source(b))
	h.advance(10*time.Minute, 5*time.Second)
	ra, rb := pathReqs(h, "/api/projects/pa/issues"), pathReqs(h, "/api/projects/pb/issues")
	if len(ra) < 5 || len(rb) < 5 {
		t.Fatalf("polls %d %d", len(ra), len(rb))
	}
	for _, r := range ra {
		if r.Auth != "Bearer "+h.tokA {
			t.Fatal("source A polled with another credential")
		}
	}
	for _, r := range rb {
		if r.Auth != "Bearer "+h.tokB {
			t.Fatal("source B polled with another credential")
		}
	}
}

func TestNoAckNoCommitResendsSameBatch(t *testing.T) {
	h := newHarness(t)
	h.gw.autoAck = false
	h.svc.putIssue("p1", 1, "one")
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	b, _, _ := h.gw.received()
	if len(b) != 1 {
		t.Fatalf("batches %d", len(b))
	}
	first := b[0]
	// More changes than the unacked window holds.
	for i := range 8 {
		h.svc.putIssue("p1", 10+i, "more")
		h.advance(35*time.Second, 5*time.Second)
	}
	b, _, _ = h.gw.received()
	seqs := map[uint64]bool{}
	for _, x := range b {
		seqs[x.GetSeq()] = true
	}
	if len(seqs) > watchwire.MaxUnacked {
		t.Fatalf("%d unacked batches", len(seqs))
	}
	resent := 0
	for _, x := range b[1:] {
		if x.GetSeq() == first.GetSeq() {
			if !proto.Equal(x, first) {
				t.Fatal("re-sent batch differs")
			}
			resent++
		}
	}
	if resent == 0 {
		t.Fatal("no re-send after the ack timeout")
	}
	if cur, _, _, _ := h.srcs.Committed(h.st, rec.ID); len(cur) != 0 {
		t.Fatal("the cursor moved without an ack")
	}
	// A crash before any ack: the new run takes a new epoch and queues every item again, each once.
	oldEpoch := first.GetEpoch()
	n := len(b)
	h.restart()
	h.sch.Ack(&brokerv1.WatchAck{SourceId: rec.ID, Seq: 1, Epoch: oldEpoch})
	h.settle()
	if cur, _, _, _ := h.srcs.Committed(h.st, rec.ID); len(cur) != 0 {
		t.Fatal("an ack of the old epoch moved the cursor")
	}
	h.gw.mu.Lock()
	h.gw.acked = len(h.gw.batches)
	h.gw.autoAck = true
	h.gw.mu.Unlock()
	h.advance(5*time.Minute, 5*time.Second)
	b, _, _ = h.gw.received()
	var fresh []*brokerv1.WatchBatch
	sent := map[uint64]*brokerv1.WatchBatch{}
	for _, x := range b[n:] {
		if x.GetEpoch() == oldEpoch {
			continue // old-epoch re-sends before the restart
		}
		if y := sent[x.GetSeq()]; y != nil {
			if !proto.Equal(x, y) {
				t.Fatal("a re-sent batch differs")
			}
			continue
		}
		sent[x.GetSeq()] = x
		if x.GetEpoch() != oldEpoch+1 {
			t.Fatalf("epoch %d after %d", x.GetEpoch(), oldEpoch)
		}
		fresh = append(fresh, x)
	}
	got := itemIDs(t, fresh, rec.ID, "", "/id")
	seen := map[string]int{}
	for _, id := range got {
		seen[id]++
	}
	if len(seen) != 9 {
		t.Fatalf("items after the restart: %v", got)
	}
	for id, c := range seen {
		if c != 1 {
			t.Fatalf("item %s queued %d times", id, c)
		}
	}
	if cur, _, _, _ := h.srcs.Committed(h.st, rec.ID); len(cur) == 0 {
		t.Fatal("the cursor didn't move after acks")
	}
}

func TestRejectedAckMarksGap(t *testing.T) {
	h := newHarness(t)
	h.gw.autoAck = false
	h.svc.putIssue("p1", 1, "one")
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	b, _, _ := h.gw.received()
	h.sch.Ack(&brokerv1.WatchAck{SourceId: rec.ID, Seq: b[0].GetSeq(), Epoch: b[0].GetEpoch(), Rejected: true, Reason: "too_large"})
	h.settle()
	if cur, _, _, _ := h.srcs.Committed(h.st, rec.ID); !bytes.Equal(cur, b[0].GetCursorAfter()) {
		t.Fatal("a rejected batch isn't committed")
	}
	h.svc.putIssue("p1", 2, "two")
	h.advance(2*time.Minute, 5*time.Second)
	b, _, _ = h.gw.received()
	if len(b) < 2 || !b[1].GetGap() || b[1].GetSeq() != 2 {
		t.Fatalf("the batch after a rejected one: %v", b[1:])
	}
}

// TestLatencyAfterIdleHour checks the caps: after an idle hour a chat message arrives within 30 s and a comment
// within 60 s, and no interval between polls exceeds cap − margin.
func TestLatencyAfterIdleHour(t *testing.T) {
	h := newHarness(t)
	chat := h.messageSource(h.conA, "c1")
	comment := h.issueSource(h.conB, usrB, "p1", 60)
	expectApplied(t, h.source(chat))
	expectApplied(t, h.source(comment))
	h.advance(time.Hour, time.Second)
	for _, c := range []struct {
		path string
		cap  time.Duration
	}{{"/api/channels/c1/messages", 30 * time.Second}, {"/api/projects/p1/issues", 60 * time.Second}} {
		rs := pathReqs(h, c.path)
		if len(rs) < int(time.Hour/c.cap) {
			t.Fatalf("%s: %d polls in an hour", c.path, len(rs))
		}
		if g := maxGap(rs); g > c.cap-latency.Margin {
			t.Fatalf("%s: %v between polls, cap %v", c.path, g, c.cap)
		}
	}
	posted := h.clk.Now()
	ts := h.svc.postMessage("c1", "hello")
	h.svc.putIssue("p1", 7, "commented")
	var chatAt, commentAt time.Time
	for i := 0; i < 90 && (chatAt.IsZero() || commentAt.IsZero()); i++ {
		h.advance(time.Second, time.Second)
		b, _, _ := h.gw.received()
		if chatAt.IsZero() && contains(itemIDs(t, b, chat.ID, "/messages", "/ts"), ts) {
			chatAt = h.clk.Now()
		}
		if commentAt.IsZero() && contains(itemIDs(t, b, comment.ID, "", "/id"), "7") {
			commentAt = h.clk.Now()
		}
	}
	if chatAt.IsZero() || chatAt.Sub(posted) > 30*time.Second {
		t.Fatalf("chat after %v", chatAt.Sub(posted))
	}
	if commentAt.IsZero() || commentAt.Sub(posted) > 60*time.Second {
		t.Fatalf("comment after %v", commentAt.Sub(posted))
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func TestRetryAfterBeyondCapDegrades(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.svc.fail(fault{status: http.StatusTooManyRequests, header: http.Header{"Retry-After": {"600"}}})
	h.advance(30*time.Second, time.Second)
	st, _ := h.sch.Status(rec.ID)
	if st.State != watch.StateDegraded || st.Reason != "retry_after" || st.Expected < 10*time.Minute {
		t.Fatalf("status %+v", st)
	}
	n := len(pathReqs(h, "/api/channels/c1/messages"))
	h.advance(9*time.Minute, 5*time.Second)
	if m := len(pathReqs(h, "/api/channels/c1/messages")); m != n {
		t.Fatalf("%d polls during Retry-After", m-n)
	}
	h.advance(2*time.Minute, 5*time.Second)
	st, _ = h.sch.Status(rec.ID)
	if st.State != watch.StateOK {
		t.Fatalf("status after Retry-After %+v", st)
	}
	_, _, sts := h.gw.received()
	sts = changes(sts)
	if len(sts) != 2 || sts[0].GetState() != watch.StateDegraded || sts[0].GetExpectedLatencyS() < 600 ||
		sts[1].GetState() != watch.StateOK {
		t.Fatalf("statuses %v", sts)
	}
}

func TestBackoffOnServerErrors(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	for range 6 {
		h.svc.fail(fault{status: http.StatusBadGateway})
	}
	h.advance(10*time.Minute, time.Second)
	st, _ := h.sch.Status(rec.ID)
	if st.State != watch.StateOK {
		t.Fatalf("status %+v", st)
	}
	if rs := pathReqs(h, "/api/channels/c1/messages"); len(rs) < 10 {
		t.Fatalf("%d polls", len(rs))
	}
	// 401 is failing until the credential works again.
	h.svc.mu.Lock()
	h.svc.tokens[h.tokA] = false
	h.svc.mu.Unlock()
	h.advance(time.Minute, time.Second)
	if st, _ := h.sch.Status(rec.ID); st.State != watch.StateFailing || st.Reason != "unauthorized" {
		t.Fatalf("status %+v", st)
	}
}

// TestEmptyPollsSummarized runs 1000 empty polls: each has a receipt in some PollSummary's range, the summaries'
// hashes match the receipts, and no batch is sent.
func TestEmptyPollsSummarized(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	for len(pathReqs(h, "/api/channels/c1/messages")) < 1000 {
		h.advance(time.Minute, 5*time.Second)
	}
	h.sch.Summaries().Flush(rec.ID)
	b, sums, _ := h.gw.received()
	if len(b) != 0 {
		t.Fatalf("%d batches from empty polls", len(b))
	}
	var seqs []uint64
	var receipts [][]byte
	err := h.st.View(func(tx *store.Tx) error {
		return tx.Entries(store.ReceiptLog, 1, func(at uint64, val []byte) error {
			e, err := brokerlog.DecodeReceiptEntry(val)
			if err != nil {
				return err
			}
			r := verifyReceipt(t, h, e.Receipt)
			if r.Src == rec.ID {
				seqs = append(seqs, at)
				receipts = append(receipts, e.Receipt)
				if r.Out != "ok" || r.Call != grant.ReceiptCallPoll {
					t.Fatalf("receipt %+v", r)
				}
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seqs) < 1000 {
		t.Fatalf("%d receipts", len(seqs))
	}
	polls := 0
	for _, s := range sums {
		if s.GetSourceId() != rec.ID || s.GetPolls() == 0 || s.GetPolls() > watchwire.MaxSummaryPolls {
			t.Fatalf("summary %v", s)
		}
		polls += int(s.GetPolls())
		var in [][]byte
		for i, q := range seqs {
			if q >= s.GetFirstReceipt() && q <= s.GetLastReceipt() {
				in = append(in, receipts[i])
			}
		}
		if len(in) != int(s.GetPolls()) {
			t.Fatalf("summary %v covers %d receipts", s, len(in))
		}
		if hh := watchwire.ReceiptsHash(in); !bytes.Equal(hh[:], s.GetReceiptsHash()) {
			t.Fatalf("summary %v: hash mismatch", s)
		}
	}
	if polls != len(seqs) {
		t.Fatalf("summaries cover %d polls of %d", polls, len(seqs))
	}
}

// TestPollStorm puts 60 sources on one connection: its polls stay within the poll share of its rate group, and a
// source on another connection keeps its cadence.
func TestPollStorm(t *testing.T) {
	h := newHarness(t)
	for i := range 60 {
		expectApplied(t, h.source(h.issueSource(h.conA, usrA, fmt.Sprintf("s%d", i), 60)))
	}
	other := h.messageSource(h.conB, "c1")
	other.Root = usrB
	expectApplied(t, h.source(other))
	start := h.clk.Now()
	h.advance(10*time.Minute, time.Second)
	window := h.clk.Now().Sub(start)
	a := 0
	for _, r := range h.svc.requests() {
		if r.Auth == "Bearer "+h.tokA && r.At.After(start) {
			a++
		}
	}
	// share 0.5 of min(group 2 rps, ceiling 10 rps), with a burst of one poll.
	if limit := int(window.Seconds()*1) + 1; a > limit {
		t.Fatalf("%d polls in %v on one connection, budget %d", a, window, limit)
	}
	if a < int(window.Seconds())/2 {
		t.Fatalf("only %d polls in %v: the budget is underused", a, window)
	}
	if g := maxGap(pathReqs(h, "/api/channels/c1/messages")); g > 30*time.Second-latency.Margin {
		t.Fatalf("the other connection's source waited %v", g)
	}
}

func TestLapseAndRenew(t *testing.T) {
	h := newHarness(t)
	live := h.messageSource(h.conA, "c1")
	live.Exp = uint64(h.clk.Now().Add(2 * time.Minute).Unix())
	gone := h.messageSource(h.conB, "c2")
	gone.Root = usrB
	gone.Exp = live.Exp
	expectApplied(t, h.source(live))
	expectApplied(t, h.source(gone))
	h.advance(time.Minute, time.Second)
	// A renewal of a live source moves its exp (clamped to 24 h).
	h.sch.Renew(&brokerv1.SourceRenew{SourceId: live.ID, ExpUnix: h.clk.Now().Add(48 * time.Hour).Unix()})
	h.settle()
	h.advance(5*time.Minute, time.Second)
	if st, _ := h.sch.Status(live.ID); st.State != watch.StateOK {
		t.Fatalf("renewed source %+v", st)
	}
	if st, _ := h.sch.Status(gone.ID); st.State != watch.StateLapsed {
		t.Fatalf("unrenewed source %+v", st)
	}
	exp := time.Unix(int64(gone.Exp), 0)
	for _, r := range pathReqs(h, "/api/channels/c2/messages") {
		if !r.At.Before(exp) {
			t.Fatalf("poll at %v after exp %v", r.At, exp)
		}
	}
	// A lapsed source isn't renewed: the gateway creates it again (23 Source records, Renewal).
	n := len(pathReqs(h, "/api/channels/c2/messages"))
	h.sch.Renew(&brokerv1.SourceRenew{SourceId: gone.ID, ExpUnix: h.clk.Now().Add(time.Hour).Unix()})
	h.settle()
	h.advance(time.Minute, time.Second)
	if st, _ := h.sch.Status(gone.ID); st.State != watch.StateLapsed {
		t.Fatalf("lapsed source after a renewal %+v", st)
	}
	if m := len(pathReqs(h, "/api/channels/c2/messages")); m != n {
		t.Fatal("a lapsed source polled again")
	}
	recs, err := h.srcs.List(h.st)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.ID == live.ID && time.Unix(int64(r.Exp), 0).After(h.clk.Now().Add(24*time.Hour)) {
			t.Fatalf("renewal not clamped: exp %v", time.Unix(int64(r.Exp), 0))
		}
	}
	_, _, sts := h.gw.received()
	sts = changes(sts)
	if len(sts) != 1 || sts[0].GetSourceId() != gone.ID || sts[0].GetState() != watch.StateLapsed {
		t.Fatalf("statuses %v", sts)
	}
	// The gateway creates it again under a new id: the lapsed record with the same key gives way.
	again := gone
	again.ID, again.Exp = srcID(), uint64(h.clk.Now().Add(time.Hour).Unix())
	expectApplied(t, h.source(again))
	h.advance(time.Minute, time.Second)
	if m := len(pathReqs(h, "/api/channels/c2/messages")); m == n {
		t.Fatal("the re-created source doesn't poll")
	}
	if recs, err = h.srcs.List(h.st); err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.ID == gone.ID {
			t.Fatal("the lapsed record stays beside its replacement")
		}
	}
}

func TestTunnelDownPausesWithoutLoss(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	var want []string
	want = append(want, h.svc.postMessage("c1", "before"))
	h.advance(time.Minute, time.Second)
	h.sch.Disconnected()
	h.gw.mu.Lock()
	h.gw.fail = true
	h.gw.mu.Unlock()
	h.settle()
	n := len(pathReqs(h, "/api/channels/c1/messages"))
	for i := range 5 {
		h.advance(2*time.Minute, 5*time.Second)
		want = append(want, h.svc.postMessage("c1", fmt.Sprintf("while down %d", i)))
	}
	if m := len(pathReqs(h, "/api/channels/c1/messages")); m != n {
		t.Fatalf("%d polls while the tunnel was down", m-n)
	}
	h.gw.mu.Lock()
	h.gw.fail = false
	h.gw.mu.Unlock()
	h.sch.Connected(h.gw)
	h.advance(time.Minute, time.Second)
	b, _, _ := h.gw.received()
	got := itemIDs(t, b, rec.ID, "/messages", "/ts")
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("items %v, want %v", got, want)
	}
}

func TestRemovedSourceStops(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.advance(time.Minute, time.Second)
	gone := rec
	gone.Exp = 0
	if o := h.source(gone); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("removal %s %s", o.GetStatus(), o.GetCode())
	}
	n := len(pathReqs(h, "/api/channels/c1/messages"))
	h.advance(5*time.Minute, 5*time.Second)
	if m := len(pathReqs(h, "/api/channels/c1/messages")); m != n {
		t.Fatalf("%d polls after removal", m-n)
	}
	if _, ok := h.sch.Status(rec.ID); ok {
		t.Fatal("removed source still scheduled")
	}
}

func sha256Sum(b []byte) []byte {
	d := sha256.Sum256(b)
	return d[:]
}

// TestOffsetPollsFromCommit (its route and request name a second fence base): an offset cursor confirms items at
// the service (a poll with offset n deletes every
// update below n), so the scheduler never polls past an unacked batch, and a crash before the ack loses nothing.
func TestOffsetPollsFromCommit(t *testing.T) {
	h := newHarness(t)
	h.gw.autoAck = false
	h.svc.pushUpdate("one")
	h.svc.pushUpdate("two")
	rec := h.updateSource(h.conA)
	expectApplied(t, h.source(rec))
	b, _, _ := h.gw.received()
	if len(b) != 1 {
		t.Fatalf("batches %d", len(b))
	}
	h.svc.pushUpdate("three")
	h.advance(3*time.Minute, 5*time.Second)
	for _, r := range pathReqs(h, "/v2/updates") {
		if r.Query != "" && r.Query != "offset=" {
			t.Fatalf("polled %q before the batch's ack", r.Query)
		}
	}
	if n := h.svc.pending(); n != 3 {
		t.Fatalf("%d updates left at the service before any ack", n)
	}
	// A crash before the ack: the new run polls from the committed (empty) offset again.
	oldEpoch := b[0].GetEpoch()
	n := len(b)
	h.restart()
	h.gw.mu.Lock()
	h.gw.acked = len(h.gw.batches)
	h.gw.autoAck = true
	h.gw.mu.Unlock()
	h.advance(3*time.Minute, 5*time.Second)
	b, _, _ = h.gw.received()
	var fresh []*brokerv1.WatchBatch
	sent := map[uint64]bool{}
	for _, x := range b[n:] {
		if x.GetEpoch() != oldEpoch && !sent[x.GetSeq()] {
			sent[x.GetSeq()] = true
			fresh = append(fresh, x) // each batch once, without its re-sends
		}
	}
	got := map[string]int{}
	for _, id := range itemIDs(t, fresh, rec.ID, "/result", "/update_id") {
		got[id]++
	}
	if len(got) != 3 || got["1"] != 1 || got["2"] != 1 || got["3"] != 1 {
		t.Fatalf("updates after the restart: %v", got)
	}
	// Acked: the next poll confirms them at the service.
	if n := h.svc.pending(); n != 0 {
		t.Fatalf("%d updates left at the service after the acks", n)
	}
	if cur, _, _, _ := h.srcs.Committed(h.st, rec.ID); !bytes.Contains(cur, []byte(`"4"`)) {
		t.Fatalf("committed cursor %s", cur)
	}
}

// TestPollsShareTheCeiling: polls take from the ceiling's limiter, so calls and polls on a connection together
// never exceed its rate.
func TestPollsShareTheCeiling(t *testing.T) {
	h := newHarness(t, withLimiter)
	for i := range 20 {
		expectApplied(t, h.source(h.messageSource(h.conA, fmt.Sprintf("c%d", i))))
	}
	rate := brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 4} // conA's ceiling
	start := h.clk.Now()
	calls := 0
	for range 120 {
		// Calls take what the ceiling leaves: all but a token or so a second.
		for range 9 {
			if release, err := h.lim.Acquire(h.conA, rate); err == nil {
				release()
				calls++
			}
		}
		h.advance(time.Second, time.Second)
	}
	window := h.clk.Now().Sub(start)
	polls := 0
	for _, r := range h.svc.requests() {
		if r.Auth == "Bearer "+h.tokA && r.At.After(start) {
			polls++
		}
	}
	if limit := int(window.Seconds()*float64(rate.RPS)) + int(rate.Burst); calls+polls > limit {
		t.Fatalf("%d calls and %d polls in %v, ceiling %d", calls, polls, window, limit)
	}
	if polls == 0 {
		t.Fatal("no polls in the ceiling's room")
	}
}

// On a connection with one request at a time, a long read that asks again as soon as a request has ended doesn't keep a
// watch's polls out: a refused poll finds the slot free when it is due again. The read gets the rest of the time, and all of
// it once the watch is gone.
func TestBackgroundReadsLeaveTheOnlySlotToPolls(t *testing.T) {
	h := newHarness(t, withLimiter, func(h *harness) { h.slots = 1 })
	rate := brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 1} // conA's ceiling
	var release func()
	reads := 0
	read := func(d time.Duration) { // requests of one second, back to back
		for range d / time.Second {
			h.advance(time.Second, time.Second)
			if release != nil {
				release()
				release = nil
			}
			if rel, _, err := h.lim.AcquireBackground(h.conA, rate); err == nil {
				release = rel
				reads++
			}
		}
	}
	read(time.Second)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	last, longest := h.clk.Now(), time.Duration(0)
	seen := len(h.svc.requests())
	for range 600 {
		read(time.Second)
		if n := len(h.svc.requests()); n > seen {
			last, seen = h.clk.Now(), n
		}
		longest = max(longest, h.clk.Now().Sub(last))
	}
	if longest > time.Minute {
		t.Errorf("%v without a poll, at a cap of 30 s", longest)
	}
	if reads < 150 {
		t.Errorf("%d reads of a second in 10 minutes", reads)
	}
	for i := 0; release != nil; i++ { // until a poll was refused and the slot waits for it
		if i > 60 {
			t.Fatal("no poll was refused")
		}
		read(time.Second)
	}
	rec.Exp = 0
	expectApplied(t, h.source(rec))
	reads = 0
	read(time.Minute)
	if reads < 50 {
		t.Errorf("%d reads in the minute after the watch ended", reads)
	}
}

// besideWatches runs watches of 30 to 300 s for a time on a connection with one request at a time, beside a call of a second
// in every callEach seconds (0: none) and a long read whose requests take a time each, one after another (0: no read). It
// returns the requests of the read, its longest wait for one, and the polls.
func besideWatches(t *testing.T, watches, callEach int, took, d time.Duration) (reads int, longest time.Duration, polls int) {
	t.Helper()
	h := newHarness(t, withLimiter, func(h *harness) { h.slots = 1 })
	for i := range watches {
		rec := h.messageSource(h.conA, fmt.Sprintf("c%d", i))
		rec.Cadence, rec.CapS = brokerlocal.Cadence{MinS: 30, MaxS: 300}, 300
		expectApplied(t, h.source(rec))
	}
	rate := brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 1} // conA's ceiling
	var release func()
	var ends time.Time
	calling, last := "", h.clk.Now()
	for s := range int(d / time.Second) {
		h.advance(time.Second, time.Second)
		now := h.clk.Now()
		if release != nil && !now.Before(ends) {
			release()
			release = nil
		}
		if callEach > 0 && s%callEach == 0 {
			calling = fmt.Sprint("call", s)
		}
		if calling != "" {
			if rel, _, err := h.lim.AcquireWithin(h.conA, rate, calling, 0); err == nil {
				release, ends, calling = rel, now.Add(time.Second), ""
			}
		}
		if took == 0 {
			continue
		}
		if rel, _, err := h.lim.AcquireBackground(h.conA, rate); err == nil {
			release, ends, last = rel, now.Add(took), now.Add(took)
			reads++
		}
		longest = max(longest, now.Sub(last))
	}
	return reads, longest, len(h.svc.requests())
}

// On a connection with one request at a time, the refused polls of many watches don't add up: a long read beside them and
// some calls runs in the time that nobody uses. And they find the slot free when they are due again, also when the read's
// requests take long, so they come about as often as without it.
func TestBackgroundReadsRunBesideWatches(t *testing.T) {
	const d = 20 * time.Minute
	_, _, alone := besideWatches(t, 20, 5, 0, d)
	for _, c := range []struct {
		took    time.Duration
		reads   int           // at least
		longest time.Duration // at most
	}{
		{time.Second, 300, time.Minute},
		{10 * time.Second, 50, time.Minute},
		{30 * time.Second, 20, 2 * time.Minute},
	} {
		t.Run(c.took.String(), func(t *testing.T) {
			reads, longest, polls := besideWatches(t, 20, 5, c.took, d)
			if reads < c.reads || longest > c.longest {
				t.Errorf("%d reads, want %d; the longest wait %v", reads, c.reads, longest)
			}
			if polls < alone*9/10 {
				t.Errorf("%d polls beside the read, %d without it", polls, alone)
			}
		})
	}
}

// TestPollsAndCallsShareTheRateGroup: op calls and polls of a connection draw from one budget per rate group
// (23 Cadence, budgets and backoff). Calls come first: polls never take the share kept for calls, so calls at the
// rest of the group's rate are never refused while polls run; under heavy calls, calls and polls together stay
// within the group's rate, and polls keep their floor: a poll that would miss its cap claims its requests, so the
// admitted sources still poll at their caps and none reports poll_budget.
func TestPollsAndCallsShareTheRateGroup(t *testing.T) {
	h := newHarness(t, withGroups)
	m, ok := h.ms.Get("sample", 1)
	if !ok {
		t.Fatal("no sample manifest")
	}
	const group = "rest" // 2 rps, poll share 0.5
	rps := m.Manifest.RateGroups[group].RPS
	for i := range 20 {
		// 20 sources at a 30 s cap would poll 0.67 rps; the share is 1 rps.
		expectApplied(t, h.source(h.messageSource(h.conA, fmt.Sprintf("c%d", i))))
	}
	polls := func(from time.Time) int {
		n := 0
		for _, r := range h.svc.requests() {
			if r.Auth == "Bearer "+h.tokA && r.At.After(from) {
				n++
			}
		}
		return n
	}
	// Calls at the rest of the group's rate: never refused.
	start := h.clk.Now()
	for i := range 120 {
		if err := h.groups.Call(h.conA, &m.Manifest, group, h.clk.Now()); err != nil {
			t.Fatalf("call %d refused while polls ran: %v", i, err)
		}
		h.advance(time.Second, time.Second)
	}
	if polls(start) == 0 {
		t.Fatal("no polls beside the calls")
	}
	// Heavy calls: calls and polls together within the group's rate and burst; the polls yield.
	start = h.clk.Now()
	calls, refused := 0, 0
	for range 120 {
		for range 5 {
			if err := h.groups.Call(h.conA, &m.Manifest, group, h.clk.Now()); err != nil {
				if grant.RefusalCode(err) != grant.RefusalRateLimited {
					t.Fatalf("refusal %v", err)
				}
				refused++
				continue
			}
			calls++
		}
		h.advance(time.Second, time.Second)
	}
	window := h.clk.Now().Sub(start).Seconds()
	limit := int(window*rps + m.Manifest.RateGroups[group].BurstOf())
	p := polls(start)
	if calls+p > limit || refused == 0 {
		t.Fatalf("%d calls (%d refused) and %d polls in %.0f s, group budget %d", calls, refused, p, window, limit)
	}
	// 20 sources at their 30 s caps: at least 4 polls each in 120 s.
	if want := 20 * int(window) / 30; p < want {
		t.Fatalf("%d polls under heavy calls in %.0f s, want at least %d (the sources' caps)", p, window, want)
	}
	_, _, sts := h.gw.received()
	for _, st := range sts {
		if st.GetState() == watch.StateDegraded && st.GetReason() == "poll_budget" {
			t.Fatalf("a source missed its cap under heavy calls: %v", st)
		}
	}
}

// TestBudgetStarvedSourceDegrades: sources that the poll share can't serve within their cap report degraded with
// reason poll_budget and an expected latency over the cap.
func TestBudgetStarvedSourceDegrades(t *testing.T) {
	h := newHarness(t)
	for i := range 40 {
		// 40 sources at a 30 s cap need 1.6 rps of the 1 rps poll share.
		expectApplied(t, h.source(h.messageSource(h.conA, fmt.Sprintf("c%d", i))))
	}
	h.advance(5*time.Minute, time.Second)
	_, _, sts := h.gw.received()
	starved := 0
	for _, st := range sts {
		if st.GetState() == watch.StateDegraded && st.GetReason() == "poll_budget" {
			if st.GetExpectedLatencyS() <= 30 {
				t.Fatalf("status %v", st)
			}
			starved++
		}
	}
	if starved == 0 {
		t.Fatalf("no source reported poll_budget; statuses %v", sts)
	}
}

// TestSharedBudgetStarvesAsShared: two connections whose sources each fit their own poll share, once they share one
// budget (ShareBudget: one Slack app), draw on it together; the sources it can't serve within their caps report
// degraded with reason poll_budget_shared, and each connection reports the shared budget to the gateway
// (BudgetShare, one opaque key for both), again on every new session.
func TestSharedBudgetStarvesAsShared(t *testing.T) {
	h := newHarness(t)
	for i := range 20 {
		// 20 sources at a 30 s cap need 0.82 rps of a connection's 1 rps poll share; 40 need 1.6.
		expectApplied(t, h.source(h.messageSource(h.conA, fmt.Sprintf("a%d", i))))
		expectApplied(t, h.source(sourceOfB(h.messageSource(h.conB, fmt.Sprintf("b%d", i)))))
	}
	h.sch.ShareBudget(h.conA, "sample\x00A0APP")
	h.sch.ShareBudget(h.conB, "sample\x00A0APP")
	h.advance(5*time.Minute, time.Second)
	_, _, sts := h.gw.received()
	starved := 0
	for _, st := range sts {
		if st.GetState() == watch.StateDegraded && st.GetReason() == watch.ReasonPollBudget {
			t.Fatalf("a source of a shared budget reported its connection's own: %v", st)
		}
		if st.GetState() == watch.StateDegraded && st.GetReason() == watch.ReasonPollBudgetShared {
			starved++
		}
	}
	if starved == 0 {
		t.Fatalf("no source reported poll_budget_shared; statuses %v", sts)
	}
	keys := map[string]string{}
	for _, b := range h.gw.budgetShares() {
		keys[b.GetConnectionId()] = b.GetShare()
	}
	if k := keys[h.conA]; len(k) != 64 || keys[h.conB] != k || strings.Contains(k, "A0APP") {
		t.Fatalf("budget shares %v", keys)
	}
	n := len(h.gw.budgetShares())
	h.restartSession()
	h.settle()
	if got := len(h.gw.budgetShares()) - n; got != 2 {
		t.Fatalf("%d budget shares reported on the new session, want 2", got)
	}
}

// TestPollBudgetStatusHoldsStill: a source waiting for its poll budget is degraded only when its events would come later
// than its cap, and then until its polls are on time again: the status doesn't turn with every poll. Two connections
// share one budget of a request every 4 seconds and their sources have a cap of 30 s, so n sources are each polled
// every 4n seconds.
func TestPollBudgetStatusHoldsStill(t *testing.T) {
	const window = 2 * time.Minute
	slow := func(h *harness) {
		var err error
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(h.t, func(m map[string]any) {
			m["rate_groups"].(map[string]any)["rest"].(map[string]any)["rps"] = 0.5
		})}}); err != nil {
			h.t.Fatal(err)
		}
	}
	fill := func(h *harness, n int) (recs []brokerlocal.SourceRecord) {
		for i := range n {
			r := h.messageSource(h.conA, fmt.Sprintf("c%d", i))
			if i%2 == 1 {
				r = sourceOfB(h.messageSource(h.conB, fmt.Sprintf("c%d", i)))
			}
			r.Cadence.MaxS = 22
			expectApplied(t, h.source(r))
			recs = append(recs, r)
		}
		h.sch.ShareBudget(h.conA, "sample\x00A0APP")
		h.sch.ShareBudget(h.conB, "sample\x00A0APP")
		h.advance(2*window, time.Second) // the burst is used up, and the delay of joining the shared budget is over
		return recs
	}
	// hold fails unless every source keeps the state want through the window.
	hold := func(t *testing.T, h *harness, want string) {
		t.Helper()
		for moved := time.Duration(0); moved < window; moved += time.Second {
			h.advance(time.Second, time.Second)
			for _, v := range h.sch.SourceViews() {
				if v.State != want {
					t.Fatalf("after %v a source is %s (%s), want %s throughout", moved, v.State, v.Reason, want)
				}
			}
		}
	}

	t.Run("past the cadence, within the cap", func(t *testing.T) {
		h := newHarness(t, slow)
		fill(h, 7)
		hold(t, h, watch.StateOK)
	})
	t.Run("past the cap", func(t *testing.T) {
		h := newHarness(t, slow)
		recs := fill(h, 10)
		hold(t, h, watch.StateDegraded)
		// Fewer watches: the rest are polled on time, and say so.
		for _, r := range recs[5:] {
			r.Exp = 0
			expectApplied(t, h.source(r))
		}
		h.advance(window, time.Second)
		hold(t, h, watch.StateOK)
	})
	t.Run("a looser cap", func(t *testing.T) {
		h := newHarness(t, slow)
		recs := fill(h, 10)
		for _, r := range recs {
			r.CapS, r.Cadence.MaxS = 90, 60
			expectApplied(t, h.source(r))
		}
		h.advance(90*time.Second, time.Second) // one poll of each
		hold(t, h, watch.StateOK)
	})
	t.Run("over the cap across a restart", func(t *testing.T) {
		h := newHarness(t, slow)
		recs := fill(h, 10)
		restart := func() {
			h.restart()
			h.sch.ShareBudget(h.conA, "sample\x00A0APP")
			h.sch.ShareBudget(h.conB, "sample\x00A0APP")
		}
		_, _, sts := h.gw.received()
		restart()
		hold(t, h, watch.StateDegraded)
		_, _, after := h.gw.received()
		if len(after) < len(sts)+len(recs) {
			t.Fatalf("%d states announced after the restart, want at least %d", len(after)-len(sts), len(recs))
		}
		for _, st := range after[len(sts):] {
			if st.GetState() != watch.StateDegraded || st.GetReason() != watch.ReasonPollBudgetShared || st.GetExpectedLatencyS() <= 30 {
				t.Fatalf("announced after the restart: %v", st)
			}
		}
		// Now on time, with a restart after each second poll: the polls of every run count.
		for _, r := range recs[2:] {
			r.Exp = 0
			expectApplied(t, h.source(r))
		}
		restart()
		h.advance(25*time.Second, time.Second)
		for _, v := range h.sch.SourceViews() {
			if v.State != watch.StateDegraded {
				t.Fatalf("a source is %s after one poll on time", v.State)
			}
		}
		for range 3 {
			restart()
			h.advance(25*time.Second, time.Second)
		}
		hold(t, h, watch.StateOK)
	})
	t.Run("within the cap across a restart", func(t *testing.T) {
		h := newHarness(t, slow)
		fill(h, 7)
		h.stop()
		h.clk.Advance(time.Hour) // the time the broker was off is no wait for the budget
		h.open()
		h.start()
		hold(t, h, watch.StateOK)
	})
	t.Run("a reconcile poll beside a working stream", func(t *testing.T) {
		h := newHarness(t, slow)
		recs := fill(h, 7)
		for _, r := range recs[:2] {
			h.sch.StreamState(r.ID, true)
		}
		for range 4 { // the streamed sources are polled every 5 minutes, and wait for the budget then
			hold(t, h, watch.StateOK)
		}
		// The stream delivered until it went down: the time since the last reconcile poll is no lateness.
		for _, r := range recs[:2] {
			h.sch.StreamState(r.ID, false)
		}
		hold(t, h, watch.StateOK)
	})
}

// TestBlockedPollIsLate: a source whose poll can't start, because another poll holds its connection or the limit on
// parallel polls, is degraded once its cap is missed, not when the poll runs at last, and is ok after three polls on time.
func TestBlockedPollIsLate(t *testing.T) {
	state := func(h *harness, id string) string {
		st, _ := h.sch.Status(id)
		return st.State + " " + st.Reason
	}
	for _, tc := range []struct {
		name     string
		maxPolls int
		others   bool // the other connection's source is held up too
	}{
		{"busy connection", 0, false},
		{"limit on parallel polls", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(h *harness) { h.maxPolls = tc.maxPolls })
			held, sibling := h.messageSource(h.conA, "c1"), h.messageSource(h.conA, "c2")
			other := sourceOfB(h.messageSource(h.conB, "c3"))
			ids := []string{sibling.ID, held.ID}
			if tc.others {
				ids = append(ids, other.ID)
			}
			for _, r := range []brokerlocal.SourceRecord{held, sibling, other} {
				expectApplied(t, h.source(r))
			}
			h.advance(time.Minute, time.Second)
			hold := heldPoll(t, h, "/api/channels/c1/messages")
			h.svc.mu.Lock()
			h.svc.hold = nil // only the answers already waiting are held
			h.svc.mu.Unlock()
			for range 24 {
				h.clk.Advance(5 * time.Second)
				time.Sleep(5 * time.Millisecond)
			}
			want := "degraded " + watch.ReasonPollLate
			for i := range ids {
				deadline := time.Now().Add(5 * time.Second)
				for state(h, ids[i]) != want {
					if time.Now().After(deadline) {
						t.Fatalf("source %d is %q two minutes into a held poll, want %q", i, state(h, ids[i]), want)
					}
					time.Sleep(time.Millisecond)
				}
			}
			close(hold)
			h.settle()
			// The held poll and the late ones are done: each source needs three polls on time after them.
			paths := map[string]string{held.ID: "/api/channels/c1/messages", sibling.ID: "/api/channels/c2/messages",
				other.ID: "/api/channels/c3/messages"}
			done := map[string]int{}
			for _, id := range ids {
				if got := state(h, id); got != want {
					t.Fatalf("%s is %q after its late poll", paths[id], got)
				}
				done[id] = len(pathReqs(h, paths[id]))
			}
			for range 120 {
				h.advance(time.Second, time.Second)
				for _, id := range ids {
					if n := len(pathReqs(h, paths[id])) - done[id]; state(h, id) == "ok " && n < 3 {
						t.Fatalf("%s is ok %d polls after its late poll", paths[id], n)
					}
				}
			}
			for _, id := range ids {
				if got := state(h, id); got != "ok " {
					t.Fatalf("%s is %q after polls on time", paths[id], got)
				}
			}
		})
	}
}

// One poll slower than the margin doesn't make the next one late: the source stays ok, at a tight cap and at a loose one.
// It never brings the next one closer than min_s after it. A poll that takes too long for the cap still degrades the
// source.
func TestSlowPollDoesNotDelayTheNext(t *testing.T) {
	for _, tc := range []struct {
		name       string
		capS, maxS uint32
		took       time.Duration
		late       bool
	}{
		{"tight cap", 60, 50, 9 * time.Second, false},
		{"loose cap", 240, 234, 9 * time.Second, false},
		{"less than min_s left", 60, 50, 27 * time.Second, false},
		{"too slow for the cap", 60, 50, 40 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			src := h.issueSource(h.conA, usrA, "p1", tc.capS)
			src.Cadence.MaxS = tc.maxS
			expectApplied(t, h.source(src))
			h.advance(20*time.Minute, time.Second) // idle: polled at its longest interval
			hold := make(chan struct{})
			setHold := func(c chan struct{}) {
				h.svc.mu.Lock()
				defer h.svc.mu.Unlock()
				h.svc.hold = c
			}
			setHold(hold)
			n := len(h.svc.requests())
			// The clock stands still from the poll's start until the service has its request: the times compared below are
			// the service's.
			for deadline := time.Now().Add(20 * time.Second); len(h.svc.requests()) == n; {
				if time.Now().After(deadline) {
					t.Fatal("no poll reached the service")
				}
				if h.sch.Idle() {
					h.clk.Advance(time.Second)
				}
				time.Sleep(50 * time.Microsecond)
			}
			setHold(nil) // only this poll is slow
			h.clk.Advance(tc.took)
			close(hold)
			h.settle()
			late := false
			for range int(tc.capS) * 2 {
				h.advance(time.Second, time.Second)
				st, _ := h.sch.Status(src.ID)
				late = late || st.State == watch.StateDegraded && st.Reason == watch.ReasonPollLate
			}
			reqs := h.svc.requests()
			if len(reqs) < n+2 {
				t.Fatal("no poll after the slow one")
			}
			if gap := reqs[n+1].At.Sub(reqs[n].At); gap < time.Duration(src.Cadence.MinS)*time.Second {
				t.Errorf("the next poll started %v after the slow one, below min_s %d", gap, src.Cadence.MinS)
			}
			if late != tc.late {
				t.Fatalf("degraded for a late poll after one of %v: %v, want %v", tc.took, late, tc.late)
			}
		})
	}
}

// holdUp makes the sources ids miss their caps behind a held poll of a new source on channel of connection B, which is
// gone afterwards. answer, when set, runs just before their late polls get their answers.
func holdUp(t *testing.T, h *harness, ids map[string]string, channel string, answer func()) {
	t.Helper()
	hold := make(chan struct{})
	h.svc.mu.Lock()
	h.svc.hold = hold
	h.svc.mu.Unlock()
	blocker := sourceOfB(h.messageSource(h.conB, channel))
	if o := h.apply(blocker); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("source %s %s", o.GetStatus(), o.GetCode())
	}
	for deadline := time.Now().Add(20 * time.Second); len(pathReqs(h, "/api/channels/"+channel+"/messages")) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the blocking poll didn't reach the service")
		}
	}
	h.svc.mu.Lock()
	h.svc.hold = nil // only the answer already waiting is held
	h.svc.mu.Unlock()
	h.clk.Advance(5 * time.Minute)
	blocker.Exp = 0 // removed, so that only the sources draw on polls from here on
	if o := h.apply(blocker); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("removal %s %s", o.GetStatus(), o.GetCode())
	}
	if answer != nil {
		answer()
	}
	close(hold)
	h.settle()
	for path, id := range ids {
		if st, _ := h.sch.Status(id); st.State != watch.StateDegraded || st.Reason != watch.ReasonPollLate {
			t.Fatalf("%s is %s (%s) after its cap passed", path, st.State, st.Reason)
		}
	}
}

// lateSources makes a source with a loose cap for each project miss it: a held poll of connection B takes the only
// place for polls until their caps have passed. The sources are connection A's, with shared by turns A's and B's, which
// then share one budget. It returns their ids by the path they poll; all are degraded, with their next polls to come.
// The harness needs maxPolls 1.
func lateSources(t *testing.T, h *harness, shared bool, projects ...string) map[string]string {
	t.Helper()
	if shared {
		h.sch.ShareBudget(h.conA, "sample\x00A0APP")
		h.sch.ShareBudget(h.conB, "sample\x00A0APP")
	}
	ids := map[string]string{}
	for i, p := range projects {
		r := h.issueSource(h.conA, usrA, p, 240)
		if shared && i%2 == 1 {
			r = h.issueSource(h.conB, usrB, p, 240)
		}
		r.Cadence.MaxS = 234
		expectApplied(t, h.source(r))
		ids["/api/projects/"+p+"/issues"] = r.ID
	}
	h.advance(20*time.Minute, time.Second) // idle: polled at the longest interval
	holdUp(t, h, ids, "c1", nil)
	return ids
}

// A source with a loose cap that missed it is polled at its shortest interval until it is ok again, and then at its own.
func TestLateSourceCatchesUp(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.maxPolls = 1 })
	ids := lateSources(t, h, false, "p1", "p2")
	polls := func() map[string]int {
		n := map[string]int{}
		for path := range ids {
			n[path] = len(pathReqs(h, path))
		}
		return n
	}
	before := polls()
	h.advance(2*time.Minute, time.Second) // three polls at min_s 30 with their jitter
	caught := polls()
	h.advance(10*time.Minute, time.Second)
	after := polls()
	for path, id := range ids {
		if n := caught[path] - before[path]; n != 3 {
			t.Errorf("%s: %d polls to catch up, want 3", path, n)
		}
		reqs := pathReqs(h, path)[before[path]-1 : caught[path]] // from the late poll on
		for i := 1; i < len(reqs); i++ {
			if gap := reqs[i].At.Sub(reqs[i-1].At); gap < 30*time.Second {
				t.Errorf("%s: early poll %d came %v after the last, below min_s 30", path, i, gap)
			}
		}
		if n := after[path] - caught[path]; n > 4 {
			t.Errorf("%s: %d polls in the ten minutes after, want its own interval again", path, n)
		}
		if st, _ := h.sch.Status(id); st.State != watch.StateOK {
			t.Errorf("%s is %s (%s)", path, st.State, st.Reason)
		}
	}
}

// A wait the service asked for holds for a source that catches up, also one shorter than the source's own interval.
func TestCatchingUpKeepsTheServicesWait(t *testing.T) {
	const wait = 100 * time.Second // between min_s 30 and the longest interval 234
	for name, header := range map[string]func(now time.Time) http.Header{
		"X-Poll-Interval": func(time.Time) http.Header { return http.Header{"X-Poll-Interval": {"100"}} },
		"Retry-After":     func(time.Time) http.Header { return http.Header{"Retry-After": {"100"}} },
		"used-up rate limit": func(now time.Time) http.Header {
			return http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {fmt.Sprint(now.Add(wait).Unix())}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(h *harness) { h.maxPolls = 1 })
			const path = "/api/projects/p1/issues"
			ids := map[string]string{path: lateSources(t, h, false, "p1")[path]}
			h.advance(time.Hour, time.Second) // ok for long: the next late poll is a new one
			holdUp(t, h, ids, "c2", func() {
				h.svc.mu.Lock()
				defer h.svc.mu.Unlock()
				h.svc.header = header(h.clk.Now())
			})
			n := len(pathReqs(h, path))
			h.advance(wait+5*time.Second, time.Second)
			reqs := pathReqs(h, path)
			if len(reqs) != n+1 {
				t.Fatalf("%d polls in the %v after the late one, want one", len(reqs)-n, wait+5*time.Second)
			}
			if gap := reqs[n].At.Sub(reqs[n-1].At); gap < wait {
				t.Errorf("polled %v after an answer that asked for %v", gap, wait)
			}
		})
	}
}

// A source that is late again soon after it was ok recovers at its own interval; one that was ok for long catches up.
func TestSourceHeldUpAgainKeepsItsInterval(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.maxPolls = 1 })
	const path = "/api/projects/p1/issues"
	ids := lateSources(t, h, false, "p1")
	polls := func(d time.Duration) int {
		n := len(pathReqs(h, path))
		h.advance(d, time.Second)
		return len(pathReqs(h, path)) - n
	}
	if n := polls(2 * time.Minute); n != 3 {
		t.Fatalf("%d polls after the first late one, want 3", n)
	}
	holdUp(t, h, ids, "c2", nil)
	if n := polls(2 * time.Minute); n != 0 {
		t.Errorf("%d polls in the two minutes after a second late one, want none", n)
	}
	h.advance(time.Hour, time.Second)
	if st, _ := h.sch.Status(ids[path]); st.State != watch.StateOK {
		t.Fatalf("%s (%s) an hour later", st.State, st.Reason)
	}
	holdUp(t, h, ids, "c3", nil)
	if n := polls(2 * time.Minute); n != 3 {
		t.Errorf("%d polls after a late one an hour later, want 3", n)
	}
}

// The polls that catch up run on spare budget: the other source of the connection, due right after one of them, is
// polled at once.
func TestCatchingUpLeavesTheOthersTheirBudget(t *testing.T) {
	h := newHarness(t, func(h *harness) {
		h.maxPolls = 1
		var err error
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(h.t, func(m map[string]any) {
			m["rate_groups"].(map[string]any)["rest"].(map[string]any)["rps"] = 0.04 // polls: one request in 50 s
		})}}); err != nil {
			h.t.Fatal(err)
		}
	})
	ids := lateSources(t, h, false, "p1", "p2")
	n := len(h.svc.requests())
	for range 4 * 60 {
		h.advance(time.Second, time.Second)
		if len(h.svc.requests()) > n {
			break
		}
	}
	reqs := h.svc.requests()
	if len(reqs) != n+1 {
		t.Fatalf("%d early polls at once, want one", len(reqs)-n)
	}
	for path, id := range ids {
		if path == reqs[n].Path {
			continue
		}
		h.sch.PollNow([]string{id})
		h.settle()
		if got := h.svc.requests(); len(got) != n+2 || got[n+1].Path != path {
			t.Fatalf("%s waits for the budget after an early poll of the other source", path)
		}
	}
}

// Many sources that miss their caps at once share one budget with little to spare: none is polled within min_s of its
// last poll, none waits for the budget while they catch up, and the requests stay within the poll share.
func TestManyLateSourcesStayWithinTheBudget(t *testing.T) {
	const rate, sources = 0.05, 10 // requests a second for polls; at their caps the sources need 0.043
	h := newHarness(t, func(h *harness) {
		h.maxPolls = 1
		var err error
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(h.t, func(m map[string]any) {
			g := m["rate_groups"].(map[string]any)["rest"].(map[string]any)
			g["rps"], g["poll_share"], g["burst"] = 2*rate, 0.5, 2*sources
		})}}); err != nil {
			h.t.Fatal(err)
		}
	})
	var projects []string
	for i := range sources {
		projects = append(projects, fmt.Sprintf("m%d", i))
	}
	ids := lateSources(t, h, true, projects...)
	n := len(h.svc.requests())
	for range 20 * 60 {
		h.advance(time.Second, time.Second)
		for path, id := range ids {
			if st, _ := h.sch.Status(id); st.State != watch.StateOK && st.Reason != watch.ReasonPollLate {
				t.Fatalf("%s is %s (%s) while the sources catch up", path, st.State, st.Reason)
			}
		}
	}
	for path, id := range ids {
		if st, _ := h.sch.Status(id); st.State != watch.StateOK {
			t.Errorf("%s is still %s (%s)", path, st.State, st.Reason)
		}
		reqs := pathReqs(h, path)
		for i := 1; i < len(reqs); i++ {
			if gap := reqs[i].At.Sub(reqs[i-1].At); gap < 30*time.Second {
				t.Errorf("%s: two polls %v apart, below min_s 30", path, gap)
			}
		}
	}
	reqs := h.svc.requests()[n:]
	for i := range reqs {
		for j := i; j < len(reqs); j++ {
			if most := sources + rate*reqs[j].At.Sub(reqs[i].At).Seconds(); float64(j-i+1) > most+1e-6 {
				t.Fatalf("%d polls in %v, the budget allows %.1f", j-i+1, reqs[j].At.Sub(reqs[i].At), most)
			}
		}
	}
}

// A new source whose first poll can't start is late once its cap has passed since it was added.
func TestBlockedFirstPollIsLate(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.maxPolls = 1 })
	expectApplied(t, h.source(h.messageSource(h.conA, "c1")))
	heldPoll(t, h, "/api/channels/c1/messages")
	fresh := sourceOfB(h.messageSource(h.conB, "c2"))
	if o := h.apply(fresh); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("source %s %s", o.GetStatus(), o.GetCode())
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, _ := h.sch.Status(fresh.ID); st.State == watch.StateDegraded && st.Reason == watch.ReasonPollLate {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a source whose first poll never started is ok")
		}
		h.clk.Advance(time.Second)
		time.Sleep(time.Millisecond)
	}
}

// TestBudgetShareReports: a connection with sources on a budget of its own says so ("") once a session, so a gateway
// drops a share it kept from an earlier session; one that starts sharing reports the key, and one that leaves its
// app reports "" again.
func TestBudgetShareReports(t *testing.T) {
	h := newHarness(t)
	expectApplied(t, h.source(h.messageSource(h.conA, "a")))
	h.settle()
	last := func() map[string]string {
		out := map[string]string{}
		for _, b := range h.gw.budgetShares() {
			out[b.GetConnectionId()] = b.GetShare()
		}
		return out
	}
	if got, ok := last()[h.conA]; !ok || got != "" || len(h.gw.budgetShares()) != 1 {
		t.Fatalf("own budget: %v", h.gw.budgetShares())
	}
	h.settle()
	if n := len(h.gw.budgetShares()); n != 1 {
		t.Fatalf("own budget reported %d times in one session", n)
	}
	h.sch.ShareBudget(h.conA, "sample\x00A0APP")
	h.settle()
	if k := last()[h.conA]; len(k) != 64 {
		t.Fatalf("shared: %q", k)
	}
	h.sch.ShareBudget(h.conA, "")
	h.settle()
	if k, ok := last()[h.conA]; !ok || k != "" {
		t.Fatalf("left the app: %q", k)
	}
	n := len(h.gw.budgetShares())
	h.restartSession()
	h.settle()
	if got := h.gw.budgetShares()[n:]; len(got) != 1 || got[0].GetShare() != "" {
		t.Fatalf("new session: %v", got)
	}
}

// rateKeys are fixed keys by connection.
type rateKeys map[string]ratekey.Key

func (k rateKeys) Of(_ context.Context, con string) ratekey.Key { return k[con] }
func (rateKeys) StreamApp(string, ratekey.Token, string)        {}

// Connections with one key share a budget from their first poll, without a stream, and the gateway hears of it. One that
// has only a place, as its app isn't known, keeps its own.
func TestKeysShareTheBudget(t *testing.T) {
	keys := rateKeys{}
	h := newHarness(t, func(h *harness) { h.keys = keys })
	keys[h.conA], keys[h.conB] = ratekey.Key{Limit: "sample\x00user"}, ratekey.Key{Limit: "sample\x00user"}
	expectApplied(t, h.source(h.messageSource(h.conA, "a")))
	expectApplied(t, h.source(sourceOfB(h.messageSource(h.conB, "b"))))
	h.settle()
	last := func() map[string]string {
		out := map[string]string{}
		for _, b := range h.gw.budgetShares() {
			out[b.GetConnectionId()] = b.GetShare()
		}
		return out
	}
	if got := last(); len(got[h.conA]) != 64 || got[h.conA] != got[h.conB] {
		t.Fatalf("shares %v", got)
	}

	keys = rateKeys{}
	h = newHarness(t, func(h *harness) { h.keys = keys })
	keys[h.conA], keys[h.conB] = ratekey.Key{Place: "sample\x00here"}, ratekey.Key{Place: "sample\x00here"}
	expectApplied(t, h.source(h.messageSource(h.conA, "a")))
	expectApplied(t, h.source(sourceOfB(h.messageSource(h.conB, "b"))))
	h.settle()
	if got := last(); got[h.conA] != "" || got[h.conB] != "" {
		t.Fatalf("connections of unknown apps report shares %v", got)
	}
}

// TestShareBudgetCarriesTheConnectionsBudget: a connection's polls before its stream named the app it belongs to
// were made against the app's limit, so when it starts sharing, the shared budget starts from what its own had left
// rather than a fresh burst; a second connection joining is charged what it had used.
func TestShareBudgetCarriesTheConnectionsBudget(t *testing.T) {
	h := newHarness(t)
	for i := range 5 {
		expectApplied(t, h.source(h.messageSource(h.conA, fmt.Sprintf("a%d", i))))
		expectApplied(t, h.source(sourceOfB(h.messageSource(h.conB, fmt.Sprintf("b%d", i)))))
	}
	h.settle() // every source polled once, at the clock's time: each connection's budget is down by its 5 polls
	const group = "rest"
	a, _, okA := h.sch.BudgetTokens(h.conA, group)
	b, burstB, okB := h.sch.BudgetTokens(h.conB, group)
	if !okA || !okB || b >= burstB {
		t.Fatalf("budgets after the first polls: a %v (%v), b %v of %v (%v)", a, okA, b, burstB, okB)
	}
	h.sch.ShareBudget(h.conA, "sample\x00A0APP")
	if got, _, _ := h.sch.BudgetTokens(h.conA, group); got != a {
		t.Fatalf("the shared budget started at %v, want the connection's %v", got, a)
	}
	h.sch.ShareBudget(h.conB, "sample\x00A0APP")
	// b's own budget was short of its burst by what it polled; the shared one is charged that.
	if got, want := first(h.sch.BudgetTokens(h.conB, group)), a-(burstB-b); math.Abs(got-want) > 1e-9 {
		t.Fatalf("after b joined: %v tokens, want %v (a's %v less b's use, %v left of %v)", got, want, a, b, burstB)
	}
}

func first[T any](v T, _ ...any) T { return v }

// sourceOfB is a source of the second connection, whose ceiling serves usrB's chain.
func sourceOfB(r brokerlocal.SourceRecord) brokerlocal.SourceRecord {
	r.Root = usrB
	return r
}

// TestRestartKeepsSummariesAndGap: summaries open at a crash, and a rejected ack's gap, survive the restart.
func TestRestartKeepsSummariesAndGap(t *testing.T) {
	h := newHarness(t)
	h.gw.autoAck = false
	empty := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(empty))
	h.advance(2*time.Minute, 5*time.Second) // empty polls, counted in an open summary
	before := len(pathReqs(h, "/api/channels/c1/messages"))
	h.svc.putIssue("p1", 1, "one")
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	h.advance(time.Minute, 5*time.Second)
	b, _, _ := h.gw.received()
	if len(b) == 0 {
		t.Fatal("no batch")
	}
	h.sch.Ack(&brokerv1.WatchAck{SourceId: rec.ID, Seq: b[0].GetSeq(), Epoch: b[0].GetEpoch(), Rejected: true, Reason: "too_large"})
	h.settle()
	h.restart()
	h.gw.mu.Lock()
	h.gw.autoAck = true
	h.gw.mu.Unlock()
	h.svc.putIssue("p1", 2, "two")
	h.advance(2*time.Minute, 5*time.Second)
	h.sch.Summaries().Flush(empty.ID)
	b, sums, _ := h.gw.received()
	var after []*brokerv1.WatchBatch
	for _, x := range b {
		if x.GetSourceId() == rec.ID && x.GetEpoch() != b[0].GetEpoch() {
			after = append(after, x)
		}
	}
	if len(after) == 0 || !after[0].GetGap() {
		t.Fatalf("the first batch after a restart that followed a rejected ack: %v", after)
	}
	polls := 0
	for _, s := range sums {
		if s.GetSourceId() == empty.ID {
			polls += int(s.GetPolls())
		}
	}
	if total := len(pathReqs(h, "/api/channels/c1/messages")); polls != total || total <= before {
		t.Fatalf("summaries cover %d of %d empty polls (%d before the restart)", polls, total, before)
	}
}

// TestBurstBeyondPageLimit: a burst bigger than a poll's pages arrives whole, each item once and without a gap: a
// full poll advances to the newest item it read and the next poll lists the rest of the ascending listing.
func TestBurstBeyondPageLimit(t *testing.T) {
	h := newHarness(t)
	h.svc.mu.Lock()
	h.svc.perPage = 3 // 5 pages of 3: 15 items a poll
	h.svc.mu.Unlock()
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	for i := range 50 {
		h.svc.putIssue("p1", 100+i, "burst")
		h.clk.Advance(time.Second)
	}
	h.advance(5*time.Minute, 5*time.Second)
	b, _, _ := h.gw.received()
	sent := map[uint64]bool{}
	var once []*brokerv1.WatchBatch
	for _, x := range b {
		if x.GetSourceId() != rec.ID || sent[x.GetSeq()] {
			continue
		}
		sent[x.GetSeq()] = true
		if x.GetGap() {
			t.Fatalf("batch %d marked gap", x.GetSeq())
		}
		once = append(once, x)
	}
	got := map[string]int{}
	for _, id := range itemIDs(t, once, rec.ID, "", "/id") {
		got[id]++
	}
	if len(got) != 50 {
		t.Fatalf("%d of 50 items in %d batches", len(got), len(once))
	}
	for id, n := range got {
		if n != 1 {
			t.Fatalf("item %s delivered %d times", id, n)
		}
	}
}

// fanOutManifest makes sample.message.created a fan-out over the channel listing with a recency search
// (each.first), charged to the search group when firstGroup is set: a rate group polls may use once in 100 s. scopes are
// what the request's op needs.
func fanOutManifest(firstGroup string, scopes ...any) hopt {
	return func(h *harness) {
		var err error
		h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(h.t, func(m map[string]any) {
			for _, o := range m["ops"].([]any) {
				if op := o.(map[string]any); op["id"] == "sample.message.list" {
					op["routes"] = append(op["routes"].([]any), map[string]any{"method": "GET", "path": "/channels"},
						map[string]any{"method": "GET", "path": "/search"})
					if len(scopes) > 0 {
						op["scopes"] = scopes
					}
				}
			}
			m["rate_groups"].(map[string]any)["search"] = map[string]any{"rps": 0.02, "poll_share": 0.5,
				"assumption": "test service: a search tier", "sources_at_cap": 1}
			w := m["watches"].(map[string]any)["sample.message.created"].(map[string]any)
			delete(w, "stream")
			w["requests_per_poll"] = 4
			w["cursor"].(map[string]any)["render"] = "unix" // as the messages' ts: a fan-out's since is the poll's own clock
			first := map[string]any{"op": "sample.message.list@1", "request": map[string]any{"method": "GET", "path": "/search"},
				"list": "/matches", "id": "/channel", "item": "/ts", "at": "/ts"}
			if firstGroup != "" {
				first["rate_group"] = firstGroup
			}
			w["each"] = map[string]any{"request": map[string]any{"method": "GET", "path": "/channels"}, "list": "/channels",
				"id": "/id", "arg": "channel", "into": "/channel", "max": 2, "pages": map[string]any{"style": "none", "max": 1},
				"first": first}
		})}})
		if err != nil {
			h.t.Fatal(err)
		}
	}
}

// TestFanOutRecencyChargedToItsGroup: a fan-out's recency request with a rate group of its own (Slack's DM poll's
// search.messages, Tier 2) is charged there, not to the kind's group: once that group's poll share is spent the
// polls go on without it (the turns carry them, never waiting for the search's budget), so the searches stay within
// the group's rate however often the source polls. Without a group of its own every poll sends it.
func TestFanOutRecencyChargedToItsGroup(t *testing.T) {
	count := func(h *harness) (lists, searches int) {
		for _, r := range h.svc.requests() {
			switch r.Path {
			case "/api/channels":
				lists++
			case "/api/search":
				searches++
			}
		}
		return lists, searches
	}
	run := func(group string) (int, int) {
		h := newHarness(t, withGroups, fanOutManifest(group))
		h.svc.postMessage("c1", "hello")
		h.svc.postMessage("c2", "hi")
		src := h.messageSource(h.conA, "c1")
		src.Args = args(t, map[string]any{})
		expectApplied(t, h.source(src))
		h.advance(10*time.Minute, time.Second)
		return count(h)
	}
	lists, searches := run("search")
	// 10 minutes at a 30 s cap: a poll at least every 30 s. The search group's poll share is 0.01 a second: its
	// burst and 6 more.
	if lists < 20 {
		t.Fatalf("%d polls in 10 minutes: the fan-out waited for the search group's budget", lists)
	}
	if searches < 1 || searches > 7 {
		t.Errorf("%d searches in %d polls: want 1..7, the search group's poll share", searches, lists)
	}
	lists, searches = run("")
	if lists < 20 || searches != lists {
		t.Errorf("without a group of its own: %d searches in %d polls, want one a poll", searches, lists)
	}
}

// A sign-in that lacks the scopes of the recency request's op never sends it (Slack's direct messages on a sign-in
// without search:read): the service would refuse one a poll. Where the scopes aren't known, it is sent. Either way every
// message arrives exactly once, also with more conversations than a poll reads and over a restart in the middle of a
// cycle: without the request the turns alone must carry them.
func TestFanOutRecencyNeedsItsScope(t *testing.T) {
	// A poll reads two, so a cycle takes 16 polls: minutes, well over the 60 s by which it overlaps the last one. With a
	// cycle about as long as the overlap, a next cycle that starts from the wrong time would lose nothing here.
	const channels = 31
	for _, group := range []string{"search", ""} {
		for _, c := range []struct {
			name   string
			scopes []string
			sent   bool
		}{{"without the scope", []string{"read"}, false}, {"with it", []string{"read", "search"}, true},
			{"no scopes", []string{}, false}, {"not known", nil, true}} {
			t.Run(c.name+"/"+group, func(t *testing.T) {
				h := newHarness(t, withGroups, fanOutManifest(group, "search"))
				h.svc.searches = true
				if c.scopes != nil {
					if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: h.conA, Slot: "default",
						Kind: store.KindToken, Secret: []byte(h.tokA), Scopes: c.scopes}); err != nil {
						t.Fatal(err)
					}
				}
				want := map[string]int{}
				post := func(channel int) {
					ch := fmt.Sprintf("c%d", channel%channels)
					want[ch+"/"+h.svc.postMessage(ch, "hello")] = 1
				}
				for i := range channels {
					post(i)
				}
				src := h.messageSource(h.conA, "c1")
				src.Args = args(t, map[string]any{})
				expectApplied(t, h.source(src))
				// A message every 17 s, in an order unlike the turns', and now and then two at once in one conversation.
				run := func(n int) {
					for i := range n {
						h.advance(17*time.Second, time.Second)
						post(i * 3)
						if i%5 == 0 {
							post(i * 3)
						}
					}
				}
				run(25)
				h.stop()
				for i := range channels {
					post(i) // while the broker is down
				}
				h.open()
				h.start()
				run(25)
				h.advance(15*time.Minute, time.Second) // the last ones' turns

				got := map[string]int{}
				batches, _, _ := h.gw.received()
				for _, b := range batches {
					if b.GetGap() {
						t.Errorf("batch %d reports a gap", b.GetSeq())
					}
					for _, p := range b.GetPages() {
						var page struct {
							Channel  string    `json:"channel"`
							Messages []message `json:"messages"`
						}
						if err := json.Unmarshal(p, &page); err != nil {
							t.Fatal(err)
						}
						for _, m := range page.Messages {
							got[page.Channel+"/"+m.TS]++
						}
					}
				}
				if !maps.Equal(got, want) {
					t.Errorf("messages delivered (times each): %v, want each of %v", got, want)
				}
				polls, searches := 0, 0
				for _, r := range h.svc.requests() {
					switch r.Path {
					case "/api/channels":
						polls++
					case "/api/search":
						searches++
					}
				}
				if polls < 3*channels || (searches > 0) != c.sent {
					t.Errorf("%d polls, %d recency requests", polls, searches)
				}
			})
		}
	}
}

// TestFanOutListingOverTheCap: a fan-out's listing that is the array itself and answers more than the manifest's
// response cap (an account in very many channels) doesn't fail the poll: the broker hands the poll the cap's first
// bytes, the containers they hold whole are read, and the batches report a gap; the source stays ok. Before, every
// poll was refused response_too_large and nothing arrived.
func TestFanOutListingOverTheCap(t *testing.T) {
	h := newHarness(t, func(h *harness) {
		var err error
		h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(h.t, func(m map[string]any) {
			for _, o := range m["ops"].([]any) {
				if op := o.(map[string]any); op["id"] == "sample.message.list" {
					op["routes"] = append(op["routes"].([]any), map[string]any{"method": "GET", "path": "/channels"})
				}
			}
			m["limits"] = map[string]any{"max_response_bytes": 400}
			w := m["watches"].(map[string]any)["sample.message.created"].(map[string]any)
			delete(w, "stream")
			w["requests_per_poll"] = 5
			w["each"] = map[string]any{"request": map[string]any{"method": "GET", "path": "/channels", "query": map[string]any{"bare": "1"}},
				"list": "", "id": "/id", "arg": "channel", "into": "/channel", "max": 4, "pages": map[string]any{"style": "none", "max": 1}}
		})}})
		if err != nil {
			h.t.Fatal(err)
		}
	})
	// 40 channels list as about 760 bytes, of the 400 the manifest allows: the first 20 or so are read.
	for i := range 40 {
		h.svc.postMessage(fmt.Sprintf("channel-%02d", i), "hello")
	}
	src := h.messageSource(h.conA, "c1")
	src.Args = args(t, map[string]any{})
	expectApplied(t, h.source(src))
	h.advance(5*time.Minute, time.Second)
	b, _, sts := h.gw.received()
	gap, pages := false, 0
	for _, x := range b {
		if x.GetSourceId() == src.ID {
			gap = gap || x.GetGap()
			pages += len(x.GetPages())
		}
	}
	if pages == 0 || !gap {
		t.Fatalf("%d pages, gap %v: want the channels that fit read and a gap", pages, gap)
	}
	for _, st := range sts {
		if st.GetSourceId() == src.ID && st.GetState() != watch.StateOK {
			t.Errorf("status %v: a listing over the cap is a gap, not a failing source", st)
		}
	}
	for _, r := range h.svc.requests() {
		if r.Path == "/api/channels/channel-39/messages" {
			t.Error("a channel past the cut was read")
		}
	}
}

// heldPoll holds the service's answers, lets the clock bring the next poll of the channel's messages and waits until
// that poll's request reached the service.
func heldPoll(t *testing.T, h *harness, path string) chan struct{} {
	t.Helper()
	hold := make(chan struct{})
	h.svc.mu.Lock()
	h.svc.hold = hold
	h.svc.mu.Unlock()
	n := len(pathReqs(h, path))
	deadline := time.Now().Add(20 * time.Second)
	for len(pathReqs(h, path)) == n {
		if time.Now().After(deadline) {
			t.Fatal("no poll reached the service")
		}
		h.clk.Advance(5 * time.Second)
		time.Sleep(time.Millisecond)
	}
	return hold
}

// summarized checks that the summaries the gateway received cover every poll receipt of src in the receipt log,
// each once: a poll no summary covers is poll_unlogged at reconcile.
func summarized(t *testing.T, h *harness, src string) {
	t.Helper()
	seqs := pollReceipts(t, h, src)
	_, sums, _ := h.gw.received()
	covered := map[uint64]int{}
	polls := 0
	for _, s := range sums {
		if s.GetSourceId() != src {
			continue
		}
		polls += int(s.GetPolls())
		for _, q := range seqs {
			if q >= s.GetFirstReceipt() && q <= s.GetLastReceipt() {
				covered[q]++
			}
		}
	}
	for _, q := range seqs {
		if covered[q] != 1 {
			t.Fatalf("poll receipt %d is in %d summaries (%d receipts, summaries count %d polls)", q, covered[q], len(seqs), polls)
		}
	}
	if polls != len(seqs) {
		t.Fatalf("summaries count %d polls, the log has %d receipts", polls, len(seqs))
	}
}

// pollReceipts returns the receipt log positions of src's polls.
func pollReceipts(t *testing.T, h *harness, src string) []uint64 {
	t.Helper()
	var seqs []uint64
	err := h.st.View(func(tx *store.Tx) error {
		return tx.Entries(store.ReceiptLog, 1, func(at uint64, val []byte) error {
			e, err := brokerlog.DecodeReceiptEntry(val)
			if err != nil {
				return err
			}
			if e.Receipt != nil && verifyReceipt(t, h, e.Receipt).Src == src {
				seqs = append(seqs, at)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	return seqs
}

// A poll the broker's shutdown cuts short still has its receipt (it may have reached the service): its count is
// stored before the scheduler returns, so the summary after the restart covers it.
func TestShutdownCountsTheInflightPoll(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.advance(time.Minute, 5*time.Second)
	before := len(pollReceipts(t, h, rec.ID))
	heldPoll(t, h, "/api/channels/c1/messages")
	h.svc.mu.Lock()
	h.svc.hold = nil // the held answer still waits, until the shutdown ends its request
	h.svc.mu.Unlock()
	h.stop()
	h.open()
	if n := len(pollReceipts(t, h, rec.ID)); n != before+1 {
		t.Fatalf("%d poll receipts after the shutdown, %d before it: the cut poll's is missing", n, before)
	}
	h.start()
	h.advance(time.Minute, 5*time.Second)
	h.sch.Summaries().Flush(rec.ID)
	summarized(t, h, rec.ID)
}

// A poll still running when its source is removed ends after the source's last summary was sent: its receipt goes
// in a summary of its own, which the gateway logs for a source removed less than a day before.
func TestRemovalCountsTheInflightPoll(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.advance(time.Minute, 5*time.Second)
	hold := heldPoll(t, h, "/api/channels/c1/messages")
	gone := rec
	gone.Exp = 0
	if o := h.apply(gone); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("removal %s %s", o.GetStatus(), o.GetCode())
	}
	close(hold)
	h.settle()
	summarized(t, h, rec.ID)
}
