package watch_test

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// TestHonestPollsReconcile ties reconcile's model to the broker: the real scheduler, poller and PollSummaries run
// paged polls that succeed, polls that fail after their first page, empty polls and failing polls, with the
// gateway's side recorded as it audits them (a watch.batch entry per batch, a watch.polls entry per summary). The
// broker's poll receipts, fed with those entries into tlog.ReconcilePolls with the CLI's rules, reconcile clean:
// an honest system never shows poll_unlogged or summary_mismatch. A receipt of version 4 has no hash of the pages, so what
// it says of them (empty) is held against the batches too.
func TestHonestPollsReconcile(t *testing.T) {
	t.Run("v2", func(t *testing.T) { honestPollsReconcile(t, grant.ReceiptV2) })
	t.Run("v4", func(t *testing.T) { honestPollsReconcile(t, grant.ReceiptV4) })
}

func honestPollsReconcile(t *testing.T, version uint) {
	h := newHarness(t)
	h.rl.SetGatewayReads(uint32(version)) //nolint:gosec // a small constant
	h.gw.mu.Lock()
	h.gw.autoAck = true
	h.gw.mu.Unlock()
	// One issue per page; armed, the next first page is followed by a 502 on page 2.
	var armed atomic.Bool
	h.svc.mu.Lock()
	h.svc.perPage = 1
	h.svc.link = func(r *http.Request) string {
		q := r.URL.Query()
		page, _ := strconv.Atoi(q.Get("page"))
		if page > 1 {
			return ""
		}
		if armed.CompareAndSwap(true, false) {
			h.svc.fail(fault{status: http.StatusBadGateway})
		}
		q.Set("page", "2")
		return fmt.Sprintf(`<https://%s%s?%s>; rel="next"`, host, r.URL.Path, q.Encode())
	}
	h.svc.mu.Unlock()
	h.svc.putIssue("p1", 1, "one")
	h.svc.putIssue("p1", 2, "two")

	issues := h.issueSource(h.conA, usrA, "p1", 60)
	msgs := h.messageSource(h.conA, "c1") // empty polls only
	armed.Store(true)                     // the first poll fails after its first page
	expectApplied(t, h.source(issues))
	expectApplied(t, h.source(msgs))
	for i := range 4 {
		h.advance(5*time.Minute, 5*time.Second)
		h.svc.putIssue("p1", 3+i, fmt.Sprintf("more %d", i))
		h.svc.putIssue("p1", 100+i, fmt.Sprintf("and more %d", i))
		armed.Store(i%2 == 0)
	}
	for range 3 {
		h.svc.fail(fault{status: http.StatusServiceUnavailable}) // whole polls fail too
	}
	h.advance(20*time.Minute, 5*time.Second)
	h.sch.Summaries().FlushAll()
	h.settle()

	batches, sums, _ := h.gw.received()
	var bes []tlog.BatchEntry
	for i, b := range batches {
		rh := sha256.Sum256(b.GetReceipt())
		bes = append(bes, tlog.BatchEntry{Seq: uint64(i + 1), Source: b.GetSourceId(), Con: h.conA, Receipt: rh[:]})
	}
	var pes []tlog.PollsEntry
	for i, s := range sums {
		pes = append(pes, tlog.PollsEntry{Seq: uint64(1000 + i), Source: s.GetSourceId(), Con: h.conA,
			First: s.GetFirstReceipt(), Last: s.GetLastReceipt(), Polls: uint64(s.GetPolls()), ReceiptsHash: s.GetReceiptsHash()})
	}
	var polls []tlog.PollReceipt
	failedWithPages := 0
	err := h.st.View(func(tx *store.Tx) error {
		return tx.Entries(store.ReceiptLog, 1, func(at uint64, val []byte) error {
			e, err := brokerlog.DecodeReceiptEntry(val)
			if err != nil || e.Receipt == nil {
				return err
			}
			r := verifyReceipt(t, h, e.Receipt)
			if r.Call != grant.ReceiptCallPoll {
				return nil
			}
			if r.V != version {
				t.Fatalf("a receipt of version %d", r.V)
			}
			sent := func(out string) bool {
				if version == grant.ReceiptV4 {
					return tlog.SentBatchV4(out, r.Empty)
				}
				return tlog.SentBatch(out, r.RespD)
			}
			hh := sha256.Sum256(e.Receipt)
			p := tlog.PollReceipt{Pos: at, At: e.At, Poll: r.Gid, Source: r.Src, Con: r.Con, Signed: e.Receipt,
				Hash: hh[:], SentBatch: sent(r.Out)}
			if r.Out != "ok" && sent("ok") {
				failedWithPages++
			}
			polls = append(polls, p)
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if failedWithPages == 0 || len(batches) == 0 || len(sums) == 0 {
		t.Fatalf("the scenario didn't happen: %d polls failed after a page, %d batches, %d summaries", failedWithPages, len(batches), len(sums))
	}
	f, left := tlog.ReconcilePolls(polls, bes, pes, tlog.PollOptions{})
	if len(f) != 0 || len(left) != 0 {
		t.Fatalf("%d polls: findings %+v, unlogged %d", len(polls), f, len(left))
	}
}
