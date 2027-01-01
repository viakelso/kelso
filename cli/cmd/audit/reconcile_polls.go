package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"time"

	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// Poll reconciliation (23 Audit, 12 Reconciliation): the broker's poll receipts against the gateway's watch.batch,
// watch.batch_rejected and watch.polls entries for the same broker (tlog.ReconcilePolls).

// isPoll reports whether a verified receipt is a poll's (receipt v2 with call "poll" and a source).
func isPoll(r brokerlog.Receipt) bool {
	return r.V >= grant.ReceiptV2 && r.Call == grant.ReceiptCallPoll && r.Src != ""
}

func pollReceipt(r brokerlog.Receipt) tlog.PollReceipt {
	h := sha256.Sum256(r.Signed)
	sent := tlog.SentBatch(r.Out, r.RespD)
	if r.V >= grant.ReceiptV4 {
		sent = tlog.SentBatchV4(r.Out, r.Empty)
	}
	return tlog.PollReceipt{Pos: r.Seq, At: r.At, Poll: r.Gid, Source: r.Src, Con: r.Con, Signed: r.Signed, Hash: h[:],
		SentBatch: sent}
}

// pollWindow is what decides which poll receipts and entries are compared.
type pollWindow struct {
	lower    uint64 // ms: receipts before it are not compared (not in the export, or before --since)
	complete bool   // the export holds every receipt the broker logged
	minPos   uint64 // the first receipt log position compared
	maxPos   uint64 // the last receipt log position in the export
	last     uint64 // ms: the export's last entry
	head     uint64 // ms: the gateway log's last entry
	grace    time.Duration
	// Entries without their receipt in the export, as for calls: tooOld (before the window), where they lie at the
	// export's end, and the set of those near it.
	tooOld    func(t uint64) bool
	end       exportEnd
	undecided map[uint64]uint64 // seq to time (ms)
}

// reconcilePolls compares the export's poll receipts with the gateway's watch entries and adds the result to res.
// all holds every receipt in the export, in log order. It returns the time (ms) the next export
// must reach back to: that of the oldest poll still waiting for its batch's or summary's entry, 0 for the whole log.
func reconcilePolls(res *ReconcileResult, all []brokerlog.Receipt, batches []tlog.BatchEntry, summaries []tlog.PollsEntry, hidden redactedEntries, w pollWindow) uint64 {
	waiting := uint64(math.MaxUint64)
	graceMs := uint64(max(w.grace.Milliseconds(), 0))
	var polls []tlog.PollReceipt
	inExport := map[string]bool{} // poll receipt hashes in the export, compared or not
	for _, r := range all {
		if !isPoll(r) {
			continue
		}
		p := pollReceipt(r)
		inExport[string(p.Hash)] = true
		if r.At >= w.lower {
			polls = append(polls, p)
		}
	}
	compared := map[string]bool{}
	for _, p := range polls {
		compared[string(p.Hash)] = true
	}
	kept := batches[:0:0]
	for _, b := range batches {
		switch {
		case compared[string(b.Receipt)]:
		case inExport[string(b.Receipt)], !w.complete, w.tooOld(b.At):
			// A poll from before the window. With a partial export, a batch re-sent after a long outage may be
			// logged long after its poll, whose receipt is then before the export.
			res.NotInExport++
			continue
		default:
			switch w.end.place(b.At) {
			case afterEnd:
				res.AfterExport++
				continue
			case nearEnd:
				w.undecided[b.Seq] = b.At
			}
		}
		kept = append(kept, b)
	}
	for i := range summaries {
		s := &summaries[i]
		if s.Polls == 0 && s.First == 0 && s.Last == 0 {
			continue
		}
		// A range from position 0 is never the broker's (positions start at 1): it stays checked in full, and fails.
		if (s.First != 0 && s.First < w.minPos) || s.Last > w.maxPos {
			s.Outside = true
			res.SummariesOutside++
		}
	}
	f, left := tlog.ReconcilePolls(polls, kept, summaries, tlog.PollOptions{Grace: w.grace})
	f = res.setAside(f, w.undecided)
	if len(res.UndecidedEntries) > 0 {
		waiting = 0 // only an export from the broker's first receipt on compares a batch without its receipt
	}
	res.Polls, res.Batches, res.Summaries = len(polls), len(kept)-len(res.UndecidedEntries), len(summaries)
	res.Findings = append(res.Findings, f...)
	const summaryMs = uint64(tlog.PollSummaryEvery / time.Millisecond)
	for _, p := range left {
		reason, redacted := hidden.watched[p.Con]
		switch {
		case redacted:
			res.WithheldReceipts = append(res.WithheldReceipts, WithheldReceipt{Grant: hex.EncodeToString(p.Poll), Source: p.Source, Connection: p.Con, Reason: reason})
		case p.SentBatch && p.At+graceMs > w.head:
			// A batch is logged when the gateway commits it; this one may not be yet.
			res.Pending++
			res.PendingGrants = append(res.PendingGrants, hex.EncodeToString(p.Poll))
			waiting = min(waiting, p.At)
		case !p.SentBatch && p.At+summaryMs+graceMs > w.head && p.At+summaryMs+graceMs < w.last:
			// Its summary was due before the broker's last receipt, but the gateway's log stops before then: the
			// gateway hasn't caught up (or stopped logging), so the result can't be ok.
			res.Pending++
			res.PendingGrants = append(res.PendingGrants, hex.EncodeToString(p.Poll))
			waiting = min(waiting, p.At)
		case !p.SentBatch && p.At+summaryMs+graceMs > w.head:
			// A poll without a batch waits up to PollSummaryEvery for its summary.
			res.OpenPolls++
			waiting = min(waiting, p.At)
		default:
			res.Findings = append(res.Findings, tlog.PollUnlogged(p))
		}
	}
	if res.OpenPolls > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d poll(s) without a batch are from the last %s and may sit in a summary the broker hasn't sent yet: not compared", res.OpenPolls, tlog.PollSummaryEvery))
	}
	if res.SummariesOutside > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d poll summary(ies) reach outside the export: their polls were counted but their hashes not checked", res.SummariesOutside))
	}
	return waiting
}
