package tlog

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/watchwire"
)

// Poll reconciliation (23 Audit, 12 Reconciliation). Every poll the broker runs for a source has a receipt v2 (call
// "poll", src, a random poll id in gid). A poll that sent a batch is named by the gateway's watch.batch entry (the
// SHA-256 of the batch's receipt); a poll that sent none (empty, failed or refused) is counted in the source's
// PollSummary, which the gateway logs as a watch.polls entry with the summary's receipt log range, poll count and
// receipts hash. A batch the gateway rejected is logged as watch.batch_rejected with its receipt's hash. A poll
// receipt in none of them is a poll the gateway doesn't account for.

// Poll finding kinds.
const (
	// FindingPollUnlogged: a poll receipt no watch.batch entry names and no watch.polls range of its source covers:
	// the gateway had a service polled and doesn't say so, or one of the honest causes design 12 lists (a batch
	// lost in a broker crash before its ack, summaries the broker dropped or still holds while the tunnel is down).
	FindingPollUnlogged = "poll_unlogged"
	// FindingBatchWithoutReceipt: a watch.batch or watch.batch_rejected entry names a receipt the broker doesn't
	// have.
	FindingBatchWithoutReceipt = "batch_without_receipt"
	// FindingSummaryMismatch: a watch.polls entry's poll count or receipts hash isn't the broker's receipts in its
	// range, or another summary already covers them.
	FindingSummaryMismatch = "summary_mismatch"
	// FindingSrcMismatch: a watch.batch entry names another source than its receipt.
	FindingSrcMismatch = "src_mismatch"
)

// PollSummaryEvery is the longest a source's polls without a batch wait at the broker for their PollSummary (23
// Batches over the tunnel: every 15 minutes or 100 polls). Receipts that recent may sit in a summary the broker
// hasn't sent yet.
const PollSummaryEvery = 15 * time.Minute

// Audit events of the gateway's watch intake that account for poll receipts (gateway/internal/events), and the
// members reconcile reads from them (ParseWatchEntry).
const (
	EventWatchBatch = "watch.batch" // a batch committed to the queues: its receipt's hash
	EventWatchPolls = "watch.polls" // a PollSummary: its receipt range, poll count and receipts hash
	// EventWatchBatchRejected: a batch the gateway rejected (WatchAck.rejected), with its receipt's hash. The broker
	// commits past it, so this entry is what accounts for its poll.
	EventWatchBatchRejected = "watch.batch_rejected"
)

// noPages is a poll receipt's respd when the poll returned no pages: SHA-256 of watchwire.EncodePages(nil), as the
// broker computes it (broker/internal/watch, pollReceipt). No pages are within every bound, so EncodePages can't
// fail; if it ever did, every poll would read as having sent a batch and show as poll_unlogged rather than pass.
var noPages = func() []byte {
	enc, _ := watchwire.EncodePages(nil)
	h := sha256.Sum256(enc)
	return h[:]
}()

// SentBatch reports whether a poll receipt's poll sent a batch: it succeeded (out "ok") and returned pages (respd
// isn't the digest of no pages). The broker sends a batch only for a successful poll (broker/internal/watch); a
// failed or refused poll is counted in its source's PollSummary even when it read pages before it failed. A
// successful poll that only reports a gap sends a batch without pages; its receipt is covered by its batch entry.
func SentBatch(out string, respd []byte) bool {
	return out == "ok" && subtle.ConstantTimeCompare(respd, noPages) != 1
}

// SentBatchV4 is SentBatch for a v4 receipt, which says itself whether the poll returned no pages.
func SentBatchV4(out string, empty bool) bool { return out == "ok" && !empty }

// PollReceipt is one poll receipt from the broker's receipt log, already verified against the broker's key.
type PollReceipt struct {
	Pos    uint64 // its receipt log position (a PollSummary's first_receipt and last_receipt are positions)
	At     uint64 // ms, when the broker logged it (0: unknown)
	Poll   []byte // the poll id (gid)
	Source string // src
	Con    string
	Signed []byte // the COSE_Sign1 receipt; ReceiptsHash runs over these
	Hash   []byte // SHA-256 of Signed: what a watch.batch entry names
	// SentBatch is true when the poll sent a batch (SentBatch): a summary, which counts only polls without a batch,
	// can't cover it.
	SentBatch bool
}

// BatchEntry is a gateway watch.batch or watch.batch_rejected entry of this broker.
type BatchEntry struct {
	Seq     uint64
	At      uint64 // ms, the entry's time
	Source  string
	Con     string // "" on a rejected batch whose source the gateway doesn't know: not compared
	Receipt []byte // SHA-256 of the batch's receipt
	// Rejected marks a watch.batch_rejected entry: the gateway refused the batch, which accounts for its poll.
	Rejected bool
}

// PollsEntry is a gateway watch.polls entry of this broker: one PollSummary.
type PollsEntry struct {
	Seq          uint64
	At           uint64 // ms, the entry's time (0: unknown, not checked)
	Source       string
	Con          string
	First, Last  uint64 // receipt log positions, inclusive
	Polls        uint64
	ReceiptsHash []byte
	// Outside marks a summary whose range isn't wholly among the receipts compared: it starts before them (rotated
	// out of the export, before --from or --since) or ends after the export. It covers the receipts of its range
	// that are there, at most its poll count and never one another summary covers; its hash isn't checked.
	Outside bool
}

// PollOptions tune ReconcilePolls.
type PollOptions struct {
	// Grace is how far apart the broker's and the gateway's clocks may be: a summary is logged after its polls, so
	// it can't cover a receipt logged more than Grace after the summary's entry.
	Grace time.Duration
}

// ReconcilePolls matches poll receipts with watch.batch, watch.batch_rejected and watch.polls entries.
//
// A receipt is covered by the batch entry that names its hash (the same source and connection, else src_mismatch
// or con_mismatch), or else, if its poll sent no batch (SentBatch), by the summary of its source whose range holds
// its position. A summary must account for exactly the receipts it covers: their number is its poll count (at most
// watchwire.MaxSummaryPolls) and watchwire.ReceiptsHash over them in log order is its receipts hash
// (summary_mismatch otherwise). So a summary can't stand for polls the broker didn't count, and a forged wide range
// covers at most one summary's worth of polls. A summary is also summary_mismatch when its range starts at
// position 0 (positions start at 1), when it covers a receipt logged more than the grace after the summary's own
// entry, or when another summary covers one of its receipts; receipts it covers carry its connection (con_mismatch
// otherwise).
//
// The work is linear in the receipts and entries, whatever the gateway logs: the walk over a summary's range stops
// once it holds more receipts than the summary can count, which is a mismatch already, and the hash is computed
// only for a summary whose count is right.
//
// A batch entry whose receipt isn't among the receipts is batch_without_receipt; the caller leaves out entries
// whose receipt may lie outside the export. Receipts covered by nothing are returned in log order, for the caller
// to report as poll_unlogged or, when recent, as pending (PollUnlogged). Findings are ordered as Reconcile's.
func ReconcilePolls(receipts []PollReceipt, batches []BatchEntry, summaries []PollsEntry, o PollOptions) ([]Finding, []PollReceipt) {
	var out []Finding
	rs := slices.Clone(receipts)
	slices.SortStableFunc(rs, func(a, b PollReceipt) int { return cmp.Compare(a.Pos, b.Pos) })
	byHash := make(map[string]int, len(rs))
	for i, r := range rs {
		byHash[string(r.Hash)] = i
	}
	covered := make([]bool, len(rs))
	for _, b := range batches {
		i, ok := byHash[string(b.Receipt)]
		if !ok {
			out = append(out, Finding{Kind: FindingBatchWithoutReceipt, Seq: b.Seq, Source: b.Source})
			continue
		}
		r := rs[i]
		covered[i] = true // a batch re-sent after a lost ack is logged once; a second entry for it is harmless
		if b.Source != r.Source {
			out = append(out, Finding{Kind: FindingSrcMismatch, Grant: hex.EncodeToString(r.Poll), Seq: b.Seq, Source: b.Source})
		}
		if b.Con != r.Con && (b.Con != "" || !b.Rejected) {
			out = append(out, Finding{Kind: FindingConMismatch, Grant: hex.EncodeToString(r.Poll), Seq: b.Seq, Source: b.Source})
		}
	}
	bySource := map[string][]int{} // receipts of polls without a batch, per source, in log order
	for i, r := range rs {
		if !covered[i] && !r.SentBatch {
			bySource[r.Source] = append(bySource[r.Source], i)
		}
	}
	graceMs := uint64(max(o.Grace.Milliseconds(), 0))
	inSummary := make([]bool, len(rs))
	for _, s := range summaries {
		if s.Polls == 0 && s.First == 0 && s.Last == 0 && len(s.ReceiptsHash) == 0 {
			continue // stream messages dropped only: no receipts
		}
		limit := min(s.Polls, watchwire.MaxSummaryPolls)
		var mine [][]byte
		con, twice, late, over := true, false, false, false
		idx := bySource[s.Source]
		lo, _ := slices.BinarySearchFunc(idx, s.First, func(i int, p uint64) int { return cmp.Compare(rs[i].Pos, p) })
		for _, i := range idx[lo:] {
			if rs[i].Pos > s.Last {
				break
			}
			if uint64(len(mine)) == limit {
				over = true // more receipts than the summary can count: a mismatch; the rest stay uncovered
				break
			}
			twice = twice || inSummary[i]
			late = late || (s.At != 0 && rs[i].At > s.At+graceMs)
			inSummary[i] = true
			con = con && rs[i].Con == s.Con
			mine = append(mine, rs[i].Signed)
		}
		bad := over || twice || late || s.Polls > watchwire.MaxSummaryPolls || (s.Polls > 0 && s.First == 0)
		if !s.Outside && !bad {
			bad = uint64(len(mine)) != s.Polls || !watchwire.Equal(s.ReceiptsHash, watchwire.ReceiptsHash(mine))
		}
		if bad {
			out = append(out, Finding{Kind: FindingSummaryMismatch, Seq: s.Seq, Source: s.Source})
		} else if !con {
			out = append(out, Finding{Kind: FindingConMismatch, Seq: s.Seq, Source: s.Source})
		}
	}
	var left []PollReceipt
	for i, r := range rs {
		if !covered[i] && !inSummary[i] {
			left = append(left, r)
		}
	}
	SortFindings(out)
	return out, left
}

// PollUnlogged returns the poll_unlogged finding of a receipt nothing covers.
func PollUnlogged(r PollReceipt) Finding {
	return Finding{Kind: FindingPollUnlogged, Grant: hex.EncodeToString(r.Poll), Source: r.Source, Receipt: r.Pos}
}

// SortFindings orders findings as Reconcile and ReconcilePolls return them: by grant id, then sequence number,
// then receipt position.
func SortFindings(out []Finding) {
	slices.SortStableFunc(out, func(a, b Finding) int {
		if c := strings.Compare(a.Grant, b.Grant); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Seq, b.Seq); c != 0 {
			return c
		}
		return cmp.Compare(a.Receipt, b.Receipt)
	})
}

// watchEntry is what reconcile reads from a watch.batch, watch.batch_rejected or watch.polls entry body
// (gateway/internal/events; a test there pins these member names).
type watchEntry struct {
	Event        string `json:"event"`
	Broker       string `json:"broker"`
	Source       string `json:"source"`
	Connection   string `json:"connection"`
	Receipt      string `json:"receipt"` // watch.batch, watch.batch_rejected: hex SHA-256 of the batch's receipt
	FirstReceipt uint64 `json:"first_receipt"`
	LastReceipt  uint64 `json:"last_receipt"`
	Polls        uint64 `json:"polls"`
	ReceiptsHash string `json:"receipts_hash"` // hex
}

// WatchEvent returns the event and broker of an entry body that is a watch.batch, watch.batch_rejected or
// watch.polls entry; ok is false for any other body.
func WatchEvent(body []byte) (event, broker string, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return "", "", false
	}
	if json.Unmarshal(m["event"], &event) != nil ||
		(event != EventWatchBatch && event != EventWatchBatchRejected && event != EventWatchPolls) {
		return "", "", false
	}
	_ = json.Unmarshal(m["broker"], &broker)
	return event, broker, true
}

// ParseWatchEntry reads a watch entry (WatchEvent) logged at seq and time at (ms): a batch entry or a summary.
// ok is false when it doesn't parse as one (a member of the wrong type, a hash that isn't hex): reconcile reports it
// as entry_unreadable.
func ParseWatchEntry(body []byte, seq, at uint64) (b *BatchEntry, p *PollsEntry, ok bool) {
	var e watchEntry
	if json.Unmarshal(body, &e) != nil {
		return nil, nil, false
	}
	switch e.Event {
	case EventWatchBatch, EventWatchBatchRejected:
		h, err := hex.DecodeString(e.Receipt)
		if err != nil || len(h) != sha256.Size {
			return nil, nil, false
		}
		return &BatchEntry{Seq: seq, At: at, Source: e.Source, Con: e.Connection, Receipt: h,
			Rejected: e.Event == EventWatchBatchRejected}, nil, true
	case EventWatchPolls:
		h, err := hex.DecodeString(e.ReceiptsHash)
		if err != nil || (len(h) != sha256.Size && e.Polls > 0) {
			return nil, nil, false
		}
		return nil, &PollsEntry{Seq: seq, At: at, Source: e.Source, Con: e.Connection, First: e.FirstReceipt,
			Last: e.LastReceipt, Polls: e.Polls, ReceiptsHash: h}, true
	}
	return nil, nil, false
}
