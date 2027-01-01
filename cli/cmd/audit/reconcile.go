package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// Reconciliation (12 Reconciliation) matches a broker's signed receipts to the gateway's audit log by grant id and
// call id, and, for receipt v2, by op and connection; it matches the broker's poll receipts to the gateway's
// watch.batch and watch.polls entries (reconcile_polls.go). It runs here, not at the gateway: the point is to catch
// a gateway that hides what it had the broker do, so it can't be the one that compares. Both sides are verified first, each against keys the user holds: the receipt export
// against the broker identity key, bound to the broker id the user knows (pkg/brokerlog); the gateway's log in
// full against the pinned log keys (Verify). Only then are they compared (tlog.Reconcile).

// DefaultGrace is how far apart the broker's and the gateway's clocks and the logging of one call may be. A
// receipt newer than the log's last entry minus the grace may not be logged yet (pending, not a finding); a
// gateway entry older than the export's first receipt plus the grace may belong to a receipt before the export.
const DefaultGrace = 30 * time.Second

// ErrReceipts: the receipt export doesn't verify or is not the named broker's.
var ErrReceipts = errors.New("audit: the receipt export does not verify")

// ReconcileOptions configure Reconcile.
type ReconcileOptions struct {
	// Broker is the broker id (brk_…) the export must be signed by.
	Broker string
	// Since limits the comparison to calls from this time on (zero: the whole export).
	Since time.Time
	// Grace overrides DefaultGrace (negative: none).
	Grace time.Duration
	// PageSize is the entries per request when reading the gateway's log.
	PageSize int
	// Connections returns the connections the user can see, by id; called only when receipts were withheld. A withheld
	// receipt on one whose entries they may read is a finding. The list is the gateway's, as the redaction is: what
	// this checks is that the two agree, on the connection the broker signed.
	Connections func(context.Context) (map[string]Connection, error)
	// Now is the clock (default time.Now).
	Now func() time.Time
}

// Statuses of a reconciliation.
const (
	ReconcileOK       = "ok"       // both logs verified and agree
	ReconcileMismatch = "mismatch" // both logs verified and disagree: Findings
	ReconcileInvalid  = "invalid"  // the gateway's log didn't verify; nothing was compared
	// ReconcileIncomplete: no finding, but some receipts were not compared: they are newer than the gateway's
	// checkpointed log (Pending), or their entries are redacted for this user (Withheld). Not ok: both are the
	// gateway's own word, so one that stops logging or checkpointing, or calls an entry redacted to hide it, would
	// otherwise pass. For Pending, run again after the next checkpoint. Or some entries were not compared, since their
	// receipts may be newer than the export (Undecided): compare a newer export.
	ReconcileIncomplete = "incomplete"
)

// staleAfter is how old a pending receipt may get before the report says so: an honest gateway logs a call at once
// and checkpoints within about a minute of its next append.
const staleAfter = 10 * time.Minute

// ReconcileResult is the outcome of Reconcile.
type ReconcileResult struct {
	Broker string `json:"broker"`
	Origin string `json:"origin"`
	Status string `json:"status"`
	// Audit is the verification of the gateway's log the comparison rests on.
	Audit Result `json:"audit"`
	// Receipts and Entries are what was compared: the broker's receipts of calls and the gateway's executions for
	// it. ReceiptsV1 counts the receipts among them that are version 1, whose op and connection aren't compared.
	Receipts   int `json:"receipts"`
	Entries    int `json:"entries"`
	ReceiptsV1 int `json:"receipts_v1"`
	// Polls, Batches and Summaries are the poll receipts and the gateway's watch.batch and watch.polls entries
	// compared. OpenPolls counts recent polls without a batch whose summary the broker may not have sent yet;
	// AfterExport counts watch.batch entries, and call entries without a receipt in the export, logged after the
	// export was taken: their receipts can't be in it. Neither is compared.
	Polls       int `json:"polls"`
	Batches     int `json:"batches"`
	Summaries   int `json:"summaries"`
	OpenPolls   int `json:"open_polls"`
	AfterExport int `json:"after_export"`
	// Undecided counts entries (their log sequence numbers in UndecidedEntries) that name a receipt the export doesn't
	// hold and that were logged within the grace before its end, or beside an export without entries, which has no signed
	// end: the two clocks can't tell a missing receipt from one appended after the export. The status is incomplete; an
	// export taken more than the grace later decides them, if it reaches back to NextSince.
	Undecided        int      `json:"undecided"`
	UndecidedEntries []uint64 `json:"undecided_entries,omitempty"`
	// NextSince is the latest --since (RFC 3339, for the export and for reconcile) with which the next comparison leaves
	// nothing out between the two: a receipt's time, at least the grace before this export's end and before every
	// undecided entry, and not after a receipt still waiting for its entry. An export that starts later counts a missing
	// receipt there as NotInExport and can be ok. Empty for an export without entries: the next must be a whole one.
	NextSince string `json:"next_since,omitempty"`
	// SummariesOutside counts watch.polls entries whose range reaches outside the export: their polls are covered
	// as far as they can count, but their hashes aren't checked.
	SummariesOutside int `json:"summaries_outside"`
	// Tallied counts refusals the broker logged in tallies, without a receipt each (expired or replayed grants).
	Tallied uint64 `json:"tallied"`
	// Pending counts receipts too new for the gateway's log to have caught up (their grant ids in PendingGrants, a
	// poll's poll id, including polls without a batch whose summary was due while the gateway's log had stopped);
	// NotInExport counts gateway entries from before the export or --since.
	Pending       int      `json:"pending"`
	PendingGrants []string `json:"pending_grants,omitempty"`
	// Withheld counts receipts whose calls or polls the gateway's log redacts for the signed-in user (another
	// member's personal connection): the entries don't say which grant they record, so nothing was compared. The
	// gateway alone says they are redacted, so the status is incomplete, never ok. WithheldReceipts lists them, for
	// the user to ask the connection's owner; those on a connection the user may read are findings too.
	Withheld         int               `json:"withheld,omitempty"`
	WithheldReceipts []WithheldReceipt `json:"withheld_receipts,omitempty"`
	// RefusedUnlogged counts the broker's oauth_state_unknown refusals with no gateway entry: the gateway doesn't
	// log refusals of anonymous requests (a forged OAuth callback), and the broker executed nothing. Not a finding;
	// any other refusal without an entry is.
	RefusedUnlogged int `json:"refused_unlogged"`
	NotInExport     int `json:"not_in_export"`
	// UnknownVersions counts signed receipts of a version this verifier doesn't know (reconcile_v3.go): skipped
	// with their grants, never a finding; the status is incomplete until a newer verifier compares them.
	UnknownVersions int            `json:"unknown_versions,omitempty"`
	Findings        []tlog.Finding `json:"findings"`
	// Learned lists executions the gateway's log records with outcome unknown and the broker settled: not
	// findings, but executions whose result the log doesn't state.
	Learned []tlog.Learned `json:"learned,omitempty"`
	// FilesUnfinished lists upload steps the broker ran for calls whose gateway ended before the call did: nothing of the
	// gateway's says what they were, so they were not compared. Not findings.
	FilesUnfinished []tlog.UnfinishedFile `json:"files_unfinished,omitempty"`
	// FilesNotCompared lists file steps whose entry names no receipt, as when its answer was lost: the broker's receipt
	// alone says neither where the file went nor which bytes it had. Not findings.
	FilesNotCompared []tlog.UncomparedFile `json:"files_not_compared,omitempty"`
	Notes            []string              `json:"notes,omitempty"`
	OK               bool                  `json:"ok"`
}

// exportEnd is the end of the period a receipt export covers, by the broker's clock.
type exportEnd struct {
	at      uint64 // ms
	signed  bool   // the export says when it was taken; one without entries doesn't
	graceMs uint64
	nowMs   uint64
}

type place int

const (
	beforeEnd place = iota // its receipt was appended before the export: missing from it is a finding
	nearEnd                // the clocks can't tell
	afterEnd               // logged after the export: no finding, a newer export compares it
)

// place says where an entry the gateway dates t (ms) lies, whose receipt isn't in the export. The gateway logs an entry
// after its receipt was appended, so with equal clocks one from before the end has its receipt in the export. Only a
// gateway clock behind the broker's (or an older broker, which dated the end after it had read the log) puts an entry
// there whose receipt came later, so the grace before the end is undecided. After the end no grace is needed: an entry
// dated later by a clock that is ahead is compared with the next export. The time is the gateway's own word: one past the
// present can't be after an export taken before it, so a forged entry can't hide behind it.
func (e exportEnd) place(t uint64) place {
	switch {
	case t > e.nowMs+e.graceMs:
		return beforeEnd
	case !e.signed:
		return nearEnd
	case t > e.at:
		return afterEnd
	case t+e.graceMs >= e.at:
		return nearEnd
	}
	return beforeEnd
}

// nextSince is the time of the last receipt in the export from start (ms) or before, as NextSince says it. The time of a
// receipt and not start itself: an export begins with the first receipt after its --since, which on a quiet broker is
// much later, and says nothing of the time before it. Without such a receipt it is the export's first entry.
func nextSince(rs brokerlog.Receipts, start uint64) string {
	at := rs.First
	for _, r := range rs.Receipts {
		if r.At <= start {
			at = max(at, r.At)
		}
	}
	return time.UnixMilli(int64(at)).UTC().Format("2006-01-02T15:04:05.000Z07:00") //nolint:gosec // G115: ms timestamps
}

// setAside takes the findings of a missing receipt out of f whose entry is undecided, and records those entries.
// Every other finding of such an entry stands. It runs after the comparison, which knows whether an entry needs a receipt.
func (res *ReconcileResult) setAside(f []tlog.Finding, undecided map[uint64]uint64) []tlog.Finding {
	return slices.DeleteFunc(f, func(f tlog.Finding) bool {
		if _, near := undecided[f.Seq]; !near || f.Kind != tlog.FindingEntryWithoutReceipt && f.Kind != tlog.FindingBatchWithoutReceipt {
			return false
		}
		res.UndecidedEntries = append(res.UndecidedEntries, f.Seq)
		return true
	})
}

// Reconcile verifies a receipt export (as `kelso-broker receipts export` writes it) and the gateway's whole log,
// then compares the broker's receipts with the gateway's call and refusal entries for that broker. st is updated
// as Verify updates it.
func Reconcile(ctx context.Context, src Source, log Log, st *config.AuditState, export []byte, opts ReconcileOptions) (ReconcileResult, error) {
	res := ReconcileResult{Broker: opts.Broker, Origin: log.Origin, Findings: []tlog.Finding{}}
	if opts.Broker == "" {
		return res, fmt.Errorf("%w: name the broker it is from", ErrReceipts)
	}
	ex, pub, err := brokerlog.DecodeExport(export, opts.Broker)
	if errors.Is(err, brokerlog.ErrOtherBroker) {
		return res, fmt.Errorf("%w: it is signed by another broker's key than %s's", ErrReceipts, opts.Broker)
	}
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrReceipts, err)
	}
	rs, skipped, err := verifyKnownReceipts(ex, pub) // v3 read, unknown versions skipped (reconcile_v3.go)
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrReceipts, err)
	}
	grace := opts.Grace
	switch {
	case grace == 0:
		grace = DefaultGrace
	case grace < 0:
		grace = 0
	}
	graceMs := uint64(grace.Milliseconds()) //nolint:gosec // G115: non-negative
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}

	var records []tlog.Record
	ar, err := Verify(ctx, src, log, st, VerifyOptions{Full: true, PageSize: opts.PageSize,
		Visit: func(r tlog.Record) { records = append(records, r) }})
	if err != nil {
		return res, err
	}
	res.Audit, res.Tallied = ar, rs.Tallied
	if !ar.OK {
		res.Status = ReconcileInvalid
		res.Notes = append(res.Notes, "the gateway's log does not verify, so it was not compared with the receipts")
		return res, nil
	}

	// The window: receipts before lower are not in the export (rotated out, --from) or before --since.
	var lower uint64
	if !rs.Complete {
		lower = rs.First
		res.Notes = append(res.Notes, "the export does not reach back to the broker's first receipt: gateway entries from before it are not compared")
	}
	if !opts.Since.IsZero() {
		lower = max(lower, uint64(max(opts.Since.UnixMilli(), 0)))
	}
	nowMs := uint64(max(now().UnixMilli(), 0))
	// The export's end: when the broker read its log (its signed head's time), at least its last receipt's time.
	end := exportEnd{at: rs.Last, graceMs: graceMs, nowMs: nowMs}
	if len(ex.Head) > 0 {
		if cp, err := brokerlog.VerifyCheckpoint(brokerlog.ReceiptSpec.CheckpointType, ex.Head, pub); err == nil {
			end.at, end.signed = max(end.at, cp.At), true
		}
	}
	undecided := map[uint64]uint64{} // entries near the export's end, seq to time: without their receipt they are no finding
	// An entry whose receipt isn't in the export: older than the window when it is from before --since, or when the
	// export starts later and its receipt may be from before that.
	sinceMs := uint64(max(opts.Since.UnixMilli(), 0))
	tooOld := func(t uint64) bool { return t < sinceMs || !rs.Complete && t < rs.First+graceMs }
	var head uint64 // the time of the gateway log's last entry
	for _, r := range records {
		head = max(head, uint64(max(r.Time.UnixMilli(), 0)))
	}

	receipts := make([]tlog.BrokerReceipt, 0, len(rs.Receipts))
	at := map[string]uint64{}
	ref := map[string]string{}
	older := map[string]bool{} // grants whose receipt is in the export but before the window
	pw := pollWindow{lower: lower, complete: rs.Complete, last: rs.Last, head: head, grace: grace, minPos: math.MaxUint64,
		tooOld: tooOld, end: end, undecided: undecided}
	for _, r := range rs.Receipts {
		pw.maxPos = max(pw.maxPos, r.Seq)
		if r.At < lower {
			if !isPoll(r) {
				older[string(r.Gid)] = true
			}
			continue
		}
		pw.minPos = min(pw.minPos, r.Seq)
		if isPoll(r) {
			continue // matched with watch entries, not calls
		}
		h := sha256.Sum256(r.Signed)
		receipts = append(receipts, tlog.BrokerReceipt{Grant: r.Gid, Call: r.Call, Hash: h[:], Outcome: r.Out,
			V: r.V, Op: r.Op, Con: r.Con, St: r.St, C: r.C, File: r.File, Consumer: r.Consumer})
		at[string(r.Gid)] = r.At
		ref[string(r.Gid)] = r.Ref
	}
	if pw.minPos == math.MaxUint64 {
		pw.minPos = pw.maxPos + 1
	}
	var calls []tlog.GatewayCall
	files := map[uint64]*tlog.FileObject{} // file objects of call entries, by seq
	openings := map[uint64]tlog.EntryOpenings{}
	var batches []tlog.BatchEntry
	var summaries []tlog.PollsEntry
	hidden := newRedactedEntries()
	// Executions are recorded by call and refusal entries, and by the admin entries of credential actions (put,
	// rotate, oauth.*): any entry that names the broker and a grant.
	for _, r := range records {
		t := uint64(max(r.Time.UnixMilli(), 0))
		if r.Redacted {
			hidden.add(r) // never matched: its body is the gateway's word, not the log's
			continue
		}
		if r.Entry == nil {
			// Pruned or erased: whose call it was is gone. Within the window it is reported, whichever broker.
			if r.Kind == "call" && t+graceMs >= lower {
				calls = append(calls, tlog.GatewayCall{Seq: r.Seq, Unreadable: true})
			}
			continue
		}
		if _, brk, ok := tlog.WatchEvent(r.Entry); ok {
			if brk != opts.Broker {
				continue
			}
			b, p, ok := tlog.ParseWatchEntry(r.Entry, r.Seq, t)
			switch {
			case !ok:
				calls = append(calls, tlog.GatewayCall{Seq: r.Seq, Unreadable: true})
			case b != nil:
				batches = append(batches, *b)
			default:
				summaries = append(summaries, *p)
			}
			continue
		}
		e, execs, ok := tlog.Executions(r.Entry, r.Seq)
		if !ok {
			if r.Kind == "call" || r.Kind == "refusal" {
				calls = append(calls, tlog.GatewayCall{Seq: r.Seq, Unreadable: true})
			}
			continue
		}
		if e.Broker != opts.Broker || (e.Grant == "" && len(e.Grants) == 0) {
			continue
		}
		if fo, ok := r.FileObject(); ok { // the log verified, so the parts agree
			files[r.Seq] = &fo
		}
		if r.Content != nil {
			os, err := tlog.ParseOpenings(r.Content)
			openings[r.Seq] = tlog.EntryOpenings{Openings: os, Err: err}
		}
		for _, c := range execs {
			_, matched := at[string(c.Grant)]
			if !c.Unreadable && !matched {
				if older[string(c.Grant)] || tooOld(t) {
					res.NotInExport++
					continue
				}
				switch end.place(t) {
				case afterEnd:
					res.AfterExport++
					continue
				case nearEnd:
					undecided[r.Seq] = t
				}
			}
			calls = append(calls, c)
		}
	}
	calls = dropSkipped(calls, skipped)
	logged := map[string]bool{}
	for _, c := range calls {
		logged[string(c.Grant)] = true
	}
	kept := receipts[:0]
	stale := 0
	waiting := uint64(math.MaxUint64) // ms: the oldest receipt still waiting for its entry, for NextSince
	const staleMs = uint64(staleAfter / time.Millisecond)
	for _, r := range receipts {
		reason, redacted := hidden.holds(r)
		switch {
		case logged[string(r.Grant)]:
		case r.Outcome == "refused" && ref[string(r.Grant)] == grant.RefusalOAuthStateUnknown:
			res.RefusedUnlogged++
			continue
		case redacted:
			res.WithheldReceipts = append(res.WithheldReceipts, WithheldReceipt{Grant: hex.EncodeToString(r.Grant), Call: r.Call, Op: r.Op, Connection: r.Con, Reason: reason})
			continue
		case at[string(r.Grant)]+graceMs > head:
			res.Pending++
			res.PendingGrants = append(res.PendingGrants, hex.EncodeToString(r.Grant))
			waiting = min(waiting, at[string(r.Grant)])
			if at[string(r.Grant)]+staleMs < nowMs {
				stale++
			}
			continue
		}
		kept = append(kept, r)
	}
	for _, r := range kept {
		if r.V < grant.ReceiptV2 {
			res.ReceiptsV1++
		}
	}
	waiting = min(waiting, reconcilePolls(&res, rs.Receipts, batches, summaries, hidden, pw))
	if res.Pending > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d receipt(s) are newer than the gateway log's last checkpointed entry and were not compared: run again after the next checkpoint", res.Pending))
	}
	if stale > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d of them are over %s old: an honest gateway logs a call at once and checkpoints within a minute of its next call; if this persists, treat the gateway as compromised", stale, staleAfter))
	}
	judgeWithheld(ctx, &res, opts.Connections)
	res.Receipts, res.Entries = len(kept), len(calls)
	f, learned := tlog.Reconcile(calls, kept)
	n := len(res.UndecidedEntries)
	f = res.setAside(f, undecided)
	res.Entries -= len(res.UndecidedEntries) - n
	opened, of := tlog.ReconcileOpenings(calls, kept, openings)
	fr := fileReceipts(rs.Receipts, opened, of)
	f = mergeFindings(f, append(of, tlog.ReconcileFiles(fileCalls(calls, files), fr)...))
	noteFiles(&res, fileCalls(calls, files), fr)
	noteSkipped(&res, skipped)
	res.Findings = append(append([]tlog.Finding{}, f...), res.Findings...)
	tlog.SortFindings(res.Findings)
	res.Learned = learned
	if len(learned) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d execution(s) the gateway logged with outcome unknown were settled by the broker: see learned", len(learned)))
	}
	if end.signed {
		start := min(waiting, end.at-min(graceMs, end.at))
		for _, seq := range res.UndecidedEntries {
			start = min(start, undecided[seq]-min(graceMs, undecided[seq]))
		}
		res.NextSince = nextSince(rs, start)
	}
	if res.Undecided = len(res.UndecidedEntries); res.Undecided > 0 {
		slices.Sort(res.UndecidedEntries)
		if end.signed {
			res.Notes = append(res.Notes, fmt.Sprintf("%d gateway entry(ies) without a receipt are from the last %s before the export was taken and were not compared: their receipts may be newer than the export. Compare a new export that starts no later than %s", res.Undecided, grace, res.NextSince))
		} else {
			res.Notes = append(res.Notes, fmt.Sprintf("the export holds no receipts and does not say when it was taken: %d gateway entry(ies) that need one were not compared. Export the receipts again without --from; if the export stays empty, the broker has lost its receipt log", res.Undecided))
		}
	}
	if slices.ContainsFunc(res.Findings, func(f tlog.Finding) bool {
		return f.Kind == tlog.FindingEntryWithoutReceipt || f.Kind == tlog.FindingBatchWithoutReceipt
	}) {
		res.Notes = append(res.Notes, "an entry without a receipt from shortly before the export was taken may be no loss: an older broker dates a long export late, after reading it. Update the broker, or compare a newer export that reaches back before the entry, or use a --grace longer than the export took. If such an export still lacks the receipt, it is a real loss")
	}
	switch {
	case len(res.Findings) > 0:
		res.Status = ReconcileMismatch
	case res.Pending > 0 || res.Undecided > 0 || res.Withheld > 0 || res.UnknownVersions > 0:
		res.Status = ReconcileIncomplete
	default:
		res.Status = ReconcileOK
	}
	res.OK = res.Status == ReconcileOK
	return res, nil
}
