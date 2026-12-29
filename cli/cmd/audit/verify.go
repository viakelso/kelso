package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/tlog"
)

// DefaultPageSize is how many entries Verify asks for per request.
const DefaultPageSize = 200

// VerifyOptions configure Verify.
type VerifyOptions struct {
	// Full verifies from the first entry even when an earlier run left a verified state to resume from.
	Full bool
	// Since, when > 1, verifies the entries from this sequence number on: commitments, leaves, the chain from the
	// gateway's chain value of the entry before, and the checkpoint's root. The tree before Since is the compact
	// range the left siblings of an inclusion proof of entry Since give (GET /v1/audit/proofs/inclusion), so the
	// recomputed root binds every entry of the range to the signed checkpoint whatever the gateway sends: a wrong
	// frontier or entry doesn't hash to the signed root. Only the chain value at Since-1 is the gateway's. The
	// verified state isn't advanced.
	Since uint64
	// PageSize is the entries per request (default DefaultPageSize).
	PageSize int
	// Visit, when set, is called with every entry handed to the verifier, in order. What it saw counts only when
	// the verification comes out OK.
	Visit func(tlog.Record)
}

// Statuses of a verification.
const (
	StatusOK      = "ok"      // everything checked and verified
	StatusPartial = "partial" // what was checked verified, but it isn't tied to the checkpoint verified before
	StatusFailed  = "failed"  // a problem was found
)

// Result is the outcome of a verification.
type Result struct {
	Origin string      `json:"origin"`
	Status string      `json:"status"`
	Mode   string      `json:"mode"` // "full", "resumed", "since" or "export"
	Report tlog.Report `json:"report"`
	// Checkpoint is the size of the checkpoint the entries were verified up to (online: the gateway's latest).
	Checkpoint uint64 `json:"checkpoint"`
	// Previous is the size of the checkpoint verified before, when there was one; Proven says the new one was
	// proven consistent with it.
	Previous uint64 `json:"previous,omitempty"`
	Proven   bool   `json:"proven,omitempty"`
	// Anchored: the checkpoint verified before was compared with what was verified (or there was none). Offline,
	// a stored checkpoint outside the export can't be compared without the gateway: the result is then partial.
	Anchored bool `json:"anchored"`
	// RedactedBefore counts the entries before the ones this run read (Mode "resumed") that were redacted for the
	// user when an earlier run verified them: Report counts and lists only this run's.
	RedactedBefore uint64 `json:"redacted_before,omitempty"`
	// Notes are things the verification couldn't check, for the user to know.
	Notes []string `json:"notes,omitempty"`
	// OK is Status == StatusOK.
	OK bool `json:"ok"`
}

// decide sets Status and OK: failed on any problem, partial when not anchored, else ok.
func (r *Result) decide() {
	switch {
	case len(r.Report.Problems) > 0 || r.Report.Truncated:
		r.Status = StatusFailed
	case !r.Anchored:
		r.Status = StatusPartial
	default:
		r.Status = StatusOK
	}
	r.OK = r.Status == StatusOK
}

// Verify verifies the gateway's log, as the signed-in user may see it, up to its latest checkpoint: the checkpoint
// is advanced over the stored one (Advance, with a consistency proof), then every entry from the start is fetched and
// checked with
// tlog.VerifyExport against the pinned keys, with the checkpoint verified before as a trusted checkpoint and
// Complete (the entries reach the checkpoint, so a trusted checkpoint beyond them is a rollback). The start is the
// first entry, or where the last full verification ended (st.Verified), or opts.Since.
//
// The gateway withholds parts of some entries from some readers (another member's personal connection) and marks
// them redacted. Their commitments, chain and root are checked like any entry's, so none can be changed, moved,
// dropped or swapped; only the shown body can't be compared with its commitment. The report lists them and a note says
// so, and a resumed run counts the ones before it (RedactedBefore); they aren't problems (tlog.VerifierOptions.View).
// A body missing without that mark still is.
//
// st is updated: the checkpoint whenever it advanced, and the verified state when every entry up to it verified
// (not with Since). The caller saves st even when Verify returns a Result that isn't OK: an advanced checkpoint is
// a valid anchor either way. An error means nothing could be decided (network, a malformed response, or a fork
// or rollback found by Advance).
func Verify(ctx context.Context, src Source, log Log, st *config.AuditState, opts VerifyOptions) (Result, error) {
	res := Result{Origin: log.Origin, Anchored: true}
	page := opts.PageSize
	if page <= 0 {
		page = DefaultPageSize
	}
	cp, err := src.AuditCheckpoint(ctx)
	if err != nil {
		return res, fmt.Errorf("audit: latest checkpoint: %w", err)
	}
	trusted := ""
	if st.Origin == log.Origin {
		trusted = st.Checkpoint
	}
	adv, err := Advance(ctx, src, log, st, cp.SignedNote)
	if err != nil {
		return res, err
	}
	size := adv.Checkpoint.Size
	res.Checkpoint, res.Previous, res.Proven = size, adv.Previous, adv.Proven
	if !adv.HadPrevious {
		res.Notes = append(res.Notes, fmt.Sprintf("no checkpoint was verified before: this one (size %d) is now the anchor every later one must extend", size))
	}

	vo := tlog.VerifierOptions{Origin: log.Origin, Keys: log.Keys, Workspace: log.Workspace, Complete: true, View: true}
	start := uint64(1)
	var rng *tlog.Range
	switch {
	case opts.Since > 1:
		start = opts.Since
		if start > size {
			return res, fmt.Errorf("audit: --since %d is beyond the latest checkpoint (%d entries)", start, size)
		}
		p, err := src.AuditEntries(ctx, start-2, 1)
		if err != nil {
			return res, fmt.Errorf("audit: entry %d: %w", start-1, err)
		}
		if len(p.Records) != 1 || p.Records[0].Seq != start-1 {
			return res, fmt.Errorf("audit: the gateway didn't return entry %d", start-1)
		}
		ch, err := tlog.HashFrom(p.Records[0].Prev)
		if err != nil {
			return res, fmt.Errorf("audit: entry %d has no chain value", start-1)
		}
		proof, err := src.AuditInclusionProof(ctx, start, size)
		if err != nil {
			return res, fmt.Errorf("audit: inclusion proof of entry %d: %w", start, err)
		}
		fr, err := frontierFromProof(start-1, size, proof)
		if err != nil {
			return res, err
		}
		if rng, err = tlog.NewRange(start-1, fr); err != nil {
			return res, fmt.Errorf("audit: the inclusion proof of entry %d doesn't give the tree before it", start)
		}
		vo.Start, vo.Chain, vo.Frontier = start, ch, fr
		res.Mode = "since"
		res.Notes = append(res.Notes, fmt.Sprintf("the entries from %d are bound to the checkpoint's root; the chain starts from the gateway's value at entry %d", start, start-1))
	case !opts.Full && opts.Since == 0 && st.Verified != nil && st.Verified.Size <= size:
		r, ch, err := restore(st.Verified)
		if err == nil {
			start, rng = st.Verified.Size+1, r
			vo.Start, vo.Chain, vo.Frontier = start, ch, r.Frontier()
			res.Mode, res.RedactedBefore = "resumed", st.Verified.Redacted
			break
		}
		st.Verified = nil
		fallthrough
	default:
		rng = &tlog.Range{}
		res.Mode = "full"
	}
	// The checkpoint verified before is compared again when the range reaches it; one before the range was already
	// proven consistent with the new checkpoint by Advance.
	if trusted != "" {
		if o, err := tlog.OpenPinned(trusted, log.Keys); err == nil && o.Size+1 >= start {
			vo.Trusted = append(vo.Trusted, tlog.TrustedCheckpoint{SignedNote: trusted})
		}
	}

	pr, pw := io.Pipe()
	type fed struct {
		chain tlog.Hash
		rng   *tlog.Range
	}
	done := make(chan fed, 1)
	go func() {
		f := fed{chain: vo.Chain, rng: rng}
		err := feed(ctx, src, pw, start, size, page, cp.SignedNote, &f.chain, f.rng, opts.Visit)
		done <- f
		_ = pw.CloseWithError(err)
	}()
	rep, err := tlog.VerifyExport(pr, vo)
	_ = pr.CloseWithError(errors.New("verification ended"))
	f := <-done
	if err != nil {
		return res, fmt.Errorf("audit: %w", err)
	}
	if rep.Covered < size {
		// The checkpoint's root must have been recomputed over the entries; anything else is a failure.
		rep.Add(tlog.Problem{Code: tlog.ProblemNotCovered, Size: size, Detail: "the latest checkpoint's root was not recomputed over the entries"})
	}
	res.Report = rep
	if rep.NRedacted > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("entries redacted for you: %d (report.redacted). They are in the signed log unchanged since it was signed, but what the gateway shows of them wasn't checked. An export holds every body: the operator writes one with `kelso-gateway admin audit-export`, and `kelso audit verify --export FILE` checks it", rep.NRedacted))
	}
	if res.RedactedBefore > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("entries redacted for you among the %d verified before: %d. Their bodies weren't checked either; `kelso audit verify --full` lists them", start-1, res.RedactedBefore))
	}
	res.decide()
	if res.OK && res.Mode != "since" && f.rng != nil && f.rng.Size() == size && rep.To == size && rep.Root != nil &&
		tlog.Equal(*rep.Root, f.rng.Root()) && tlog.Equal(f.rng.Root(), adv.Checkpoint.Root) {
		st.Verified = save(size, f.chain, f.rng)
		st.Verified.Redacted = res.RedactedBefore + rep.NRedacted
	}
	return res, nil
}

// feed writes the export the verifier reads: the entries start..size page by page, then the checkpoint. It tracks
// the chain value and the tree of what it wrote, which become the verified state when the verifier agrees.
func feed(ctx context.Context, src Source, w io.Writer, start, size uint64, page int, signed string, chain *tlog.Hash, rng *tlog.Range, visit func(tlog.Record)) error {
	ew := tlog.NewExportWriter(w)
	for next := start; next <= size; {
		p, err := src.AuditEntries(ctx, next-1, page)
		if err != nil {
			return fmt.Errorf("entries after %d: %w", next-1, err)
		}
		if len(p.Records) == 0 {
			break // withheld: the checkpoint below is then beyond the entries
		}
		before := next
		for _, r := range p.Records {
			if r.Seq > size {
				next = size + 1
				break
			}
			if err := ew.Entry(r.Record); err != nil {
				return err
			}
			if visit != nil {
				visit(r.Record)
			}
			if rng != nil && r.Seq == rng.Size()+1 {
				if leaf, err := tlog.HashFrom(r.Leaf); err == nil {
					rng.Append(leaf)
				}
			}
			if h, err := tlog.HashFrom(r.Prev); err == nil {
				*chain = h
			}
			// Never go back, whatever the gateway returns: the verifier reports the disorder.
			next = max(next, r.Seq+1)
		}
		if next == before || (p.Complete && next <= size) {
			break // no progress, or the gateway says there is nothing more: the verifier reports what is missing
		}
	}
	return ew.Checkpoint(tlog.CheckpointLine{SignedNote: signed})
}

func restore(v *config.AuditVerified) (*tlog.Range, tlog.Hash, error) {
	ch, err := tlog.HashFrom(v.Chain)
	if err != nil {
		return nil, ch, err
	}
	fr := make([]tlog.Hash, 0, len(v.Frontier))
	for _, b := range v.Frontier {
		h, err := tlog.HashFrom(b)
		if err != nil {
			return nil, ch, err
		}
		fr = append(fr, h)
	}
	r, err := tlog.NewRange(v.Size, fr)
	return r, ch, err
}

func save(size uint64, chain tlog.Hash, r *tlog.Range) *config.AuditVerified {
	v := &config.AuditVerified{Size: size, Chain: bytes.Clone(chain[:])}
	for _, h := range r.Frontier() {
		v.Frontier = append(v.Frontier, bytes.Clone(h[:]))
	}
	return v
}

// FileOptions configure VerifyFile.
type FileOptions struct {
	// Complete says the export claims to reach the log's head: the checkpoint verified before is then a rollback
	// when the export ends before it.
	Complete bool
}

// VerifyFile verifies an export (12 Export) offline with tlog.VerifyExport against the pinned keys. The checkpoint
// verified before (st, may be nil) is a trusted checkpoint when the export reaches back to it; one before a
// partial export's start can't be compared without the gateway and is noted. st is not changed.
func VerifyFile(r io.Reader, log Log, st *config.AuditState, opts FileOptions) (Result, error) {
	res := Result{Origin: log.Origin, Mode: "export", Anchored: true}
	br := bufio.NewReaderSize(r, tlog.MaxLineBytes+1)
	start, frontier := peekStart(br)
	vo := tlog.VerifierOptions{Origin: log.Origin, Keys: log.Keys, Workspace: log.Workspace, Complete: opts.Complete}
	var stored *tlog.Opened
	if st != nil && st.Origin == log.Origin && st.Checkpoint != "" {
		o, err := tlog.OpenPinned(st.Checkpoint, log.Keys)
		switch {
		case err != nil:
			// Another key set (--vkey) than the one that verified it: nothing to compare with.
			res.Anchored = false
			res.Notes = append(res.Notes, "the checkpoint verified before doesn't open under these keys and is not compared")
		case o.Size >= start || (frontier && o.Size+1 >= start):
			vo.Trusted = append(vo.Trusted, tlog.TrustedCheckpoint{SignedNote: st.Checkpoint})
			stored = &o
		default:
			res.Anchored = false
			res.Notes = append(res.Notes, fmt.Sprintf("the checkpoint verified before (size %d) lies before the export and can't be compared offline", o.Size))
		}
	} else {
		res.Notes = append(res.Notes, "no checkpoint verified before for this log: the export is checked against the log keys only")
	}
	rep, err := tlog.VerifyExport(br, vo)
	if err != nil {
		return res, fmt.Errorf("audit: %w", err)
	}
	if stored != nil && !opts.Complete && stored.Size > rep.To {
		res.Anchored = false
		res.Notes = append(res.Notes, fmt.Sprintf("the checkpoint verified before (size %d) lies beyond the export and can't be compared offline", stored.Size))
	}
	// An export without its tree frontier is reported (frontier_missing): the format promises one.
	res.Report, res.Checkpoint = rep, rep.Covered
	res.decide()
	return res, nil
}

// peekStart reads the export's first line without consuming it: the start sequence number of a partial export
// (1 for a whole one) and whether it carries a frontier. Anything unreadable is left to the verifier.
func peekStart(br *bufio.Reader) (start uint64, frontier bool) {
	b, _ := br.Peek(br.Size())
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	var l struct {
		Type     string            `json:"type"`
		Seq      uint64            `json:"seq"`
		Frontier []json.RawMessage `json:"frontier"`
	}
	if json.Unmarshal(b, &l) != nil || l.Type != tlog.LineStart || l.Seq <= 1 {
		return 1, true
	}
	return l.Seq, l.Frontier != nil
}

// frontierFromProof returns the compact range of the first n leaves of a tree of size leaves (largest subtree
// first) from the RFC 6962 inclusion proof of leaf index n: the proof's left siblings, walked as RFC 9162
// 2.1.3.2 verifies a proof. It checks the proof's shape only; the root the range leads to is what binds it.
func frontierFromProof(n, size uint64, proof []tlog.Hash) ([]tlog.Hash, error) {
	bad := fmt.Errorf("audit: malformed inclusion proof of entry %d", n+1)
	if n >= size {
		return nil, bad
	}
	fn, sn := n, size-1
	var left []tlog.Hash
	for _, p := range proof {
		if sn == 0 {
			return nil, bad
		}
		if fn&1 == 1 || fn == sn {
			left = append(left, p)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil, bad
	}
	slices.Reverse(left)
	return left, nil
}
