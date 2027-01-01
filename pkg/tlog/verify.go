package tlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// State is what is left of an entry's body.
type State string

// Entry states (12 Retention, pruning and erasure).
const (
	StatePresent State = "present"
	StatePruned  State = "pruned" // body and salt removed after retention
	StateErased  State = "erased" // body and salt removed on request; an admin entry records who and why
)

// Record is one sequenced entry as the log serves and exports it.
type Record struct {
	Seq    uint64          `json:"seq"`
	Kind   string          `json:"kind"`
	Time   time.Time       `json:"time"`            // the body's time; unauthenticated once pruned or erased
	Entry  json.RawMessage `json:"entry,omitempty"` // absent once pruned or erased
	Salt   []byte          `json:"salt,omitempty"`  // absent once pruned or erased
	Commit []byte          `json:"commit"`
	Leaf   []byte          `json:"leaf"`
	Prev   []byte          `json:"prev"` // chain(seq), the chain value including this entry
	State  State           `json:"state"`
	// Content and ContentSalt are the second part of an entry of version 2 (content.go); absent for any other.
	Content     json.RawMessage `json:"content,omitempty"`
	ContentSalt []byte          `json:"content_salt,omitempty"`
	// Redacted: Entry isn't the committed body but what this reader may see of it (possibly nothing), and Salt is
	// withheld. Only a reader's view has such records (VerifierOptions.View); the log and its exports never do.
	Redacted bool `json:"redacted,omitempty"`
	// Withheld: it is redacted because of for whom its content came, whoever reads (docs/design/40). Like Redacted, this is
	// what the gateway says.
	Withheld *Withheld `json:"withheld,omitempty"`
}

// Withheld says why an entry's content is left out, and who can change that.
type Withheld struct {
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail"`
}

// Problem codes. They are stable: tools match on them.
const (
	ProblemEntryMissing        = "entry_missing"         // a gap in the sequence: an entry was removed
	ProblemEntryOrder          = "entry_order"           // a sequence number repeats or goes back
	ProblemEntryEdited         = "entry_edited"          // the body or salt doesn't match the commitment
	ProblemLeafMismatch        = "leaf_mismatch"         // leaf ≠ SHA-256(0x00 ‖ commit)
	ProblemChainBroken         = "chain_broken"          // chain(seq) ≠ H(tag ‖ chain(seq-1) ‖ commit)
	ProblemBodyMissing         = "body_missing"          // no body, and not marked pruned or erased
	ProblemContentMismatch     = "content_mismatch"      // the content or its salt isn't the one the entry commits to
	ProblemContentUnrecorded   = "content_unrecorded"    // the content is missing, and nothing says that it was deleted
	ProblemEntryMismatch       = "entry_mismatch"        // the kind or workspace of the body differs from the record
	ProblemCheckpointInvalid   = "checkpoint_invalid"    // malformed, wrong origin or bad signature
	ProblemCheckpointRoot      = "checkpoint_root"       // the recomputed root at the checkpoint's size differs
	ProblemCheckpointFork      = "checkpoint_fork"       // two signed checkpoints with one size and two roots
	ProblemCheckpointBeyondLog = "checkpoint_beyond_log" // a checkpoint covers entries the log doesn't have
	ProblemCheckpointLate      = "checkpoint_late"       // added after the verifier passed its size
	ProblemCheckpointMissing   = "checkpoint_missing"    // a checkpoint was due and isn't there
	ProblemNotCovered          = "not_covered"           // entries after the last checkpoint (an export must end with one)
	ProblemHeadMismatch        = "head_mismatch"         // the stored head disagrees with the entries
	ProblemTreeMismatch        = "tree_mismatch"         // the stored tree hashes disagree with the entries
	ProblemUnreadable          = "unreadable"            // an export line that doesn't parse
	ProblemNoCheckpoint        = "no_checkpoint"         // nothing signed covers the verified entries
	ProblemFrontierMissing     = "frontier_missing"      // a range without the tree before it: roots can't be checked
	ProblemErasureUnrecorded   = "erasure_unrecorded"    // an erased entry no audit.erased record names
	ProblemPruneUnrecorded     = "prune_unrecorded"      // a pruned entry no audit.pruned record covers
	ProblemTrustedUnchecked    = "trusted_unchecked"     // a trusted checkpoint the verification couldn't compare
	ProblemKeyWindow           = "key_window"            // a checkpoint signed only by a key outside its pinned window
)

// Erasure and pruning records (12 Erasure, Retention). An erased entry verifies only when a later present entry of
// kind admin and event audit.erased names it in erased_seq; a pruned entry only when a later present entry of kind
// system and event audit.pruned has up_to_seq at or above it. Without them, dropping a body would hide an entry
// silently. An erased entry at or below a prune record's up_to_seq is accepted too: its erasure record may itself
// have been pruned.
const (
	KindAdmin       = "admin"
	KindSystem      = "system"
	EventErased     = "audit.erased"
	EventPruned     = "audit.pruned"
	MemberErasedSeq = "erased_seq"
	MemberUpToSeq   = "up_to_seq"
)

// maxUnresolved caps the erased entries the verifier waits for a record of.
const maxUnresolved = MaxListed

// MaxPendingCheckpoints caps the checkpoints a verifier holds ahead of the entries; more are reported as
// checkpoint_invalid instead of growing memory (an export places each checkpoint right after its last entry, so
// an honest one holds at most a few).
const MaxPendingCheckpoints = 10000

// rootsKept is how many signed roots the verifier keeps before dropping those of sizes it passed (a later
// checkpoint for a passed size is checkpoint_late anyway).
const rootsKept = 1024

// MaxListed caps the pruned and erased sequence numbers a report lists; the counts are always complete.
const MaxListed = 10000

// MaxProblems caps the problems a report lists; Truncated says more were found.
const MaxProblems = 1000

// Problem is one finding of a verification.
type Problem struct {
	Code   string `json:"code"`
	Seq    uint64 `json:"seq,omitempty"`  // the entry concerned
	Size   uint64 `json:"size,omitempty"` // the checkpoint size concerned
	Detail string `json:"detail,omitempty"`
}

func (p Problem) String() string {
	s := p.Code
	if p.Seq != 0 {
		s += fmt.Sprintf(" seq %d", p.Seq)
	}
	if p.Size != 0 {
		s += fmt.Sprintf(" size %d", p.Size)
	}
	if p.Detail != "" {
		s += ": " + p.Detail
	}
	return s
}

// Report is the result of a verification.
type Report struct {
	From    uint64   `json:"from"` // first sequence number checked
	To      uint64   `json:"to"`   // last sequence number checked (From-1 when none)
	Entries uint64   `json:"entries"`
	Pruned  []uint64 `json:"pruned,omitempty"` // up to MaxListed sequence numbers
	Erased  []uint64 `json:"erased,omitempty"` // up to MaxListed sequence numbers
	NPruned uint64   `json:"n_pruned"`
	NErased uint64   `json:"n_erased"`
	// Redacted entries (a reader's view only): in the signed tree and the chain, but their bodies weren't checked.
	Redacted  []uint64 `json:"redacted,omitempty"` // up to MaxListed sequence numbers
	NRedacted uint64   `json:"n_redacted"`
	// ContentDeleted entries have lost their content, and a record says so (VerifierOptions.ContentDeleted).
	ContentDeleted  []uint64  `json:"content_deleted,omitempty"` // up to MaxListed sequence numbers
	NContentDeleted uint64    `json:"n_content_deleted,omitempty"`
	Checkpoints     int       `json:"checkpoints"` // signed checkpoints whose root was recomputed and matched
	Trusted         int       `json:"trusted"`     // trusted checkpoints whose signature checked
	Covered         uint64    `json:"covered"`     // the largest checkpoint size verified
	Root            *Hash     `json:"-"`           // the recomputed root at To, when the verifier had the whole tree
	Problems        []Problem `json:"problems,omitempty"`
	Truncated       bool      `json:"truncated,omitempty"`
}

// OK reports whether the verification found no problem.
func (r *Report) OK() bool { return len(r.Problems) == 0 && !r.Truncated }

// Add records a problem, up to MaxProblems.
func (r *Report) Add(p Problem) {
	if len(r.Problems) >= MaxProblems {
		r.Truncated = true
		return
	}
	r.Problems = append(r.Problems, p)
}

// VerifierOptions configure a Verifier.
type VerifierOptions struct {
	Origin    string         // the log origin checkpoints must name
	Keys      note.Verifiers // the log's keys, every version
	Workspace string         // when set, every present body must name this workspace
	// Start is the first sequence number to expect (default 1). Chain is chain(Start-1) and Frontier the compact
	// range of the tree of size Start-1; without a frontier for Start > 1 the verifier checks commitments, the
	// chain and checkpoint signatures, but can't recompute roots.
	Start    uint64
	Chain    Hash
	Frontier []Hash
	// Trusted are checkpoints the caller already holds (its last verified checkpoint, a witness's); see
	// Verifier.Trust.
	Trusted []TrustedCheckpoint
	// Complete says the input claims to reach the log's head: a trusted checkpoint beyond the last entry is then
	// checkpoint_beyond_log (truncation or a rollback). Without it, such a checkpoint is only not compared.
	Complete bool
	// View says the input is what one reader may see of the log, so it may hold redacted records: their commitment,
	// leaf, chain value and place in the signed tree are checked like any entry's, their body can't be, and the report
	// lists them. Without it a redacted record is body_missing: the log itself and an export hold every body.
	View bool
	// ContentDeleted reports whether a record that the caller has checked says that the content of this entry was deleted.
	// Such an entry without its content is counted in the report; without a record it is content_unrecorded. A content that
	// is there is checked as always.
	ContentDeleted func(seq uint64) bool
}

// TrustedCheckpoint is a signed checkpoint the verifier already trusts. Proof is a consistency proof from its size
// to Start-1 when it lies before a partial verification's range (from GET /v1/audit/proofs/consistency); it is
// ignored otherwise.
type TrustedCheckpoint struct {
	SignedNote string
	Proof      []Hash
}

// Verifier checks a log linearly: commitments, leaves and the chain of each entry, and the root of every signed
// checkpoint at its size, in O(log n) memory. Feed entries in sequence order with Entry and add each checkpoint
// before the entries reach its size (or right after the entry with seq = size); then call Finish.
type Verifier struct {
	opts    VerifierOptions
	next    uint64
	chain   Hash
	rng     *Range
	pending []pendingCheckpoint // checkpoints waiting for the tree to reach their size, sorted by size
	roots   map[uint64]Hash     // signed roots seen, by size, for fork detection
	report  Report

	removals Removals
	done     bool
}

type pendingCheckpoint struct {
	Opened
	trusted bool
}

// NewVerifier returns a verifier. A malformed frontier is an error.
func NewVerifier(opts VerifierOptions) (*Verifier, error) {
	if !ValidOrigin(opts.Origin) {
		return nil, errors.New("tlog: invalid origin")
	}
	if opts.Keys == nil {
		return nil, errors.New("tlog: no log keys")
	}
	if opts.Start == 0 {
		opts.Start = 1
	}
	if opts.Start > MaxTreeSize {
		return nil, ErrBadSize
	}
	v := &Verifier{opts: opts, next: opts.Start, chain: opts.Chain, roots: map[uint64]Hash{}}
	switch {
	case opts.Start == 1:
		if !Equal(opts.Chain, Genesis) || len(opts.Frontier) != 0 {
			return nil, errors.New("tlog: a verification from the first entry starts at the genesis chain value")
		}
		v.rng = &Range{}
	case opts.Frontier != nil:
		r, err := NewRange(opts.Start-1, opts.Frontier)
		if err != nil {
			return nil, err
		}
		v.rng = r
	}
	v.report.From = opts.Start
	v.report.To = opts.Start - 1
	if v.rng == nil {
		v.report.Add(Problem{Code: ProblemFrontierMissing, Seq: opts.Start,
			Detail: "no tree frontier before the range: checkpoint roots can't be recomputed"})
	}
	for _, t := range opts.Trusted {
		v.Trust(t.SignedNote, t.Proof)
	}
	return v, nil
}

// Next is the sequence number the verifier expects next.
func (v *Verifier) Next() uint64 { return v.next }

// Checkpoint adds a signed checkpoint. Its signature and origin are checked at once; its root when the entries
// reach its size.
func (v *Verifier) Checkpoint(signed string) {
	if o, ok := v.open(signed, ""); ok {
		v.addOpened(o, false)
	}
}

// open checks a checkpoint's origin, signature and, with a KeyPins key set, the signing key's window.
func (v *Verifier) open(signed, what string) (Opened, bool) {
	o, err := Open(signed, v.opts.Origin, v.opts.Keys)
	if err != nil {
		v.report.Add(Problem{Code: ProblemCheckpointInvalid, Detail: what + err.Error()})
		return o, false
	}
	if ks, ok := v.opts.Keys.(*KeyPins); ok {
		if err := ks.Allows(o); err != nil {
			v.report.Add(Problem{Code: ProblemKeyWindow, Size: o.Size, Detail: what + err.Error()})
			return o, false
		}
	}
	return o, true
}

// Trust adds a checkpoint the caller already trusts. One inside the verified range is compared with the
// recomputed root like any checkpoint, and a different signed root for its size is a fork. One at Start-1 is
// compared with the frontier's root at once. One before that needs proof, a consistency proof from its size to
// Start-1, checked against the frontier's root; without it the result is trusted_unchecked. One beyond the last
// entry is checkpoint_beyond_log when Options.Complete, and otherwise not compared.
func (v *Verifier) Trust(signed string, proof []Hash) {
	o, ok := v.open(signed, "trusted checkpoint: ")
	if !ok {
		return
	}
	v.report.Trusted++
	base := v.opts.Start - 1
	switch {
	case o.Size >= v.opts.Start:
		v.addOpened(o, true)
	case v.next != v.opts.Start:
		v.report.Add(Problem{Code: ProblemCheckpointLate, Size: o.Size, Detail: "trusted checkpoint added after the verifier passed its size"})
	case v.rng == nil:
		v.report.Add(Problem{Code: ProblemTrustedUnchecked, Size: o.Size, Detail: "no tree frontier to compare with"})
	case o.Size == base:
		if !Equal(v.rngRootAt(base), o.Root) {
			v.report.Add(Problem{Code: ProblemCheckpointFork, Size: o.Size, Detail: "the range's frontier disagrees with the trusted checkpoint"})
		}
	case proof == nil:
		v.report.Add(Problem{Code: ProblemTrustedUnchecked, Size: o.Size, Detail: "before the range and no consistency proof"})
	default:
		if err := VerifyConsistency(o.Size, base, o.Root, v.rngRootAt(base), proof); err != nil {
			v.report.Add(Problem{Code: ProblemCheckpointFork, Size: o.Size, Detail: "the range doesn't extend the trusted checkpoint"})
		}
	}
}

// rngRootAt is the frontier's root before any entry was fed.
func (v *Verifier) rngRootAt(base uint64) Hash {
	if base == 0 {
		return EmptyRoot
	}
	return v.rng.Root()
}

func (v *Verifier) addOpened(o Opened, trusted bool) {
	if prev, ok := v.roots[o.Size]; ok {
		if !Equal(prev, o.Root) {
			v.report.Add(Problem{Code: ProblemCheckpointFork, Size: o.Size, Detail: "two signed roots for one tree size"})
		}
		if !trusted {
			return
		}
		// A trusted copy of a checkpoint already waiting: mark the waiting one trusted.
		for i := range v.pending {
			if v.pending[i].Size == o.Size {
				v.pending[i].trusted = true
			}
		}
		return
	}
	if len(v.roots) >= rootsKept {
		for size := range v.roots {
			if size+1 < v.next {
				delete(v.roots, size)
			}
		}
	}
	if len(v.pending) >= MaxPendingCheckpoints || len(v.roots) >= MaxPendingCheckpoints {
		v.report.Add(Problem{Code: ProblemCheckpointInvalid, Size: o.Size, Detail: "too many checkpoints ahead of the entries"})
		return
	}
	v.roots[o.Size] = o.Root
	if v.rng == nil {
		// Without the earlier leaves the root can't be recomputed; the signature was checked.
		return
	}
	switch done := v.next - 1; {
	case o.Size == done:
		v.checkRoot(o)
	case o.Size < done:
		v.report.Add(Problem{Code: ProblemCheckpointLate, Size: o.Size, Detail: "added after the verifier passed its size"})
	default:
		i, _ := slices.BinarySearchFunc(v.pending, o.Size, func(p pendingCheckpoint, s uint64) int {
			switch {
			case p.Size < s:
				return -1
			case p.Size > s:
				return 1
			}
			return 0
		})
		v.pending = slices.Insert(v.pending, i, pendingCheckpoint{Opened: o, trusted: trusted})
	}
}

func (v *Verifier) checkRoot(o Opened) {
	if o.Size == 0 {
		if !Equal(o.Root, EmptyRoot) {
			v.report.Add(Problem{Code: ProblemCheckpointRoot, Size: 0})
		}
		return
	}
	if !Equal(v.rng.Root(), o.Root) {
		v.report.Add(Problem{Code: ProblemCheckpointRoot, Size: o.Size, Detail: "the entries don't hash to the signed root"})
		return
	}
	v.report.Checkpoints++
	if o.Size > v.report.Covered {
		v.report.Covered = o.Size
	}
}

// Entry checks the next entry.
func (v *Verifier) Entry(r Record) {
	if v.done {
		return
	}
	switch {
	case r.Seq < v.next:
		v.report.Add(Problem{Code: ProblemEntryOrder, Seq: r.Seq, Detail: fmt.Sprintf("expected %d", v.next)})
		return
	case r.Seq > MaxTreeSize:
		v.report.Add(Problem{Code: ProblemEntryOrder, Seq: r.Seq, Detail: "out of range"})
		return
	case r.Seq > v.next:
		v.report.Add(Problem{Code: ProblemEntryMissing, Seq: v.next, Detail: fmt.Sprintf("%d entries missing before %d", r.Seq-v.next, r.Seq)})
		// The tree can't be rebuilt past a gap: every later root check would fail for the same cause.
		v.rng = nil
		v.pending = nil
		v.next = r.Seq
	}
	commit, err := HashFrom(r.Commit)
	if err != nil {
		v.report.Add(Problem{Code: ProblemEntryEdited, Seq: r.Seq, Detail: "commitment is not 32 bytes"})
	}
	switch r.State {
	case StatePresent, "":
		if r.Redacted && r.Salt == nil {
			if !v.opts.View {
				v.report.Add(Problem{Code: ProblemBodyMissing, Seq: r.Seq, Detail: "redacted, in a log that must hold every body"})
				break
			}
			// Nothing the shown body says counts: it is the server's word, so it resolves no erasure or pruning either.
			v.report.NRedacted++
			if len(v.report.Redacted) < MaxListed {
				v.report.Redacted = append(v.report.Redacted, r.Seq)
			}
			break
		}
		if r.Entry == nil || r.Salt == nil {
			v.report.Add(Problem{Code: ProblemBodyMissing, Seq: r.Seq})
			break
		}
		got, err := Commit(r.Salt, r.Entry)
		if err != nil || !Equal(got, commit) {
			v.report.Add(Problem{Code: ProblemEntryEdited, Seq: r.Seq})
			break
		}
		switch err := CheckContent(r); {
		case errors.Is(err, ErrContentMissing) && v.opts.ContentDeleted != nil && v.opts.ContentDeleted(r.Seq):
			v.report.NContentDeleted++
			if len(v.report.ContentDeleted) < MaxListed {
				v.report.ContentDeleted = append(v.report.ContentDeleted, r.Seq)
			}
		case errors.Is(err, ErrContentMissing):
			v.report.Add(Problem{Code: ProblemContentUnrecorded, Seq: r.Seq})
		case err != nil:
			v.report.Add(Problem{Code: ProblemContentMismatch, Seq: r.Seq})
		}
		if k := EntryField(r.Entry, "kind"); k != r.Kind {
			v.report.Add(Problem{Code: ProblemEntryMismatch, Seq: r.Seq, Detail: "kind differs from the body"})
		}
		if tm, err := time.Parse(time.RFC3339Nano, EntryField(r.Entry, "time")); err != nil || !tm.Equal(r.Time) {
			v.report.Add(Problem{Code: ProblemEntryMismatch, Seq: r.Seq, Detail: "time differs from the body"})
		}
		if v.opts.Workspace != "" && EntryField(r.Entry, "tenant") != v.opts.Workspace {
			v.report.Add(Problem{Code: ProblemEntryMismatch, Seq: r.Seq, Detail: "body names another workspace"})
		}
		v.removals.Note(r)
	case StatePruned, StateErased:
		if r.Entry != nil || r.Salt != nil || r.Content != nil || r.ContentSalt != nil {
			v.report.Add(Problem{Code: ProblemBodyMissing, Seq: r.Seq, Detail: "a " + string(r.State) + " entry still has a body"})
		}
		if r.State == StatePruned {
			v.report.NPruned++
			if len(v.report.Pruned) < MaxListed {
				v.report.Pruned = append(v.report.Pruned, r.Seq)
			}
		} else {
			v.report.NErased++
			if len(v.report.Erased) < MaxListed {
				v.report.Erased = append(v.report.Erased, r.Seq)
			}
		}
		v.removals.Note(r)
	default:
		v.report.Add(Problem{Code: ProblemBodyMissing, Seq: r.Seq, Detail: "unknown state"})
	}
	leaf, err := HashFrom(r.Leaf)
	if err != nil || !Equal(leaf, Leaf(commit)) {
		v.report.Add(Problem{Code: ProblemLeafMismatch, Seq: r.Seq})
	}
	prev, err := HashFrom(r.Prev)
	want := Chain(v.chain, commit)
	if err != nil || !Equal(prev, want) {
		v.report.Add(Problem{Code: ProblemChainBroken, Seq: r.Seq})
	}
	// Continue from the stored value, so one edit reports at the entry it broke, not at every later one.
	if err == nil {
		v.chain = prev
	} else {
		v.chain = want
	}
	if v.rng != nil {
		v.rng.Append(Leaf(commit))
	}
	v.report.Entries++
	v.report.To = r.Seq
	v.next = r.Seq + 1
	for v.rng != nil && len(v.pending) > 0 && v.pending[0].Size == r.Seq {
		v.checkRoot(v.pending[0].Opened)
		v.pending = v.pending[1:]
	}
}

// Removals matches erased and pruned entries with the records of it that must follow them (see EventErased). The zero
// value is ready to use.
type Removals struct {
	erased     map[uint64]bool // erased entries waiting for their record
	overflow   bool            // more erased entries waited than maxUnresolved
	prunedMax  uint64          // the largest pruned seq seen
	pruneCover uint64          // the largest up_to_seq of a prune record seen
}

// Note takes the log's next entry. The caller has checked that a body matches its commitment.
func (v *Removals) Note(r Record) {
	switch r.State {
	case StatePruned:
		v.prunedMax = max(v.prunedMax, r.Seq)
		return
	case StateErased:
		if len(v.erased) < maxUnresolved {
			if v.erased == nil {
				v.erased = map[uint64]bool{}
			}
			v.erased[r.Seq] = true
		} else {
			v.overflow = true
		}
		return
	}
	kind, event := EntryField(r.Entry, "kind"), EntryField(r.Entry, "event")
	switch {
	case kind == KindAdmin && event == EventErased:
		if s, ok := entryUint(r.Entry, MemberErasedSeq); ok && s < r.Seq {
			delete(v.erased, s)
		}
	case kind == KindSystem && event == EventPruned:
		if s, ok := entryUint(r.Entry, MemberUpToSeq); ok && s < r.Seq {
			v.pruneCover = max(v.pruneCover, s)
		}
	}
}

// Lookahead resolves erased and pruned entries of the range from a record after it, without verifying that
// record's position in the log (the gateway's range verification reads ahead to the erasure records of the
// range). The record's body must match its commitment.
func (v *Verifier) Lookahead(r Record) {
	if r.Seq < v.next || r.Entry == nil || CheckRecord(r) != nil {
		return
	}
	v.removals.Note(r)
}

// Unresolved reports whether erased or pruned entries still wait for their record.
func (v *Verifier) Unresolved() bool { return v.removals.Unresolved() }

// Unresolved reports whether an entry noted still waits for its record.
func (v *Removals) Unresolved() bool {
	if v.prunedMax > v.pruneCover || v.overflow {
		return true
	}
	for s := range v.erased {
		if s > v.pruneCover {
			return true
		}
	}
	return false
}

// entryUint reads a non-negative integer member of a canonical entry.
func entryUint(entry []byte, name string) (uint64, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(entry, &m) != nil {
		return 0, false
	}
	var n uint64
	if json.Unmarshal(m[name], &n) != nil {
		return 0, false
	}
	return n, true
}

// CheckRecord checks a present record on its own: the body and salt hash to the commitment, the leaf is the
// commitment's leaf and the content is the one the entry commits to. It says nothing about the record's place in the log (see VerifyIncluded).
func CheckRecord(r Record) error {
	if r.Entry == nil || r.Salt == nil {
		return errors.New("tlog: the record has no body")
	}
	commit, err := HashFrom(r.Commit)
	if err != nil {
		return err
	}
	got, err := Commit(r.Salt, r.Entry)
	if err != nil {
		return err
	}
	if !Equal(got, commit) {
		return errors.New("tlog: the body doesn't match the commitment")
	}
	leaf, err := HashFrom(r.Leaf)
	if err != nil || !Equal(leaf, Leaf(commit)) {
		return errors.New("tlog: the leaf isn't the commitment's")
	}
	if err := CheckContent(r); err != nil {
		return err
	}
	if k := EntryField(r.Entry, "kind"); k != r.Kind {
		return errors.New("tlog: the kind differs from the body")
	}
	return nil
}

// VerifyIncluded checks that a present record is entry r.Seq of the tree a checkpoint commits to: CheckRecord,
// then the inclusion proof of its leaf against the checkpoint's root. The checkpoint must already be opened
// (Open, with the log's pinned keys).
func VerifyIncluded(r Record, proof []Hash, c Checkpoint) error {
	if err := CheckRecord(r); err != nil {
		return err
	}
	leaf, _ := HashFrom(r.Leaf)
	return VerifyInclusion(r.Seq, c.Size, leaf, proof, c.Root)
}

// Chain is the chain value after the last entry checked.
func (v *Verifier) Chain() Hash { return v.chain }

// Root is the recomputed root after the last entry, when the verifier has the whole tree.
func (v *Verifier) Root() (Hash, bool) {
	if v.rng == nil {
		return Hash{}, false
	}
	return v.rng.Root(), true
}

// Frontier is the compact range after the last entry (nil without the whole tree).
func (v *Verifier) Frontier() []Hash {
	if v.rng == nil {
		return nil
	}
	return v.rng.Frontier()
}

// Finish ends the verification: checkpoints beyond the last entry are reported (the log was truncated, or the
// entries were withheld) and the report is returned.
func (v *Verifier) Finish() Report {
	if !v.done {
		v.done = true
		for _, o := range v.pending {
			if o.trusted && !v.opts.Complete {
				continue // a partial input: the trusted checkpoint lies beyond it
			}
			v.report.Add(Problem{Code: ProblemCheckpointBeyondLog, Size: o.Size, Detail: fmt.Sprintf("the log ends at %d", v.next-1)})
		}
		v.pending = nil
		v.finishRecords()
		if root, ok := v.Root(); ok {
			v.report.Root = &root
		}
	}
	return v.report
}

// finishRecords reports erased and pruned entries that no record accounts for.
func (v *Verifier) finishRecords() {
	if v.removals.prunedMax > v.removals.pruneCover {
		v.report.Add(Problem{Code: ProblemPruneUnrecorded, Seq: v.removals.prunedMax, Detail: "no audit.pruned record covers this pruned entry"})
	}
	unresolved := make([]uint64, 0, len(v.removals.erased))
	for s := range v.removals.erased {
		if s > v.removals.pruneCover {
			unresolved = append(unresolved, s)
		}
	}
	slices.Sort(unresolved)
	for _, s := range unresolved {
		v.report.Add(Problem{Code: ProblemErasureUnrecorded, Seq: s, Detail: "no audit.erased record names this erased entry"})
	}
	if v.removals.overflow {
		v.report.Add(Problem{Code: ProblemErasureUnrecorded, Detail: "too many erased entries without a record to track"})
	}
}

// Report gives access to the report so far, for callers that add their own findings (the gateway's head and
// schedule checks).
func (v *Verifier) Report() *Report { return &v.report }
